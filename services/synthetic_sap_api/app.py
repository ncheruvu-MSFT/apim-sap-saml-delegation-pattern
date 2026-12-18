"""
Synthetic SAP REST/OAuth backend.

A stand-in for a real SAP NetWeaver Gateway OData/REST service that
implements the OAuth 2.0 SAML Bearer Assertion Flow:

  1. POST /oauth2/token
     grant_type=urn:ietf:params:oauth:grant-type:saml2-bearer
     assertion=<base64 signed SAML 2.0 assertion>
     client_id=<APIM's registered OAuth client id>
     client_secret=<shared secret>

     Validates:
       - XML-DSig signature on the assertion against the configured
         trusted public certificate
       - Conditions / NotBefore / NotOnOrAfter validity window
       - Audience matches this service's own token endpoint
     On success, mints a short-lived JWT "access token" whose subject is
     the SAML assertion's NameID (the real, signed-in employee's email) -
     mirroring how SAP maps a SAML/OAuth identity to a backend user
     account by email or UPN.

  2. GET /api/employee
     Authorization: Bearer <access token from step 1>
     Returns a record scoped to the token's own subject.

  3. PATCH /api/employee/address
     Authorization: Bearer <access token from step 1>
     Body: {"address": "<new address>"}
     Mutates ONLY the record belonging to the token's own subject. The
     employee identity comes exclusively from the validated token, never
     from the request body, so there is no code path by which one
     employee's call can read or modify another's record.

  4. GET /api/_debug/audit-log
     Convenience endpoint (NOT part of a real backend's API surface) that
     returns the in-memory audit trail and current record store, useful
     for test scripts and demos.

Configuration (environment variables):
    TRUSTED_SIGNING_CERT_PATH     PEM certificate used to verify SAML assertions
    TRUSTED_SIGNING_CERT_CONTENT  Alternative to the path above: the PEM
                                  content itself (takes precedence if set)
    JWT_SIGNING_SECRET            HMAC secret for the access tokens this service mints
    OAUTH_CLIENT_ID               Expected client_id on the token endpoint
    OAUTH_CLIENT_SECRET           Expected client_secret on the token endpoint
    EXPECTED_AUDIENCE             Audience value SAML assertions must carry
"""
import datetime
import os
import threading
import time

import jwt as pyjwt
from flask import Flask, request, jsonify
from lxml import etree
from signxml import XMLVerifier

app = Flask(__name__)

TRUSTED_SIGNING_CERT_PATH = os.environ.get("TRUSTED_SIGNING_CERT_PATH", "/certs/signing-cert.pem")
TRUSTED_SIGNING_CERT_CONTENT = os.environ.get("TRUSTED_SIGNING_CERT_CONTENT")
JWT_SIGNING_SECRET = os.environ.get("JWT_SIGNING_SECRET", "change-me-in-production")
EXPECTED_CLIENT_ID = os.environ.get("OAUTH_CLIENT_ID", "apim-oauth-client")
EXPECTED_CLIENT_SECRET = os.environ.get("OAUTH_CLIENT_SECRET", "change-me-in-production")
EXPECTED_AUDIENCE = os.environ.get("EXPECTED_AUDIENCE", "https://backend.example.internal/oauth2/token")

SAML_NS = {"saml2": "urn:oasis:names:tc:SAML:2.0:assertion"}


def _load_trusted_cert() -> bytes:
    if TRUSTED_SIGNING_CERT_CONTENT:
        return TRUSTED_SIGNING_CERT_CONTENT.encode("utf-8")
    with open(TRUSTED_SIGNING_CERT_PATH, "rb") as f:
        return f.read()

# In-memory "employee master data" store, seeded with a few test users so
# the end-to-end test script has real, distinct records to read and
# update. Replace with your actual backend in a real deployment.
_STORE_LOCK = threading.RLock()
EMPLOYEE_STORE = {
    "alice@example.com": {
        "employeeId": "TESTUSER-001",
        "name": "Alice Example",
        "department": "Finance",
        "address": "1 Example Plaza, Springfield",
    },
    "bob@example.com": {
        "employeeId": "TESTUSER-002",
        "name": "Bob Example",
        "department": "Engineering",
        "address": "2 Example Plaza, Springfield",
    },
    "carol@example.com": {
        "employeeId": "TESTUSER-003",
        "name": "Carol Example",
        "department": "Human Resources",
        "address": "3 Example Plaza, Springfield",
    },
}
AUDIT_LOG = []


def _get_or_create_employee(email: str) -> dict:
    with _STORE_LOCK:
        if email not in EMPLOYEE_STORE:
            EMPLOYEE_STORE[email] = {
                "employeeId": f"AUTO-{abs(hash(email)) % 100000}",
                "name": email.split("@")[0].replace(".", " ").title(),
                "department": "Unassigned",
                "address": "Unknown",
            }
        return EMPLOYEE_STORE[email]


def _require_delegated_employee():
    """Validates the bearer token and returns the employee email it was
    issued for, or an (response, status) tuple to return immediately."""
    auth_header = request.headers.get("Authorization", "")
    if not auth_header.startswith("Bearer "):
        return None, (jsonify({"error": "Missing bearer token"}), 401)

    token = auth_header.split(" ", 1)[1]
    try:
        claims = pyjwt.decode(token, JWT_SIGNING_SECRET, algorithms=["HS256"], audience="synthetic-sap-rest-api")
    except Exception as e:
        return None, (jsonify({"error": "Token validation failed", "detail": str(e)}), 401)

    if claims.get("auth_method") != "saml2-bearer":
        return None, (jsonify({"error": "Token was not issued via SAML bearer assertion exchange"}), 403)

    return claims["sub"], None


@app.route("/health", methods=["GET"])
def health():
    return jsonify({"status": "ok", "service": "synthetic-sap-api"})


@app.route("/oauth2/token", methods=["POST"])
def oauth_saml_bearer_token():
    grant_type = request.form.get("grant_type")
    assertion_b64 = request.form.get("assertion")
    client_id = request.form.get("client_id")
    client_secret = request.form.get("client_secret")

    if grant_type != "urn:ietf:params:oauth:grant-type:saml2-bearer":
        return jsonify({"error": "unsupported_grant_type"}), 400

    if client_id != EXPECTED_CLIENT_ID or client_secret != EXPECTED_CLIENT_SECRET:
        return jsonify({"error": "invalid_client"}), 401

    if not assertion_b64:
        return jsonify({"error": "invalid_request", "detail": "assertion is required"}), 400

    import base64
    try:
        assertion_xml = base64.b64decode(assertion_b64)
    except Exception as e:
        return jsonify({"error": "invalid_request", "detail": f"bad base64: {e}"}), 400

    root = etree.fromstring(assertion_xml)

    public_cert = _load_trusted_cert()

    try:
        verified_data = XMLVerifier().verify(root, x509_cert=public_cert).signed_xml
    except Exception as e:
        return jsonify({"error": "invalid_grant", "detail": f"SAML signature validation failed: {e}"}), 401

    name_id_el = verified_data.find(".//saml2:Subject/saml2:NameID", namespaces=SAML_NS)
    if name_id_el is None:
        return jsonify({"error": "invalid_grant", "detail": "no NameID in assertion"}), 401
    employee_email = name_id_el.text

    conditions_el = verified_data.find(".//saml2:Conditions", namespaces=SAML_NS)
    not_before = conditions_el.get("NotBefore")
    not_on_or_after = conditions_el.get("NotOnOrAfter")
    now = datetime.datetime.utcnow()
    nb = datetime.datetime.strptime(not_before, "%Y-%m-%dT%H:%M:%SZ")
    noa = datetime.datetime.strptime(not_on_or_after, "%Y-%m-%dT%H:%M:%SZ")
    if now < nb or now >= noa:
        return jsonify({"error": "invalid_grant", "detail": "assertion outside its validity window"}), 401

    audience_el = verified_data.find(".//saml2:Conditions/saml2:AudienceRestriction/saml2:Audience", namespaces=SAML_NS)
    audience = audience_el.text if audience_el is not None else None
    if audience != EXPECTED_AUDIENCE:
        return jsonify({"error": "invalid_grant", "detail": f"unexpected audience '{audience}'"}), 401

    access_token = pyjwt.encode(
        {
            "sub": employee_email,
            "iss": "synthetic-sap-api",
            "aud": "synthetic-sap-rest-api",
            "iat": int(time.time()),
            "exp": int(time.time()) + 300,
            "auth_method": "saml2-bearer",
        },
        JWT_SIGNING_SECRET,
        algorithm="HS256",
    )

    return jsonify({
        "access_token": access_token,
        "token_type": "bearer",
        "expires_in": 300,
        "scope": "EMPLOYEE_SRV_0001",
    })


@app.route("/api/employee", methods=["GET"])
def get_employee_delegated():
    employee_email, error = _require_delegated_employee()
    if error:
        return error

    record = _get_or_create_employee(employee_email)

    AUDIT_LOG.append({
        "timestamp": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "operation": "READ",
        "employee": employee_email,
    })

    return jsonify({
        "authentication": {
            "method": "SAML 2.0 Bearer Assertion -> OAuth access token (real per-user delegation)",
            "nameIdMappedToUser": employee_email,
        },
        "employeeRecord": {
            "employeeId": record["employeeId"],
            "name": record["name"],
            "email": employee_email,
            "department": record["department"],
            "address": record["address"],
            "permissionsEnforcedAs": employee_email,
        },
    })


@app.route("/api/employee/address", methods=["PATCH"])
def update_employee_address_delegated():
    """Address-change use case: mutates ONLY the record belonging to the
    token's own subject. The employee identity comes exclusively from the
    validated token - never from the request body - so one employee's
    delegated call can never mutate another's record."""
    employee_email, error = _require_delegated_employee()
    if error:
        return error

    body = request.get_json(force=True, silent=True) or {}
    new_address = body.get("address")
    if not new_address:
        return jsonify({"error": "invalid_request", "detail": "'address' field is required"}), 400

    with _STORE_LOCK:
        record = _get_or_create_employee(employee_email)
        old_address = record["address"]
        record["address"] = new_address

    AUDIT_LOG.append({
        "timestamp": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "operation": "UPDATE_ADDRESS",
        "employee": employee_email,
        "oldAddress": old_address,
        "newAddress": new_address,
    })

    return jsonify({
        "operation": "UPDATE_ADDRESS",
        "updatedAs": employee_email,
        "employeeRecord": {
            "employeeId": record["employeeId"],
            "name": record["name"],
            "email": employee_email,
            "department": record["department"],
            "address": record["address"],
            "previousAddress": old_address,
            "permissionsEnforcedAs": employee_email,
        },
    })


@app.route("/api/_debug/audit-log", methods=["GET"])
def debug_audit_log():
    return jsonify({"auditLog": AUDIT_LOG, "currentStore": EMPLOYEE_STORE})


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=8200)
