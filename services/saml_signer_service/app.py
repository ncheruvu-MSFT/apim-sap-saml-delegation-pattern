"""
SAML Assertion Signer service.

Builds and XML-DSig-signs a SAML 2.0 assertion naming a specific employee
(NameID). Azure API Management calls this service as the "signing" step of
the SAP SAML Bearer Assertion Flow pattern: APIM cannot perform XML
signing natively in its policy language, so this small service (in
production, implement as an Azure Function backed by a certificate in
Azure Key Vault) owns the private key and performs the signature.

Endpoints:
    GET  /health                 - liveness probe
    POST /sign-saml-assertion    - build + sign a SAML 2.0 assertion

Configuration (environment variables):
    SIGNING_PRIVATE_KEY_PATH     Path to the PEM-encoded RSA private key
    SIGNING_PUBLIC_CERT_PATH     Path to the matching PEM-encoded certificate
    SIGNING_PRIVATE_KEY_CONTENT  Alternative to the path above: the PEM
                                 content itself, for platforms where
                                 mounting a file is inconvenient (e.g. a
                                 quick Azure Container Instances demo). If
                                 set, takes precedence over the path.
    SIGNING_PUBLIC_CERT_CONTENT  Alternative to SIGNING_PUBLIC_CERT_PATH.
"""
import base64
import datetime
import os
import uuid

from flask import Flask, request, jsonify
from lxml import etree
from signxml import XMLSigner, methods

app = Flask(__name__)

PRIVATE_KEY_PATH = os.environ.get("SIGNING_PRIVATE_KEY_PATH", "/certs/signing-key.pem")
PUBLIC_CERT_PATH = os.environ.get("SIGNING_PUBLIC_CERT_PATH", "/certs/signing-cert.pem")
PRIVATE_KEY_CONTENT = os.environ.get("SIGNING_PRIVATE_KEY_CONTENT")
PUBLIC_CERT_CONTENT = os.environ.get("SIGNING_PUBLIC_CERT_CONTENT")

SAML_NS = "urn:oasis:names:tc:SAML:2.0:assertion"


def _load_private_key() -> bytes:
    if PRIVATE_KEY_CONTENT:
        return PRIVATE_KEY_CONTENT.encode("utf-8")
    with open(PRIVATE_KEY_PATH, "rb") as f:
        return f.read()


def _load_public_cert() -> bytes:
    if PUBLIC_CERT_CONTENT:
        return PUBLIC_CERT_CONTENT.encode("utf-8")
    with open(PUBLIC_CERT_PATH, "rb") as f:
        return f.read()


@app.route("/health", methods=["GET"])
def health():
    return jsonify({"status": "ok", "service": "saml-assertion-signer"})


@app.route("/sign-saml-assertion", methods=["POST"])
def sign_saml_assertion():
    """
    Request JSON:
        {
          "nameId": "alice@example.com",
          "issuer": "https://signer.example.internal",
          "audience": "https://backend.example.internal/oauth2/token"
        }
    Response JSON:
        { "samlAssertionBase64": "...", "assertionId": "...", "notOnOrAfter": "..." }
    """
    body = request.get_json(force=True)
    name_id = body.get("nameId")
    issuer = body.get("issuer")
    audience = body.get("audience")

    if not name_id or not issuer or not audience:
        return jsonify({"error": "nameId, issuer, and audience are all required"}), 400

    now = datetime.datetime.utcnow()
    not_before = (now - datetime.timedelta(minutes=1)).strftime("%Y-%m-%dT%H:%M:%SZ")
    not_on_or_after = (now + datetime.timedelta(minutes=5)).strftime("%Y-%m-%dT%H:%M:%SZ")
    issue_instant = now.strftime("%Y-%m-%dT%H:%M:%SZ")
    assertion_id = "_" + uuid.uuid4().hex

    assertion_xml = f"""
<saml2:Assertion xmlns:saml2="{SAML_NS}"
                  ID="{assertion_id}" IssueInstant="{issue_instant}" Version="2.0">
  <saml2:Issuer>{issuer}</saml2:Issuer>
  <saml2:Subject>
    <saml2:NameID Format="urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress">{name_id}</saml2:NameID>
    <saml2:SubjectConfirmation Method="urn:oasis:names:tc:SAML:2.0:cm:bearer">
      <saml2:SubjectConfirmationData NotOnOrAfter="{not_on_or_after}" Recipient="{audience}"/>
    </saml2:SubjectConfirmation>
  </saml2:Subject>
  <saml2:Conditions NotBefore="{not_before}" NotOnOrAfter="{not_on_or_after}">
    <saml2:AudienceRestriction>
      <saml2:Audience>{audience}</saml2:Audience>
    </saml2:AudienceRestriction>
  </saml2:Conditions>
  <saml2:AuthnStatement AuthnInstant="{issue_instant}">
    <saml2:AuthnContext>
      <saml2:AuthnContextClassRef>urn:oasis:names:tc:SAML:2.0:ac:classes:PasswordProtectedTransport</saml2:AuthnContextClassRef>
    </saml2:AuthnContext>
  </saml2:AuthnStatement>
</saml2:Assertion>
""".strip()

    root = etree.fromstring(assertion_xml.encode("utf-8"))

    private_key = _load_private_key()
    public_cert = _load_public_cert()

    signed_root = XMLSigner(
        method=methods.enveloped,
        signature_algorithm="rsa-sha256",
        digest_algorithm="sha256",
        c14n_algorithm="http://www.w3.org/2001/10/xml-exc-c14n#",
    ).sign(root, key=private_key, cert=public_cert)

    signed_xml_bytes = etree.tostring(signed_root)
    signed_b64 = base64.b64encode(signed_xml_bytes).decode("ascii")

    return jsonify({
        "samlAssertionBase64": signed_b64,
        "assertionId": assertion_id,
        "nameId": name_id,
        "notOnOrAfter": not_on_or_after,
    })


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=8100)
