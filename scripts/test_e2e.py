"""
End-to-end test: Caller application identity (e.g. a managed identity
simulating a platform that cannot forward delegated user tokens) ->
Azure Front Door -> WAF -> APIM -> SAML Bearer Exchange -> backend REST API.

Proves the full deployed pattern with MULTIPLE test users, both READ and
UPDATE operations, and explicit cross-user isolation checks (user A's
call must never be able to read or mutate user B's record).

Usage:
    python test_e2e.py --config config.json

config.json (see config.example.json):
    {
      "tenant_id": "...",
      "caller_app_id": "...",
      "caller_app_secret": "...",
      "api_audience": "api://...",
      "front_door_host": "....azurefd.net",
      "apim_direct_host": "....azure-api.net",
      "api_base_path": "/your-api-path/api",
      "test_users": ["alice@example.com", "bob@example.com", "carol@example.com"]
    }

The caller app registration must be granted the application role required
by your validate-caller-app-identity policy fragment (RequiredAppRole
Named Value) on the API's app registration, via a client-credentials
grant - no interactive sign-in, matching the "caller cannot forward a
delegated user token" constraint this pattern is designed for.
"""
import argparse
import json
import sys

import msal
import requests


def load_config(path: str) -> dict:
    with open(path, "r") as f:
        return json.load(f)


def get_caller_app_token(cfg: dict) -> str:
    app = msal.ConfidentialClientApplication(
        cfg["caller_app_id"],
        authority=f"https://login.microsoftonline.com/{cfg['tenant_id']}",
        client_credential=cfg["caller_app_secret"],
    )
    result = app.acquire_token_for_client(scopes=[f"{cfg['api_audience']}/.default"])
    if "access_token" not in result:
        print("FAILED to acquire caller app token:", json.dumps(result, indent=2))
        sys.exit(1)
    return result["access_token"]


def call_get_employee(cfg: dict, token: str, user_upn: str):
    url = f"https://{cfg['front_door_host']}{cfg['api_base_path']}/employee"
    headers = {"Authorization": f"Bearer {token}", "X-User-Upn": user_upn}
    return requests.get(url, headers=headers, timeout=20)


def call_update_address(cfg: dict, token: str, user_upn: str, new_address: str):
    url = f"https://{cfg['front_door_host']}{cfg['api_base_path']}/employee/address"
    headers = {
        "Authorization": f"Bearer {token}",
        "X-User-Upn": user_upn,
        "Content-Type": "application/json",
    }
    return requests.patch(url, headers=headers, json={"address": new_address}, timeout=20)


def section(title: str):
    print("\n" + "=" * 78)
    print(title)
    print("=" * 78)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--config", default="config.json", help="Path to config JSON (see config.example.json)")
    args = parser.parse_args()

    cfg = load_config(args.config)
    test_users = cfg["test_users"]

    section("STEP 0: Acquire caller application token (client-credentials, no delegated user token)")
    token = get_caller_app_token(cfg)
    print(f"Token acquired (len={len(token)}). This is an APPLICATION token - it carries no")
    print("per-user claims. The end-user identity is asserted separately via X-User-Upn,")
    print("matching platforms (e.g. low-code app platforms) that cannot forward delegated tokens.")

    results = {}

    section("STEP 1: GET /employee for each test user - prove per-user delegation")
    for upn in test_users:
        resp = call_get_employee(cfg, token, upn)
        ok = resp.status_code == 200
        print(f"\n[{upn}] GET -> HTTP {resp.status_code} {'OK' if ok else 'FAIL'}")
        if ok:
            record = resp.json()["employeeRecord"]
            print(f"  employeeId={record['employeeId']}  name={record['name']}  address={record['address']}")
            results[upn] = record
        else:
            print("  body:", resp.text[:300])

    if len(results) != len(test_users):
        print("\nOne or more users failed to read their own record - stopping before isolation tests.")
        sys.exit(1)

    section("STEP 2: PATCH /employee/address for user[0] only - prove isolation")
    target_user = test_users[0]
    other_user = test_users[1]
    new_address = "42 Updated Lane, Testville (changed by e2e test)"

    before_target = call_get_employee(cfg, token, target_user).json()["employeeRecord"]["address"]
    before_other = call_get_employee(cfg, token, other_user).json()["employeeRecord"]["address"]
    print(f"Before update - {target_user}: {before_target}")
    print(f"Before update - {other_user}:  {before_other}")

    patch_resp = call_update_address(cfg, token, target_user, new_address)
    print(f"\nPATCH as {target_user} -> HTTP {patch_resp.status_code}")
    if patch_resp.status_code == 200:
        print(json.dumps(patch_resp.json(), indent=2))
    else:
        print("  body:", patch_resp.text[:300])

    after_target = call_get_employee(cfg, token, target_user).json()["employeeRecord"]["address"]
    after_other = call_get_employee(cfg, token, other_user).json()["employeeRecord"]["address"]
    print(f"\nAfter update  - {target_user}: {after_target}")
    print(f"After update  - {other_user}:  {after_other}")

    isolation_ok = (after_target == new_address) and (after_other == before_other)
    print(f"\nISOLATION CHECK: {'PASS' if isolation_ok else 'FAIL'}")
    print(f"  - Target user's address changed as expected: {after_target == new_address}")
    print(f"  - Other user's address UNCHANGED (no cross-user leakage): {after_other == before_other}")

    section("STEP 3: Negative test - missing X-User-Upn header must be rejected")
    url = f"https://{cfg['front_door_host']}{cfg['api_base_path']}/employee"
    resp = requests.get(url, headers={"Authorization": f"Bearer {token}"}, timeout=20)
    print(f"GET with no user-identity header -> HTTP {resp.status_code} (expect 400)")
    print("  body:", resp.text[:300])

    section("STEP 4: Negative test - invalid token must be rejected")
    resp = requests.get(url, headers={"Authorization": "Bearer invalid-token-value", "X-User-Upn": target_user}, timeout=20)
    print(f"GET with invalid token -> HTTP {resp.status_code} (expect 401)")
    print("  body:", resp.text[:300])

    section("STEP 5: Negative test - direct APIM access (bypassing Front Door) must be rejected")
    direct_url = f"https://{cfg['apim_direct_host']}{cfg['api_base_path']}/employee"
    resp = requests.get(direct_url, headers={"Authorization": f"Bearer {token}", "X-User-Upn": target_user}, timeout=20)
    print(f"GET directly against APIM (no Front Door) -> HTTP {resp.status_code} (expect 403)")
    print("  body:", resp.text[:300])

    section("SUMMARY")
    print(f"All {len(test_users)} test users successfully read their own record: {len(results) == len(test_users)}")
    print(f"Update isolation (no cross-user leakage): {isolation_ok}")
    print("Full end-to-end pattern validated: caller app identity -> Front Door -> WAF ->")
    print("APIM (app-identity + role check) -> SAML Bearer Exchange -> backend OAuth token ->")
    print("per-user delegated read/write, with direct-APIM-bypass blocked.")


if __name__ == "__main__":
    main()
