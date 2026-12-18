# Architecture

## Problem this pattern solves

Some calling platforms (for example, low-code/SaaS app platforms, or any
workload identity that only supports client-credentials/managed-identity
authentication) **cannot forward a delegated end-user token** to a
downstream API - there is no OAuth On-Behalf-Of (OBO) exchange available.
The platform authenticates to everything **as itself**.

When the downstream system (e.g. an SAP NetWeaver Gateway OData/REST
service) must still enforce **per-user permissions** - not the calling
application's permissions - you need a bridge that:

1. Confirms the caller is a specific, trusted application identity with a
   specific, granted capability (not just "any valid token").
2. Accepts an asserted end-user identity from that trusted caller.
3. Produces a *downstream-native* credential scoped to that specific user,
   so the downstream system's own authorization model - not the bridge,
   and not the caller - makes the access-control decision.

This repository implements step 3 using SAP's (and many enterprise
backends') **OAuth 2.0 SAML Bearer Assertion Flow**
(`grant_type=urn:ietf:params:oauth:grant-type:saml2-bearer`): Azure API
Management builds and signs a short-lived SAML 2.0 assertion naming the
real end user, exchanges it with the backend's OAuth token endpoint, and
forwards the resulting *user-scoped* access token.

## Component diagram

```
                         ┌──────────────────────────┐
  Caller application     │   Azure Front Door       │
  (managed identity /    │   + Web Application      │
  service principal,     │   Firewall (Standard)    │
  client-credentials     │                          │
  token; asserts the     │  - Only entry point       │
  real end-user as a     │  - X-Azure-FDID header    │
  request header)        │    injected at the edge   │
        │                └─────────┬───────────┘
        │  HTTPS                     │  HTTPS (origin)
        ▼                            ▼
  ┌─────────────────────────────────────────────────────────┐
  │                 Azure API Management                     │
  │                                                           │
  │  inbound policy chain (per operation):                   │
  │   1. require-front-door-only                             │
  │        -> rejects any request missing the Front Door's   │
  │           X-Azure-FDID header (blocks direct APIM access) │
  │   2. validate-caller-app-identity                        │
  │        -> validates the Entra ID application token        │
  │           (issuer, audience, app role, allow-listed appid)│
  │        -> reads the asserted end-user header (X-User-Upn) │
  │   3. saml-bearer-exchange                                 │
  │        -> calls the SAML signer service                   │
  │        -> exchanges the signed assertion for a backend    │
  │           OAuth token scoped to that specific end user    │
  │        -> forwards the call with that token               │
  └───────────┬─────────────────────┬─────────────┘
              │ (1) sign assertion        │ (3) forward call with
              ▼                           │     backend-issued token
  ┌───────────────────────               ▼
  │  SAML Assertion Signer│   ┌─────────────────────────┐
  │  service (POC: Flask  │   │  Backend REST/OData service   │
  │  container; prod:     │◄──┤  (synthetic test harness, or  │
  │  Azure Function +     │(2)│  your real SAP NetWeaver      │
  │  Key Vault cert)       │   │  Gateway / equivalent)         │
  └─────────────────────   └─────────────────────────┘
```

(2) is the OAuth 2.0 SAML Bearer Assertion Flow: APIM posts the signed
assertion to the backend's token endpoint; the backend validates the
signature, the validity window, and the audience, then mints an access
token whose subject is the asserted end user.

## Why Front Door is in front of APIM

Front Door provides:

- A single, globally anycast public entry point with a managed TLS
  certificate.
- A Web Application Firewall (rate limiting on Standard; managed OWASP
  rule sets on Premium) applied before traffic ever reaches APIM.
- The `X-Azure-FDID` header, which Front Door injects into every request
  it forwards and which cannot be forged by a client calling APIM
  directly - this repo's `require-front-door-only` fragment uses it to
  enforce "APIM must only be reached through Front Door."

For the strongest network posture, pair this with:

- APIM IP allow-listing restricted to Front Door's published backend IP
  ranges (defense in depth beyond the header check), and/or
- Front Door **Premium** + **Private Link** to APIM, removing APIM's
  public inbound endpoint entirely.

## Defense in depth summary

| Layer | Control |
| --- | --- |
| Edge (Front Door + WAF) | TLS termination, rate limiting / managed WAF rules, single public entry point |
| APIM - network | `X-Azure-FDID` check rejects traffic that bypassed Front Door |
| APIM - identity | `validate-jwt` against the tenant's OpenID configuration: signature, issuer, audience |
| APIM - authorization | Required application role (`roles` claim) AND an explicit `appid` allow-list - a valid token from the wrong application is still rejected |
| APIM - input validation | The asserted end-user header must be present and non-empty |
| Backend (SAP / synthetic) | Independently validates the SAML assertion's XML-DSig signature, validity window, and audience before minting its own token; all authorization decisions for *that user* happen in the backend's own identity/permission model, never in APIM |

## What is a "test harness" vs. what you would replace in production

| Component in this repo | Production equivalent |
| --- | --- |
| `services/saml_signer_service` (Flask container) | Azure Function (or equivalent) backed by a certificate stored in Azure Key Vault, with Key Vault access via managed identity |
| `services/synthetic_sap_api` (Flask container, in-memory store) | Your real SAP NetWeaver Gateway (or other backend) already configured to trust the signer's certificate and accept the SAML Bearer Assertion Flow |
| Azure Container Instances (in `scripts/deploy.ps1`) | Whatever compute hosts your real signer logic (Azure Functions is typical) - the backend itself is presumably already running somewhere |
| Plain-text Named Values for secrets | Key Vault references for Named Values (APIM supports this natively) once you have a production Key Vault + certificate rotation process |

The core platform (`infra/main.bicep`: Key Vault, Log Analytics, APIM,
Front Door + WAF) is written as production-shaped infrastructure, not a
throwaway demo - the "test harness" label applies only to the two Python
services that stand in for your real backend and its real signing
component.
