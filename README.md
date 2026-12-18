# APIM SAP SAML Delegation Pattern

A deployable reference architecture for **per-user delegation to a backend
REST/OData API (e.g. SAP NetWeaver Gateway) from a caller that can only
authenticate as its own application identity** - no OAuth On-Behalf-Of
(OBO), no delegated user token available to the caller.

Azure API Management brokers the trust: it validates the caller's own
application identity and role, accepts an asserted end-user identity from
that trusted caller, and exchanges a signed SAML 2.0 assertion for a
backend-native OAuth access token scoped to that specific user - via the
**OAuth 2.0 SAML Bearer Assertion Flow**
(`grant_type=urn:ietf:params:oauth:grant-type:saml2-bearer`). The backend
system's own authorization model enforces what that user can do; APIM
never makes that decision itself.

Everything in `infra/` and `apim-policies/` is deployable, CAF-aligned
infrastructure. The two services in `services/` are a self-contained
**test harness** (a synthetic backend + a SAML-signing companion service)
so you can validate the entire pattern end-to-end before pointing it at
your real backend. See [`docs/architecture.md`](docs/architecture.md) for
the full design rationale and a component diagram.

## Why this exists

Low-code/SaaS application platforms and many workload-identity scenarios
only support client-credentials authentication for the platform's own
calls to external APIs - there is no delegated/OBO token to forward. When
the downstream system still needs to enforce **per-user** permissions
(not the calling platform's permissions), this pattern bridges that gap
without ever putting a user's credential in the calling platform or its
users' browsers.

## Repository layout

```
infra/                      Bicep IaC for the core platform
  main.bicep                 Resource group-scoped entry point
  modules/
    log-analytics.bicep      Centralized logging (CAF observability baseline)
    key-vault.bicep          RBAC-authorized Key Vault, soft-delete + purge protection
    apim.bicep                API Management (system-assigned identity, TLS hardening)
    front-door.bicep          Front Door Standard/Premium + WAF + security policy
  main.parameters.json        Example parameters file

apim-policies/               Reusable APIM policy fragment templates
  fragment-require-front-door-only.xml
  fragment-validate-caller-app-identity.xml
  fragment-saml-bearer-exchange.xml
  operation-policy-delegated-backend-call.xml

services/                    Test-harness services (see docs/architecture.md)
  saml_signer_service/        Builds + signs SAML 2.0 assertions
  synthetic_sap_api/           Synthetic backend implementing the SAML Bearer flow

scripts/
  generate_signing_cert.py    Generates a self-signed signing cert/key pair
  deploy.ps1                  End-to-end deployment orchestration script
  test_e2e.py                  Multi-user end-to-end test script
  config.example.json          Template for scripts/config.json (git-ignored)

docs/architecture.md          Design rationale and component diagram
docker-compose.yml             Local-only test harness (no Azure resources)
```

## Prerequisites

- An Azure subscription with permission to create resource groups,
  Key Vault, API Management, Front Door, Container Registry, and Entra ID
  app registrations (Application Administrator or equivalent).
- [Azure CLI](https://learn.microsoft.com/cli/azure/install-azure-cli)
  (`az`), logged in: `az login`
- PowerShell 7+ (`pwsh`) - the deployment script is PowerShell; the
  underlying `az` commands are portable if you prefer to adapt it to bash.
- Python 3.10+ (for the certificate generator and test script)
- No local Docker required - container images are built in the cloud via
  `az acr build`.

## Quickstart: full automated deployment

```powershell
git clone https://github.com/<your-org>/apim-sap-saml-delegation-pattern.git
cd apim-sap-saml-delegation-pattern

az login
az account set --subscription "<your-subscription-id-or-name>"

cd scripts
pip install -r requirements.txt

./deploy.ps1 `
  -ResourceGroupName "rg-saml-delegation-demo" `
  -Location "eastus" `
  -WorkloadName "samldeleg" `
  -PublisherEmail "you@example.com"
```

This single script performs all of the steps below. Expect it to take
roughly 10-15 minutes, most of which is Front Door's first deployment to
the global edge network and APIM/Container Registry provisioning.

When it finishes, run the end-to-end test:

```powershell
python test_e2e.py --config config.json
```

You should see all three synthetic test users (`alice@example.com`,
`bob@example.com`, `carol@example.com`) successfully read their own
record, a cross-user isolation check pass, and three negative tests
(missing header, invalid token, direct-APIM-bypass) all correctly
rejected.

> **Front Door propagation**: the very first deployment of a Front Door
> route to the edge can take a few minutes after the Bicep deployment
> reports success. If `test_e2e.py` initially returns `404` with an Azure
> "Page not found" HTML body (not a JSON error), wait 2-5 minutes and
> re-run - this is normal first-deployment propagation, not a
> configuration error.

## Step-by-step manual deployment

If you want to run each stage yourself (for example, to adapt a step for
your organization's existing Entra ID or Key Vault governance process),
`deploy.ps1` accepts `-SkipInfra`, `-SkipContainers`, `-SkipEntraApps`,
and `-SkipApimConfig` switches so you can re-run just the remaining
stages after doing a step manually. The stages, in order:

### 1. Deploy the core platform

```powershell
az group create -n rg-saml-delegation-demo -l eastus

az deployment group create `
  -g rg-saml-delegation-demo `
  --template-file infra/main.bicep `
  --parameters workloadName=samldeleg apimPublisherEmail=you@example.com apimPublisherName="Your Org"
```

Outputs include `apimGatewayHostName`, `frontDoorEndpointHostName`,
`frontDoorId`, and `keyVaultName` - note these for later steps.

### 2. Generate the SAML signing certificate

```bash
python scripts/generate_signing_cert.py ./.generated-certs
```

Produces `signing-key.pem` (keep secret - used only by the signer
service) and `signing-cert.pem` (distributed to the backend to verify
signatures; not secret). In production, store these in Key Vault and
rotate on a schedule; `deploy.ps1` does store a copy in Key Vault as a
reference even for the test-harness path.

### 3. Build and deploy the test-harness services

Build both images with `az acr build` (or your own CI/CD pipeline using
the provided Dockerfiles), then deploy them anywhere that can run a
container and reach the internet - Azure Container Instances is the
simplest option and what `deploy.ps1` uses:

```powershell
az acr create -g rg-saml-delegation-demo -n acrsamldeleg1234 --sku Basic
az acr build -g rg-saml-delegation-demo -r acrsamldeleg1234 -t saml-signer:latest services/saml_signer_service
az acr build -g rg-saml-delegation-demo -r acrsamldeleg1234 -t synthetic-sap-api:latest services/synthetic_sap_api
```

Then deploy each as a container instance, injecting the certificate
content and shared secrets as **secure** environment variables (see
`SIGNING_PRIVATE_KEY_CONTENT` / `TRUSTED_SIGNING_CERT_CONTENT` in each
service's docstring for the full configuration surface).

### 4. Create the Entra ID app registrations

Two app registrations are required:

- **Backend API app** - represents the integration surface callers
  authenticate against. Needs an Application ID URI (`api://<app-id>`)
  and one application role (e.g. `Employee.Read.AppOnly`,
  `allowedMemberTypes: ["Application"]`).
- **Caller app** - simulates the calling platform's own managed identity
  or service principal. Must be granted the backend API app's role via an
  app role assignment (`client_credentials` grant only - no delegated
  permissions, no redirect URIs).

See the `5. Entra ID app registrations` section of `deploy.ps1` for the
exact `az ad app create` / `az rest` calls, including the app role
definition JSON shape.

> **Admin consent**: depending on your tenant's consent policy, granting
> the app role assignment via Microsoft Graph may require a tenant
> administrator to approve it in the Entra ID portal (Enterprise
> applications → your caller app → Permissions) before the caller's
> token will carry the role.

### 5. Configure APIM

Create the Named Values your policy fragments reference (see the header
comment in each `apim-policies/fragment-*.xml` file for the full list),
then create the three policy fragments, the API, its two operations
(`GET /api/employee`, `PATCH /api/employee/address`), and apply
`operation-policy-delegated-backend-call.xml` to both operations.

The `az apim` CLI does not expose policy fragments at the time of
writing; `deploy.ps1`'s "6/7" stage shows the exact
`Microsoft.ApiManagement` REST API calls (`az rest --method put --url
.../policyFragments/<id>?api-version=2022-08-01`) used to automate this.

### 6. Run the end-to-end test

```bash
pip install -r scripts/requirements.txt
python scripts/test_e2e.py --config scripts/config.json
```

`config.json` (see `scripts/config.example.json`) needs: your tenant ID,
the caller app's ID and secret, the backend API's Application ID URI, the
Front Door endpoint hostname, the APIM gateway hostname (for the
direct-access negative test), the API's base path in APIM, and your list
of test user UPNs.

## Local-only testing (no Azure resources)

To validate the signer + backend logic in isolation before touching
Azure:

```bash
python scripts/generate_signing_cert.py ./certs
docker compose up --build
```

Then call `http://localhost:8100/sign-saml-assertion` and
`http://localhost:8200/oauth2/token` / `http://localhost:8200/api/employee`
directly to exercise the SAML Bearer Assertion Flow end-to-end on your
own machine.

## Adapting this to your real backend

Replace `services/synthetic_sap_api` with configuration pointing APIM's
`BackendTokenEndpointUrl` and `BackendRestBaseUrl` Named Values at your
real backend's OAuth token endpoint and REST/OData base URL. Your
backend's security team will need to:

1. Trust the signer's public certificate (`signing-cert.pem`) for SAML
   assertion signature verification.
2. Configure the expected `Issuer` and `Audience` values to match the
   `SamlAssertionIssuer` / `SamlAssertionAudience` Named Values.
3. Confirm how the backend maps a SAML assertion's `NameID` to a backend
   user account (commonly email address or UPN - confirm this mapping
   explicitly, including behavior for missing/duplicate/changed accounts).

Replace `services/saml_signer_service` with a production implementation
(Azure Function recommended) that loads its signing certificate from Key
Vault via managed identity rather than an environment variable or mounted
file, and rotates the certificate on a schedule coordinated with your
backend team.

## Security notes

- This repository's `services/` code is a **test harness** for validating
  the pattern, not a production-hardened implementation of a signing
  service or of SAP itself. Review `docs/architecture.md` for exactly
  which pieces are test-harness vs. production-shaped infrastructure.
- Secrets (OAuth client secrets, the SAML signing private key) must never
  be committed to source control. `.gitignore` excludes the generated
  certificate directory, `scripts/config.json`, and related artifacts,
  but always double-check before committing.
- The default Named-Value storage in this pattern is plain text for
  simplicity. For production, use [APIM Key Vault-backed Named
  Values](https://learn.microsoft.com/azure/api-management/api-management-howto-properties)
  for any secret value, with APIM's managed identity (already enabled by
  `infra/modules/apim.bicep`) granted `Key Vault Secrets User`.
- Review and tighten `infra/modules/key-vault.bicep`'s
  `networkAcls.defaultAction` and consider Private Endpoints for Key
  Vault and (Front Door Premium) APIM in a production deployment.

## License

[MIT](LICENSE)
