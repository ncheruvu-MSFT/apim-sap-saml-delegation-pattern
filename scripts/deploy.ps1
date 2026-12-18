#!/usr/bin/env pwsh
<#
.SYNOPSIS
    End-to-end deployment script for the APIM SAP SAML Delegation Pattern.

.DESCRIPTION
    Automates:
      1. Deploying the core platform (Key Vault, Log Analytics, APIM,
         Front Door + WAF) via Bicep.
      2. Generating a self-signed SAML signing certificate.
      3. Building and pushing the two test-harness container images to a
         new Azure Container Registry using `az acr build` (cloud build -
         no local Docker required).
      4. Deploying both services as Azure Container Instances.
      5. Creating the Entra ID app registrations (backend API app +
         caller app simulating a managed identity) and granting the
         caller app's app role.
      6. Creating the APIM policy fragments, API, operations, and
         Named Values via the Microsoft.ApiManagement REST API (the
         `az apim` CLI has no native policy-fragment support at the time
         of writing).
      7. Writing out scripts/config.json ready for scripts/test_e2e.py.

    Steps that require interactive consent (tenant admin consent for the
    app role) are called out explicitly - this script does not attempt
    to bypass directory admin approval requirements.

.PARAMETER ResourceGroupName
    Resource group to deploy into. Created if it does not exist.

.PARAMETER Location
    Azure region for regional resources.

.PARAMETER WorkloadName
    Short workload name used in resource naming (lowercase, max 10 chars).

.PARAMETER PublisherEmail
    Email address required by the APIM resource provider.

.EXAMPLE
    ./deploy.ps1 -ResourceGroupName rg-saml-delegation-demo -Location eastus `
        -WorkloadName samldeleg -PublisherEmail you@example.com
#>
param(
    [Parameter(Mandatory = $true)]
    [string]$ResourceGroupName,

    [Parameter(Mandatory = $true)]
    [string]$Location,

    [Parameter(Mandatory = $false)]
    [string]$WorkloadName = "samldeleg",

    [Parameter(Mandatory = $true)]
    [string]$PublisherEmail,

    [Parameter(Mandatory = $false)]
    [string]$PublisherName = "Platform Team",

    [Parameter(Mandatory = $false)]
    [string]$ApimSku = "Consumption",

    [Parameter(Mandatory = $false)]
    [switch]$SkipInfra,

    [Parameter(Mandatory = $false)]
    [switch]$SkipContainers,

    [Parameter(Mandatory = $false)]
    [switch]$SkipEntraApps,

    [Parameter(Mandatory = $false)]
    [switch]$SkipApimConfig
)

$ErrorActionPreference = "Stop"
$repoRoot = Split-Path -Parent $PSScriptRoot
if (-not (Test-Path "$repoRoot\infra\main.bicep")) { $repoRoot = $PSScriptRoot }

function Write-Step($msg) {
    Write-Host "`n==== $msg ====" -ForegroundColor Cyan
}

$tenantId = (az account show --query tenantId -o tsv)
$subscriptionId = (az account show --query id -o tsv)
Write-Host "Tenant:       $tenantId"
Write-Host "Subscription: $subscriptionId"
Write-Host "Resource grp: $ResourceGroupName ($Location)"

az group create -n $ResourceGroupName -l $Location -o none

# ---------------------------------------------------------------------------
# 1. Core platform infrastructure
# ---------------------------------------------------------------------------
if (-not $SkipInfra) {
    Write-Step "1/7 Deploying core platform (Key Vault, Log Analytics, APIM, Front Door, WAF)"
    $deployResult = az deployment group create `
        -g $ResourceGroupName `
        --template-file "$repoRoot\infra\main.bicep" `
        --parameters workloadName=$WorkloadName apimPublisherEmail=$PublisherEmail apimPublisherName=$PublisherName apimSku=$ApimSku `
        -o json | ConvertFrom-Json

    $apimName = $deployResult.properties.outputs.apimName.value
    $apimGatewayHost = $deployResult.properties.outputs.apimGatewayHostName.value
    $frontDoorHost = $deployResult.properties.outputs.frontDoorEndpointHostName.value
    $frontDoorId = $deployResult.properties.outputs.frontDoorId.value
    $keyVaultName = $deployResult.properties.outputs.keyVaultName.value

    $deployResult | ConvertTo-Json -Depth 10 | Out-File "$repoRoot\scripts\.last-infra-output.json" -Encoding utf8
} else {
    Write-Step "1/7 Skipped (using values from scripts/.last-infra-output.json)"
    $cached = Get-Content "$repoRoot\scripts\.last-infra-output.json" -Raw | ConvertFrom-Json
    $apimName = $cached.properties.outputs.apimName.value
    $apimGatewayHost = $cached.properties.outputs.apimGatewayHostName.value
    $frontDoorHost = $cached.properties.outputs.frontDoorEndpointHostName.value
    $frontDoorId = $cached.properties.outputs.frontDoorId.value
    $keyVaultName = $cached.properties.outputs.keyVaultName.value
}

Write-Host "APIM name:          $apimName"
Write-Host "APIM gateway host:  $apimGatewayHost"
Write-Host "Front Door host:    $frontDoorHost"
Write-Host "Front Door ID:      $frontDoorId"
Write-Host "Key Vault name:     $keyVaultName"

# ---------------------------------------------------------------------------
# 2. Signing certificate
# ---------------------------------------------------------------------------
Write-Step "2/7 Generating SAML signing certificate"
$certDir = "$repoRoot\.generated-certs"
New-Item -ItemType Directory -Force -Path $certDir | Out-Null
python "$repoRoot\scripts\generate_signing_cert.py" $certDir
$privateKeyContent = Get-Content "$certDir\signing-key.pem" -Raw
$publicCertContent = Get-Content "$certDir\signing-cert.pem" -Raw

# Optionally store the certificate material in Key Vault for reference /
# future migration to a Key Vault-backed Azure Function signer.
az keyvault secret set --vault-name $keyVaultName -n "saml-signing-private-key" --value $privateKeyContent -o none
az keyvault secret set --vault-name $keyVaultName -n "saml-signing-public-cert" --value $publicCertContent -o none
Write-Host "Stored signing certificate material in Key Vault '$keyVaultName' (secrets: saml-signing-private-key, saml-signing-public-cert)"

# ---------------------------------------------------------------------------
# 3 & 4. Build/push images and deploy container instances (test harness)
# ---------------------------------------------------------------------------
$oauthClientSecret = -join ((48..57) + (65..90) + (97..122) | Get-Random -Count 32 | ForEach-Object { [char]$_ })
$jwtSecret = -join ((48..57) + (65..90) + (97..122) | Get-Random -Count 32 | ForEach-Object { [char]$_ })

if (-not $SkipContainers) {
    Write-Step "3/7 Building container images via az acr build (no local Docker required)"
    $acrName = ("acr" + $WorkloadName + (Get-Random -Minimum 1000 -Maximum 9999))
    az acr create -g $ResourceGroupName -n $acrName --sku Basic -o none
    az acr build -g $ResourceGroupName -r $acrName -t "saml-signer:latest" "$repoRoot\services\saml_signer_service" -o none
    az acr build -g $ResourceGroupName -r $acrName -t "synthetic-sap-api:latest" "$repoRoot\services\synthetic_sap_api" -o none
    az acr update -n $acrName --admin-enabled true -o none
    $acrServer = az acr show -n $acrName --query loginServer -o tsv
    $acrCreds = az acr credential show -n $acrName -o json | ConvertFrom-Json

    Write-Step "4/7 Deploying test-harness container instances"
    az container create -g $ResourceGroupName -n "aci-saml-signer" `
        --image "$acrServer/saml-signer:latest" `
        --registry-login-server $acrServer --registry-username $acrCreds.username --registry-password $acrCreds.passwords[0].value `
        --cpu 1 --memory 1 --ports 8100 --ip-address Public `
        --environment-variables SIGNING_PRIVATE_KEY_PATH="" `
        --secure-environment-variables SIGNING_PRIVATE_KEY_CONTENT="$privateKeyContent" SIGNING_PUBLIC_CERT_CONTENT="$publicCertContent" `
        -o none

    az container create -g $ResourceGroupName -n "aci-synthetic-sap-api" `
        --image "$acrServer/synthetic-sap-api:latest" `
        --registry-login-server $acrServer --registry-username $acrCreds.username --registry-password $acrCreds.passwords[0].value `
        --cpu 1 --memory 1 --ports 8200 --ip-address Public `
        --environment-variables EXPECTED_AUDIENCE="https://backend.example.internal/oauth2/token" OAUTH_CLIENT_ID="apim-oauth-client" `
        --secure-environment-variables TRUSTED_SIGNING_CERT_CONTENT="$publicCertContent" JWT_SIGNING_SECRET="$jwtSecret" OAUTH_CLIENT_SECRET="$oauthClientSecret" `
        -o none

    $signerIp = az container show -g $ResourceGroupName -n "aci-saml-signer" --query ipAddress.ip -o tsv
    $sapIp = az container show -g $ResourceGroupName -n "aci-synthetic-sap-api" --query ipAddress.ip -o tsv
    Write-Host "SAML signer IP:        $signerIp"
    Write-Host "Synthetic SAP API IP:  $sapIp"

    @{ signerIp = $signerIp; sapIp = $sapIp; oauthClientSecret = $oauthClientSecret } | ConvertTo-Json | Out-File "$repoRoot\scripts\.last-container-output.json" -Encoding utf8
} else {
    Write-Step "3-4/7 Skipped (using values from scripts/.last-container-output.json)"
    $cachedContainers = Get-Content "$repoRoot\scripts\.last-container-output.json" -Raw | ConvertFrom-Json
    $signerIp = $cachedContainers.signerIp
    $sapIp = $cachedContainers.sapIp
    $oauthClientSecret = $cachedContainers.oauthClientSecret
}

# ---------------------------------------------------------------------------
# 5. Entra ID app registrations
# ---------------------------------------------------------------------------
if (-not $SkipEntraApps) {
    Write-Step "5/7 Creating Entra ID app registrations"

    # API app: represents the backend integration surface callers authenticate against.
    $apiAppJson = az ad app create --display-name "$WorkloadName-backend-api" --sign-in-audience AzureADMyOrg -o json | ConvertFrom-Json
    $apiAppId = $apiAppJson.appId
    az ad app update --id $apiAppId --identifier-uris "api://$apiAppId" -o none

    $appRoleId = [guid]::NewGuid().ToString()
    $appRoles = @(
        @{
            allowedMemberTypes = @("Application")
            description        = "Allows the calling application to call this API as itself (app-only), asserting the end-user identity via a request header."
            displayName        = "Employee.Read.AppOnly"
            id                 = $appRoleId
            isEnabled          = $true
            value              = "Employee.Read.AppOnly"
        }
    )
    $appRoles | ConvertTo-Json -Depth 5 | Out-File "$repoRoot\scripts\.approles.json" -Encoding utf8
    az ad app update --id $apiAppId --app-roles "@$repoRoot\scripts\.approles.json" -o none

    # Caller app: simulates the calling platform's own managed identity /
    # service principal (client-credentials only - no delegated sign-in).
    $callerAppJson = az ad app create --display-name "$WorkloadName-caller-identity" --sign-in-audience AzureADMyOrg -o json | ConvertFrom-Json
    $callerAppId = $callerAppJson.appId
    az ad sp create --id $callerAppId -o none
    $callerSecret = az ad app credential reset --id $callerAppId --append --display-name "deploy-script" --query password -o tsv

    $callerSpId = az ad sp show --id $callerAppId --query id -o tsv
    $apiSpId = az ad sp show --id $apiAppId --query id -o tsv

    $assignBody = @{ principalId = $callerSpId; resourceId = $apiSpId; appRoleId = $appRoleId } | ConvertTo-Json
    $assignBody | Out-File "$repoRoot\scripts\.approle-assignment.json" -Encoding utf8
    az rest --method post --url "https://graph.microsoft.com/v1.0/servicePrincipals/$callerSpId/appRoleAssignments" --body "@$repoRoot\scripts\.approle-assignment.json" -o none

    Write-Host "API app (backend API):      $apiAppId"
    Write-Host "Caller app (simulated identity): $callerAppId"
    Write-Host "App role granted: Employee.Read.AppOnly"
    Write-Host ""
    Write-Host "NOTE: if your tenant requires admin consent for app role assignments" -ForegroundColor Yellow
    Write-Host "performed via Graph, a tenant administrator may need to approve this" -ForegroundColor Yellow
    Write-Host "in the Entra portal before the caller app's token will carry the role." -ForegroundColor Yellow

    @{ apiAppId = $apiAppId; callerAppId = $callerAppId; callerSecret = $callerSecret; appRoleId = $appRoleId } | ConvertTo-Json | Out-File "$repoRoot\scripts\.last-entra-output.json" -Encoding utf8
} else {
    Write-Step "5/7 Skipped (using values from scripts/.last-entra-output.json)"
    $cachedEntra = Get-Content "$repoRoot\scripts\.last-entra-output.json" -Raw | ConvertFrom-Json
    $apiAppId = $cachedEntra.apiAppId
    $callerAppId = $cachedEntra.callerAppId
    $callerSecret = $cachedEntra.callerSecret
}

# ---------------------------------------------------------------------------
# 6. APIM policy fragments, API, operations, Named Values
# ---------------------------------------------------------------------------
if (-not $SkipApimConfig) {
    Write-Step "6/7 Configuring APIM (Named Values, policy fragments, API, operations)"

    function Set-ApimNamedValue($name, $value, [switch]$Secret) {
        if ($Secret) {
            az apim nv create -g $ResourceGroupName -n $apimName --named-value-id $name --display-name $name --value $value --secret true -o none
        } else {
            az apim nv create -g $ResourceGroupName -n $apimName --named-value-id $name --display-name $name --value $value -o none
        }
    }

    Set-ApimNamedValue "TenantId" $tenantId
    Set-ApimNamedValue "ExpectedAudience" "api://$apiAppId"
    Set-ApimNamedValue "RequiredAppRole" "Employee.Read.AppOnly"
    Set-ApimNamedValue "AllowedCallerAppId" $callerAppId
    Set-ApimNamedValue "FrontDoorId" $frontDoorId
    Set-ApimNamedValue "SamlSignerUrl" "http://${signerIp}:8100/sign-saml-assertion"
    Set-ApimNamedValue "BackendTokenEndpointUrl" "http://${sapIp}:8200/oauth2/token"
    Set-ApimNamedValue "BackendOAuthClientId" "apim-oauth-client"
    Set-ApimNamedValue "BackendOAuthClientSecret" $oauthClientSecret -Secret
    Set-ApimNamedValue "SamlAssertionIssuer" "https://signer.example.internal"
    Set-ApimNamedValue "SamlAssertionAudience" "https://backend.example.internal/oauth2/token"
    Set-ApimNamedValue "BackendRestBaseUrl" "http://${sapIp}:8200"

    function New-ApimPolicyFragment($fragmentId, $filePath) {
        $xml = Get-Content $filePath -Raw
        $body = @{ properties = @{ format = "xml"; value = $xml } } | ConvertTo-Json -Depth 5
        $bodyPath = "$env:TEMP\_fragbody_$fragmentId.json"
        $body | Out-File $bodyPath -Encoding utf8
        $url = "https://management.azure.com/subscriptions/$subscriptionId/resourceGroups/$ResourceGroupName/providers/Microsoft.ApiManagement/service/$apimName/policyFragments/${fragmentId}?api-version=2022-08-01"
        az rest --method put --url $url --body "@$bodyPath" -o none
        Start-Sleep -Seconds 15
    }

    New-ApimPolicyFragment "require-front-door-only" "$repoRoot\apim-policies\fragment-require-front-door-only.xml"
    New-ApimPolicyFragment "validate-caller-app-identity" "$repoRoot\apim-policies\fragment-validate-caller-app-identity.xml"
    New-ApimPolicyFragment "saml-bearer-exchange" "$repoRoot\apim-policies\fragment-saml-bearer-exchange.xml"

    $apiPath = "$WorkloadName-backend"
    $apiBody = @{
        properties = @{
            displayName       = "Backend API (SAML Delegated)"
            description       = "Per-user delegation to a backend REST API via the OAuth 2.0 SAML Bearer Assertion Flow."
            serviceUrl        = "http://${sapIp}:8200"
            path              = $apiPath
            protocols         = @("https")
            subscriptionRequired = $false
        }
    } | ConvertTo-Json -Depth 5
    $apiBodyPath = "$env:TEMP\_apibody.json"
    $apiBody | Out-File $apiBodyPath -Encoding utf8
    az rest --method put --url "https://management.azure.com/subscriptions/$subscriptionId/resourceGroups/$ResourceGroupName/providers/Microsoft.ApiManagement/service/$apimName/apis/backend-saml-delegated?api-version=2022-08-01" --body "@$apiBodyPath" -o none

    function New-ApimOperation($opId, $method, $urlTemplate, $displayName) {
        $body = @{ properties = @{ displayName = $displayName; method = $method; urlTemplate = $urlTemplate } } | ConvertTo-Json -Depth 5
        $bodyPath = "$env:TEMP\_opbody_$opId.json"
        $body | Out-File $bodyPath -Encoding utf8
        az rest --method put --url "https://management.azure.com/subscriptions/$subscriptionId/resourceGroups/$ResourceGroupName/providers/Microsoft.ApiManagement/service/$apimName/apis/backend-saml-delegated/operations/${opId}?api-version=2022-08-01" --body "@$bodyPath" -o none
    }
    New-ApimOperation "get-employee" "GET" "/api/employee" "Get Employee (delegated via SAML Bearer)"
    New-ApimOperation "update-employee-address" "PATCH" "/api/employee/address" "Update Employee Address (delegated via SAML Bearer)"

    $opPolicyXml = Get-Content "$repoRoot\apim-policies\operation-policy-delegated-backend-call.xml" -Raw
    $opPolicyBody = @{ properties = @{ format = "xml"; value = $opPolicyXml } } | ConvertTo-Json -Depth 5
    foreach ($opId in @("get-employee", "update-employee-address")) {
        $bodyPath = "$env:TEMP\_oppolicybody_$opId.json"
        $opPolicyBody | Out-File $bodyPath -Encoding utf8
        az rest --method put --url "https://management.azure.com/subscriptions/$subscriptionId/resourceGroups/$ResourceGroupName/providers/Microsoft.ApiManagement/service/$apimName/apis/backend-saml-delegated/operations/${opId}/policies/policy?api-version=2022-08-01" --body "@$bodyPath" -o none
    }

    Write-Host "APIM configured: API path = /$apiPath, operations = get-employee (GET), update-employee-address (PATCH)"
} else {
    Write-Step "6/7 Skipped"
    $apiPath = "$WorkloadName-backend"
}

# ---------------------------------------------------------------------------
# 7. Write test config
# ---------------------------------------------------------------------------
Write-Step "7/7 Writing scripts/config.json for test_e2e.py"
$testConfig = @{
    tenant_id         = $tenantId
    caller_app_id     = $callerAppId
    caller_app_secret = $callerSecret
    api_audience      = "api://$apiAppId"
    front_door_host   = $frontDoorHost
    apim_direct_host  = $apimGatewayHost
    api_base_path     = "/$apiPath/api"
    test_users        = @("alice@example.com", "bob@example.com", "carol@example.com")
}
$testConfig | ConvertTo-Json | Out-File "$repoRoot\scripts\config.json" -Encoding utf8

Write-Host "`nDeployment complete." -ForegroundColor Green
Write-Host "Run the end-to-end test with:"
Write-Host "  cd $repoRoot\scripts"
Write-Host "  pip install -r requirements.txt"
Write-Host "  python test_e2e.py --config config.json"
Write-Host "`nNote: allow a few minutes for Front Door's first deployment to the edge before testing."
