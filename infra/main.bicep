targetScope = 'resourceGroup'

@description('Short workload name used in resource naming (e.g. "samldeleg"). Lowercase alphanumeric, max 10 chars.')
@maxLength(10)
param workloadName string = 'samldeleg'

@description('Environment short name used in resource naming (e.g. dev, test, prod).')
@allowed(['dev', 'test', 'prod'])
param environmentName string = 'dev'

@description('Azure region for regional resources. Front Door is always global.')
param location string = resourceGroup().location

@description('Publisher email for the APIM instance (required by the service).')
param apimPublisherEmail string

@description('Publisher/organization name for the APIM instance.')
param apimPublisherName string = 'Platform Team'

@description('APIM SKU. Consumption has the fastest/cheapest footprint for a reference deployment; use Developer or Standard/StandardV2 for rate-limiting and VNet integration support.')
@allowed(['Consumption', 'Developer', 'Basic', 'Standard', 'Premium', 'StandardV2', 'PremiumV2'])
param apimSku string = 'Consumption'

@description('Capacity (instance count) for APIM SKUs that support it. Ignored for Consumption.')
param apimSkuCapacity int = 1

@description('Front Door SKU. Standard is sufficient for WAF + routing; choose Premium for managed rule sets and Private Link to the origin.')
@allowed(['Standard_AzureFrontDoor', 'Premium_AzureFrontDoor'])
param frontDoorSku string = 'Standard_AzureFrontDoor'

@description('Log Analytics workspace retention in days.')
param logRetentionDays int = 30

@description('Tags applied to all resources, per your organization\'s tagging standard (Cloud Adoption Framework: workload, environment, owner, costCenter, etc. are common required tags).')
param tags object = {
  workload: workloadName
  environment: environmentName
  managedBy: 'bicep'
}

// ---------------------------------------------------------------------------
// Naming: following Cloud Adoption Framework abbreviations
// https://learn.microsoft.com/azure/cloud-adoption-framework/ready/azure-best-practices/resource-abbreviations
// ---------------------------------------------------------------------------
var nameSuffix = '${workloadName}-${environmentName}'
var logAnalyticsName = 'log-${nameSuffix}'
var keyVaultName = take('kv-${workloadName}${environmentName}${uniqueString(resourceGroup().id)}', 24)
var apimName = 'apim-${nameSuffix}-${uniqueString(resourceGroup().id)}'
var frontDoorProfileName = 'afd-${nameSuffix}'
var frontDoorEndpointName = 'afde-${nameSuffix}'
var wafPolicyName = replace('waf${nameSuffix}${uniqueString(resourceGroup().id)}', '-', '')

// ---------------------------------------------------------------------------
// Observability: Log Analytics workspace (CAF: centralized logging baseline)
// ---------------------------------------------------------------------------
module logAnalytics 'modules/log-analytics.bicep' = {
  name: 'deploy-log-analytics'
  params: {
    name: logAnalyticsName
    location: location
    retentionInDays: logRetentionDays
    tags: tags
  }
}

// ---------------------------------------------------------------------------
// Secrets: Key Vault with RBAC authorization, soft-delete + purge protection
// (CAF security baseline) for the SAML signing certificate and OAuth secrets
// ---------------------------------------------------------------------------
module keyVault 'modules/key-vault.bicep' = {
  name: 'deploy-key-vault'
  params: {
    name: keyVaultName
    location: location
    logAnalyticsWorkspaceId: logAnalytics.outputs.workspaceId
    tags: tags
  }
}

// ---------------------------------------------------------------------------
// API Management: hosts the policy fragments implementing the delegation
// pattern. System-assigned managed identity enabled so APIM can be granted
// "Key Vault Secrets User" (RBAC) to read the signing certificate/secrets
// without storing them as plain Named Values in production use.
// ---------------------------------------------------------------------------
module apim 'modules/apim.bicep' = {
  name: 'deploy-apim'
  params: {
    name: apimName
    location: location
    publisherEmail: apimPublisherEmail
    publisherName: apimPublisherName
    sku: apimSku
    skuCapacity: apimSkuCapacity
    logAnalyticsWorkspaceId: logAnalytics.outputs.workspaceId
    tags: tags
  }
}

// ---------------------------------------------------------------------------
// Front Door + WAF: public edge entry point. The security policy binds the
// WAF to the endpoint; APIM-side policy additionally checks the X-Azure-FDID
// header so direct calls to the APIM gateway hostname are rejected.
// ---------------------------------------------------------------------------
module frontDoor 'modules/front-door.bicep' = {
  name: 'deploy-front-door'
  params: {
    profileName: frontDoorProfileName
    endpointName: frontDoorEndpointName
    wafPolicyName: wafPolicyName
    sku: frontDoorSku
    originHostName: apim.outputs.gatewayHostName
    logAnalyticsWorkspaceId: logAnalytics.outputs.workspaceId
    tags: tags
  }
}

// ---------------------------------------------------------------------------
// Role assignment: allow APIM's managed identity to read secrets from Key
// Vault (used if you wire Named Values to Key Vault references instead of
// plain-text values - recommended for BackendOAuthClientSecret in production)
// ---------------------------------------------------------------------------
resource keyVaultSecretsUserRole 'Microsoft.Authorization/roleDefinitions@2022-04-01' existing = {
  scope: subscription()
  name: '4633458b-17de-408a-b874-0445c86b69e6' // Key Vault Secrets User
}

resource apimKeyVaultAccess 'Microsoft.Authorization/roleAssignments@2022-04-01' = {
  name: guid(resourceGroup().id, keyVaultName, apimName, 'keyvault-secrets-user')
  scope: resourceGroup()
  properties: {
    roleDefinitionId: keyVaultSecretsUserRole.id
    principalId: apim.outputs.principalId
    principalType: 'ServicePrincipal'
  }
}

output apimName string = apim.outputs.name
output apimGatewayUrl string = apim.outputs.gatewayUrl
output apimGatewayHostName string = apim.outputs.gatewayHostName
output frontDoorEndpointHostName string = frontDoor.outputs.endpointHostName
output frontDoorId string = frontDoor.outputs.frontDoorId
output keyVaultName string = keyVault.outputs.name
output logAnalyticsWorkspaceName string = logAnalytics.outputs.name
