@description('Key Vault name. Must be globally unique, 3-24 chars.')
param name string

@description('Azure region.')
param location string

@description('Log Analytics workspace resource ID for diagnostic settings.')
param logAnalyticsWorkspaceId string

@description('Tags to apply.')
param tags object = {}

// Security baseline (Cloud Adoption Framework):
//  - RBAC authorization (not legacy access policies)
//  - Soft-delete enabled with purge protection (prevents accidental/malicious
//    permanent deletion of the SAML signing certificate)
//  - Public network access can be restricted further with Private Endpoint
//    + firewall rules once you have networking in place; left open here for
//    a minimal reference deployment, tighten for production.
resource keyVault 'Microsoft.KeyVault/vaults@2023-07-01' = {
  name: name
  location: location
  tags: tags
  properties: {
    sku: {
      family: 'A'
      name: 'standard'
    }
    tenantId: subscription().tenantId
    enableRbacAuthorization: true
    enableSoftDelete: true
    softDeleteRetentionInDays: 90
    enablePurgeProtection: true
    publicNetworkAccess: 'Enabled'
    networkAcls: {
      defaultAction: 'Allow'
      bypass: 'AzureServices'
    }
  }
}

resource diagnosticSettings 'Microsoft.Insights/diagnosticSettings@2021-05-01-preview' = {
  name: 'diag-to-log-analytics'
  scope: keyVault
  properties: {
    workspaceId: logAnalyticsWorkspaceId
    logs: [
      {
        categoryGroup: 'audit'
        enabled: true
      }
    ]
    metrics: [
      {
        category: 'AllMetrics'
        enabled: true
      }
    ]
  }
}

output id string = keyVault.id
output name string = keyVault.name
output uri string = keyVault.properties.vaultUri
