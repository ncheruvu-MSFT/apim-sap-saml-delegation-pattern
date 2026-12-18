@description('Log Analytics workspace name.')
param name string

@description('Azure region.')
param location string

@description('Data retention in days.')
param retentionInDays int = 30

@description('Tags to apply.')
param tags object = {}

resource workspace 'Microsoft.OperationalInsights/workspaces@2023-09-01' = {
  name: name
  location: location
  tags: tags
  properties: {
    sku: {
      name: 'PerGB2018'
    }
    retentionInDays: retentionInDays
    features: {
      disableLocalAuth: false
    }
  }
}

output name string = workspace.name
output workspaceId string = workspace.id
output customerId string = workspace.properties.customerId
