@{
  RootModule        = 'DeployTools.psm1'
  ModuleVersion     = '1.4.2'
  GUID              = '7f41c8e2-9a1b-4c62-a812-3f91b4c2d801'
  Author            = 'Platform Engineering'
  PowerShellVersion = '7.2'
  RequiredModules   = @('Az.Accounts', 'Microsoft.PowerShell.SecretManagement')
  FunctionsToExport = '*'
  CmdletsToExport   = @()
  AliasesToExport   = @()
  PrivateData       = @{
    PSData = @{
      ProjectUri = 'https://internal.example.org/deploy-tools'
    }
  }
}
