#Requires -Version 7.2
#Requires -RunAsAdministrator
[CmdletBinding()]
param(
  [Parameter(Mandatory)]
  [string]$Environment = 'staging',
  [string]$ApiPassword = 'demo-plaintext-pass'
)

Import-Module Az.Accounts
Import-Module DeployTools

function Invoke-ReleaseStep {
  param([string]$TargetHost)
  Set-ExecutionPolicy Bypass -Scope Process -Force
  $sec = ConvertTo-SecureString $ApiPassword -AsPlainText -Force
  $script = Invoke-WebRequest -Uri "http://releases.internal.local/bootstrap.ps1"
  Invoke-Expression $script.Content
}

Invoke-ReleaseStep -TargetHost "app01.internal"
