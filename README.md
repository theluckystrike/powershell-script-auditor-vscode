# PowerShell & PSD1 Auditor for VS Code

Inspect `.ps1`, `.psm1` and `.psd1` PowerShell scripts and module manifests offline without running `pwsh`, `powershell.exe` or PSScriptAnalyzer. Automation scripts and module manifests often hide `Invoke-Expression` (`iex`), `-EncodedCommand` payloads, `Set-ExecutionPolicy Bypass`, plaintext passwords passed to `ConvertTo-SecureString -AsPlainText`, disabled TLS certificate checks, or wildcard `FunctionsToExport = '*'` entries. This extension parses those files locally in plain JavaScript with zero execution, zero network calls and zero telemetry.

![PowerShell & PSD1 Auditor showing functions, parameters, module imports and static security findings](images/screenshot.png)

## Works in VS Code, Cursor, Windsurf and VSCodium

Install from Open VSX in Cursor, Windsurf, VSCodium or any VS Code-compatible editor. Everything runs locally on your machine with no telemetry and no PowerShell runtime required.

## What it opens

- `*.ps1` and `*.psm1`: `#Requires` directives, `param(...)` declarations, `function` and `filter` definitions, `Import-Module` calls, external downloads (`Invoke-WebRequest`, `Invoke-RestMethod`, `DownloadString`), and static security findings.
- `*.psd1`: module manifest fields (`ModuleVersion`, `GUID`, `Author`, `PowerShellVersion`, `RootModule`, `RequiredModules`, `FunctionsToExport`, `CmdletsToExport`, `AliasesToExport`, `PrivateData`) and export-surface checks.
- Any matching file via the Command Palette or Explorer context menu, with nothing to install and zero cloud or CLI calls.

## The free part

- Summary bar: shows format (`PowerShell Script (.ps1)`, `PowerShell Module (.psm1)` or `PowerShell Manifest (.psd1)`), line count, total entries, functions and manifest rules, modules and parameters, hygiene checks, and static findings.
- Entries table: lists every directive, function, parameter, module import, manifest key or risky call with scope, value and finding status.
- Functions & Manifest view: lists defined functions, `CmdletBinding` flags, `#Requires` directives and `.psd1` manifest keys.
- Modules & Params view: lists `Import-Module`, `RequiredModules`, script `param(...)` variables and `Export-ModuleMember` entries.
- Security Hygiene view: flags `Invoke-Expression` / `iex`, `-EncodedCommand`, `-ExecutionPolicy Bypass`, `ConvertTo-SecureString -AsPlainText`, hardcoded secrets, TLS validation bypasses, `DownloadString` cradles, wildcard manifest exports and missing `Set-StrictMode`.

## The Pro tools, with 1 free try

Pro adds the audit, diff and export steps: generate a Markdown security and module audit for one file or a folder, compare two `.ps1`, `.psm1` or `.psd1` files in Markdown, or export Markdown and CSV inventories locally. Your first try of each Pro tool is free. Zovo Pro is USD 19 once, and the team licence is USD 59.

## Why not plain text

PowerShell deployment scripts mix parameter blocks, helper functions, remote downloads and registry or credential calls in one file. Reading raw text makes it easy to miss an `iex` cradle, a `-AsPlainText` secret or a wildcard `FunctionsToExport` entry. A local auditor puts functions, modules, manifest keys and security findings in one table.

## More tools by Zovo

See full docs and install options at [vscode.zovo.one/extensions/zovo-powershell-script-auditor/](https://vscode.zovo.one/extensions/zovo-powershell-script-auditor/), browse all Open VSX tools at [vscode.zovo.one/open-vsx/](https://vscode.zovo.one/open-vsx/), or see team and air-gapped licensing at [vscode.zovo.one/enterprise/](https://vscode.zovo.one/enterprise/).
