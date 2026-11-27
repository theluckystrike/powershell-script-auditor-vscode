'use strict';
const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('fs');
const path = require('path');
const {
  parsePowerShellFile,
  buildAuditMarkdown,
  buildDiffMarkdown,
  buildInventoryCsv,
  buildInventoryMarkdown,
} = require('../src/psaudit');
const { PowerShellViewModel } = require('../src/view');
const { editorHtml } = require('../src/html');

describe('PowerShell & PSD1 Auditor parser', () => {
  it('parses deploy.ps1 and flags Invoke-Expression, ExecutionPolicy Bypass and plaintext SecureString', () => {
    const sample = fs.readFileSync(path.join(__dirname, '..', 'samples', 'deploy.ps1'));
    const parsed = parsePowerShellFile(sample, 'deploy.ps1');
    assert.equal(parsed.meta.format, 'PowerShell Script (.ps1)');
    assert.ok(parsed.rows.length >= 6);
    const rules = new Set(parsed.findings.map((f) => f.rule));
    assert.ok(rules.has('PS_INVOKE_EXPRESSION'));
    assert.ok(rules.has('PS_EXECUTION_POLICY_BYPASS'));
    assert.ok(rules.has('PS_PLAINTEXT_SECURESTRING'));
    assert.ok(rules.has('PS_INSECURE_HTTP'));
    assert.ok(rules.has('PS_PLAINTEXT_PARAM'));
  });

  it('parses DeployTools.psd1 and flags wildcard FunctionsToExport', () => {
    const sample = fs.readFileSync(path.join(__dirname, '..', 'samples', 'DeployTools.psd1'));
    const parsed = parsePowerShellFile(sample, 'DeployTools.psd1');
    assert.equal(parsed.meta.format, 'PowerShell Manifest (.psd1)');
    assert.ok(parsed.findings.some((f) => f.rule === 'PS_WILDCARD_EXPORT'));
    assert.ok(parsed.runtimeItems.some((r) => r.name === 'RequiredModules'));
  });

  it('supports filtering, pagination, audit/diff/export builders and strict CSP', () => {
    const ps1 = parsePowerShellFile(fs.readFileSync(path.join(__dirname, '..', 'samples', 'deploy.ps1')), 'deploy.ps1');
    const psd1 = parsePowerShellFile(fs.readFileSync(path.join(__dirname, '..', 'samples', 'DeployTools.psd1')), 'DeployTools.psd1');
    const vm = new PowerShellViewModel(ps1, 'deploy.ps1', 512);
    assert.ok(vm.totalCount() > 0);
    assert.ok(vm.setFilter({ kind: 'findings' }) > 0);
    assert.ok(vm.detail(1));
    assert.match(buildAuditMarkdown([{ fileName: 'deploy.ps1', parsed: ps1 }]), /PS_INVOKE_EXPRESSION/);
    assert.match(buildDiffMarkdown('deploy.ps1', ps1, 'DeployTools.psd1', psd1), /PowerShell Diff/);
    assert.match(buildInventoryCsv(ps1), /^Line,Badge,Scope,Name,Value,Errors,Warnings/m);
    assert.match(buildInventoryMarkdown(ps1, 'deploy.ps1'), /PowerShell Inventory/);
    const html = editorHtml({ cspSource: 'vscode-webview://test', script: 'v.js', styleUri: 'v.css', title: 'deploy.ps1' });
    assert.match(html, /Content-Security-Policy/);
  });
});
