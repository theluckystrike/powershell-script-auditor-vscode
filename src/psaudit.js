'use strict';
// Offline parser and static security auditor for PowerShell .ps1, .psm1 and .psd1 files.
// Pure JavaScript, zero execution, zero network calls.

function detectFormat(fileName) {
  const lower = String(fileName || '').toLowerCase();
  if (lower.endsWith('.psd1')) return 'PowerShell Manifest (.psd1)';
  if (lower.endsWith('.psm1')) return 'PowerShell Module (.psm1)';
  return 'PowerShell Script (.ps1)';
}

function csvCell(v) {
  const s = String(v == null ? '' : v);
  if (/[",\r\n]/.test(s)) return `"${s.replace(/"/g, '""')}"`;
  return s;
}

function parsePowerShellFile(input, fileName = 'script.ps1') {
  const text = Buffer.isBuffer(input) ? input.toString('utf8') : String(input || '');
  const cleanText = text.replace(/^\uFEFF/, '');
  const lines = cleanText.split(/\r?\n/);
  const format = detectFormat(fileName);
  const isManifest = format.includes('.psd1');

  const rows = [];
  const ruleItems = [];
  const runtimeItems = [];
  const hygieneItems = [];
  const findings = [];

  let nextIdx = 1;
  let inBlockComment = false;
  let hasStrictMode = false;
  let hasErrorActionStop = false;
  let hasCmdletBinding = false;
  let manifestKeys = new Set();

  function addFinding(severity, rule, target, line, message, rowRef) {
    const f = { severity, rule, target, line, message };
    findings.push(f);
    hygieneItems.push({ line, check: rule, target, status: severity, detail: message });
    if (rowRef) {
      rowRef.findings.push(f);
      if (severity === 'error') rowRef.errorCount += 1;
      else rowRef.warningCount += 1;
      rowRef.risk = rowRef.errorCount > 0 ? 'high' : (rowRef.warningCount > 0 ? 'medium' : 'low');
    }
    return f;
  }

  function addRow({ line, name, scope, kind, value, badge, raw, attrs }) {
    const row = {
      index: nextIdx,
      line,
      name,
      scope,
      kind,
      value: String(value == null ? '' : value).slice(0, 180),
      badge,
      risk: 'low',
      errorCount: 0,
      warningCount: 0,
      findings: [],
      raw: String(raw || '').slice(0, 600),
      attrs: attrs || {},
    };
    nextIdx += 1;
    rows.push(row);
    return row;
  }

  if (isManifest) {
    let scopeStack = ['manifest'];
    for (let i = 0; i < lines.length; i += 1) {
      const lineNo = i + 1;
      const raw = lines[i];
      const trimmed = raw.trim();
      if (!trimmed || trimmed.startsWith('#')) continue;
      if (trimmed.startsWith('<#')) { inBlockComment = true; continue; }
      if (inBlockComment) { if (trimmed.includes('#>')) inBlockComment = false; continue; }

      const kv = trimmed.match(/^([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(.+)$/);
      if (kv) {
        const key = kv[1];
        const val = kv[2].replace(/#.*$/, '').trim();
        manifestKeys.add(key);
        const scope = scopeStack[scopeStack.length - 1];
        const isRuntimeKey = /^(RequiredModules|NestedModules|RequiredAssemblies|ModuleList|ScriptsToProcess|PowerShellVersion|CompatiblePSEditions)$/i.test(key);
        const kind = isRuntimeKey ? 'runtime' : 'rule';
        const row = addRow({
          line: lineNo,
          name: key,
          scope,
          kind,
          value: val,
          badge: isRuntimeKey ? 'module' : 'manifest',
          raw,
          attrs: { key, value: val, section: scope },
        });
        if (isRuntimeKey) {
          runtimeItems.push({ line: lineNo, group: scope, name: key, value: val, status: 'ok', detail: 'Manifest runtime/dependency setting' });
        } else {
          ruleItems.push({ line: lineNo, group: scope, name: key, value: val, status: 'ok', detail: 'Module manifest property' });
        }

        if (/^(FunctionsToExport|CmdletsToExport|AliasesToExport|VariablesToExport)$/i.test(key) && /['"]\*['"]/.test(val)) {
          addFinding('warning', 'PS_WILDCARD_EXPORT', key, lineNo, `${key} uses wildcard '*'; list explicit exports to avoid leaking internal helpers.`, row);
        }
        if (/^GUID$/i.test(key) && !/[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}/i.test(val)) {
          addFinding('warning', 'PS_INVALID_GUID', key, lineNo, 'Manifest GUID does not match standard UUID format.', row);
        }
        if (/(password|secret|apikey|api_key|token)\s*=\s*['"][^'"]{6,}['"]/i.test(trimmed)) {
          addFinding('error', 'PS_HARDCODED_SECRET', key, lineNo, 'Possible hardcoded secret or token inside module manifest.', row);
        }
        if (/http:\/\//i.test(val) && !/localhost|127\.0\.0\.1/i.test(val)) {
          addFinding('warning', 'PS_INSECURE_HTTP', key, lineNo, 'Insecure http:// URI in manifest metadata; prefer https://.', row);
        }
        if (val.endsWith('@{')) scopeStack.push(key);
      } else if (trimmed === '}' && scopeStack.length > 1) {
        scopeStack.pop();
      }
    }

    for (const reqKey of ['ModuleVersion', 'GUID', 'Author']) {
      if (!manifestKeys.has(reqKey)) {
        addFinding('warning', 'PS_MISSING_MANIFEST_KEY', reqKey, 1, `Module manifest is missing recommended key ${reqKey}.`, null);
      }
    }
  } else {
    let currentFn = 'script';
    let inParamBlock = false;
    let paramDepth = 0;

    for (let i = 0; i < lines.length; i += 1) {
      const lineNo = i + 1;
      const raw = lines[i];
      const trimmed = raw.trim();
      if (!trimmed) continue;
      if (trimmed.startsWith('<#')) { inBlockComment = true; if (trimmed.includes('#>')) inBlockComment = false; continue; }
      if (inBlockComment) { if (trimmed.includes('#>')) inBlockComment = false; continue; }

      // #Requires directive
      const reqMatch = trimmed.match(/^#Requires\s+(.+)$/i);
      if (reqMatch) {
        const val = reqMatch[1].trim();
        const row = addRow({
          line: lineNo,
          name: '#Requires',
          scope: 'directive',
          kind: 'runtime',
          value: val,
          badge: 'requires',
          raw,
          attrs: { directive: '#Requires', requirement: val },
        });
        runtimeItems.push({ line: lineNo, group: 'directive', name: '#Requires', value: val, status: 'ok', detail: 'Script requirement directive' });
        if (/-RunAsAdministrator/i.test(val)) {
          addFinding('warning', 'PS_REQUIRES_ADMIN', '#Requires', lineNo, 'Script requires Administrator elevation (-RunAsAdministrator).', row);
        }
        continue;
      }

      if (trimmed.startsWith('#')) continue;

      if (/\bSet-StrictMode\b/i.test(trimmed)) hasStrictMode = true;
      if (/\$ErrorActionPreference\s*=\s*['"]Stop['"]/i.test(trimmed)) hasErrorActionStop = true;
      if (/\[CmdletBinding\b/i.test(trimmed)) hasCmdletBinding = true;

      // Function / filter / workflow declaration
      const fnMatch = trimmed.match(/^(?:function|filter|workflow)\s+([A-Za-z0-9_:\-]+)\s*(?:\(([^)]*)\))?/i);
      if (fnMatch) {
        currentFn = fnMatch[1];
        const params = (fnMatch[2] || '').trim();
        const row = addRow({
          line: lineNo,
          name: currentFn,
          scope: 'function',
          kind: 'rule',
          value: params || '(body)',
          badge: 'function',
          raw,
          attrs: { functionName: currentFn, inlineParams: params },
        });
        ruleItems.push({ line: lineNo, group: 'function', name: currentFn, value: params || 'function', status: 'ok', detail: 'PowerShell function definition' });
        if (currentFn.includes('-') && !/^(Get|Set|New|Remove|Add|Clear|Test|Invoke|Start|Stop|Restart|Update|Export|Import|Convert|Format|Out|Write|Read|Send|Receive|Enable|Disable|Install|Uninstall|Publish|Register|Unregister|Resolve|Select|Measure|Compare|Copy|Move|Rename|Find|Search|Wait|Watch|Show|Hide|Lock|Unlock|Mount|Dismount|Backup|Restore|Sync|Approve|Deny|Build|Deploy|Initialize|Reset|Repair|Assert|Confirm|Connect|Disconnect|Enter|Exit|Open|Close|Push|Pop|Step|Use|Protect|Unprotect)-/i.test(currentFn)) {
          addFinding('warning', 'PS_UNAPPROVED_VERB', currentFn, lineNo, `Function '${currentFn}' uses a non-standard PowerShell verb.`, row);
        }
        continue;
      }

      // param(...) tracking
      if (/^param\s*\(/i.test(trimmed)) {
        inParamBlock = true;
        paramDepth = (trimmed.match(/\(/g) || []).length - (trimmed.match(/\)/g) || []).length;
        if (paramDepth <= 0) inParamBlock = false;
      } else if (inParamBlock) {
        paramDepth += (trimmed.match(/\(/g) || []).length - (trimmed.match(/\)/g) || []).length;
        const pVar = trimmed.match(/(?:\[([^\]]+)\]\s*)?(\$[A-Za-z_][A-Za-z0-9_]*)(?:\s*=\s*([^,#]+))?/);
        if (pVar) {
          const typeName = pVar[1] || 'object';
          const varName = pVar[2];
          const defVal = (pVar[3] || '').trim();
          const row = addRow({
            line: lineNo,
            name: varName,
            scope: `${currentFn}:param`,
            kind: 'runtime',
            value: defVal ? `[${typeName}] = ${defVal}` : `[${typeName}]`,
            badge: 'param',
            raw,
            attrs: { parameter: varName, type: typeName, defaultValue: defVal },
          });
          runtimeItems.push({ line: lineNo, group: `${currentFn}:param`, name: varName, value: `[${typeName}]`, status: 'ok', detail: defVal ? `Default: ${defVal}` : 'Script/function parameter' });
          if (/(password|secret|apikey|token|credential)/i.test(varName) && /^string$/i.test(typeName)) {
            addFinding('warning', 'PS_PLAINTEXT_PARAM', varName, lineNo, `Parameter ${varName} uses plain [string]; prefer [SecureString] or [PSCredential].`, row);
          }
        }
        if (paramDepth <= 0) inParamBlock = false;
        continue;
      }

      // Import-Module / using module / Export-ModuleMember
      const impMatch = trimmed.match(/^(?:Import-Module|ipmo|using\s+module)\s+(?:-Name\s+)?['"]?([^\s'";#]+)/i);
      if (impMatch) {
        const modName = impMatch[1];
        addRow({
          line: lineNo,
          name: modName,
          scope: currentFn,
          kind: 'runtime',
          value: 'Import-Module',
          badge: 'import',
          raw,
          attrs: { module: modName, scope: currentFn },
        });
        runtimeItems.push({ line: lineNo, group: currentFn, name: modName, value: 'Import-Module', status: 'ok', detail: 'Imported PowerShell module' });
      }

      const expMatch = trimmed.match(/^Export-ModuleMember\s+(.+)$/i);
      if (expMatch) {
        const expVal = expMatch[1].trim();
        const row = addRow({
          line: lineNo,
          name: 'Export-ModuleMember',
          scope: currentFn,
          kind: 'rule',
          value: expVal,
          badge: 'export',
          raw,
          attrs: { exportSpec: expVal },
        });
        ruleItems.push({ line: lineNo, group: currentFn, name: 'Export-ModuleMember', value: expVal, status: 'ok', detail: 'Module member export' });
        if (/\*/.test(expVal)) {
          addFinding('warning', 'PS_WILDCARD_EXPORT', 'Export-ModuleMember', lineNo, 'Export-ModuleMember uses wildcard *; export explicit function names.', row);
        }
      }

      // Static security checks on every executable line
      let secRow = null;
      const ensureSecRow = (name, badge) => {
        if (!secRow) {
          secRow = addRow({
            line: lineNo,
            name,
            scope: currentFn,
            kind: 'rule',
            value: trimmed.slice(0, 140),
            badge,
            raw,
            attrs: { scope: currentFn, statement: trimmed },
          });
          ruleItems.push({ line: lineNo, group: currentFn, name, value: trimmed.slice(0, 90), status: 'warning', detail: 'Security-relevant call' });
        }
        return secRow;
      };

      if (/\b(?:Invoke-Expression|iex)\b/i.test(trimmed)) {
        const r = ensureSecRow('Invoke-Expression', 'danger');
        addFinding('error', 'PS_INVOKE_EXPRESSION', 'Invoke-Expression', lineNo, 'Dynamic code execution via Invoke-Expression (iex) enables command injection.', r);
      }
      if (/(?:^|\s)-(?:EncodedCommand|Enc|ec)\b/i.test(trimmed)) {
        const r = ensureSecRow('-EncodedCommand', 'danger');
        addFinding('error', 'PS_ENCODED_COMMAND', '-EncodedCommand', lineNo, 'Base64 -EncodedCommand hides payload intent from code review.', r);
      }
      if (/\bSet-ExecutionPolicy\b.*\b(?:Bypass|Unrestricted)\b|-ExecutionPolicy\s+(?:Bypass|Unrestricted)\b/i.test(trimmed)) {
        const r = ensureSecRow('ExecutionPolicy Bypass', 'policy');
        addFinding('error', 'PS_EXECUTION_POLICY_BYPASS', 'ExecutionPolicy', lineNo, 'ExecutionPolicy set to Bypass/Unrestricted weakens script signing controls.', r);
      }
      if (/\bConvertTo-SecureString\b.*-AsPlainText\b/i.test(trimmed)) {
        const r = ensureSecRow('ConvertTo-SecureString', 'secret');
        addFinding('error', 'PS_PLAINTEXT_SECURESTRING', 'ConvertTo-SecureString', lineNo, 'ConvertTo-SecureString -AsPlainText exposes credentials in source or process memory.', r);
      }
      if (/(?:\$(?:password|passwd|pwd|secret|apikey|api_key|token|pat|connectionstring)\s*=\s*['"][^'"]{6,}['"]|(?:ghp_|github_pat_|sk-[A-Za-z0-9]{16,}|AKIA[0-9A-Z]{16}))/i.test(trimmed)) {
        const r = ensureSecRow('Hardcoded Secret', 'secret');
        addFinding('error', 'PS_HARDCODED_SECRET', 'Credential', lineNo, 'Possible hardcoded password, API key or access token in script.', r);
      }
      if (/ServerCertificateValidationCallback\s*=|-SkipCertificateCheck\b/i.test(trimmed)) {
        const r = ensureSecRow('TLS Bypass', 'tls');
        addFinding('error', 'PS_TLS_BYPASS', 'TLS', lineNo, 'TLS certificate verification is disabled; vulnerable to MITM attacks.', r);
      }
      if (/\b(?:DownloadString|DownloadFile)\s*\(|\b(?:Invoke-WebRequest|iwr|Invoke-RestMethod|irm|curl|wget)\b/i.test(trimmed)) {
        const r = ensureSecRow('Network Call', 'network');
        if (/http:\/\//i.test(trimmed) && !/localhost|127\.0\.0\.1/i.test(trimmed)) {
          addFinding('warning', 'PS_INSECURE_HTTP', 'Network', lineNo, 'Network call uses plain http:// instead of https://.', r);
        } else if (/\|\s*(?:iex|Invoke-Expression)\b/i.test(trimmed)) {
          addFinding('error', 'PS_DOWNLOAD_CRADLE', 'DownloadCradle', lineNo, 'Remote script download piped directly into Invoke-Expression.', r);
        }
      }
      if (/\bAdd-MpPreference\b.*-Exclusion/i.test(trimmed)) {
        const r = ensureSecRow('Defender Exclusion', 'danger');
        addFinding('error', 'PS_DEFENDER_EXCLUSION', 'Add-MpPreference', lineNo, 'Modifies Windows Defender exclusions.', r);
      }
    }

    if (!hasStrictMode) {
      hygieneItems.push({ line: 1, check: 'PS_NO_STRICT_MODE', target: fileName, status: 'warning', detail: 'Script does not declare Set-StrictMode -Version Latest.' });
      findings.push({ severity: 'warning', rule: 'PS_NO_STRICT_MODE', target: fileName, line: 1, message: 'Script does not declare Set-StrictMode -Version Latest.' });
    }
    if (!hasErrorActionStop) {
      hygieneItems.push({ line: 1, check: 'PS_ERROR_ACTION', target: fileName, status: 'ok', detail: 'No global $ErrorActionPreference = "Stop" set (check per-cmdlet -ErrorAction).' });
    }
    if (hasCmdletBinding) {
      hygieneItems.push({ line: 1, check: 'PS_CMDLET_BINDING', target: fileName, status: 'ok', detail: '[CmdletBinding()] is present.' });
    }
  }

  if (rows.length === 0) {
    addRow({
      line: 1,
      name: fileName,
      scope: 'file',
      kind: 'rule',
      value: `${lines.length} lines`,
      badge: 'file',
      raw: cleanText.slice(0, 400),
      attrs: { format, lines: lines.length },
    });
  }

  const findingErrors = findings.filter((f) => f.severity === 'error').length;
  const findingWarnings = findings.filter((f) => f.severity === 'warning').length;

  return {
    meta: { format, fileName, isManifest },
    totalLines: lines.length,
    rows,
    ruleItems,
    runtimeItems,
    hygieneItems,
    findings,
    stats: {
      rowCount: rows.length,
      ruleCount: ruleItems.length,
      runtimeCount: runtimeItems.length,
      hygieneCount: hygieneItems.length,
      findingErrors,
      findingWarnings,
    },
  };
}

function buildAuditMarkdown(entries) {
  const out = ['# PowerShell & PSD1 Security Audit', ''];
  out.push(`Files audited: ${entries.length}`);
  let totalErr = 0;
  let totalWarn = 0;
  for (const e of entries) {
    totalErr += e.parsed.stats.findingErrors;
    totalWarn += e.parsed.stats.findingWarnings;
  }
  out.push(`Total findings: ${totalErr} errors, ${totalWarn} warnings`, '');
  for (const e of entries) {
    const p = e.parsed;
    out.push(`## ${e.fileName}`);
    out.push(`- Format: ${p.meta.format}`);
    out.push(`- Lines: ${p.totalLines}, Entries: ${p.stats.rowCount}, Errors: ${p.stats.findingErrors}, Warnings: ${p.stats.findingWarnings}`);
    if (p.findings.length) {
      out.push('', '| Line | Severity | Rule | Target | Message |', '| ---: | --- | --- | --- | --- |');
      for (const f of p.findings) {
        out.push(`| ${f.line} | ${f.severity.toUpperCase()} | \`${f.rule}\` | \`${f.target}\` | ${f.message} |`);
      }
    } else {
      out.push('', 'No static security findings.');
    }
    out.push('');
  }
  return out.join('\n');
}

function buildDiffMarkdown(leftName, leftParsed, rightName, rightParsed) {
  const out = [`# PowerShell Diff: ${leftName} vs ${rightName}`, ''];
  const leftKeys = new Map(leftParsed.rows.map((r) => [`${r.scope}:${r.name}`, r.value]));
  const rightKeys = new Map(rightParsed.rows.map((r) => [`${r.scope}:${r.name}`, r.value]));
  const allKeys = Array.from(new Set([...leftKeys.keys(), ...rightKeys.keys()])).sort();
  out.push('| Status | Entry | Baseline | Target |', '| --- | --- | --- | --- |');
  for (const k of allKeys) {
    const a = leftKeys.get(k);
    const b = rightKeys.get(k);
    if (a === undefined) out.push(`| Added | \`${k}\` | - | \`${b}\` |`);
    else if (b === undefined) out.push(`| Removed | \`${k}\` | \`${a}\` | - |`);
    else if (a !== b) out.push(`| Changed | \`${k}\` | \`${a}\` | \`${b}\` |`);
  }
  out.push('', `Baseline findings: ${leftParsed.stats.findingErrors} errors, ${leftParsed.stats.findingWarnings} warnings`);
  out.push(`Target findings: ${rightParsed.stats.findingErrors} errors, ${rightParsed.stats.findingWarnings} warnings`, '');
  return out.join('\n');
}

function buildInventoryCsv(parsed) {
  const head = ['Line', 'Badge', 'Scope', 'Name', 'Value', 'Errors', 'Warnings'].join(',');
  const body = parsed.rows.map((r) => [
    r.line,
    csvCell(r.badge),
    csvCell(r.scope),
    csvCell(r.name),
    csvCell(r.value),
    r.errorCount,
    r.warningCount,
  ].join(','));
  return [head, ...body].join('\n') + '\n';
}

function buildInventoryMarkdown(parsed, fileName) {
  const out = [`# PowerShell Inventory: ${fileName}`, ''];
  out.push(`Format: ${parsed.meta.format} | Lines: ${parsed.totalLines} | Entries: ${parsed.stats.rowCount}`, '');
  out.push('| Line | Type | Scope | Name | Value | Errors | Warnings |', '| ---: | --- | --- | --- | --- | ---: | ---: |');
  for (const r of parsed.rows) {
    out.push(`| ${r.line} | ${r.badge} | \`${r.scope}\` | \`${r.name}\` | \`${r.value.replace(/\|/g, '\\|')}\` | ${r.errorCount} | ${r.warningCount} |`);
  }
  out.push('');
  return out.join('\n');
}

module.exports = {
  parsePowerShellFile,
  buildAuditMarkdown,
  buildDiffMarkdown,
  buildInventoryCsv,
  buildInventoryMarkdown,
};
