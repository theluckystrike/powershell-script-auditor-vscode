'use strict';
module.exports = {
  prefix: 'zovoPsaudit',
  triesKey: 'zovoPsaudit.proTrial',
  slot: '#protools',
  tools: [
    { id: 'auditPowerShellProject', title: 'Audit PowerShell & PSD1', command: 'zovoPsaudit.auditPowerShellProject' },
    { id: 'diffPowerShellFiles', title: 'Compare two PowerShell files', command: 'zovoPsaudit.diffPowerShellFiles' },
    { id: 'exportPowerShellInventory', title: 'Export PowerShell inventory', command: 'zovoPsaudit.exportPowerShellInventory' },
  ],
};
