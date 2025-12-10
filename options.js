document.getElementById('save').addEventListener('click', () => {
  const settings = {
    autoScan: document.getElementById('auto-scan').checked,
    showNotifications: document.getElementById('show-notifications').checked,
    deepScanEnabled: document.getElementById('deep-scan-enabled').checked,
    includeSubresourceHeaders: document.getElementById('include-subresource-headers').checked,
    checkRobots: document.getElementById('check-robots').checked,
    fingerprintingEnabled: document.getElementById('fingerprinting-enabled').checked
  };
  
  chrome.storage.sync.set(settings, () => {
    alert('Settings saved!');
  });
});

// Load saved settings
chrome.storage.sync.get(['autoScan', 'showNotifications', 'deepScanEnabled', 'includeSubresourceHeaders', 'checkRobots', 'fingerprintingEnabled'], (result) => {
  if (result.autoScan !== undefined) {
    document.getElementById('auto-scan').checked = result.autoScan;
  }
  if (result.showNotifications !== undefined) {
    document.getElementById('show-notifications').checked = result.showNotifications;
  }
  if (result.deepScanEnabled !== undefined) {
    document.getElementById('deep-scan-enabled').checked = result.deepScanEnabled;
  }
  if (result.includeSubresourceHeaders !== undefined) {
    document.getElementById('include-subresource-headers').checked = result.includeSubresourceHeaders;
  }
  if (result.checkRobots !== undefined) {
    document.getElementById('check-robots').checked = result.checkRobots;
  }
  if (result.fingerprintingEnabled !== undefined) {
    document.getElementById('fingerprinting-enabled').checked = result.fingerprintingEnabled;
  }
});
