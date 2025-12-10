document.addEventListener('DOMContentLoaded', async () => {
  const quickScanBtn = document.getElementById('quick-scan');
  const deepScanBtn = document.getElementById('deep-scan');
  const progressDiv = document.getElementById('scan-progress');
  
  // Get current tab
  const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
  document.getElementById('site-url').textContent = new URL(tab.url).hostname;
  
  // Load existing results if any
  loadResults(tab.id);
  
  // View details button
  document.getElementById('view-details').addEventListener('click', () => {
    chrome.tabs.create({ url: 'options.html' });
  });
  
  // Quick scan button
  quickScanBtn.addEventListener('click', async () => {
    progressDiv.classList.remove('hidden');
    quickScanBtn.disabled = true;
    
    const results = await chrome.runtime.sendMessage({
      action: 'startQuickScan',
      tabId: tab.id
    });
    
    displayResults(results);
    progressDiv.classList.add('hidden');
    quickScanBtn.disabled = false;
  });
  
  // Deep scan button
  deepScanBtn.addEventListener('click', async () => {
    progressDiv.classList.remove('hidden');
    deepScanBtn.disabled = true;
    
    const results = await chrome.runtime.sendMessage({
      action: 'startDeepScan',
      tabId: tab.id
    });
    
    displayResults(results);
    progressDiv.classList.add('hidden');
    deepScanBtn.disabled = false;
  });
  
  // Export report
  document.getElementById('export-report').addEventListener('click', () => {
    exportReport();
  });
});

function loadResults(tabId) {
  chrome.runtime.sendMessage({ action: 'getResults', tabId: tabId }, (response) => {
    if (response && response.vulnerabilities) {
      displayResults(response);
    }
  });
}

function displayResults(results) {
  if (!results || !results.vulnerabilities) {
    return;
  }
  
  // Clear previous results
  ['critical', 'high', 'medium', 'low'].forEach(severity => {
    document.getElementById(`${severity}-issues`).innerHTML = '';
  });
  
  // Update security score
  document.getElementById('security-score').textContent = `Score: ${results.score}/100`;
  
  // Count vulnerabilities by severity
  const counts = { critical: 0, high: 0, medium: 0, low: 0 };
  results.vulnerabilities.forEach(vuln => {
    if (counts[vuln.severity] !== undefined) {
      counts[vuln.severity]++;
    }
  });
  
  // Update counts in headers
  document.querySelector('.issue-category.critical h4').textContent = `Critical (${counts.critical})`;
  document.querySelector('.issue-category.high h4').textContent = `High (${counts.high})`;
  document.querySelector('.issue-category.medium h4').textContent = `Medium (${counts.medium})`;
  document.querySelector('.issue-category.low h4').textContent = `Low (${counts.low})`;
  
  // Summary text
  const total = results.vulnerabilities.length;
  const deepPages = results.deepPagesCount || 0;
  const scanLabel = results.scanType === 'deep' ? 'Deep scan' : 'Quick scan';
  const summaryEl = document.getElementById('summary');
  if (summaryEl) {
    let line1 = `${scanLabel}: ${total} issues (${counts.critical} critical, ${counts.high} high, ${counts.medium} medium, ${counts.low} low)`;
    let line2 = '';
    if (results.scanType === 'deep') {
      line2 = `Deep scan analyzed ${deepPages} additional page${deepPages === 1 ? '' : 's'}.`;
    }
    summaryEl.textContent = line2 ? `${line1}  ${line2}` : line1;
  }
  
  // Group vulnerabilities by severity
  results.vulnerabilities.forEach(vuln => {
    const list = document.getElementById(`${vuln.severity}-issues`);
    if (list) {
      const li = document.createElement('li');
      li.innerHTML = `
        <strong>${vuln.type}</strong>
        <p>${vuln.description}</p>
      `;
      list.appendChild(li);
    }
  });
}

async function exportReport() {
  const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
  
  chrome.runtime.sendMessage({ action: 'getResults', tabId: tab.id }, (response) => {
    const report = {
      site: document.getElementById('site-url').textContent,
      timestamp: new Date().toISOString(),
      score: response ? response.score : 0,
      vulnerabilities: response ? response.vulnerabilities : []
    };
    
    const blob = new Blob([JSON.stringify(report, null, 2)], { type: 'application/json' });
    const url = URL.createObjectURL(blob);
    
    chrome.downloads.download({
      url: url,
      filename: `security-scan-${Date.now()}.json`
    });
  });
}