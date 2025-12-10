(function() {
  const tbody = document.getElementById('results-body');
  const severitySelect = document.getElementById('filter-severity');
  const sourceSelect = document.getElementById('filter-source');

  let allVulns = [];

  function inferSource(vuln) {
    if (vuln.description && vuln.description.startsWith('[Deep scan:')) {
      return 'deep';
    }
    const t = (vuln.type || '').toLowerCase();
    if (t === 'missing security header' || t.startsWith('insecure cookie setting') || t.startsWith('cookie')) {
      return 'headers';
    }
    return 'quick';
  }

  function render() {
    const sevFilter = severitySelect.value;
    const srcFilter = sourceSelect.value;

    tbody.innerHTML = '';

    allVulns.forEach(v => {
      const src = inferSource(v);
      if (sevFilter !== 'all' && v.severity !== sevFilter) return;
      if (srcFilter !== 'all' && src !== srcFilter) return;

      const tr = document.createElement('tr');
      const sevTd = document.createElement('td');
      const typeTd = document.createElement('td');
      const srcTd = document.createElement('td');
      const descTd = document.createElement('td');

      sevTd.textContent = v.severity || '';
      sevTd.className = 'severity-' + (v.severity || '').toLowerCase();
      typeTd.textContent = v.type || '';
      srcTd.textContent = src;
      descTd.textContent = v.description || '';

      tr.appendChild(sevTd);
      tr.appendChild(typeTd);
      tr.appendChild(srcTd);
      tr.appendChild(descTd);
      tbody.appendChild(tr);
    });
  }

  function loadResults() {
    const tabId = chrome.devtools.inspectedWindow.tabId;
    chrome.runtime.sendMessage({ action: 'getResults', tabId }, (response) => {
      if (response && response.vulnerabilities) {
        allVulns = response.vulnerabilities;
      } else {
        allVulns = [];
      }
      render();
    });
  }

  severitySelect.addEventListener('change', render);
  sourceSelect.addEventListener('change', render);

  loadResults();
})();
