// Main coordinator
let scanResults = {};
let currentScan = null;
let headerIssuesByTab = {};

// User settings (loaded from chrome.storage)
let settings = {
  autoScan: false,
  showNotifications: true,
  deepScanEnabled: false,
  includeSubresourceHeaders: false,
  checkRobots: true,
  fingerprintingEnabled: true
};

chrome.storage.sync.get(['autoScan', 'showNotifications', 'deepScanEnabled', 'includeSubresourceHeaders', 'checkRobots', 'fingerprintingEnabled'], (result) => {
  settings = {
    autoScan: result.autoScan ?? settings.autoScan,
    showNotifications: result.showNotifications ?? settings.showNotifications,
    deepScanEnabled: result.deepScanEnabled ?? settings.deepScanEnabled,
    includeSubresourceHeaders: result.includeSubresourceHeaders ?? settings.includeSubresourceHeaders,
    checkRobots: result.checkRobots ?? settings.checkRobots,
    fingerprintingEnabled: result.fingerprintingEnabled ?? settings.fingerprintingEnabled
  };
});

chrome.storage.onChanged.addListener((changes, area) => {
  if (area !== 'sync') return;
  if (changes.autoScan) settings.autoScan = changes.autoScan.newValue;
  if (changes.showNotifications) settings.showNotifications = changes.showNotifications.newValue;
  if (changes.deepScanEnabled) settings.deepScanEnabled = changes.deepScanEnabled.newValue;
  if (changes.includeSubresourceHeaders) settings.includeSubresourceHeaders = changes.includeSubresourceHeaders.newValue;
  if (changes.checkRobots) settings.checkRobots = changes.checkRobots.newValue;
  if (changes.fingerprintingEnabled) settings.fingerprintingEnabled = changes.fingerprintingEnabled.newValue;
});

// Listen for extension icon clicks
chrome.action.onClicked.addListener((tab) => {
  // Open popup or trigger scan
});

// Monitor network requests and store header issues per tab
chrome.webRequest.onCompleted.addListener(
  (details) => {
    // Only analyze the main document unless includeSubresourceHeaders is enabled
    if (details.tabId === -1) return;
    if (!settings.includeSubresourceHeaders) {
      if (details.type && details.type !== 'main_frame') return;
    }

    const analyzed = analyzeHeaders(details) || [];
    if (!headerIssuesByTab[details.tabId]) {
      headerIssuesByTab[details.tabId] = { issues: [], seen: {} };
    }
    const store = headerIssuesByTab[details.tabId];

    analyzed.forEach(issue => {
      const key = computeHeaderIssueKey(issue);
      if (!store.seen[key]) {
        store.seen[key] = true;
        store.issues.push(issue);
      }
    });

    // Also detect Session ID in URL on any completed request (incl. socket.io) when subresources are included
    try {
      const url = details.url || '';
      const u = new URL(url);
      ['sid','session','token'].forEach(k => {
        if (u.searchParams.has(k)) {
          const v = u.searchParams.get(k) || '';
          const sessIssue = {
            severity: 'medium',
            type: 'Session ID in URL',
            source: 'headers',
            description: `Query parameter "${k}" present in URL (evidence: ${k}=${v.slice(0,32)}${v.length>32?'…':''}) | URL: ${url}`
          };
          const sKey = computeHeaderIssueKey(sessIssue);
          if (!store.seen[sKey]) {
            store.seen[sKey] = true;
            store.issues.push(sessIssue);
          }
        }
      });
    } catch (e) { /* ignore URL parse errors */ }
  },
  { urls: ["<all_urls>"] },
  ["responseHeaders"]
);

function computeHeaderIssueKey(issue) {
  // Build a deterministic key to dedupe header/cookie issues
  const t = (issue.type || '').toLowerCase();
  const d = (issue.description || '').toLowerCase();
  return `${t}::${d}`;
}

// Passive auto-scan on page load based on settings
chrome.tabs.onUpdated.addListener((tabId, changeInfo, tab) => {
  if (!settings.autoScan) return;
  if (changeInfo.status !== 'complete') return;
  if (!tab.url || (!tab.url.startsWith('http://') && !tab.url.startsWith('https://'))) return;

  // Fire-and-forget quick scan, then update badge
  performQuickScan(tabId).then((results) => {
    updateBadge(tabId, results);
  }).catch(() => {
    chrome.action.setBadgeText({ tabId, text: '' });
  });
});

// Handle messages from content scripts and popup
chrome.runtime.onMessage.addListener((message, sender, sendResponse) => {
  if (message.action === "startQuickScan") {
    performQuickScan(message.tabId).then(sendResponse);
    return true;
  }
  
  if (message.action === "startDeepScan") {
    performDeepScan(message.tabId).then(sendResponse);
    return true;
  }
  
  if (message.action === "getResults") {
    sendResponse(scanResults[message.tabId]);
  }
});

// Quick scan function
async function performQuickScan(tabId) {
  const results = {
    timestamp: Date.now(),
    vulnerabilities: [],
    score: 100
  };
  
  // Get current tab info
  const tab = await chrome.tabs.get(tabId);
  
  // Check HTTPS
  if (!tab.url.startsWith('https://')) {
    results.vulnerabilities.push({
      severity: 'high',
      type: 'Insecure Connection',
      description: 'Site not using HTTPS'
    });
    results.score -= 20;
  }
  
  // Inject content script to analyze page
  const pageAnalysis = await chrome.scripting.executeScript({
    target: { tabId: tabId },
    func: analyzePageFunc
  });
  
  // Combine results
  if (pageAnalysis && pageAnalysis[0] && pageAnalysis[0].result) {
    results.vulnerabilities.push(...pageAnalysis[0].result);
    // Recalculate score based on vulnerabilities
    pageAnalysis[0].result.forEach(vuln => {
      if (vuln.severity === 'critical') results.score -= 25;
      else if (vuln.severity === 'high') results.score -= 15;
      else if (vuln.severity === 'medium') results.score -= 10;
      else if (vuln.severity === 'low') results.score -= 5;
    });
    results.score = Math.max(0, results.score);
  }

  // Merge any header issues collected for this tab
  const headerBucket = headerIssuesByTab[tabId];
  const headerIssues = headerBucket && headerBucket.issues ? headerBucket.issues : [];
  if (headerIssues && headerIssues.length) {
    headerIssues.forEach(issue => {
      results.vulnerabilities.push(issue);
      if (issue.severity === 'critical') results.score -= 25;
      else if (issue.severity === 'high') results.score -= 15;
      else if (issue.severity === 'medium') results.score -= 10;
      else if (issue.severity === 'low') results.score -= 5;
    });
    results.score = Math.max(0, results.score);
  }
  
  // Robots.txt presence (info)
  if (settings.checkRobots) {
    try {
      const tab = await chrome.tabs.get(tabId);
      const origin = new URL(tab.url).origin;
      const robotsUrl = origin + '/robots.txt';
      const res = await fetch(robotsUrl, { method: 'GET' });
      if (res.ok) {
        results.vulnerabilities.push({
          severity: 'info',
          type: 'Robots.txt found',
          description: `Robots file found at ${robotsUrl}`
        });
      }
    } catch (e) {
      // ignore
    }
  }

  // HTTP methods checks (OPTIONS Allow header)
  try {
    const methodsFindings = await checkHttpMethods(tabId);
    if (methodsFindings && methodsFindings.length) {
      methodsFindings.forEach(v => {
        results.vulnerabilities.push(v);
        if (v.severity === 'critical') results.score -= 25;
        else if (v.severity === 'high') results.score -= 15;
        else if (v.severity === 'medium') results.score -= 10;
        else if (v.severity === 'low') results.score -= 5;
      });
      results.score = Math.max(0, results.score);
    }
  } catch (e) {
    // ignore
  }

  try {
    const sioFindings = await probeSocketIo(tabId);
    if (sioFindings && sioFindings.length) {
      sioFindings.forEach(v => {
        results.vulnerabilities.push(v);
        if (v.severity === 'critical') results.score -= 25;
        else if (v.severity === 'high') results.score -= 15;
        else if (v.severity === 'medium') results.score -= 10;
        else if (v.severity === 'low') results.score -= 5;
      });
      results.score = Math.max(0, results.score);
    }
  } catch (e) {
    // ignore
  }

  scanResults[tabId] = results;
  updateBadge(tabId, results);
  // Clear header issues for this tab after using them to avoid duplicates on next scans
  if (headerIssuesByTab[tabId]) {
    delete headerIssuesByTab[tabId];
  }
  return results;
}

async function analyzeUrlStaticWithHtml(url) {
  try {
    const response = await fetch(url, { method: 'GET', redirect: 'follow' });
    const text = await response.text();

    const responseHeaders = [];
    try {
      response.headers.forEach((v, k) => {
        responseHeaders.push({ name: k, value: v });
      });
    } catch (e) { /* ignore */ }

    const effUrl = response && response.url ? response.url : url;
    let crossOriginRedirect = false;
    try { crossOriginRedirect = new URL(effUrl).origin !== new URL(url).origin; } catch (e) { /* ignore */ }
    const headerIssues = analyzeHeaders({ url: effUrl, responseHeaders }) || [];

    const sessFindings = [];
    try {
      const u = new URL(effUrl);
      ['sid','session','token'].forEach(k => {
        if (u.searchParams.has(k)) {
          const v = u.searchParams.get(k) || '';
          sessFindings.push({
            severity: 'medium',
            type: 'Session ID in URL',
            description: `Query parameter "${k}" present in URL (evidence: ${k}=${v.slice(0,32)}${v.length>32?'…':''})`
          });
        }
      });
    } catch (e) { /* ignore */ }

    let combinedHeaderIssues = [...headerIssues];
    try {
      if (settings.includeSubresourceHeaders) {
        const origin = new URL(effUrl).origin;
        const subSet = new Set();

        const addAbs = (raw) => {
          try {
            const abs = new URL(raw, effUrl).href;
            if (new URL(abs).origin === origin) subSet.add(abs);
          } catch (e) { /* ignore */ }
        };

        const scriptRe = /<script[^>]+src=["']([^"'#\s>]+)["']/gi;
        let m1; while ((m1 = scriptRe.exec(text)) !== null) addAbs(m1[1]);

        const linkRe = /<link[^>]+href=["']([^"'#\s>]+)["']/gi;
        let m2; while ((m2 = linkRe.exec(text)) !== null) addAbs(m2[1]);

        const imgRe = /<img[^>]+src=["']([^"'#\s>]+)["']/gi;
        let m3; while ((m3 = imgRe.exec(text)) !== null) addAbs(m3[1]);

        let count = 0;
        for (const su of subSet) {
          if (count++ >= 30) break;
          try {
            const r = await fetch(su, { method: 'GET', redirect: 'follow', cache: 'no-store' });
            const rh = [];
            r.headers.forEach((v, k) => rh.push({ name: k, value: v }));
            const subIssues = analyzeHeaders({ url: r.url || su, responseHeaders: rh }) || [];
            combinedHeaderIssues.push(...subIssues);
          } catch (e) { /* ignore */ }
        }
        try {
          const prefixes = ['', '/static/js', '/static', '/assets', '/build', '/app/build', '/app'];
          const names = ['main.js','vendor.js','runtime.js','polyfills.js','styles.css','bundle.js','app.js'];
          const candidates = [];
          prefixes.forEach(p => names.forEach(n => candidates.push(origin + p + '/' + n)));
          let fetched = 0;
          for (const cu of candidates) {
            if (subSet.has(cu)) continue;
            if (fetched >= 10) break;
            try {
              const r = await fetch(cu, { method: 'GET', redirect: 'follow', cache: 'no-store' });
              const rh = [];
              r.headers.forEach((v, k) => rh.push({ name: k, value: v }));
              const subIssues = analyzeHeaders({ url: r.url || cu, responseHeaders: rh }) || [];
              combinedHeaderIssues.push(...subIssues);
            } catch (e) { /* ignore */ }
            fetched++;
          }
        } catch (e) { /* ignore */ }
      }
    } catch (e) { /* ignore */ }

    return { findings: [...analyzeHtmlStatic(text, effUrl, { crossOriginRedirect }), ...sessFindings], html: text, headerIssues: combinedHeaderIssues };
  } catch (e) {
    return { findings: [], html: '', headerIssues: [] };
  }
}

function extractSameOriginLinksFromHtml(html, origin) {
  const links = [];
  try {
    const hrefRegex = /<a[^>]+href=["']([^"'#\s>]+)["']/gi;
    let m;
    while ((m = hrefRegex.exec(html)) !== null) {
      const href = m[1];
      try {
        const abs = new URL(href, origin).href;
        links.push(abs);
      } catch (e) { /* ignore */ }
    }
  } catch (e) { /* ignore */ }
  return Array.from(new Set(links));
}

async function checkHttpMethods(tabId) {
  const findings = [];
  try {
    const tab = await chrome.tabs.get(tabId);
    const current = new URL(tab.url);
    const candidates = [current.href, current.origin + '/'];

    for (const u of candidates) {
      try {
        const res = await fetch(u, { method: 'OPTIONS' });
        const allow = res.headers.get('allow') || res.headers.get('Allow');
        if (!allow) continue;
        const methods = allow.split(',').map(s => s.trim().toUpperCase());
        if (methods.includes('TRACE')) {
          findings.push({
            severity: 'medium',
            type: 'HTTP TRACE Enabled',
            description: `Allow header includes TRACE at ${u}. Evidence: Allow: ${allow}`
          });
        }
        const risky = methods.filter(m => (m === 'PUT' || m === 'DELETE'));
        if (risky.length) {
          findings.push({
            severity: 'low',
            type: 'HTTP Methods Allowed',
            description: `Endpoints allow ${risky.join(', ')} at ${u}. Evidence: Allow: ${allow}`
          });
        }
      } catch (e) { /* ignore */ }
    }
  } catch (e) { /* ignore */ }
  return findings;
}

async function probeSocketIo(tabId) {
  const findings = [];
  try {
    const tab = await chrome.tabs.get(tabId);
    const origin = new URL(tab.url).origin;
    const versions = [4, 3];
    for (const v of versions) {
      const t1 = Math.random().toString(36).slice(2);
      const base = `${origin}/socket.io/?EIO=${v}&transport=polling&t=${t1}`;
      try {
        const r1 = await fetch(base, { method: 'GET', redirect: 'follow', credentials: 'include', cache: 'no-store' });
        const rh1 = [];
        try { r1.headers.forEach((val, name) => rh1.push({ name, value: val })); } catch (e) {}
        const issues1 = analyzeHeaders({ url: r1.url || base, responseHeaders: rh1 }) || [];
        findings.push(...issues1);
        let body = '';
        try { body = await r1.text(); } catch (e) { body = ''; }
        const m = /"sid"\s*:\s*"([^"]+)"/.exec(body);
        if (m && m[1]) {
          const sid = m[1];
          const t2 = Math.random().toString(36).slice(2);
          const url2 = `${origin}/socket.io/?EIO=${v}&transport=polling&sid=${encodeURIComponent(sid)}&t=${t2}`;
          try {
            const r2 = await fetch(url2, { method: 'GET', redirect: 'follow', credentials: 'include', cache: 'no-store' });
            const rh2 = [];
            try { r2.headers.forEach((val, name) => rh2.push({ name, value: val })); } catch (e) {}
            const issues2 = analyzeHeaders({ url: r2.url || url2, responseHeaders: rh2 }) || [];
            findings.push(...issues2);
            findings.push({
              severity: 'medium',
              type: 'Session ID in URL',
              description: `Query parameter "sid" present in URL (evidence: sid=${sid.slice(0,32)}${sid.length>32?'…':''}) | URL: ${url2}`,
              source: 'headers'
            });
          } catch (e) {}
        }
      } catch (e) {}
    }
  } catch (e) {}
  return findings;
}

// Deep scan function
async function performDeepScan(tabId) {
  // Respect setting: if deep scan disabled, just run quick scan
  if (!settings.deepScanEnabled) {
    return performQuickScan(tabId);
  }

  const baseResults = await performQuickScan(tabId);
  const tab = await chrome.tabs.get(tabId);
  let results = { ...baseResults };

  try {
    const origin = new URL(tab.url).origin;

    const linkResult = await chrome.scripting.executeScript({
      target: { tabId: tabId },
      func: function () {
        const anchors = Array.from(document.querySelectorAll('a[href]'));
        const hrefs = anchors.map(a => a.href).filter(Boolean);
        return Array.from(new Set(hrefs));
      }
    });

    const initialLinks = (linkResult && linkResult[0] && linkResult[0].result) || [];

    const filterSameOrigin = (href) => {
      try {
        const u = new URL(href, origin);
        if (u.origin !== origin) return false;
        if (!(u.protocol === 'http:' || u.protocol === 'https:')) return false;
        return true;
      } catch (e) {
        return false;
      }
    };

    const MAX_TOTAL = 20;
    const MAX_DEPTH = 2;
    const visited = new Set();
    const queue = [];
    const deepHeaderSeen = new Set();

    initialLinks.filter(filterSameOrigin).forEach(u => queue.push({ url: u, depth: 1 }));

    let scannedCount = 0;
    while (queue.length && scannedCount < MAX_TOTAL) {
      const { url } = queue.shift();
      if (visited.has(url)) continue;
      visited.add(url);
      scannedCount++;

      const { findings, html, headerIssues } = await analyzeUrlStaticWithHtml(url);
      if (findings && findings.length) {
        findings.forEach(v => {
          const wrapped = {
            severity: v.severity,
            type: v.type,
            description: `[Deep scan: ${url}] ${v.description}`
          };
          results.vulnerabilities.push(wrapped);
          if (wrapped.severity === 'critical') results.score -= 25;
          else if (wrapped.severity === 'high') results.score -= 15;
          else if (wrapped.severity === 'medium') results.score -= 10;
          else if (wrapped.severity === 'low') results.score -= 5;
        });
        results.score = Math.max(0, results.score);
      }

      if (headerIssues && headerIssues.length) {
        headerIssues.forEach(issue => {
          const key = `${issue.type}::${url}::${issue.description}`;
          if (deepHeaderSeen.has(key)) return;
          deepHeaderSeen.add(key);
          const wrapped = {
            ...issue,
            description: `[Deep scan: ${url}] ${issue.description}`,
            source: 'headers'
          };
          results.vulnerabilities.push(wrapped);
          if (wrapped.severity === 'critical') results.score -= 25;
          else if (wrapped.severity === 'high') results.score -= 15;
          else if (wrapped.severity === 'medium') results.score -= 10;
          else if (wrapped.severity === 'low') results.score -= 5;
        });
        results.score = Math.max(0, results.score);
      }

      // Extract additional same-origin links from fetched HTML for depth 2
      if (queue.length < MAX_TOTAL) {
        const more = extractSameOriginLinksFromHtml(html, origin);
        more.filter(filterSameOrigin).forEach(h => {
          if (!visited.has(h)) queue.push({ url: h, depth: 2 });
        });
      }
    }

    results.deepPagesCount = visited.size;
  } catch (e) {
  }

  // Merge any header issues captured by webRequest during deep scan window
  try {
    const headerBucket2 = headerIssuesByTab[tabId];
    const headerIssues2 = headerBucket2 && headerBucket2.issues ? headerBucket2.issues : [];
    if (headerIssues2 && headerIssues2.length) {
      headerIssues2.forEach(issue => {
        results.vulnerabilities.push(issue);
        if (issue.severity === 'critical') results.score -= 25;
        else if (issue.severity === 'high') results.score -= 15;
        else if (issue.severity === 'medium') results.score -= 10;
        else if (issue.severity === 'low') results.score -= 5;
      });
      results.score = Math.max(0, results.score);
    }
    if (headerIssuesByTab[tabId]) delete headerIssuesByTab[tabId];
  } catch (e) { /* ignore */ }

  results.scanType = 'deep';
  scanResults[tabId] = results;
  updateBadge(tabId, results);
  return results;
}

function updateBadge(tabId, results) {
  if (!results || !results.vulnerabilities) {
    chrome.action.setBadgeText({ tabId, text: '' });
    return;
  }
  const count = results.vulnerabilities.filter(v => v.severity === 'critical' || v.severity === 'high').length;
  if (count > 0) {
    chrome.action.setBadgeText({ tabId, text: String(count) });
    chrome.action.setBadgeBackgroundColor({ tabId, color: '#d32f2f' });
  } else {
    chrome.action.setBadgeText({ tabId, text: '' });
  }
}

// Function to be injected into page context
function analyzePageFunc() {
  const results = [];
  
  // Find all forms
  const forms = document.querySelectorAll('form');
  forms.forEach(form => {
    // Check form action
    if (form.action && form.action.startsWith('http:')) {
      results.push({
        severity: 'critical',
        type: 'Insecure Form Submission',
        description: `Form submits to HTTP: ${form.action}`
      });
    }
    
    // Check for CSRF token
    const hasCSRFToken = form.querySelector('[name*="csrf"], [name*="token"]');
    if (!hasCSRFToken && form.method.toLowerCase() === 'post') {
      results.push({
        severity: 'high',
        type: 'Missing CSRF Protection',
        description: 'POST form without CSRF token'
      });
    }
  });
  
  // Check cookies
  const cookies = document.cookie.split(';').filter(c => c.trim());
  if (cookies.length > 0 && document.cookie.trim()) {
    results.push({
      severity: 'info',
      type: 'Cookies Detected',
      description: `${cookies.length} cookies found. Check security flags.`
    });
  }
  
  // Check for mixed content
  if (location.protocol === 'https:') {
    const images = document.querySelectorAll('img[src^="http:"]');
    const scripts = document.querySelectorAll('script[src^="http:"]');
    if (images.length > 0 || scripts.length > 0) {
      results.push({
        severity: 'medium',
        type: 'Mixed Content',
        description: `${images.length + scripts.length} insecure resources loaded`
      });
    }
  }
  
  // Check for sensitive data in HTML comments
  const htmlSource = document.documentElement.outerHTML;
  const commentRegex = /<!--([\s\S]*?)-->/g;
  const comments = htmlSource.match(commentRegex);
  if (comments) {
    comments.forEach(comment => {
      if (/password|api[_-]?key|secret|token/i.test(comment)) {
        results.push({
          severity: 'high',
          type: 'Sensitive Data in Comments',
          description: 'Potential sensitive information in HTML comments'
        });
      }
    });
  }
  
  // Check for password inputs without autocomplete=off
  const passwordInputs = document.querySelectorAll('input[type="password"]');
  passwordInputs.forEach(input => {
    if (input.getAttribute('autocomplete') !== 'off' && input.getAttribute('autocomplete') !== 'new-password') {
      results.push({
        severity: 'low',
        type: 'Password Autocomplete Enabled',
        description: 'Password field allows autocomplete'
      });
    }
  });
  
  // Basic XSS heuristics
  try {
    const url = new URL(window.location.href);
    const params = new URLSearchParams(url.search);
    const bodyHTML = document.body.innerHTML;
    const scripts = Array.from(document.scripts).map(s => s.textContent || '');

    ['sid','session','token'].forEach(k => {
      if (params.has(k)) {
        const v = params.get(k) || '';
        results.push({
          severity: 'medium',
          type: 'Session ID in URL',
          description: `Query parameter "${k}" present in URL${v ? ` (evidence: ${k}=${v.slice(0,32)}${v.length>32?'…':''})` : ''}`
        });
      }
    });

    // 1. Reflected user input in HTML or script blocks
    params.forEach((value, name) => {
      if (!value || value.length < 3) return;

      const decoded = decodeURIComponent(value);

      // Reflected directly in HTML
      if (bodyHTML.includes(decoded)) {
        results.push({
          severity: 'high',
          type: 'Reflected User Input',
          description: `Parameter "${name}" value appears reflected in the page without obvious encoding`
        });
      }

      // Reflected inside inline script
      if (scripts.some(code => code.includes(decoded))) {
        results.push({
          severity: 'high',
          type: 'Reflected Input in Script',
          description: `Parameter "${name}" value appears inside an inline <script>, which may enable XSS if concatenated unsafely`
        });
      }
    });

    // 2. Simple DOM XSS sink patterns (heuristic, not definitive)
    const htmlSource = document.documentElement.outerHTML;
    const sinkPatterns = [
      /innerHTML\s*=\s*location\.(search|hash)/i,
      /document\.write\s*\(/i,
      /eval\s*\(/i
    ];

    if (sinkPatterns.some(re => re.test(htmlSource))) {
      results.push({
        severity: 'medium',
        type: 'Potential DOM XSS Sink',
        description: 'Page contains patterns like document.write, eval, or innerHTML assignments from location, which are common XSS sinks'
      });
    }

    // 3. Inline event handlers that execute JavaScript strings
    const elements = document.querySelectorAll('[onclick], [onerror], [onload], [onmouseover], [onfocus]');
    if (elements.length > 0) {
      results.push({
        severity: 'low',
        type: 'Inline Event Handlers',
        description: `Page uses ${elements.length} inline event handler(s) (e.g., onclick), which can increase XSS risk if combined with user input`
      });
    }
  } catch (e) {
    // Ignore URL parsing errors
  }

  // Basic SQL Injection heuristics
  try {
    const url = new URL(window.location.href);
    const params = new URLSearchParams(url.search);
    const htmlSource = document.documentElement.outerHTML;
    const htmlNoCode = htmlSource.replace(/<pre[\s\S]*?<\/pre>/gi, '').replace(/<code[\s\S]*?<\/code>/gi, '');
    const bodyHTML = document.body ? document.body.innerHTML : htmlSource;

    // 1. Look for typical DB error messages in the page
    const dbErrorPatterns = [
      /you have an error in your sql syntax/i,
      /warning: mysql/i,
      /sqlstate\[/i,
      /odbc sql server driver/i,
      /unclosed quotation mark after the character string/i,
      /pg_query\(/i,
      /postgresql.*error/i,
      /ora-\d{5}/i
    ];

    const hasDbError = dbErrorPatterns.some(re => re.test(htmlNoCode));
    let hasReflectedParam = false;
    params.forEach((value) => {
      if (!value || value.length < 3) return;
      const decoded = decodeURIComponent(value);
      if (bodyHTML.includes(decoded)) {
        hasReflectedParam = true;
      }
    });
    if (hasDbError && hasReflectedParam) {
      results.push({
        severity: 'high',
        type: 'Database Error Message Exposed',
        description: 'Page appears to expose raw database error messages together with reflected input'
      });
    }

    // 2. Suspicious SQL-like patterns in URL parameters
    const sqliParamPatterns = [
      /'?\s*or\s*'1'='1/i,
      /"?\s*or\s*"1"="1/i,
      /union\s+select/i,
      /;\s*drop\s+table/i,
      /--/,
      /sleep\s*\(/i
    ];

    params.forEach((value, name) => {
      const v = decodeURIComponent(value || '');
      if (!v || v.length < 3) return;

      if (sqliParamPatterns.some(re => re.test(v))) {
        results.push({
          severity: 'high',
          type: 'Suspicious SQL-like Input in URL',
          description: `Query parameter "${name}" contains patterns commonly used in SQL injection payloads`
        });
      }
    });

    // 3. Suspicious SQL-like patterns in form field default values
    const textInputs = document.querySelectorAll('input[type="text"], input[type="search"], textarea');
    textInputs.forEach(input => {
      const val = (input.value || '').trim();
      if (!val || val.length < 3) return;

      if (sqliParamPatterns.some(re => re.test(val))) {
        results.push({
          severity: 'medium',
          type: 'Suspicious SQL-like Input in Form Field',
          description: 'A form field contains content that looks like a SQL injection payload (this may indicate insufficient input validation)'
        });
      }
    });
  } catch (e) {
    // Ignore URL parsing errors
  }
  
  return results;
}

async function analyzeUrlStatic(url) {
  try {
    const response = await fetch(url, { method: 'GET' });
    const text = await response.text();
    return analyzeHtmlStatic(text, url);
  } catch (e) {
    return [];
  }
}

function analyzeHtmlStatic(html, baseUrl, options) {
  const results = [];
  options = options || {};

  const isHttpsPage = !!(baseUrl && baseUrl.startsWith('https://'));
  const lower = html.toLowerCase();

  if (lower.includes('<form') && lower.includes('method="post"') && lower.includes('action="http:')) {
    results.push({
      severity: 'critical',
      type: 'Insecure Form Submission',
      description: 'Page appears to have a POST form submitting over HTTP'
    });
  }

  if (isHttpsPage && (/<script[^>]*src=["']http:/i.test(html) || /<img[^>]*src=["']http:/i.test(html))) {
    results.push({
      severity: 'medium',
      type: 'Mixed Content',
      description: 'Page appears to load script or image resources over HTTP'
    });
  }

  const commentMatches = html.match(/<!--([\s\S]*?)-->/g);
  if (commentMatches) {
    commentMatches.forEach(c => {
      if (/password|api[_-]?key|secret|token/i.test(c)) {
        results.push({
          severity: 'high',
          type: 'Sensitive Data in Comments',
          description: 'HTML comments appear to contain sensitive information'
        });
      }
    });
  }

  const dbErrorPatterns = [
    /you have an error in your sql syntax/i,
    /warning: mysql/i,
    /sqlstate\[/i,
    /odbc sql server driver/i,
    /unclosed quotation mark after the character string/i,
    /pg_query\(/i,
    /postgresql.*error/i,
    /ora-\d{5}/i
  ];

  if (dbErrorPatterns.some(re => re.test(html))) {
    results.push({
      severity: 'high',
      type: 'Database Error Message Exposed',
      description: 'HTML contains text that looks like a raw database error message'
    });
  }

  try {
    const b = new URL(baseUrl);
    const origin = b.origin;
    const scriptRe2 = /<script[^>]+src=["']([^"'#\s>]+)["']/gi;
    const seenCDJSrc = new Set();
    let m;
    while ((m = scriptRe2.exec(html)) !== null) {
      const src = m[1];
      try {
        const abs = new URL(src, baseUrl).href;
        if (!seenCDJSrc.has(abs)) seenCDJSrc.add(abs);
      } catch (e) { }
    }
    seenCDJSrc.forEach((abs) => {
      try {
        const o = new URL(abs).origin;
        if (o !== origin) {
          results.push({
            severity: 'low',
            type: 'Cross-Domain JavaScript Source File Inclusion',
            description: `External script included: ${abs}`
          });
        }
      } catch (e) { }
    });
    const checkJq = (u) => {
      let ver = '';
      let m1 = /jquery[-.]([0-9]+\.[0-9]+\.[0-9]+)/i.exec(u);
      if (m1 && m1[1]) ver = m1[1];
      if (!ver) {
        let m2 = /jquery\/([0-9]+\.[0-9]+\.[0-9]+)\//i.exec(u);
        if (m2 && m2[1]) ver = m2[1];
      }
      if (ver) {
        const parts = ver.split('.').map(x => parseInt(x, 10));
        const cmp = (a,b) => { for (let i=0;i<3;i++){ const av=a[i]||0; const bv=b[i]||0; if (av<bv) return -1; if (av>bv) return 1; } return 0; };
        if (cmp(parts, [3,5,0]) < 0) {
          results.push({
            severity: 'medium',
            type: 'Vulnerable JS Library',
            description: `jQuery ${ver} loaded from ${u}`
          });
        }
      }
    };
    seenCDJSrc.forEach(u => { if (/jquery/i.test(u)) checkJq(u); });
  } catch (e) { }

  try {
    const secRe = /(^|\D)(1[5-9]\d{8})(?=\D|$)/g;
    const msRe = /(^|\D)(1[5-9]\d{11})(?=\D|$)/g;
    let mt = secRe.exec(html);
    if (!mt) mt = msRe.exec(html);
    if (mt && mt[2]) {
      results.push({
        severity: 'info',
        type: 'Timestamp Disclosure - Unix',
        description: `Potential Unix timestamp found: ${mt[2]}`
      });
    }
  } catch (e) { }

  try {
    const privRe = /(10\.(?:\d{1,3}\.){2}\d{1,3}|192\.168\.(?:\d{1,3})\.(?:\d{1,3})|172\.(?:1[6-9]|2\d|3[0-1])\.(?:\d{1,3})\.(?:\d{1,3})|127\.0\.0\.1)/;
    const mp = privRe.exec(html);
    if (mp && mp[1]) {
      results.push({
        severity: 'info',
        type: 'Private IP Disclosure',
        description: `Private IP found in response: ${mp[1]}`
      });
    }
  } catch (e) { }

  return results;
}

function analyzeHeaders(details) {
  const headers = details.responseHeaders || [];
  const url = details.url || '';
  const isHttps = url.startsWith('https://');
  const issues = [];

  // Normalize headers map
  const headerMap = {};
  headers.forEach(h => {
    const n = (h.name || '').toLowerCase();
    if (!headerMap[n]) headerMap[n] = [];
    headerMap[n].push(h.value || '');
  });

  // Check for missing security headers (main document)
  const securityHeaders = [
    'content-security-policy',
    'x-frame-options',
    'x-content-type-options',
    'referrer-policy'
  ];

  securityHeaders.forEach(h => {
    if (!headerMap[h]) {
      issues.push({
        severity: 'medium',
        type: 'Missing Security Header',
        description: `Missing ${h} | URL: ${url}`
      });
    }
  });

  // HSTS: only relevant for HTTPS main frames
  if (isHttps && !headerMap['strict-transport-security']) {
    issues.push({
      severity: 'medium',
      type: 'Missing Security Header',
      description: `Missing strict-transport-security | URL: ${url}`
    });
  }

  const acaoVals = headerMap['access-control-allow-origin'] || [];
  const acacVals = headerMap['access-control-allow-credentials'] || [];
  const acao = acaoVals.join(', ').trim().toLowerCase();
  const acac = acacVals.join(', ').trim().toLowerCase();
  const sensitiveRe = /(\/api\/|\/rest\/|\/socket\.io|\/auth|\/admin)/i;

  if (acao.includes('*')) {
    const isSensitive = sensitiveRe.test(url);
    const withCreds = acac.includes('true');
    const sev = withCreds ? 'high' : (isSensitive ? 'medium' : 'low');
    issues.push({
      severity: sev,
      type: withCreds ? 'CORS: ACAO * with credentials' : 'CORS: Permissive CORS policy',
      description: `Access-Control-Allow-Origin: ${acaoVals.join(', ')}${acac ? ` | Access-Control-Allow-Credentials: ${acacVals.join(', ')}` : ''} | URL: ${url}`
    });
  }

  const hasXFO = !!headerMap['x-frame-options'];
  const cspVals2 = headerMap['content-security-policy'];
  const csp2 = cspVals2 && cspVals2.length ? cspVals2.join(' ') : '';
  const hasFrameAncestors = /frame-ancestors/i.test(csp2);
  if (!hasXFO && !hasFrameAncestors) {
    issues.push({
      severity: 'medium',
      type: 'Missing Anti-clickjacking Header',
      description: `No X-Frame-Options and CSP lacks frame-ancestors | URL: ${url}`
    });
  }

  // Rate limiting headers presence (info)
  const rateEntries = [];
  const rateNames = ['ratelimit-limit','ratelimit-remaining','ratelimit-reset','x-ratelimit-limit','x-ratelimit-remaining','x-ratelimit-reset'];
  rateNames.forEach(n => {
    const vals = headerMap[n];
    if (vals && vals.length) rateEntries.push(`${n}: ${vals.join(', ')}`);
  });
  const retryAfter = headerMap['retry-after'];
  if (retryAfter && retryAfter.length) rateEntries.push(`retry-after: ${retryAfter.join(', ')}`);
  if (rateEntries.length) {
    issues.push({
      severity: 'info',
      type: 'Rate Limiting Headers Present',
      description: rateEntries.join(' | ')
    });
  }

  const ageVals = headerMap['age'];
  if (ageVals && ageVals.length) {
    const av = parseInt((ageVals[0] || '').trim(), 10);
    if (!isNaN(av) && av > 0) {
      issues.push({
        severity: 'info',
        type: 'Retrieved from Cache',
        description: `Age: ${ageVals[0]} | URL: ${url}`
      });
    }
  }
  const xcacheVals = headerMap['x-cache'];
  if (xcacheVals && xcacheVals.length && /hit/i.test(xcacheVals.join(', '))) {
    issues.push({
      severity: 'info',
      type: 'Retrieved from Cache',
      description: `X-Cache: ${xcacheVals.join(', ')} | URL: ${url}`
    });
  }
  const cfCacheVals = headerMap['cf-cache-status'];
  if (cfCacheVals && cfCacheVals.length) {
    const cfv = cfCacheVals.join(', ');
    if (/hit|revalidated/i.test(cfv)) {
      issues.push({
        severity: 'info',
        type: 'Retrieved from Cache',
        description: `CF-Cache-Status: ${cfv} | URL: ${url}`
      });
    }
  }
  const ccVals = headerMap['cache-control'];
  if (ccVals && ccVals.length) {
    const cc = ccVals.join(', ').toLowerCase();
    const lacksNoStore = !/no-store/i.test(cc);
    const lacksNoCache = !/no-cache/i.test(cc);
    const lacksPrivate = !/private/i.test(cc);
    if (lacksNoStore && lacksNoCache && lacksPrivate) {
      issues.push({
        severity: 'info',
        type: 'Re-examine Cache-Control Directives',
        description: `Cache-Control: ${ccVals.join(', ')} | URL: ${url}`
      });
    }
  }

  // Cookie attribute checks (from Set-Cookie)
  const setCookies = headerMap['set-cookie'] || [];
  try {
    const host = new URL(url).hostname;
    setCookies.forEach((cookieStr) => {
      const raw = cookieStr || '';
      const lower = raw.toLowerCase();
      const name = (raw.split('=')[0] || '').trim();

      // Domain attribute
      const domainMatch = /;\s*domain=([^;]+)/i.exec(raw);
      if (domainMatch) {
        const domain = domainMatch[1].trim().toLowerCase();
        // Heuristic: domain is too broad if it starts with '.' and is not the exact host
        if (domain.startsWith('.') && !host.endsWith(domain.replace(/^\./, ''))) {
          // domain like .com vs host netflix.com edge cases ignored
        }
        if (domain.startsWith('.') || (domain && domain !== host)) {
          issues.push({
            severity: 'medium',
            type: 'Insecure cookie setting: domain too loose',
            description: `Cookie ${name} has Domain=${domain} | Evidence: Set-Cookie: ${raw}`
          });
        }
      }

      // Secure flag
      if (!/;\s*secure(=|;|\s|$)/i.test(raw)) {
        issues.push({
          severity: 'medium',
          type: 'Insecure cookie setting: missing Secure flag',
          description: `Cookie ${name} is missing Secure | Evidence: Set-Cookie: ${raw}`
        });
      }

      // HttpOnly flag
      if (!/;\s*httponly(=|;|\s|$)/i.test(raw)) {
        issues.push({
          severity: 'high',
          type: 'Insecure cookie setting: missing HttpOnly flag',
          description: `Cookie ${name} is missing HttpOnly | Evidence: Set-Cookie: ${raw}`
        });
      }

      // Optional: SameSite presence
      if (!/;\s*samesite=/i.test(raw)) {
        issues.push({
          severity: 'low',
          type: 'Cookie: missing SameSite',
          description: `Cookie ${name} does not specify SameSite | Evidence: Set-Cookie: ${raw}`
        });
      }
    });
  } catch (e) {
    // ignore URL parsing errors
  }

  // Fingerprinting / technologies (info)
  if (settings.fingerprintingEnabled) {
    const techHeaders = [
      { name: 'server', label: 'Server' },
      { name: 'x-powered-by', label: 'X-Powered-By' },
      { name: 'via', label: 'Via' },
      { name: 'x-aspnet-version', label: 'X-AspNet-Version' },
      { name: 'x-runtime', label: 'X-Runtime' }
    ];
    techHeaders.forEach(h => {
      const vals = headerMap[h.name];
      if (vals && vals.length) {
        vals.forEach(v => {
          issues.push({
            severity: 'info',
            type: 'Technology Detected',
            description: `${h.label}: ${v}`
          });
        });
      }
    });
  }

  // CSP quality heuristic (weak policies)
  const cspVals = headerMap['content-security-policy'];
  if (cspVals && cspVals.length) {
    const csp = cspVals.join(' ');
    const weak = [];
    if (/script-src[^;]*'unsafe-inline'/i.test(csp) || /'unsafe-inline'/.test(csp)) weak.push("'unsafe-inline'");
    if (/script-src[^;]*'unsafe-eval'/i.test(csp) || /'unsafe-eval'/.test(csp)) weak.push("'unsafe-eval'");
    if (/default-src\s+\*/i.test(csp)) weak.push('default-src *');
    if (weak.length) {
      issues.push({
        severity: 'low',
        type: 'Weak Content Security Policy',
        description: `CSP allows ${weak.join(', ')} | Evidence: Content-Security-Policy: ${csp}`
      });
    }
  }

  issues.forEach(i => { if (!i.source) i.source = 'headers'; });
  return issues;
}