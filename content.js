// Injected into every page
// Analyzes DOM and tests for vulnerabilities

function analyzePage() {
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
  const cookies = document.cookie.split(';');
  if (cookies.length > 0) {
    results.push({
      severity: 'info',
      type: 'Cookies Detected',
      description: `${cookies.length} cookies found. Check security flags.`
    });
  }
  
  // Check for mixed content
  const images = document.querySelectorAll('img[src^="http:"]');
  const scripts = document.querySelectorAll('script[src^="http:"]');
  if (images.length > 0 || scripts.length > 0) {
    results.push({
      severity: 'medium',
      type: 'Mixed Content',
      description: `${images.length + scripts.length} insecure resources loaded`
    });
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
  
  // Test for XSS (safe payloads only)
  const inputs = document.querySelectorAll('input[type="text"], textarea');
  const xssTestPayload = '<test>';
  
  return results;
}

// Listen for messages from background script
chrome.runtime.onMessage.addListener((message, sender, sendResponse) => {
  if (message.action === 'testXSS') {
    const xssResults = testXSSVulnerabilities();
    sendResponse(xssResults);
  }
  
  if (message.action === 'testSQLi') {
    const sqliResults = testSQLInjection();
    sendResponse(sqliResults);
  }
});

// XSS Testing
function testXSSVulnerabilities() {
  const forms = document.querySelectorAll('form');
  const results = [];
  
  forms.forEach((form, index) => {
    const inputs = form.querySelectorAll('input[type="text"], input[type="search"], textarea');
    
    inputs.forEach(input => {
      // Store original value
      const originalValue = input.value;
      
      // Test with safe payload
      const testPayload = `<test${Date.now()}>`;
      input.value = testPayload;
      
      // Trigger change event
      input.dispatchEvent(new Event('change', { bubbles: true }));
      
      // Check if reflected in page (simplified)
      setTimeout(() => {
        if (document.body.innerHTML.includes(testPayload)) {
          results.push({
            severity: 'high',
            type: 'Potential XSS',
            description: `Input field may be vulnerable to XSS`,
            element: input.name || input.id || `form ${index}`
          });
        }
        
        // Restore original value
        input.value = originalValue;
      }, 100);
    });
  });
  
  return results;
}

// SQL Injection Testing
function testSQLInjection() {
  // Similar approach but with SQL payloads
  // Monitor for database errors in responses
}