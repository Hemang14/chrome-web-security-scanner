# CIS Web Security Scanner (Chrome Extension)

A browser-based security scanner that detects SQL injection and XSS vulnerabilities.

## Why this tool

Traditional DAST tools like OWASP ZAP are powerful but may be heavy to operate during everyday development. This Chrome Extension embeds passive scanning directly into the browser so you can:

- Run fast quick scans during the dev inner loop without leaving the page.
- Perform site-aware deep scans with header and HTML checks.
- Surface common misconfigurations (security headers, CORS, cache) and client-side risks.
- Validate against ZAP-style findings on known targets (e.g., OWASP Juice Shop).

## What it does (high level)

- Quick Scan (current page): Injects a content script to analyze DOM/HTML and merges passive network header issues; checks robots.txt, HTTP methods; probes socket.io to surface sid-in-URL and anti-clickjacking gaps.
- Deep Scan (same-origin crawl): BFS up to depth 2 / 20 pages, fetching HTML and headers, parsing subresources, and probing common bundler assets (runtime.js, main.js, vendor.js, polyfills.js, styles.css) to broaden header/CORS coverage.
- Header analysis: Missing CSP/XFO/X-CTO/Referrer-Policy/HSTS, ACAO:* (with severity adjustments), cookie attributes, rate-limits, caching behavior, weak CSP heuristics.
- Client-side checks: Insecure forms, mixed content (real subresources), sensitive comments, XSS/SQLi heuristics, inline handlers.
- Additional parity items: vulnerable JS libraries (jQuery < 3.5.0), cross-domain JS source inclusion, timestamp and private IP disclosures.

## Architecture

### Quick Scan Flow
1) Inject content script → analyzePageFunc()
   - Parse DOM; forms (HTTP POST/CSRF/autocomplete); mixed content; sensitive comments; XSS heuristics (reflections, inline handlers, DOM sinks); SQLi heuristics (DB error text, payload patterns).
2) Collect network data → webRequest listeners
   - Main-frame (and optionally subresources) headers; cookie attributes; CORS; rate-limit headers; response metadata.
3) Additional probes
   - robots.txt; HTTP methods via OPTIONS; socket.io (EIO=4/3 polling) + sid follow-up.
4) Merge & dedupe results; 5) Score; 6) Display in popup / DevTools.

### Deep Scan Flow
1) Initialize BFS crawl (same-origin): depth ≤ 2, max 20 pages.
2) For each URL:
   - Fetch HTML + headers; static DOM/HTML analysis; extract same-origin links.
   - Parse subresources: <script src>, <link href>, <img src> (optional); fetch headers for each.
   - Probe common bundler assets: runtime.js, main.js, vendor.js, polyfills.js, app.js/bundle.js, styles.css.
3) Merge results: dedupe header issues (keyed), annotate with "[Deep scan: URL]", incorporate webRequest-captured issues.
4) Post-process: aggregate score; group by severity.

## Key Features

- Security headers: CSP, XFO, X-CTO, Referrer-Policy, HSTS (HTTPS).
- CORS: ACAO:* detection with sensitivity to /api, /rest, /auth, /admin.
- Cookies: Secure, HttpOnly, SameSite, Domain.
- Anti-clickjacking: Missing XFO and CSP frame-ancestors.
- Cache behavior: Age/X-Cache/CF-Cache-Status; Cache-Control review.
- Mixed content: Only when actual http: subresources are present on HTTPS pages.
- XSS/SQLi heuristics: Reflections, DOM sinks, suspicious SQL patterns and DB errors.
- Socket.io: sid in URL; header checks on polling endpoints.
- Library and inclusion checks: Vulnerable jQuery (< 3.5.0), cross-domain JS inclusion.
- Info signals: Timestamp disclosure, private IP disclosure.

## Installation (Load Unpacked)

1) Create temporary icons in `icons/`: `icon16.png`, `icon48.png`, `icon128.png` (or comment out default_icon in manifest.json).
2) Open `chrome://extensions`, enable Developer mode.
3) Click "Load unpacked" and select this folder.

## Permissions

- tabs, scripting, webRequest, webRequestBlocking
- activeTab, storage, downloads

## Usage

- Quick Scan: Click extension → Quick Scan. Results summarized in popup and detailed in DevTools panel.
- Deep Scan: Enable in Options (deepScanEnabled), then click Deep Scan. Crawls same-origin pages and reports consolidated findings.
- Export: Use "Export report" to download a JSON snapshot of the current results.

## Settings (Options)

- autoScan: Run quick scan automatically on page load.
- showNotifications: Browser notifications for key findings.
- deepScanEnabled: Enable deep scanning.
- includeSubresourceHeaders: Analyze headers for subresources.
- checkRobots: Probe `robots.txt`.
- fingerprintingEnabled: Technology header identification.

## Results & Validation (vs OWASP ZAP)

On OWASP Juice Shop, our deep_scan_6.json shows strong parity with ZAP’s 2025-12-03 report across: missing security headers, anti-clickjacking, session ID in URL (socket.io), CORS misconfig (ACAO:*), caching behavior, vulnerable JS library (jQuery 2.2.4), cross-domain JS, timestamp and private IP disclosures.

Known polish items: classify "Server leaks version info" explicitly; dedupe transient socket.io polling entries; tighten private-IP regex.

## Limitations

- Heuristic-only XSS/SQLi (no active payload injection).
- Deep-scan capped (depth 2 / 20 pages) for speed and determinism.
- Library detection currently targets jQuery by URL/version pattern.

## Roadmap

- Server-version leak classification.
- Tightened private IP regex and IPv6 support.
- Dedupe socket.io entries by normalizing `t=` and grouping by `sid`.
- Expand library fingerprinting and advisories.
- Optional active XSS/SQLi probes.

## References

- See `doc/` for progress report and reviewed papers.
- See `Results/demo_juice_shop/` for deep_scan_6.json and ZAP report.


## Installation

1. **Create Icon Files** (Temporary - until we generate proper ones):
   - You need to create three PNG icon files in the `icons/` directory:
     - `icon16.png` (16x16 pixels)
     - `icon48.png` (48x48 pixels)
     - `icon128.png` (128x128 pixels)
   - You can use any image editor or online tool to create simple blue square icons with "SEC" text
   - Or temporarily comment out the `default_icon` section in `manifest.json`

2. **Load Extension in Chrome**:
   - Open Chrome and go to `chrome://extensions/`
   - Enable "Developer mode" (toggle in top right)
   - Click "Load unpacked"
   - Select the `/Users/hemangsingh/Code/CIS` directory

3. **Test the Extension**:
   - Navigate to any website
   - Click the extension icon in the toolbar
   - Click "Quick Scan" to analyze the page

## Features

- ✅ HTTPS detection
- ✅ Form security analysis (HTTP forms, CSRF tokens)
- ✅ Mixed content detection
- ✅ Cookie security analysis
- ✅ Sensitive data in comments detection
- ✅ Password autocomplete detection
- ✅ Export scan results as JSON

## Files Structure

```
/CIS
├── manifest.json          # Extension configuration
├── background.js          # Background service worker (scan logic)
├── content.js            # Content script (page analysis)
├── popup.html            # Extension popup UI
├── popup.js              # Popup logic
├── popup.css             # Popup styling
├── options.html          # Settings page
├── options.js            # Settings logic
├── devtools.html         # DevTools integration
├── devtools.js           # DevTools panel creator
├── devtools-panel.html   # DevTools panel content
└── icons/                # Extension icons (need to be created)
```

## Next Steps

1. Generate proper icon files
2. Test on vulnerable applications (DVWA, WebGoat)
3. Add more sophisticated vulnerability detection
4. Implement XSS payload testing
5. Implement SQL injection detection
