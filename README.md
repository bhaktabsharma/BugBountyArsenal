# Bug Bounty Arsenal

[![Live Site](https://img.shields.io/badge/Live%20Site-GitHub%20Pages-2ea44f)](https://bhaktabsharma.github.io/BugBountyArsenal/)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![CI Tests](https://github.com/bhaktabsharma/BugBountyArsenal/actions/workflows/test.yml/badge.svg)](https://github.com/bhaktabsharma/BugBountyArsenal/actions/workflows/test.yml)

A lightweight, browser-based toolkit for **analyzing** web security data: HTTP requests and responses, security headers, tokens and cookies, APIs, JavaScript and HTML source, scanner output and cryptographic values, plus tools to score and write up findings. It is a static site (vanilla HTML, CSS and JavaScript) with no backend, no accounts and no API keys.

**Live site:** https://bhaktabsharma.github.io/BugBountyArsenal/

**Repository:** https://github.com/bhaktabsharma/BugBountyArsenal

Bug Bounty Arsenal is **not** an automated vulnerability scanner, an exploit framework, a reconnaissance platform or a replacement for Burp Suite. It analyzes data you supply and never scans targets. It ships no exploit payload generators, attack command collections, brute-force utilities, port scanners or subdomain enumeration.

![Dashboard](docs/screenshots/dashboard-dark.png)

## Connected projects

The dashboard links to this site and to related projects. Each opens in a new tab (`rel="noopener noreferrer"`) and is a plain link, not an embedded iframe. Nothing entered in this site is sent to the linked projects.

| Project | Role | What it is |
|---|---|---|
| [Bug Bounty Arsenal](https://bhaktabsharma.github.io/BugBountyArsenal/) | Live site | The browser-based HTTP, API, JavaScript, HTML, cryptography and reporting workbench |
| [ReconQL](https://bhaktabsharma.github.io/ReconQL-Passive-Recon-Console/) | Featured hero ("Start With Reconnaissance") | A dedicated passive reconnaissance and Google Dorking workspace: Google, Bing and DuckDuckGo search operators |
| [HashHunter](https://bhaktabsharma.github.io/HashHunter/) | Secondary card | Hash analysis, cryptography and encoding toolkit |

Reconnaissance is intentionally **not** part of Bug Bounty Arsenal; ReconQL covers it. The project links are defined in `assets/js/projects.js`.

## Tools (31)

| Category | Tools |
|---|---|
| HTTP & Request Analysis | HTTP Request Workbench (request builder, cURL import/export, opt-in redacted history), Response & JSON Comparison, Security Header Analyzer, **CSP Analyzer**, **HTTP Cache Security Analyzer**, CORS Header Analyzer, URL Parser, Database Error Matcher |
| Authentication & Session Analysis | JWT Decoder (decode only, never verifies), JWT Comparison, Cookie Security Analyzer |
| API & Data Analysis | **OpenAPI Security Auditor**, JSON Formatter / Minifier, JSON Path Explorer, XML Formatter / Validator, GraphQL Query Formatter, Line Deduplicator |
| JavaScript Analysis | JavaScript Source Inspector (secret candidates, DOM sinks, eval and dynamic code, postMessage, browser storage) |
| HTML & Third-Party Resources | **HTML & Third-Party Resource Inspector** (external scripts and styles, SRI, mixed content, links, inline code, forms) |
| Cryptography & Encoding | Encoder / Decoder, Hash Workbench (MD5, SHA family, chunked file hashing with progress), HMAC, Hash Identifier, XOR, Caesar, Password Entropy |
| Scan Results & Analysis | HTTPX parser, Nuclei parser (filter and CSV/JSON export) |
| Findings & Reporting | CVSS 3.1 Calculator, Vulnerability Report Generator (Markdown, JSON, print) |
| Security Knowledge Base | Vulnerability Reference (concepts, impact, defence, remediation, references) |

Old links keep working: merged tools redirect, and removed tools show a short explanation.

Findings from the analyzers are **observations from static analysis, not confirmed vulnerabilities**: a permissive cache header only matters for personalized responses, an undeclared OpenAPI security requirement may be intentional, and a weak CSP only matters if it is reachable from an injection point. The tools say so in their output.

| CSP Analyzer | HTML & Third-Party Resource Inspector |
|---|---|
| ![CSP Analyzer](docs/screenshots/tool-csp.png) | ![HTML inspector](docs/screenshots/tool-html-inspector.png) |

| OpenAPI Security Auditor | Phone layout |
|---|---|
| ![OpenAPI auditor](docs/screenshots/tool-openapi.png) | ![Mobile dashboard](docs/screenshots/mobile-dashboard.png) |

Light theme: [docs/screenshots/dashboard-light.png](docs/screenshots/dashboard-light.png).

## Run locally

Open `index.html`, or serve the folder:

```bash
python3 -m http.server 8000
```

Then visit http://localhost:8000. No build step is required.

## Deploy to GitHub Pages

1. Push this folder to the `main` branch with `index.html` at the repository root.
2. Open **Settings → Pages → Build and deployment**.
3. Set **Source** to **Deploy from a branch**, choose `main`, and set the folder to `/ (root)`.
4. Wait for the build, then open https://bhaktabsharma.github.io/BugBountyArsenal/

All asset paths are relative, so no configuration is needed, and `.nojekyll` is included. The `tests/` and `docs/` folders are harmless on Pages.

## Technology

Vanilla HTML, CSS and JavaScript: no framework, no build step and no runtime dependencies. `assets/css` contains themes, layout and components; `assets/js` contains the shell, router, search, storage, projects and shared analyzer helpers; `tools/<area>/` contains one folder per category; `tests/` and `docs/` contain test and documentation assets.

## Privacy

- Everything runs in your browser. Nothing entered or imported is uploaded or sent anywhere. There is no analytics or tracking, and no third-party scripts, fonts or images are loaded.
- The only network request the site can make on your behalf is the HTTP Request Workbench, and only when you press **Send**, to the URL you enter.
- `localStorage` holds small preferences only: theme, favorites and recently used tools. Request history is **off by default**; if enabled, entries are kept in IndexedDB with sensitive headers redacted. Credentials or bodies are not stored unless you explicitly allow it.
- **Settings & Privacy** shows what is stored and deletes it. If another tab of the site keeps the history database open, deletion is reported as pending instead of successful.
- Imported HTML, JSON and scanner output is parsed in memory and displayed as text only. It is never inserted into the page as markup, never executed and never fetched.

## Browser limitations

- The HTTP Workbench uses `fetch()`: it cannot bypass CORS, cannot set forbidden headers (Cookie, Host, Origin and others), cannot read opaque responses, and is not a raw TCP proxy or interceptor. GitHub Pages cannot provide raw TCP access or network scanning.
- Analyzers read pasted or uploaded text. They do not contact the target, so they cannot know how a server really behaves. Pattern-based results need manual confirmation.
- File hashing runs in this page in 4 MB chunks (low memory, with progress and Cancel). It is slower than native tools; the default limit is 256 MB and can be raised to 2 GB.
- YAML OpenAPI documents are not supported; convert them to JSON first. External `$ref` values are listed and never fetched.
- Supported browsers: current Chrome, Edge, Firefox and Safari (Safari 16.4 or later for regex look-behind used by the JavaScript inspector). The theme uses `color-mix()` (Chrome 111, Firefox 113, Safari 16.2).

## Responsible use

Use these tools only on systems you own or are explicitly authorized to test, and follow each program's rules and responsible disclosure practices.

## Testing

```bash
cd tests
npm install
npm test
```

`npm test` runs four jsdom suites (smoke, regression, HTTP workbench and release features) that load the real site under a GitHub Pages project-path prefix, run every tool and fail on any outside network request. It also includes a real-browser suite (Puppeteer Core) that checks desktop and phone layouts, keyboard use, file uploads, print view and console errors. The browser suite skips itself unless Chrome is found; set `CHROME_PATH` (CI uses `/usr/bin/google-chrome`) to run it. A GitHub Actions workflow runs the tests on every push and pull request.

## Contributing

Issues and pull requests are welcome. Please keep to the project's scope (analysis of supplied data, no payload generators, no reconnaissance or scanning), keep the code dependency-free and vanilla, add tests for behavior changes, and run `npm test` before opening a pull request. See [CONTRIBUTING.md](CONTRIBUTING.md).

## License

MIT. See [LICENSE](LICENSE).
