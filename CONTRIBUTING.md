# Contributing

- **Scope:** analysis of data the user supplies (HTTP, tokens, APIs, JavaScript/HTML source, scanner output, crypto utilities, reporting). Out of scope: exploit payload generators, attack command collections, brute force, reconnaissance or subdomain tools, port scanning, automated exploitation.
- **Stack:** vanilla HTML, CSS and JavaScript. No framework, no build step, no runtime dependency, no backend. Use relative asset paths.
- **Adding a tool:** create `tools/<category>/<name>.js`, register it with `add(id, category, name, description, fn, options)`, add the `<script>` tag to `index.html`, and add tests. Analyzers should report observations (levels `weak`, `review`, `info`, `good`) and never call something a confirmed vulnerability. Render imported data as text only.
- **Privacy:** no analytics, no third-party requests, no automatic upload of user input. The tests fail on any request outside the site.
- **Tests:** `cd tests && npm install && npm test`.
