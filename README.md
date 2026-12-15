# Scout

Burp Suite Community Edition / Professional extension built on Montoya API (Java 21, zero external runtime dependencies).

## Features

- **Passive Proxy Analysis:** Intercepts in-scope JS responses, inline HTML `<script>` blocks, HTML documents, `robots.txt`, and `sitemap.xml` via `ProxyResponseHandler`.
- **On-Demand Scanning:** `Scan Proxy History` button and `Scan with Scout` context menu action (`Proxy → HTTP history`, `Target → Site map`, message editors).
- **Extraction Categories:**
  - `Endpoint` — relative/absolute paths, GraphQL, `ws://`/`wss://` URLs (filters static assets, MIME types, `w3.org`, `node_modules/`, date formats).
  - `HTML / Form` — `href`, `<form action/method>`, `<script src>`, `<iframe>`, `<frame>`, `<object>`, `robots.txt` (`Allow`/`Disallow`/`Sitemap`), `sitemap.xml` (`<loc>`).
  - `Source Map` — `//# sourceMappingURL=` targets resolved to full `.map` URLs (ignores `data:` URIs).
  - `DOM Sink` — `innerHTML`, `outerHTML`, `insertAdjacentHTML`, `document.write`, `dangerouslySetInnerHTML`, `eval()`, `new Function()`, `postMessage()`, `location.hash`, `location.search`, `window.name`, `.html()`, string timers.
  - `Secret / Note` — AWS/Google/GitHub/Stripe/Slack tokens, JWTs, PEM headers, hardcoded credentials, security-relevant `TODO`/`FIXME`/`HACK`/`DEBUG` comments.
  - `Sus Param` — query, `URLSearchParams`, and object-key parameter names matching high-signal security targets (`redirect_url`, `file`, `isAdmin`, `debug`, `token`, etc.).
- **SHA-256 Deduplication:** Skips re-analyzing identical JS bundles across requests.
- **Endpoint Status Prober:** `Probe Filtered` / `Probe Selected` sends rate-limited in-scope `GET` requests, updates `Status`, `Length`, `Content-Type`, and `<title>`, and feeds responses back into analysis.
- **Scoped Crawler (Spider):** BFS crawler (depth `1`–`3`, 200-page cap, 100 ms delay, `Stop` control) seeded from findings, Proxy history, `<origin>/robots.txt`, and `<origin>/sitemap.xml`; skips destructive paths (`/logout`, `/sign-out`, `/delete`, `/destroy`, `/revoke`).
- **Site Map Integration:** Automatically adds probed/crawled `HttpRequestResponse` entries via `api.siteMap().add()`.
- **Repeater & Export:** Double-click / context menu `Send to Repeater` with same-host `Cookie` and `Authorization` preservation; live category/substring filtering; `CSV` (`scout-findings.csv`) and `TXT` (`scout-endpoints.txt`) export.

## Install

1. Download `burp-community-scout.jar` from **Releases** (or build via GitHub Actions on push to `main` / `v*` tag).
2. Burp Suite → `Extensions` → `Installed` → `Add` → Extension type: `Java` → select `burp-community-scout.jar`.
3. Add target host to `Target → Scope` and open the `Scout` tab.
