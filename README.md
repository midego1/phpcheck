# PHP Check

Live: https://phpcheck.midego.net · by [@midego1](https://x.com/midego1) · MIT · [![ci](https://github.com/midego1/phpcheck/actions/workflows/ci.yml/badge.svg)](https://github.com/midego1/phpcheck/actions/workflows/ci.yml)

Cloudflare Worker + one static page. Paste domains, get back which PHP version each site
exposes, whether that is the latest patch for its branch, branch support status, applicable
advisories, every signal that was (and was not) available, and a ready-to-paste agent prompt
for checking, confirming and fixing it on the server.

## Run locally

```bash
npm install
npm run dev        # http://localhost:8787
```

## Deploy

Pushes to `main` deploy through `.github/workflows/deploy.yml`, which also carries the WordPress
vulnerability index (rebuilt nightly, reused from cache for code-only deploys). It needs two GitHub
secrets: `WORDFENCE_KEY` and `CLOUDFLARE_API_TOKEN` (Workers Scripts: Edit).

A local `npm run deploy` refuses to run unless `public/vuln/` exists, because a deploy replaces all
static assets and would drop the index. Build it first with `WORDFENCE_KEY=… node scripts/build-vuln-index.mjs`.

Release data comes from php.net and endoflife.date and is cached 6 h in the Workers Cache API.

## Import from Cloudflare or Vercel

Paste an API token on the page (Cloudflare: `Zone · Zone · Read`; Vercel: account token, optional
team slug/ID) and every domain in the account is added to the list. The token is sent once to the
Worker for the listing requests and is not stored or logged.

## Rate limits

Per client IP, via Workers Rate Limiting bindings (`[[ratelimits]]` in `wrangler.toml`):
30 check requests, 10 imports and 60 MCP calls per minute. HTTP 429 with `Retry-After: 60`.

## API

```
POST /api/import   {"provider":"cloudflare"|"vercel","token":"…","teamId":"optional"}
GET  /api/releases                 current branches, latest patch, support dates
GET  /api/check?target=example.com single check (repeat ?target= for several)
POST /api/check {"targets":[...]}  bulk, max 20 per request; the UI chunks up to 100
```

## How detection works and its limits

Passive only: one HEAD and, when needed, one GET of the homepage with an identifying
User-Agent. The version comes from `X-Powered-By`, `Server` or `X-Php-Version`. Most hosts
disable it (`expose_php = Off`), so expect many "php, no version" and "no signal" results.
PHP presence without a version is inferred from PHPSESSID cookies, CMS/framework headers,
generator meta tags, WordPress asset paths and links to .php files.

Distribution builds (Debian/Ubuntu/RHEL, e.g. `PHP/8.3.6-0ubuntu0.24.04.5`) get their own
verdict because those distros backport security fixes without changing the version number.

Private and local hosts are refused. Nothing is crawled or probed.

## Files

- `src/index.js`   worker: fetch chain, signal extraction, evaluation, agent prompt builder
- `public/index.html` UI: bulk input, filters, details, CSV/JSON export, generic prompts
- `test/harness.mjs` + `test/fixtures/`  `npm test`: verdict tests, offline, against a fixed snapshot of the php.net / endoflife.date / Retire.js / wordpress.org data and a frozen clock. When PHP ships a release nothing breaks; to follow it, update the snapshot and the expected patch counts in the harness.
- `wrangler.toml`

## MCP

Streamable HTTP endpoint at `/mcp` (stateless; JSON responses, no SSE). Tools:
`check_php_version {targets: string[]}` and `php_releases {}`.

```bash
claude mcp add --transport http phpcheck https://phpcheck.midego.net/mcp
```

## Security checks (same response, no extra requests to the site)

- **Security headers and cookies**: HSTS, CSP, clickjacking protection, nosniff, Referrer-Policy,
  Permissions-Policy, X-Powered-By, and Secure / HttpOnly / SameSite on every Set-Cookie. Graded A–F.
- **JavaScript libraries**: script and stylesheet URLs matched against the Retire.js database
  (URL and filename extractors only). Known CVEs with severity and the first fixed version.
- **CMS**: WordPress core version (generator meta or `?ver=` on core assets), visible plugins with
  versions, theme; freshness from wordpress.org. Known vulnerabilities for core, plugins and theme
  come from the Wordfence Intelligence production feed (free, needs an API key). The workflow
  `.github/workflows/deploy.yml` downloads it once a day, `scripts/build-vuln-index.mjs` writes a
  compact index to `public/vuln/` (one small JSON file per two-character slug prefix), and the
  Worker is deployed with it as static assets, so a lookup reads one tiny file and the feed is
  fetched once a day worldwide. Setup: GitHub secrets `WORDFENCE_KEY` and `CLOUDFLARE_API_TOKEN`
  (Workers Scripts: Edit), then `gh workflow run deploy`. Local: `WORDFENCE_KEY=… node scripts/build-vuln-index.mjs`.
  Drupal, Joomla and TYPO3 versions from the generator meta; Drupal checked against endoflife.date.
- **Server software**: Apache httpd, nginx and OpenSSL versions from the Server header against
  endoflife.date; IIS, LiteSpeed, OpenResty and Caddy are reported without a lifecycle check.
