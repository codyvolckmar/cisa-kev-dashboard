# CISA KEV Dashboard

A dependency-free web server and dashboard for CISA's
[Known Exploited Vulnerabilities catalog](https://www.cisa.gov/known-exploited-vulnerabilities-catalog).

It downloads the official JSON feed, normalizes and caches it, and serves an
interactive single-page dashboard (vanilla HTML/CSS/JS, no CDNs or build step).

![CISA KEV dashboard](docs/dashboard.png)

## Quick start

```bash
python3 server.py
```

Open <http://localhost:8080>. The first launch downloads the feed and caches it
at `data/known_exploited_vulnerabilities.json`.

```bash
python3 server.py --port 9000          # different port
python3 server.py --host 0.0.0.0       # reachable from other machines
python3 server.py --offline            # serve the cache, never call CISA
python3 server.py --refresh-hours 1    # shorter cache lifetime
python3 server.py --help               # all options
```

Requires Python 3.10+ (uses only the standard library).

## What the dashboard shows

- **Summary cards** — records in view, additions in the last 30 days,
  ransomware-linked share, distinct vendors.
- **Catalog growth** — monthly or yearly additions, split by known ransomware
  campaign use.
- **Most affected vendors** and **top weakness classes** — click a bar to filter.
- **Ransomware exposure** — known-use share and forensic-triage flags.
- **Vulnerability table** — sortable, paginated, expandable rows with the full
  description, required action, notes, deadlines, CWEs, and links to NVD/CISA.
- **Filters** — full-text search (all terms must match), vendor, CWE, year,
  ransomware status, forensic-triage status, and an exact date range.
- **Shareable state** — filters, sort, page, and page size are mirrored in the
  URL hash and restored on reload.
- **CSV export** — exports the current filtered view.
- **Light/dark theme**, persisted locally; responsive down to phone widths.
- Keyboard: `/` focuses search, `Esc` clears it/closes tooltips.

## API

| Method | Path | Description |
| --- | --- | --- |
| `GET` | `/` | Dashboard |
| `GET` | `/api/kev` | Normalized catalog plus metadata (`count`, `catalogVersion`, `dateReleased`, `source`, `loadedAt`) |
| `GET` | `/api/stats` | Pre-aggregated totals, yearly/monthly series, top vendors/CWEs |
| `POST` | `/api/refresh` | Force a fetch from CISA and update the cache |
| `GET` | `/healthz` | Readiness JSON (`200` when a catalog is loaded, `503` otherwise) |

JSON responses support gzip and weak ETags (`If-None-Match` → `304`).

Example:

```bash
curl -s http://localhost:8080/api/stats | python3 -m json.tool | head -40
```

## Data & caching

- The feed is cached for six hours by default (configurable with
  `--refresh-hours` or `KEV_REFRESH_HOURS`).
- On startup the server uses a fresh cache if available; otherwise it fetches
  from CISA. If the network is down but a stale cache exists, it serves that and
  records the error in `/healthz` metadata.
- A background thread refreshes the catalog every cache lifetime; `POST
  /api/refresh` triggers an immediate, non-blocking-safe refresh.
- Writes are atomic (`*.tmp` + rename), and the downloaded JSON is validated
  (required records, unique CVE IDs, normalized field types) before use.
- Environment overrides: `KEV_HOST`, `KEV_PORT`, `KEV_FEED_URL`,
  `KEV_CACHE_FILE`, `KEV_REFRESH_HOURS`, `KEV_OFFLINE=1`.
- The defaults bind to `127.0.0.1`; use `--host 0.0.0.0` only on trusted networks.

## Tests

```bash
python3 -m unittest -v test_server.py
```

The 15 tests run against a temporary offline fixture and cover validation,
aggregation, routing, gzip, ETags, HEAD, path-traversal protection, and refresh
behavior. No network access is required.

## Layout

```
server.py            HTTP server, feed cache/validation, stats API
static/index.html    dashboard markup
static/styles.css    theme tokens, layout, components
static/app.js        filtering, charts, table, CSV, URL state
data/                cached CISA feed (created at runtime)
test_server.py       standard-library test suite
```

## Notes

- Owned and published by CISA; this project is an independent viewer, not
  affiliated with CISA.
- Federal remediation deadlines (`dueDate`) are shown as published. Old entries
  are past due by definition; the table flags recent additions that miss their
  deadline.
- No analytics, external fonts, CDNs, or third-party JavaScript.
