#!/usr/bin/env python3
"""
CISA KEV Dashboard — a small, dependency-free web server that parses the CISA
Known Exploited Vulnerabilities catalog into an interactive dashboard.

    python3 server.py                 # http://127.0.0.1:8080
    python3 server.py --port 9000     # custom port
    python3 server.py --offline       # use the cached catalog only

The feed is cached under data/ and refreshed in the background every six hours.
Endpoints:
    GET  /              dashboard
    GET  /api/kev       normalized catalog + metadata
    GET  /api/stats     aggregate statistics
    POST /api/refresh   force a refresh from cisa.gov
    GET  /healthz       readiness probe
"""
from __future__ import annotations

import argparse
import gzip
import hashlib
import json
import logging
import mimetypes
import os
import sys
import threading
import time
import urllib.error
import urllib.request
import zlib
from collections import Counter
from datetime import date, datetime, timedelta, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import unquote, urlsplit

APP_DIR = Path(__file__).resolve().parent
STATIC_DIR = APP_DIR / "static"
DEFAULT_FEED_URL = (
    "https://www.cisa.gov/sites/default/files/feeds/"
    "known_exploited_vulnerabilities.json"
)
DEFAULT_CACHE_FILE = APP_DIR / "data" / "known_exploited_vulnerabilities.json"
DEFAULT_REFRESH_HOURS = 6.0
USER_AGENT = "cisa-kev-dashboard/1.0 (local security dashboard)"
MAX_FEED_BYTES = 64 * 1024 * 1024
CSP = (
    "default-src 'self'; "
    "style-src 'self' 'unsafe-inline'; "
    "img-src 'self' data:; "
    "script-src 'self'; "
    "connect-src 'self'; "
    "font-src 'self'; "
    "base-uri 'none'; "
    "form-action 'none'; "
    "frame-ancestors 'none'"
)

log = logging.getLogger("kev")

RECORD_FIELDS = (
    "cveID",
    "vendorProject",
    "product",
    "vulnerabilityName",
    "dateAdded",
    "shortDescription",
    "requiredAction",
    "dueDate",
    "knownRansomwareCampaignUse",
    "forensicTriage",
    "notes",
    "cwes",
)


class FeedError(RuntimeError):
    """Raised when the catalog cannot be fetched, read, or validated."""


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


def iso_now() -> str:
    return utcnow().isoformat(timespec="seconds").replace("+00:00", "Z")


def parse_date(value) -> date | None:
    if not isinstance(value, str) or len(value) < 10:
        return None
    try:
        return date.fromisoformat(value[:10])
    except ValueError:
        return None


def normalize_feed(feed: object) -> dict:
    """Validate the catalog and coerce every record into a predictable shape."""
    if not isinstance(feed, dict):
        raise FeedError("feed root is not a JSON object")
    vulns = feed.get("vulnerabilities")
    if not isinstance(vulns, list) or not vulns:
        raise FeedError("feed has no 'vulnerabilities' array")

    records = []
    seen = set()
    for index, item in enumerate(vulns):
        if not isinstance(item, dict):
            raise FeedError(f"vulnerability #{index} is not an object")
        cve = str(item.get("cveID") or "").strip()
        if not cve:
            raise FeedError(f"vulnerability #{index} has no cveID")
        if cve in seen:
            log.warning("dropping duplicate catalog entry %s", cve)
            continue
        seen.add(cve)

        record = {}
        for key in RECORD_FIELDS:
            value = item.get(key, "")
            if key == "cwes":
                if not isinstance(value, list):
                    value = []
                record[key] = [
                    str(cwe).strip() for cwe in value if str(cwe).strip()
                ]
            else:
                record[key] = "" if value is None else str(value)

        # Preserve forward-compatible extra fields instead of dropping them.
        for key, value in item.items():
            if key not in record:
                record[key] = value
        records.append(record)

    normalized = dict(feed)
    normalized["vulnerabilities"] = records
    normalized["count"] = len(records)
    normalized.setdefault("title", "CISA Known Exploited Vulnerabilities")
    normalized["catalogVersion"] = str(
        normalized.get("catalogVersion") or normalized.get("dateReleased", "")[:10]
    )
    normalized["dateReleased"] = str(normalized.get("dateReleased") or "")
    return normalized


def fetch_feed(feed_url: str) -> tuple[dict, bytes]:
    """Download and validate the feed. Returns (normalized feed, raw JSON bytes)."""
    request = urllib.request.Request(
        feed_url,
        headers={
            "User-Agent": USER_AGENT,
            "Accept": "application/json",
            "Accept-Encoding": "gzip, identity",
        },
    )
    try:
        with urllib.request.urlopen(request, timeout=30) as response:
            raw = response.read(MAX_FEED_BYTES + 1)
            encoding = (response.headers.get("Content-Encoding") or "").strip().lower()
            if response.status != 200:
                raise FeedError(f"unexpected HTTP status {response.status}")
    except urllib.error.HTTPError as exc:
        raise FeedError(f"feed returned HTTP {exc.code}") from exc
    except urllib.error.URLError as exc:
        raise FeedError(f"network error: {exc.reason}") from exc
    except TimeoutError as exc:
        raise FeedError("timed out while downloading the feed") from exc

    if len(raw) > MAX_FEED_BYTES:
        raise FeedError("feed is larger than the 64 MiB safety limit")
    if encoding == "gzip":
        try:
            raw = gzip.decompress(raw)
        except OSError as exc:
            raise FeedError(f"could not decompress feed: {exc}") from exc
    elif encoding == "deflate":
        try:
            raw = zlib.decompress(raw)
        except zlib.error as exc:
            raise FeedError(f"could not decompress feed: {exc}") from exc

    try:
        feed = json.loads(raw)
    except (json.JSONDecodeError, UnicodeDecodeError) as exc:
        raise FeedError(f"feed is not valid JSON: {exc}") from exc
    return normalize_feed(feed), raw


class FeedStore:
    """Holds the catalog in memory and keeps the on-disk cache fresh."""

    def __init__(
        self,
        *,
        feed_url: str | None = None,
        cache_file: str | os.PathLike | None = None,
        refresh_hours: float | None = None,
        offline: bool | None = None,
    ) -> None:
        self.feed_url = feed_url or os.environ.get("KEV_FEED_URL") or DEFAULT_FEED_URL
        self.cache_file = Path(
            cache_file
            or os.environ.get("KEV_CACHE_FILE")
            or DEFAULT_CACHE_FILE
        )
        if refresh_hours is None:
            refresh_hours = float(
                os.environ.get("KEV_REFRESH_HOURS", DEFAULT_REFRESH_HOURS)
            )
        self.refresh_hours = max(0.0, refresh_hours)
        if offline is None:
            offline = os.environ.get("KEV_OFFLINE", "").lower() in {"1", "true", "yes"}
        self.offline = offline

        self._lock = threading.RLock()
        self._refresh_lock = threading.Lock()
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None
        self._feed: dict | None = None
        self._source = "none"
        self._loaded_at: str | None = None
        self._error: str | None = None
        self._version = 0

    # -- state ---------------------------------------------------------
    @property
    def ready(self) -> bool:
        with self._lock:
            return self._feed is not None

    def meta(self) -> dict:
        with self._lock:
            feed = self._feed
            return {
                "ready": feed is not None,
                "title": (feed or {}).get("title", "CISA Known Exploited Vulnerabilities"),
                "catalogVersion": (feed or {}).get("catalogVersion", ""),
                "dateReleased": (feed or {}).get("dateReleased", ""),
                "count": (feed or {}).get("count", 0),
                "source": self._source,
                "loadedAt": self._loaded_at,
                "feedUrl": self.feed_url,
                "lastError": self._error,
                "cacheFile": str(self.cache_file),
                "version": self._version,
            }

    def snapshot(self) -> dict | None:
        with self._lock:
            return self._feed

    # -- loading -------------------------------------------------------
    def _cache_age(self) -> float | None:
        try:
            return max(0.0, time.time() - self.cache_file.stat().st_mtime)
        except OSError:
            return None

    def _set_feed(self, feed: dict, source: str) -> None:
        with self._lock:
            self._feed = feed
            self._source = source
            self._loaded_at = iso_now()
            self._error = None
            self._version += 1

    def _load_cache(self) -> None:
        try:
            raw = self.cache_file.read_bytes()
        except OSError as exc:
            raise FeedError(f"could not read cache {self.cache_file}: {exc}") from exc
        try:
            feed = json.loads(raw)
        except (json.JSONDecodeError, UnicodeDecodeError) as exc:
            raise FeedError(f"cached catalog is not valid JSON: {exc}") from exc
        self._set_feed(normalize_feed(feed), "cache")
        log.info(
            "loaded %s records from cache (catalog %s)",
            self._feed["count"],
            self._feed.get("catalogVersion"),
        )

    def load_initial(self) -> None:
        """Use a reasonably fresh cache, otherwise fetch; fall back to stale cache."""
        age = self._cache_age()
        fresh = age is not None and age <= self.refresh_hours * 3600

        if fresh:
            try:
                self._load_cache()
                return
            except FeedError as exc:
                log.warning("cache is unusable (%s); fetching live feed", exc)

        if self.offline:
            if age is None:
                raise FeedError("offline mode but no cached catalog is available")
            self._load_cache()
            return

        try:
            self.refresh()
        except FeedError as exc:
            log.warning("could not fetch live feed: %s", exc)
            if age is not None:
                self._load_cache()
                with self._lock:
                    self._error = str(exc)
                return
            raise

    def _write_cache(self, raw: bytes) -> None:
        self.cache_file.parent.mkdir(parents=True, exist_ok=True)
        temporary = self.cache_file.with_name(self.cache_file.name + ".tmp")
        temporary.write_bytes(raw)
        os.replace(temporary, self.cache_file)

    def refresh(self) -> dict:
        """Fetch the catalog from CISA, update the cache, and return metadata."""
        if self.offline:
            raise FeedError("offline mode: live refresh is disabled")
        if not self._refresh_lock.acquire(blocking=False):
            raise FeedError("a refresh is already in progress")
        try:
            feed, raw = fetch_feed(self.feed_url)
            try:
                self._write_cache(raw)
            except OSError as exc:
                log.warning("could not write cache: %s", exc)
            self._set_feed(feed, "live")
            log.info(
                "fetched %s records (catalog %s)",
                feed["count"],
                feed.get("catalogVersion"),
            )
            return self.meta()
        finally:
            self._refresh_lock.release()

    # -- background refresh --------------------------------------------
    def start_background_refresh(self) -> None:
        if self.offline or self.refresh_hours <= 0 or self._thread is not None:
            return

        def worker() -> None:
            interval = self.refresh_hours * 3600
            while not self._stop.wait(interval):
                try:
                    self.refresh()
                except Exception as exc:  # keep the server alive no matter what
                    log.warning("background refresh failed: %s", exc)

        self._thread = threading.Thread(
            target=worker, name="kev-refresh", daemon=True
        )
        self._thread.start()

    def stop(self) -> None:
        self._stop.set()


def build_stats(feed: dict) -> dict:
    """Aggregate the catalog for API consumers (the UI also computes locally)."""
    vulns = feed.get("vulnerabilities", [])
    today = date.today()
    years: Counter[str] = Counter()
    months: Counter[str] = Counter()
    month_ransom: Counter[str] = Counter()
    vendors: Counter[str] = Counter()
    vendor_ransom: Counter[str] = Counter()
    products: Counter[tuple[str, str]] = Counter()
    cwes: Counter[str] = Counter()
    ransom: Counter[str] = Counter()
    triage: Counter[str] = Counter()
    added_30 = added_7 = 0

    for vuln in vulns:
        vendor = vuln.get("vendorProject") or "Unknown"
        vendors[vendor] += 1
        if vuln.get("product"):
            products[(vendor, vuln["product"])] += 1
        use = vuln.get("knownRansomwareCampaignUse") or "Unknown"
        ransom[use] += 1
        triage[vuln.get("forensicTriage") or "Unknown"] += 1
        for cwe in vuln.get("cwes") or []:
            cwes[cwe] += 1

        added = parse_date(vuln.get("dateAdded"))
        if added:
            years[str(added.year)] += 1
            month_key = added.strftime("%Y-%m")
            months[month_key] += 1
            if use == "Known":
                month_ransom[month_key] += 1
                vendor_ransom[vendor] += 1
            delta = (today - added).days
            if 0 <= delta <= 30:
                added_30 += 1
            if 0 <= delta <= 7:
                added_7 += 1

    return {
        "generatedAt": iso_now(),
        "totals": {
            "records": len(vulns),
            "vendors": len(vendors),
            "products": len(products),
            "ransomwareKnown": ransom.get("Known", 0),
            "forensicTriageRequired": triage.get("Yes", 0),
            "addedLast30Days": added_30,
            "addedLast7Days": added_7,
        },
        "byYear": [
            {"year": year, "count": count} for year, count in sorted(years.items())
        ],
        "byMonth": [
            {
                "month": month,
                "count": months[month],
                "ransomwareKnown": month_ransom[month],
            }
            for month in sorted(months)
        ],
        "topVendors": [
            {
                "vendor": vendor,
                "count": count,
                "ransomwareKnown": vendor_ransom[vendor],
            }
            for vendor, count in vendors.most_common(20)
        ],
        "topCwes": [
            {"cwe": cwe, "count": count} for cwe, count in cwes.most_common(20)
        ],
        "ransomware": [
            {"value": value, "count": count} for value, count in ransom.items()
        ],
        "forensicTriage": [
            {"value": value, "count": count} for value, count in triage.items()
        ],
    }


class KevHTTPServer(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True

    def __init__(self, address, store: FeedStore):
        self.store = store
        super().__init__(address, KevHandler)


class KevHandler(BaseHTTPRequestHandler):
    server_version = "CISA-KEV/1.0"
    protocol_version = "HTTP/1.1"

    @property
    def store(self) -> FeedStore:
        return self.server.store  # type: ignore[attr-defined]

    # -- logging -------------------------------------------------------
    def log_message(self, fmt: str, *args) -> None:
        log.debug("%s - %s", self.address_string(), fmt % args)

    def log_request(self, code="-", size="-") -> None:
        log.info("%s %s -> %s", self.command, self.path, code)

    # -- response helpers ---------------------------------------------
    def _send(
        self,
        body: bytes,
        *,
        status: int = 200,
        content_type: str = "application/json; charset=utf-8",
        cache_control: str = "no-cache",
        etag: str | None = None,
        compress: bool = False,
        extra_headers: dict[str, str] | None = None,
        head: bool = False,
    ) -> None:
        if etag and self.headers.get("If-None-Match") == etag:
            self.send_response(304)
            self.send_header("ETag", etag)
            self.send_header("Cache-Control", cache_control)
            self.end_headers()
            return

        use_gzip = (
            compress
            and len(body) > 1024
            and "gzip" in self.headers.get("Accept-Encoding", "").lower()
        )
        payload = gzip.compress(body, 5) if use_gzip else body

        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(payload)))
        self.send_header("Cache-Control", cache_control)
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "same-origin")
        self.send_header("X-Frame-Options", "DENY")
        if use_gzip:
            self.send_header("Content-Encoding", "gzip")
            self.send_header("Vary", "Accept-Encoding")
        if etag:
            self.send_header("ETag", etag)
        for key, value in (extra_headers or {}).items():
            self.send_header(key, value)
        self.end_headers()

        if head:
            return
        try:
            self.wfile.write(payload)
        except (BrokenPipeError, ConnectionResetError):
            pass

    def _json(
        self,
        payload: object,
        *,
        status: int = 200,
        head: bool = False,
        compress: bool = True,
    ) -> None:
        body = json.dumps(payload, ensure_ascii=False, separators=(",", ":")).encode()
        etag = 'W/"' + hashlib.sha256(body).hexdigest()[:20] + '"'
        self._send(
            body,
            status=status,
            etag=etag,
            compress=compress,
            head=head,
        )

    def _error(self, status: int, message: str, *, head: bool = False) -> None:
        self._json({"error": message, "status": status}, status=status, head=head)

    def _serve_static(self, relative: str, *, head: bool = False) -> None:
        try:
            candidate = (STATIC_DIR / relative).resolve()
            candidate.relative_to(STATIC_DIR.resolve())
        except (ValueError, OSError):
            self._not_found(head=head)
            return
        if not candidate.is_file():
            self._not_found(head=head)
            return

        try:
            body = candidate.read_bytes()
            stat = candidate.stat()
        except OSError:
            self._error(500, "could not read static asset", head=head)
            return

        ctype = mimetypes.guess_type(candidate.name)[0] or "application/octet-stream"
        if ctype.startswith("text/") or ctype in {
            "application/javascript",
            "application/json",
        }:
            ctype += "; charset=utf-8"
        headers = {"Content-Security-Policy": CSP} if ctype.startswith("text/html") else {}
        etag = 'W/"' + hashlib.sha256(
            f"{stat.st_mtime_ns}-{stat.st_size}".encode()
        ).hexdigest()[:20] + '"'
        self._send(
            body,
            content_type=ctype,
            cache_control="no-cache",
            etag=etag,
            compress=ctype.startswith(("text/", "application/")),
            extra_headers=headers,
            head=head,
        )

    def _not_found(self, *, head: bool = False) -> None:
        path = unquote(urlsplit(self.path).path)
        if path.startswith("/api/"):
            self._error(404, f"no such endpoint: {path}", head=head)
        else:
            self._send(
                b"404 Not Found\n",
                status=404,
                content_type="text/plain; charset=utf-8",
                head=head,
            )

    # -- request handling ---------------------------------------------
    def do_GET(self) -> None:
        self._route(head=False)

    def do_HEAD(self) -> None:
        self._route(head=True)

    def do_POST(self) -> None:
        path = unquote(urlsplit(self.path).path)
        length = int(self.headers.get("Content-Length") or 0)
        if length:
            self.rfile.read(min(length, 1_000_000))
        if path != "/api/refresh":
            if path == "/api/kev" or path == "/api/stats":
                self._error(405, "method not allowed; use GET")
            else:
                self._not_found()
            return
        try:
            meta = self.store.refresh()
        except FeedError as exc:
            log.warning("manual refresh failed: %s", exc)
            self._error(502, str(exc))
            return
        self._json({"ok": True, **meta})

    def _route(self, *, head: bool) -> None:
        try:
            path = unquote(urlsplit(self.path).path)
        except ValueError:
            self._error(400, "malformed request path", head=head)
            return

        if path in ("/", "/index.html"):
            self._serve_static("index.html", head=head)
        elif path == "/favicon.ico":
            self._send(
                b"",
                status=204,
                content_type="image/x-icon",
                cache_control="public, max-age=86400",
                head=head,
            )
        elif path == "/healthz":
            meta = self.store.meta()
            self._json(
                {
                    "status": "ok" if meta["ready"] else "unavailable",
                    **meta,
                },
                status=200 if meta["ready"] else 503,
                head=head,
            )
        elif path == "/api/kev":
            feed = self.store.snapshot()
            if feed is None:
                self._error(503, "catalog is not available yet; retry shortly", head=head)
                return
            self._json(
                {**self.store.meta(), "vulnerabilities": feed["vulnerabilities"]},
                head=head,
            )
        elif path == "/api/stats":
            feed = self.store.snapshot()
            if feed is None:
                self._error(503, "catalog is not available yet; retry shortly", head=head)
                return
            stats = build_stats(feed)
            self._json({"meta": self.store.meta(), "stats": stats}, head=head)
        elif path == "/api/refresh":
            self._error(405, "use POST to refresh the catalog", head=head)
        elif path.startswith("/static/"):
            self._serve_static(path[len("/static/") :], head=head)
        else:
            self._not_found(head=head)


def create_server(host: str, port: int, store: FeedStore) -> KevHTTPServer:
    return KevHTTPServer((host, port), store)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Serve the CISA Known Exploited Vulnerabilities catalog as a dashboard."
    )
    parser.add_argument("--host", default=os.environ.get("KEV_HOST", "127.0.0.1"))
    parser.add_argument(
        "--port", type=int, default=int(os.environ.get("KEV_PORT", "8080"))
    )
    parser.add_argument("--cache", default=None, help="path to the cached JSON feed")
    parser.add_argument("--feed-url", default=None, help="override the CISA feed URL")
    parser.add_argument(
        "--refresh-hours",
        type=float,
        default=None,
        help=f"cache lifetime in hours (default {DEFAULT_REFRESH_HOURS:g})",
    )
    parser.add_argument(
        "--offline",
        action="store_true",
        help="never contact CISA; serve the cached catalog",
    )
    parser.add_argument(
        "--no-background-refresh",
        action="store_true",
        help="disable the periodic background refresh",
    )
    parser.add_argument("--verbose", "-v", action="store_true", help="debug logging")
    args = parser.parse_args(argv)

    logging.basicConfig(
        level=logging.DEBUG if args.verbose else logging.INFO,
        format="%(asctime)s %(levelname)-7s %(message)s",
        datefmt="%H:%M:%S",
    )
    logging.getLogger("urllib3").setLevel(logging.WARNING)

    store = FeedStore(
        feed_url=args.feed_url,
        cache_file=args.cache,
        refresh_hours=args.refresh_hours,
        offline=args.offline,
    )
    try:
        store.load_initial()
    except FeedError as exc:
        log.error("could not load the catalog: %s", exc)
        log.error(
            "Check your network connection, or place a copy of the feed at %s",
            store.cache_file,
        )
        return 1

    if args.no_background_refresh:
        store.refresh_hours = 0.0
    store.start_background_refresh()

    try:
        httpd = create_server(args.host, args.port, store)
    except OSError as exc:
        log.error("could not bind %s:%s: %s", args.host, args.port, exc)
        return 1

    meta = store.meta()
    display_host = "localhost" if args.host in ("127.0.0.1", "0.0.0.0") else args.host
    log.info("CISA KEV dashboard: http://%s:%s", display_host, httpd.server_port)
    log.info(
        "catalog %s | %s records | source: %s | cache: %s",
        meta["catalogVersion"] or "unknown",
        f"{meta['count']:,}",
        meta["source"],
        store.cache_file,
    )
    if args.host == "0.0.0.0":
        log.info("listening on all interfaces; use the host's LAN address from other machines")
    log.info("press Ctrl+C to stop")

    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        log.info("shutting down")
    finally:
        store.stop()
        httpd.server_close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
