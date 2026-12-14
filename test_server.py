#!/usr/bin/env python3
"""Tests for the CISA KEV dashboard server (stdlib only)."""

from __future__ import annotations

import gzip
import json
import tempfile
import threading
import unittest
import urllib.error
import urllib.request
from datetime import date, timedelta
from pathlib import Path

import server


def fixture_feed() -> dict:
    today = date.today()
    return {
        "title": "CISA Catalog of Known Exploited Vulnerabilities",
        "catalogVersion": "2099.01.01",
        "dateReleased": "2099-01-01T12:00:00.0000Z",
        "count": 3,
        "vulnerabilities": [
            {
                "cveID": "CVE-2099-0001",
                "vendorProject": "Acme",
                "product": "Widget",
                "vulnerabilityName": "Acme Widget Remote Code Execution Vulnerability",
                "dateAdded": (today - timedelta(days=5)).isoformat(),
                "shortDescription": "Widgets execute arbitrary code. See https://example.test/advisory.",
                "requiredAction": "Apply updates.",
                "dueDate": (today + timedelta(days=15)).isoformat(),
                "knownRansomwareCampaignUse": "Known",
                "forensicTriage": "Yes",
                "notes": "https://example.test/notes",
                "cwes": ["CWE-79", "CWE-20"],
            },
            {
                "cveID": "CVE-2099-0002",
                "vendorProject": "Globex",
                "product": "Gateway",
                "vulnerabilityName": "Globex Gateway Authentication Bypass",
                "dateAdded": "2023-01-15",
                "shortDescription": "Authentication can be bypassed.",
                "requiredAction": "Apply updates.",
                "dueDate": "2023-02-05",
                "knownRansomwareCampaignUse": "Unknown",
                "forensicTriage": "No",
                "notes": "",
                "cwes": [],
            },
            {
                "cveID": "CVE-2099-0003",
                "vendorProject": "Acme",
                "product": "Server",
                "vulnerabilityName": "Acme Server Path Traversal",
                "dateAdded": (today - timedelta(days=400)).isoformat(),
                "shortDescription": "Path traversal in the admin console.",
                "requiredAction": "Apply mitigations.",
                "dueDate": (today - timedelta(days=379)).isoformat(),
                "knownRansomwareCampaignUse": "Unknown",
                "forensicTriage": "No",
                "notes": "Extra field check",
                "cwes": ["CWE-22", "CWE-79"],
                "futureField": "preserved",
            },
        ],
    }


class FeedStoreTests(unittest.TestCase):
    def test_normalize_validates_and_preserves_extra_fields(self):
        feed = server.normalize_feed(fixture_feed())
        self.assertEqual(feed["count"], 3)
        self.assertEqual(feed["vulnerabilities"][2]["futureField"], "preserved")
        self.assertEqual(feed["vulnerabilities"][0]["cwes"], ["CWE-79", "CWE-20"])
        self.assertIsInstance(feed["vulnerabilities"][1]["cwes"], list)

    def test_normalize_rejects_bad_feed(self):
        with self.assertRaises(server.FeedError):
            server.normalize_feed({"count": 0})
        with self.assertRaises(server.FeedError):
            server.normalize_feed({"vulnerabilities": []})
        with self.assertRaises(server.FeedError):
            server.normalize_feed({"vulnerabilities": [{"vendorProject": "x"}]})

    def test_normalize_deduplicates(self):
        feed = fixture_feed()
        feed["vulnerabilities"].append(dict(feed["vulnerabilities"][0]))
        normalized = server.normalize_feed(feed)
        self.assertEqual(normalized["count"], 3)
        self.assertEqual(
            len({v["cveID"] for v in normalized["vulnerabilities"]}), 3
        )

    def test_stats_aggregation(self):
        stats = server.build_stats(server.normalize_feed(fixture_feed()))
        totals = stats["totals"]
        self.assertEqual(totals["records"], 3)
        self.assertEqual(totals["vendors"], 2)
        self.assertEqual(totals["ransomwareKnown"], 1)
        self.assertEqual(totals["forensicTriageRequired"], 1)
        self.assertEqual(totals["addedLast30Days"], 1)
        self.assertEqual(stats["topVendors"][0]["vendor"], "Acme")
        self.assertEqual(stats["topVendors"][0]["count"], 2)
        self.assertEqual(stats["topCwes"][0], {"cwe": "CWE-79", "count": 2})
        self.assertEqual(stats["byYear"][0]["year"], "2023")


class HTTPServerTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        cache = Path(cls.tmp.name) / "kev.json"
        cache.write_text(json.dumps(fixture_feed()), encoding="utf-8")
        cls.store = server.FeedStore(cache_file=cache, offline=True)
        cls.store.load_initial()
        cls.httpd = server.create_server("127.0.0.1", 0, cls.store)
        cls.port = cls.httpd.server_port
        cls.thread = threading.Thread(target=cls.httpd.serve_forever, daemon=True)
        cls.thread.start()

    @classmethod
    def tearDownClass(cls):
        cls.httpd.shutdown()
        cls.httpd.server_close()
        cls.thread.join(timeout=5)
        cls.tmp.cleanup()

    def request(self, path: str, *, method="GET", headers=None):
        url = f"http://127.0.0.1:{self.port}{path}"
        req = urllib.request.Request(url, method=method, headers=headers or {})
        return urllib.request.urlopen(req, timeout=10)

    def http_error(self, path: str, code: int, *, method="GET", headers=None):
        with self.assertRaises(urllib.error.HTTPError) as context:
            self.request(path, method=method, headers=headers)
        error = context.exception
        self.assertEqual(error.code, code, path)
        return error

    def test_dashboard_and_static(self):
        with self.request("/") as response:
            self.assertEqual(response.status, 200)
            self.assertIn("text/html", response.headers["Content-Type"])
            self.assertIn("Content-Security-Policy", response.headers)
            body = response.read().decode()
            self.assertIn("Vulnerability catalog", body)
            self.assertIn("/static/app.js", body)
        with self.request("/static/app.js") as response:
            self.assertEqual(response.status, 200)
            self.assertIn("javascript", response.headers["Content-Type"])
            self.assertIn(b"applyFilters", response.read())

    def test_api_catalog(self):
        with self.request("/api/kev") as response:
            self.assertEqual(response.status, 200)
            payload = json.load(response)
        self.assertTrue(payload["ready"])
        self.assertEqual(payload["count"], 3)
        self.assertEqual(payload["source"], "cache")
        self.assertEqual(len(payload["vulnerabilities"]), 3)
        self.assertEqual(payload["vulnerabilities"][0]["cveID"], "CVE-2099-0001")

    def test_api_stats(self):
        with self.request("/api/stats") as response:
            payload = json.load(response)
        self.assertEqual(payload["stats"]["totals"]["records"], 3)
        self.assertEqual(payload["meta"]["catalogVersion"], "2099.01.01")

    def test_health(self):
        with self.request("/healthz") as response:
            self.assertEqual(response.status, 200)
            payload = json.load(response)
        self.assertEqual(payload["status"], "ok")
        self.assertTrue(payload["ready"])

    def test_gzip_and_etag(self):
        with self.request("/api/kev", headers={"Accept-Encoding": "gzip"}) as response:
            self.assertEqual(response.headers["Content-Encoding"], "gzip")
            etag = response.headers["ETag"]
            payload = json.loads(gzip.decompress(response.read()))
        self.assertEqual(payload["count"], 3)

        error = self.http_error("/api/kev", 304, headers={"If-None-Match": etag})
        error.close()

    def test_head_has_headers_without_body(self):
        with self.request("/api/kev", method="HEAD") as response:
            self.assertEqual(response.status, 200)
            self.assertGreater(int(response.headers["Content-Length"]), 100)
            self.assertEqual(response.read(), b"")

    def test_path_traversal_is_blocked(self):
        for path in (
            "/static/../server.py",
            "/static/%2e%2e/server.py",
            "/static/..%2fserver.py",
        ):
            self.http_error(path, 404).close()

    def test_unknown_routes(self):
        error = self.http_error("/api/does-not-exist", 404)
        try:
            body = json.load(error)
        finally:
            error.close()
        self.assertIn("error", body)

    def test_refresh_is_disabled_offline(self):
        error = self.http_error("/api/refresh", 502, method="POST")
        try:
            payload = json.load(error)
        finally:
            error.close()
        self.assertIn("offline", payload["error"])

    def test_refresh_requires_post(self):
        self.http_error("/api/refresh", 405).close()

    def test_post_not_allowed_on_data_endpoints(self):
        self.http_error("/api/kev", 405, method="POST").close()


if __name__ == "__main__":
    unittest.main(verbosity=2)
