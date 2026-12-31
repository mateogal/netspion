# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 Mateo Galagorri. Additional terms: NOTICE.md
"""Published vulnerabilities: sources, cache and tests. Nothing here uses the network."""

import json
import tempfile
import time
import unittest
import urllib.error
import urllib.request
from pathlib import Path
from unittest.mock import patch
from urllib.parse import parse_qs, urlsplit

from services import REGISTRY
from services.base import ToolInputError
from utils import cves


def _nvd(identifier, published="2024-01-02", version="31", score=9.8, **extra):
    metric = {"type": "Primary", "cvssData": {"baseScore": score, "baseSeverity": "CRITICAL",
                                              "vectorString": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}}
    return {"cve": {"id": identifier, "published": f"{published}T10:00:00.000",
                    "descriptions": [{"lang": "en", "value": "English"}, {"lang": "es", "value": "Español"}],
                    "metrics": {f"cvssMetricV{version}": [{**metric, "type": "Secondary", "cvssData": {"baseScore": 1.0}}, metric]},
                    "references": [{"url": "javascript:alert(1)"}, {"url": "https://blog.example/x"},
                                   {"url": "https://vendor.example/a", "tags": ["Vendor Advisory"]}],
                    "configurations": [{"nodes": [{"cpeMatch": [{"vulnerable": True, "criteria": "cpe:2.3:a:acme:web_server:1.0:*"}]}]}], **extra}}


KEV = {"vulnerabilities": [
    {"cveID": "CVE-2024-0001", "vendorProject": "Acme", "product": "Web", "vulnerabilityName": "Acme Web RCE", "dateAdded": "2024-02-01",
     "shortDescription": "d", "requiredAction": "Patch", "knownRansomwareCampaignUse": "Known"},
    {"cveID": "CVE-2023-0002", "vendorProject": "Other", "product": "Mail", "vulnerabilityName": "Other Mail XSS", "dateAdded": "2024-03-01",
     "shortDescription": "only in CISA", "requiredAction": "Patch", "knownRansomwareCampaignUse": "Unknown"},
    {"cveID": "../../etc/passwd"}]}
TEMPLATES = "\n".join([json.dumps({"ID": "CVE-2024-0001", "file_path": "http/cves/2024/CVE-2024-0001.yaml"}),
                       json.dumps({"ID": "CVE-2024-0009", "file_path": "http/cves/../../../x.yaml"}), "not json", ""])


class CveTests(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.root = Path(folder.name)
        self.requests, self.broken = [], set()
        for cached in (cves._epss, cves._search_nvd, cves._nvd_total):
            cached.cache_clear()
        cves._MEMORY.clear()
        cves._FAILED.clear()
        for item in (patch.object(cves.rt, "get_results_root", return_value=self.root), patch.object(cves, "_get", self.fake),
                     patch.object(cves, "_nmap_scripts", return_value={"CVE-2023-0002": [("mail-vuln", True)]}),
                     patch.object(cves, "_template_tags", return_value=None)):
            item.start()
            self.addCleanup(item.stop)

    def fake(self, url, params=None, timeout=0):
        self.requests.append((url, params or {}))
        if url in self.broken:
            raise cves.FeedError("sin conexión")
        if url == cves.KEV:
            return json.dumps(KEV).encode()
        if url == cves.TEMPLATES:
            return TEMPLATES.encode()
        if url == cves.EPSS:
            return json.dumps({"data": [{"cve": c, "epss": "0.5"} for c in params["cve"].split(",")]}).encode()
        if "hasKev" in params:
            return json.dumps({"vulnerabilities": [_nvd("CVE-2024-0001")]}).encode()
        if params.get("resultsPerPage") == "1":
            return json.dumps({"totalResults": 30}).encode()
        start = int(params.get("startIndex", 0))
        return json.dumps({"vulnerabilities": [_nvd(f"CVE-2024-{1000 + i}", f"2024-01-{i + 1:02}")
                                               for i in range(start, start + int(params.get("resultsPerPage", 1)))]}).encode()

    def test_exploited_list_joins_the_sources_newest_first(self):
        result = cves.search()
        self.assertEqual([(i["id"], i["severity"], i["score"]) for i in result["items"]],
                         [("CVE-2023-0002", "", None), ("CVE-2024-0001", "critical", 9.8)])
        first, second = result["items"]
        self.assertEqual((first["published"], second["published"]), ("", "2024-01-02"))
        self.assertEqual((first["description"], second["description"]), ("only in CISA", "Español"))
        self.assertEqual(second["kev"], {"added": "2024-02-01", "action": "Patch", "ransomware": True})
        self.assertEqual(second["products"], ["Acme Web", "acme web server"])
        self.assertEqual(second["references"], ["https://vendor.example/a", "https://blog.example/x"])
        self.assertEqual((second["epss"], second["tests"]), (0.5, [{"tool": "nuclei", "name": "CVE-2024-0001", "intrusive": None}]))
        self.assertEqual(first["tests"], [{"tool": "nmap", "name": "mail-vuln", "intrusive": True}])

    def test_exploited_list_is_sorted_by_publication(self):
        def entry(identifier, published, added):
            return {"id": identifier, "title": "", "description": "", "published": published, "score": None, "severity": "", "vector": "",
                    "products": [], "references": [], "kev": {"added": added, "action": "", "ransomware": False}}

        today = cves.datetime.now(cves.timezone.utc).date().isoformat()
        entries = [entry("CVE-2019-0005", "2019-05-01", today), entry("CVE-2024-9999", "2024-06-01", "2024-06-02"),
                   entry("CVE-2024-10000", "2024-06-01", "2024-06-02"), entry("CVE-2024-0007", "", "2024-07-01"), entry("CVE-2024-0003", "2024-06-30", "2024-08-01")]
        cves._MEMORY.update({(name, str(self.root / "cves" / f"{name}.json")): (data, time.time())
                             for name, data in (("kev", {e["id"]: e for e in entries}), ("templates", {"CVE-0000-0000": "x"}))})
        self.assertEqual([e["id"] for e in cves.search()["items"]],
                         ["CVE-2024-0007", "CVE-2024-0003", "CVE-2024-10000", "CVE-2024-9999", "CVE-2019-0005"])
        self.assertEqual([e["id"] for e in cves.search(days=7)["items"]], ["CVE-2019-0005"])  # days since CISA added it

    def test_filters(self):
        for filters, expected in (({"query": "acme rce"}, ["CVE-2024-0001"]), ({"severity": "critical"}, ["CVE-2024-0001"]),
                                  ({"query": "nothing"}, []), ({"days": 7}, []), ({"page": 5}, [])):
            with self.subTest(filters=filters):
                self.assertEqual([i["id"] for i in cves.search(**filters)["items"]], expected)
        self.assertEqual(cves.search(testable=True)["total"], 2)

    def test_lists_are_kept_on_disk_and_survive_a_lost_connection(self):
        cves.search()
        cves._MEMORY.clear()
        self.requests.clear()
        cves.search()
        self.assertEqual([url for url, _ in self.requests if url != cves.EPSS], [])
        self.broken = {cves.KEV, cves.TEMPLATES}
        result = cves.search(refresh=True)
        self.assertEqual((result["total"], result["problems"]), (2, ["sin conexión"]))
        with patch.object(cves.time, "time", return_value=time.time() + cves._MAX_AGE + 1):
            cves._FAILED.clear()
            cves.search()
            self.requests.clear()
            cves.search()  # a source that just failed is not asked again at once
        self.assertEqual([url for url, _ in self.requests if url != cves.EPSS], [])

    def test_latest_offers_those_with_a_test_and_never_connects(self):
        self.assertIsNone(cves.latest())
        self.assertEqual(self.requests, [])
        cves.search()
        cves._MEMORY.clear()
        self.requests.clear()
        found = cves.latest()
        self.assertEqual(([(i["id"], [t["tool"] for t in i["tests"]]) for i in found["items"]], found["recent"]),
                         ([("CVE-2023-0002", ["nmap"]), ("CVE-2024-0001", ["nuclei"])], 0))
        self.assertEqual([i["id"] for i in cves.latest(1)["items"]], ["CVE-2023-0002"])
        with patch.object(cves, "_nmap_scripts", return_value={}):
            self.assertEqual([i["id"] for i in cves.latest()["items"]], ["CVE-2024-0001"])
        self.assertEqual(self.requests, [])

    def test_missing_sources(self):
        self.broken = {cves.NVD, cves.TEMPLATES, cves.EPSS}
        result = cves.search()
        self.assertEqual((result["total"], len(result["problems"])), (2, 2))
        self.assertIsNone(result["items"][0]["epss"])
        cves._MEMORY.clear()
        (self.root / "cves" / "kev.json").unlink()
        self.broken = {cves.KEV}
        with self.assertRaises(cves.FeedError):
            cves.search()

    def test_complete_catalog_is_paged_from_the_newest(self):
        first, second = cves.search("nvd", "tomcat"), cves.search("nvd", "tomcat", page=1)
        self.assertEqual((first["total"], first["pages"], len(first["items"]), len(second["items"])), (30, 2, 25, 5))
        self.assertEqual((first["items"][0]["id"], second["items"][-1]["id"]), ("CVE-2024-1029", "CVE-2024-1000"))
        counted = [p for url, p in self.requests if url == cves.NVD and p.get("resultsPerPage") == "1"]
        self.assertEqual(len(counted), 1)
        with patch.dict(KEV["vulnerabilities"][0], cveID="CVE-2024-1029"):
            known = cves.search("nvd", "tomcat", refresh=True)["items"][0]
        self.assertEqual((known["title"], known["products"], known["kev"]["ransomware"]), ("Acme Web RCE", ["Acme Web"], True))
        cves.search("nvd", "cve-2024-1000")
        self.assertIn({"cveId": "CVE-2024-1000"}, [p for _, p in self.requests])

    def test_invalid_searches_send_nothing(self):
        for arguments in (("other",), ("nvd",), ("kev", "x" * 101), ("kev", "a\x00b"), ("kev", "", "extreme"), ("kev", "", "", 5),
                          ("kev", "", "", 0, False, -1), ("nvd", "x", "", 0, True)):
            with self.subTest(arguments=arguments), self.assertRaises(ValueError):
                cves.search(*arguments)
        self.assertEqual(self.requests, [])

    def test_templates_that_can_stop_a_service_are_not_offered(self):
        for tags, expected in (({"cve", "dos"}, []), ({"cve", "intrusive"}, [True]), ({"cve"}, [False]), (None, [None])):
            with self.subTest(tags=tags), patch.object(cves, "_template_tags", return_value=tags):
                self.assertEqual([t["intrusive"] for t in cves._tests("CVE-2024-0001", {"CVE-2024-0001": "x"})], expected)


class RequestTests(unittest.TestCase):
    def test_request_is_anonymous_and_errors_are_clear(self):
        seen = []

        class Opener:
            def open(self, request, timeout):
                seen.append(request)
                error = urllib.error.HTTPError(request.full_url, 429, "x", None, None)
                error.close()
                raise error

        with patch.object(urllib.request, "build_opener", return_value=Opener()), self.assertRaisesRegex(cves.FeedError, "limita"):
            cves._get(cves.NVD, {"hasKev": "", "keywordSearch": "a=&b"})
        self.assertEqual(seen[0].headers, {"User-agent": "Netspion"})
        query = urlsplit(seen[0].full_url).query
        self.assertTrue(query.startswith("hasKev&"))
        self.assertEqual(parse_qs(query)["keywordSearch"], ["a=&b"])

    def test_redirects_stay_on_the_same_site(self):
        request = urllib.request.Request(cves.KEV)
        with self.assertRaises(urllib.error.URLError):
            cves._SameHost().redirect_request(request, None, 302, "", {}, "https://evil.example/x")

    def test_installed_nmap_scripts(self):
        with tempfile.TemporaryDirectory() as folder:
            scripts = Path(folder) / "scripts"
            scripts.mkdir()
            for name, categories in (("a-check", '"vuln", "safe"'), ("b-check", '"vuln", "intrusive"'), ("c-check", '"vuln", "exploit"'),
                                     ("d-check", '"vuln", "dos"'), ("e-check", '"safe"')):
                (scripts / f"{name}.nse").write_text(f"-- CVE-2020-1234\ncategories = {{{categories}}}\n", encoding="utf-8")
            cves._nmap_scripts.cache_clear()
            self.addCleanup(cves._nmap_scripts.cache_clear)
            real = Path.is_dir
            with patch.object(cves.shutil, "which", return_value=str(Path(folder) / "nmap")), \
                    patch.object(Path, "is_dir", lambda self: "share" not in self.parts and real(self)):
                self.assertEqual(cves._nmap_scripts(), {"CVE-2020-1234": [("a-check", False), ("b-check", True)]})


class CveActionTests(unittest.TestCase):
    def plan(self, module, action, **params):
        with tempfile.TemporaryDirectory() as folder:
            return REGISTRY[module].actions[action].plan(params, Path(folder))[0].argv

    def test_nuclei_runs_only_the_chosen_cves(self):
        argv = self.plan("web", "nuclei_cve", url="https://a.example/", cve="cve-2024-0001, CVE-2024-0002,CVE-2024-0001")
        self.assertEqual(argv[:7], ["nuclei", "-u", "https://a.example/", "-id", "CVE-2024-0001,CVE-2024-0002", "-etags", "dos,intrusive"])
        self.assertIn("dos", self.plan("web", "nuclei_cve", url="https://a.example/", cve="CVE-2024-0001", intrusive="Yes"))
        for bad in ("", ",", "CVE-1", "CVE-2024-*", "/etc/passwd", "CVE-2024-0001 -t x", ",".join(f"CVE-2024-{i}" for i in range(1000, 1051))):
            with self.subTest(cve=bad), self.assertRaises(ToolInputError):
                self.plan("web", "nuclei_cve", url="https://a.example/", cve=bad)

    def test_nmap_runs_one_named_script(self):
        argv = self.plan("active_info", "nse_cve", network="192.0.2.1", nse_script="http-vuln-cve2017-5638")
        self.assertEqual(argv[argv.index("--script") + 1], "http-vuln-cve2017-5638")
        for bad in ("", "vuln", "all", "*", "a-b,c-d", "../x-y", "/tmp/x-y.nse", "-oN"):
            with self.subTest(script=bad), self.assertRaises(ToolInputError):
                self.plan("active_info", "nse_cve", network="192.0.2.1", nse_script=bad)


if __name__ == "__main__":
    unittest.main()
