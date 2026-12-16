import io
import json
import os
import tempfile
import unittest
import zipfile
from contextlib import redirect_stderr, redirect_stdout

import osv_dependency_auditor as oda

EX = os.path.join(os.path.dirname(__file__), "..", "examples")
ADV = os.path.join(EX, "advisories")
PROJ = os.path.join(EX, "project")


def write(d, name, text):
    path = os.path.join(d, name)
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w") as fh:
        fh.write(text)
    return path


def run(argv, opener=None):
    out, err = io.StringIO(), io.StringIO()
    with redirect_stdout(out), redirect_stderr(err):
        code = oda.main(argv, opener=opener)
    return code, out.getvalue(), err.getvalue()


def advisory(id_, eco, name, events, typ="ECOSYSTEM", **extra):
    doc = {"id": id_, "summary": f"summary of {id_}",
           "affected": [{"package": {"ecosystem": eco, "name": name}, "ranges": [{"type": typ, "events": events}]}]}
    doc.update(extra)
    return doc


class VersionTests(unittest.TestCase):
    def test_pep440_order(self):
        ordered = ["1.0.dev1", "1.0a1", "1.0a2.dev1", "1.0a2", "1.0b1", "1.0rc1", "1.0", "1.0+local.1",
                   "1.0.post1.dev1", "1.0.post1", "1.0.1", "1.1", "2!0.1"]
        self.assertEqual(sorted(reversed(ordered), key=oda.pep440_key), ordered)
        self.assertEqual(oda.pep440_key("1.0"), oda.pep440_key("1.0.0"))
        self.assertEqual(oda.pep440_key("1.0-rc.1"), oda.pep440_key("1.0rc1"))
        with self.assertRaises(ValueError):
            oda.pep440_key("not.a.version!")

    def test_semver_order(self):
        ordered = ["1.0.0-alpha", "1.0.0-alpha.1", "1.0.0-alpha.beta", "1.0.0-beta", "1.0.0-beta.2",
                   "1.0.0-beta.11", "1.0.0-rc.1", "1.0.0", "1.0.1", "1.10.0", "2.0.0"]
        self.assertEqual(sorted(reversed(ordered), key=oda.semver_key), ordered)
        self.assertEqual(oda.semver_key("v1.2.3+incompatible"), oda.semver_key("1.2.3"))
        self.assertLess(oda.semver_key("0.0.0-20210101000000-abcdef123456"), oda.semver_key("0.0.1"))


class RangeTests(unittest.TestCase):
    def test_introduced_fixed(self):
        aff = advisory("X", "PyPI", "p", [{"introduced": "1.0"}, {"fixed": "1.4.0"}])["affected"][0]
        self.assertEqual(oda.affected_by("PyPI", "1.3.9", aff), (True, ["1.4.0"]))
        self.assertEqual(oda.affected_by("PyPI", "1.4.0rc1", aff), (True, ["1.4.0"]))
        self.assertEqual(oda.affected_by("PyPI", "1.4.0", aff)[0], False)
        self.assertEqual(oda.affected_by("PyPI", "0.9", aff)[0], False)

    def test_multiple_windows_last_affected_and_explicit_versions(self):
        aff = advisory("X", "npm", "p", [{"introduced": "0"}, {"fixed": "1.2.6"}, {"introduced": "2.0.0"},
                                         {"last_affected": "2.1.0"}], "SEMVER")["affected"][0]
        self.assertTrue(oda.affected_by("npm", "0.0.1", aff)[0])
        self.assertFalse(oda.affected_by("npm", "1.5.0", aff)[0])
        self.assertTrue(oda.affected_by("npm", "2.1.0", aff)[0])
        self.assertFalse(oda.affected_by("npm", "2.1.1", aff)[0])
        explicit = {"package": {"ecosystem": "PyPI", "name": "p"}, "versions": ["0.5.0"]}
        self.assertEqual(oda.affected_by("PyPI", "0.5.0", explicit), (True, []))
        git_only = {"ranges": [{"type": "GIT", "events": [{"introduced": "abc"}]}]}
        self.assertFalse(oda.affected_by("PyPI", "1.0", git_only)[0])


class SeverityTests(unittest.TestCase):
    def test_cvss31_reference_scores(self):
        self.assertEqual(oda.cvss3_score("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"), 9.8)
        self.assertEqual(oda.cvss3_score("CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N"), 6.1)
        self.assertEqual(oda.cvss3_score("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H"), 7.5)
        self.assertEqual(oda.cvss3_score("CVSS:3.0/AV:N/AC:L/PR:L/UI:N/S:C/C:H/I:H/A:H"), 9.9)
        self.assertEqual(oda.cvss3_score("CVSS:3.1/AV:L/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N"), 0.0)
        self.assertIsNone(oda.cvss3_score("AV:N/AC:L/Au:N/C:P/I:P/A:P"))

    def test_fallback_to_database_specific(self):
        self.assertEqual(oda.severity_of({"database_specific": {"severity": "MODERATE"}}), ("medium", None))
        self.assertEqual(oda.severity_of({}), ("unknown", None))
        v = {"severity": [{"type": "CVSS_V4", "score": "CVSS:4.0/AV:N"}], "database_specific": {"severity": "HIGH"}}
        self.assertEqual(oda.severity_of(v), ("high", None))


class ParserTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.d = self.tmp.name

    def tearDown(self):
        self.tmp.cleanup()

    def test_requirements(self):
        write(self.d, "base.txt", "shared==1.0 \\\n    --hash=sha256:abc\n")
        path = write(self.d, "requirements.txt", "# comment\n-r base.txt\n--index-url https://pypi.example\n"
                                                 "Django[argon2]==4.2.1 ; python_version >= '3.10'  # pinned\n"
                                                 "flask>=2\nlib==1.*\n-e .\n")
        warnings = []
        pkgs = oda.parse_requirements(path, warnings)
        self.assertEqual([(p.name, p.version, p.line) for p in pkgs], [("shared", "1.0", 1), ("Django", "4.2.1", 4)])
        self.assertEqual(len(warnings), 2)

    def test_poetry_and_pipfile_locks(self):
        p = write(self.d, "poetry.lock", '[[package]]\nname = "Requests"\nversion = "2.19.1"\ncategory = "main"\n\n'
                                         '[package.dependencies]\nidna = "*"\n\n[[package]]\nname = "pytest"\n'
                                         'version = "7.0.0"\ncategory = "dev"\n')
        pk = oda.parse_poetry_lock(p, [])
        self.assertEqual([(x.name, x.version, x.dev, x.line) for x in pk],
                         [("Requests", "2.19.1", False, 2), ("pytest", "7.0.0", True, 10)])
        q = write(self.d, "Pipfile.lock", json.dumps({"_meta": {}, "default": {"urllib3": {"version": "==1.26.4"}},
                                                      "develop": {"black": {"version": "==22.1.0"},
                                                                  "local": {"path": "."}}}, indent=2))
        w = []
        self.assertEqual([(x.name, x.version, x.dev) for x in oda.parse_pipfile_lock(q, w)],
                         [("urllib3", "1.26.4", False), ("black", "22.1.0", True)])
        self.assertEqual(len(w), 1)

    def test_package_lock_v3_and_v1(self):
        pk = oda.parse_package_lock(os.path.join(PROJ, "package-lock.json"), [])
        got = sorted((x.name, x.version, x.dev) for x in pk)
        self.assertEqual(got, [("@acme/logger", "2.0.0-beta.3", False), ("leftish-pad", "0.3.0", False),
                               ("proto-merge", "1.2.5", False), ("proto-merge", "1.3.0", True)])
        v1 = write(self.d, "package-lock.json", json.dumps({"lockfileVersion": 1, "dependencies": {
            "a": {"version": "1.0.0", "dependencies": {"b": {"version": "2.0.0", "dev": True}}},
            "c": {"version": "file:../c"}}}))
        self.assertEqual(sorted((x.name, x.version) for x in oda.parse_package_lock(v1, [])),
                         [("a", "1.0.0"), ("b", "2.0.0")])

    def test_go_sum_and_go_mod(self):
        s = oda.parse_go_sum(os.path.join(PROJ, "go.sum"), [])
        self.assertEqual(sorted((x.name, x.version) for x in s),
                         [("example.com/acme/router", "1.8.0"), ("example.com/acme/textutil", "0.3.5")])
        m = write(self.d, "go.mod", "module x\n\ngo 1.22\n\nrequire (\n\tgithub.com/a/b v1.2.3\n"
                                    "\tgithub.com/c/d v0.1.0 // indirect\n)\n\nrequire example.com/e v2.0.0+incompatible\n")
        write(self.d, "go.sum", "github.com/old/x v0.0.1 h1:x=\n")
        self.assertEqual([(x.name, x.version) for x in oda.parse_go_mod(m, [])],
                         [("github.com/a/b", "1.2.3"), ("github.com/c/d", "0.1.0"), ("example.com/e", "2.0.0+incompatible")])
        self.assertEqual([os.path.basename(f) for f in oda.discover([self.d], False)], ["go.mod"])


class OfflineAuditTests(unittest.TestCase):
    def test_shipped_example(self):
        code, out, _ = run([PROJ, "--offline", ADV, "--json"])
        rep = json.loads(out)
        got = {(f["package"], f["id"], f["severity"], tuple(f["fixed_in"])) for f in rep["findings"]}
        self.assertEqual(code, 1)
        self.assertEqual(got, {
            ("proto-merge", "DEMO-NPM-2026-0001", "critical", ("1.2.6",)),
            ("acme-templating", "DEMO-PY-2026-0001", "high", ("2.1.3",)),
            ("Acme_HTTP", "DEMO-PY-2026-0002", "medium", ("1.4.0",)),
            ("@acme/logger", "DEMO-NPM-2026-0003", "low", ("2.0.0",)),
            ("example.com/acme/textutil", "DEMO-GO-2026-0001", "unknown", ("0.3.7",)),
        })
        self.assertEqual(rep["packages"], 9)  # the -r include is read once

    def test_fail_on_thresholds_and_ignore(self):
        self.assertEqual(run([PROJ, "--offline", ADV, "--fail-on", "critical"])[0], 1)
        self.assertEqual(run([PROJ, "--offline", ADV, "--fail-on", "critical", "--ignore", "DEMO-NPM-2026-0001"])[0], 0)
        self.assertEqual(run([PROJ, "--offline", ADV, "--fail-on", "none"])[0], 0)
        f = oda.Finding(oda.Package("Go", "m", "1.0.0", "go.sum"), "X", [], "", "unknown", None)
        self.assertTrue(oda.fails([f], "medium"))
        self.assertFalse(oda.fails([f], "high"))

    def test_zip_export_withdrawn_and_aliases(self):
        with tempfile.TemporaryDirectory() as d:
            z = os.path.join(d, "all.zip")
            with zipfile.ZipFile(z, "w") as zf:
                zf.writestr("A.json", json.dumps(advisory("PYSEC-X", "PyPI", "Some.Lib", [{"introduced": "0"}],
                                                          aliases=["CVE-2099-0001"])))
                zf.writestr("B.json", json.dumps(advisory("PYSEC-Y", "PyPI", "some-lib", [{"introduced": "0"}],
                                                          withdrawn="2026-01-01T00:00:00Z")))
            req = write(d, "requirements.txt", "some_lib==0.1\n")
            code, out, _ = run([req, "--offline", z, "--json"])
            self.assertEqual([f["id"] for f in json.loads(out)["findings"]], ["PYSEC-X"])
            self.assertEqual(run([req, "--offline", z, "--ignore", "CVE-2099-0001"])[0], 0)

    def test_sarif_and_no_dev(self):
        code, out, _ = run([PROJ, "--offline", ADV, "--sarif"])
        s = json.loads(out)
        r = s["runs"][0]
        self.assertEqual(s["version"], "2.1.0")
        self.assertEqual(len(r["results"]), 5)
        for res in r["results"]:
            self.assertEqual(r["tool"]["driver"]["rules"][res["ruleIndex"]]["id"], res["ruleId"])
        first = r["results"][0]
        self.assertEqual(first["level"], "error")
        self.assertEqual(first["locations"][0]["physicalLocation"]["region"]["startLine"], 26)
        code, out, _ = run([os.path.join(PROJ, "package-lock.json"), "--offline", ADV, "--no-dev", "--json"])
        self.assertEqual(json.loads(out)["packages"], 3)

    def test_usage_errors(self):
        self.assertEqual(run(["/no/such/path"])[0], 2)
        self.assertEqual(run([PROJ, "--offline", "/no/such/advisories"])[0], 2)
        self.assertEqual(run([PROJ, "--json", "--sarif"])[0], 2)
        with tempfile.TemporaryDirectory() as d:
            self.assertEqual(run([d])[0], 2)


class FakeResponse(io.BytesIO):
    def __enter__(self):
        return self

    def __exit__(self, *a):
        self.close()


class OnlineTests(unittest.TestCase):
    def test_querybatch_pagination_and_detail_fetch(self):
        docs = {"GHSA-1": advisory("GHSA-1", "PyPI", "acme-templating", [{"introduced": "0"}, {"fixed": "2.1.3"}],
                                   severity=[{"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}]),
                "GHSA-2": advisory("GHSA-2", "PyPI", "acme-templating", [{"introduced": "2.0"}, {"fixed": "2.2"}])}
        calls = []

        def opener(req, timeout=None):
            calls.append((req.get_method(), req.full_url, json.loads(req.data) if req.data else None))
            if req.full_url == oda.QUERYBATCH:
                body = json.loads(req.data)
                q = body["queries"][0]
                if "page_token" not in q:
                    return FakeResponse(json.dumps({"results": [{"vulns": [{"id": "GHSA-1"}], "next_page_token": "t"},
                                                                {}]}).encode())
                return FakeResponse(json.dumps({"results": [{"vulns": [{"id": "GHSA-2"}]}]}).encode())
            return FakeResponse(json.dumps(docs[req.full_url.rsplit("/", 1)[1]]).encode())

        with tempfile.TemporaryDirectory() as d:
            req = write(d, "requirements.txt", "acme-templating==2.1.0\nother==1.0\n")
            code, out, _ = run([req, "--json"], opener=opener)
        rep = json.loads(out)
        self.assertEqual(code, 1)
        self.assertEqual(sorted(f["id"] for f in rep["findings"]), ["GHSA-1", "GHSA-2"])
        first = calls[0][2]["queries"]
        self.assertEqual(first[0], {"package": {"name": "acme-templating", "ecosystem": "PyPI"}, "version": "2.1.0"})
        self.assertEqual(calls[1][2]["queries"][0]["page_token"], "t")
        self.assertEqual([c[1] for c in calls[2:]], [oda.VULN_URL + "GHSA-1", oda.VULN_URL + "GHSA-2"])
        self.assertEqual(rep["findings"][0]["severity"], "critical")

    def test_network_error_is_exit_2(self):
        import urllib.error

        def opener(req, timeout=None):
            raise urllib.error.URLError("no route")

        with tempfile.TemporaryDirectory() as d:
            req = write(d, "requirements.txt", "x==1.0\n")
            code, _, err = run([req], opener=opener)
        self.assertEqual(code, 2)
        self.assertIn("could not query OSV", err)


if __name__ == "__main__":
    unittest.main()
