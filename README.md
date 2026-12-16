# osv-dependency-auditor

[![CI](https://github.com/iamumarmushtaq/osv-dependency-auditor/actions/workflows/ci.yml/badge.svg)](https://github.com/iamumarmushtaq/osv-dependency-auditor/actions/workflows/ci.yml) [![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/iamumarmushtaq/osv-dependency-auditor/badge)](https://scorecard.dev/viewer/?uri=github.com/iamumarmushtaq/osv-dependency-auditor) ![Python 3.10+](https://img.shields.io/badge/python-3.10%2B-3776AB?logo=python&logoColor=white) ![Dependencies: none](https://img.shields.io/badge/dependencies-none-brightgreen) [![License: MIT](https://img.shields.io/badge/license-MIT-blue)](LICENSE)

**Check pinned Python, npm and Go dependencies against OSV advisories, online via OSV.dev or fully offline.**

Reads the exact versions your project locks (`requirements*.txt`, `poetry.lock`, `Pipfile.lock`, `package-lock.json` v1/v2/v3, `go.mod`, `go.sum`) and checks each one against the OSV vulnerability database. Online it sends one `querybatch` request per 1,000 packages to the free OSV.dev API (following page tokens) and fetches each matching advisory once. Offline it evaluates the advisories itself from a folder of OSV JSON files or the per-ecosystem `all.zip` exports, using the OSV range rules (`introduced` / `fixed` / `last_affected`, explicit version lists) with its own PEP 440 and SemVer ordering. Every match comes with a severity (CVSS v3 base score computed from the vector, or the database's own label), the advisory ID and aliases, and the version that fixes it. Output is text, JSON or SARIF 2.1.0, and `--fail-on` sets the severity that breaks the build.

## Run

No install and no third-party packages. Python 3.10 or newer:

```bash
python3 osv_dependency_auditor.py examples/project --offline examples/advisories
```

More ways to use it:

```bash
python3 osv_dependency_auditor.py                                   # manifests in the current folder, online
python3 osv_dependency_auditor.py . -r --fail-on high               # whole repo; fail only on high/critical
python3 osv_dependency_auditor.py requirements.txt package-lock.json --json
python3 osv_dependency_auditor.py . -r --sarif > osv.sarif          # upload to GitHub code scanning
curl -sSLO https://osv-vulnerabilities.storage.googleapis.com/PyPI/all.zip
python3 osv_dependency_auditor.py . --offline all.zip               # air-gapped, no network
python3 osv_dependency_auditor.py . --ignore GHSA-xxxx-xxxx-xxxx --ignore-file .osvignore --no-dev
```

Or install it as a command with `pip install git+https://github.com/iamumarmushtaq/osv-dependency-auditor` and run `osv-dependency-auditor`.

## Sample output

```console
$ python3 osv_dependency_auditor.py examples/project --offline examples/advisories
Audited 9 pinned package(s) from 4 file(s) against OSV (offline, 7 advisories)
  note: examples/project/requirements.txt:5: requests is not pinned with ==, skipped

CRITICAL 9.8  npm/proto-merge 1.2.5  DEMO-NPM-2026-0001
              Prototype pollution in deep merge
              fix: upgrade to 1.2.6   [examples/project/package-lock.json:26]
HIGH     7.5  PyPI/acme-templating 2.1.0  DEMO-PY-2026-0001
              Template sandbox escape through crafted filters
              fix: upgrade to 2.1.3   [examples/project/requirements.txt:3]
MEDIUM        PyPI/Acme_HTTP 1.4.0rc1  DEMO-PY-2026-0002
              Proxy credentials logged at debug level
              fix: upgrade to 1.4.0   [examples/project/requirements.txt:4]
LOW      1.8  npm/@acme/logger 2.0.0-beta.3  DEMO-NPM-2026-0003
              Log injection through unescaped newlines in pre-release builds
              fix: upgrade to 2.0.0   [examples/project/package-lock.json:16]
UNKNOWN       Go/example.com/acme/textutil 0.3.5  DEMO-GO-2026-0001
              Infinite loop on malformed UTF-8 input
              fix: upgrade to 0.3.7   [examples/project/go.sum:1]

5 advisory match(es) in 5 package(s): 1 critical, 1 high, 1 medium, 1 low, 1 unknown
```

## What it understands

- `requirements*.txt`: `==`/`===` pins with extras, environment markers, `--hash` and `\` continuations; follows `-r` includes once; reports unpinned lines as notes instead of guessing
- `poetry.lock`, `Pipfile.lock` (default and develop), `package-lock.json` / `npm-shrinkwrap.json` (v2/v3 `packages` map with nested `node_modules`, and v1 `dependencies`), `go.mod` `require` lines; `go.sum` is used when there is no `go.mod` next to it, because it also lists old graph entries
- PyPI names are normalised (PEP 503) on both sides; npm and Go names are exact
- Version ordering: PEP 440 (epochs, pre/post/dev releases, local versions) for PyPI and SemVer 2.0 (pre-release precedence, build metadata ignored, Go pseudo-versions) for npm and Go
- OSV ranges of type `ECOSYSTEM` and `SEMVER` with several windows per range; `GIT` ranges are skipped; withdrawn advisories are ignored
- Severity: highest CVSS v3.x base score in the record (computed with the FIRST formula), else the database's label (`MODERATE` becomes medium), else `unknown`, which counts as medium for `--fail-on`
- The fixed version shown is the one that closes the window your version is in

## Exit codes

| Code | Meaning |
| :--- | :--- |
| `0` | No advisory at or above `--fail-on` (default `low`) |
| `1` | At least one advisory at or above `--fail-on` |
| `2` | Usage error, unreadable file or advisory source, or OSV.dev could not be reached |

## Scope

Online mode sends package names and versions (never your code) to api.osv.dev; offline mode sends nothing. The packages and advisories in `examples/` are fictional fixtures (IDs start with `DEMO-`) shaped like real OSV records, so the demo runs offline and does not make claims about real packages. A clean report only means no *known* advisory matches the versions you pinned.

## Tests

```bash
python3 -m unittest discover -s tests -v
```

CI runs the tests on Python 3.10 to 3.13, and an OpenSSF Scorecard workflow checks the repo's supply-chain hygiene every week.

## License

[MIT](LICENSE) © 2026 Umar Mushtaq
