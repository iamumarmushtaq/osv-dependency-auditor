"""osv-dependency-auditor: check pinned Python, npm and Go dependencies against OSV advisories, online or fully offline."""
from __future__ import annotations

import argparse
import fnmatch
import json
import math
import os
import re
import sys
import urllib.error
import urllib.request
import zipfile
from dataclasses import dataclass, field

__version__ = "0.1.0"

QUERYBATCH = "https://api.osv.dev/v1/querybatch"
VULN_URL = "https://api.osv.dev/v1/vulns/"
VIEW_URL = "https://osv.dev/vulnerability/"
INFO_URI = "https://github.com/iamumarmushtaq/osv-dependency-auditor"
USER_AGENT = f"osv-dependency-auditor/{__version__}"
SEVERITIES = ["unknown", "low", "medium", "high", "critical"]
FAIL_RANK = {"none": 99, "low": 1, "medium": 2, "high": 3, "critical": 4}
UNKNOWN_RANK = 2  # an advisory with no severity data is treated like a medium for --fail-on
SKIP_DIRS = {".git", "node_modules", ".venv", "venv", "__pycache__", ".tox", "vendor", "site-packages", "dist", "build"}
MANIFESTS = ("requirements.txt", "requirements-dev.txt", "requirements_dev.txt", "poetry.lock", "Pipfile.lock",
             "package-lock.json", "npm-shrinkwrap.json", "go.mod", "go.sum")


class UsageError(Exception):
    pass


class FetchError(Exception):
    pass


@dataclass
class Package:
    ecosystem: str
    name: str
    version: str
    source: str
    line: int | None = None
    dev: bool = False

    @property
    def key(self) -> tuple[str, str]:
        return self.ecosystem, normalize_name(self.ecosystem, self.name)


@dataclass
class Finding:
    package: Package
    vuln_id: str
    aliases: list[str]
    summary: str
    severity: str
    score: float | None
    fixed: list[str] = field(default_factory=list)

    def as_dict(self) -> dict:
        p = self.package
        return {"ecosystem": p.ecosystem, "package": p.name, "version": p.version, "file": p.source, "line": p.line,
                "dev": p.dev, "id": self.vuln_id, "aliases": self.aliases, "summary": self.summary,
                "severity": self.severity, "cvss_score": self.score, "fixed_in": self.fixed,
                "url": VIEW_URL + self.vuln_id}


def normalize_name(ecosystem: str, name: str) -> str:
    if ecosystem == "PyPI":
        return re.sub(r"[-_.]+", "-", name).lower()
    return name


# ---------------------------------------------------------------- version ordering
_PEP440 = re.compile(r"""
    ^\s*v?
    (?:(?P<epoch>\d+)!)?
    (?P<release>\d+(?:\.\d+)*)
    (?P<pre>[-_.]?(?P<pre_l>alpha|a|beta|b|preview|pre|c|rc)[-_.]?(?P<pre_n>\d+)?)?
    (?P<post>(?:-(?P<post_n1>\d+))|(?:[-_.]?(?P<post_l>post|rev|r)[-_.]?(?P<post_n2>\d+)?))?
    (?P<dev>[-_.]?dev[-_.]?(?P<dev_n>\d+)?)?
    (?:\+(?P<local>[a-z0-9]+(?:[-_.][a-z0-9]+)*))?
    \s*$""", re.VERBOSE | re.IGNORECASE)
_PRE_RANK = {"a": 0, "alpha": 0, "b": 1, "beta": 1, "c": 2, "rc": 2, "pre": 2, "preview": 2}


def pep440_key(version: str) -> tuple:
    """Sort key for PEP 440 versions (epoch, release, pre, post, dev, local), same order as `packaging`."""
    m = _PEP440.match(version)
    if not m:
        raise ValueError(f"not a PEP 440 version: {version!r}")
    release = [int(x) for x in m.group("release").split(".")]
    while len(release) > 1 and release[-1] == 0:
        release.pop()
    pre_l, post, dev = m.group("pre_l"), m.group("post"), m.group("dev")
    if pre_l is None and post is None and dev is not None:
        pre = (-1, 0, 0)  # 1.0.dev1 sorts before 1.0a1
    elif pre_l is None:
        pre = (1, 0, 0)
    else:
        pre = (0, _PRE_RANK[pre_l.lower()], int(m.group("pre_n") or 0))
    post_key = (-1,) if post is None else (0, int(m.group("post_n1") or m.group("post_n2") or 0))
    dev_key = (1,) if dev is None else (0, int(m.group("dev_n") or 0))
    local = m.group("local")
    local_key = (0,) if local is None else (1,) + tuple(
        (1, int(p), "") if p.isdigit() else (0, 0, p.lower()) for p in re.split(r"[-_.]", local))
    return int(m.group("epoch") or 0), tuple(release), pre, post_key, dev_key, local_key


_SEMVER = re.compile(r"^\s*[v=]?(\d+)(?:\.(\d+))?(?:\.(\d+))?(?:-([0-9A-Za-z.-]+))?(?:\+([0-9A-Za-z.-]+))?\s*$")


def semver_key(version: str) -> tuple:
    """Sort key for SemVer 2.0 (also Go's vX.Y.Z and pseudo-versions). Build metadata is ignored."""
    m = _SEMVER.match(version)
    if not m:
        raise ValueError(f"not a SemVer version: {version!r}")
    core = tuple(int(m.group(i) or 0) for i in (1, 2, 3))
    pre = m.group(4)
    if pre is None:
        return core + ((1,),)
    ids = tuple((0, int(p), "") if p.isdigit() else (1, 0, p) for p in pre.split("."))
    return core + ((0,) + ids,)


def version_key(ecosystem: str, version: str) -> tuple:
    return pep440_key(version) if ecosystem == "PyPI" else semver_key(version)


# ---------------------------------------------------------------- OSV range evaluation
def _event_key(ecosystem: str, event: dict):
    (kind, value), = [(k, v) for k, v in event.items() if k in ("introduced", "fixed", "last_affected", "limit")]
    if kind == "introduced" and value == "0":
        return (0,), kind, value
    return (1, version_key(ecosystem, value)), kind, value


def affected_by(ecosystem: str, version: str, affected: dict) -> tuple[bool, list[str]]:
    """Is `version` inside this OSV `affected` entry? Returns (hit, fixed versions above it)."""
    try:
        vkey = (1, version_key(ecosystem, version))
    except ValueError:
        return False, []
    explicit = affected.get("versions") or []
    hit = version in explicit
    fixed: list[str] = []
    for rng in affected.get("ranges") or []:
        if rng.get("type") not in ("ECOSYSTEM", "SEMVER"):
            continue
        events = []
        for ev in rng.get("events") or []:
            try:
                events.append(_event_key(ecosystem, ev))
            except (ValueError, TypeError):
                continue
        # OSV spec: walk the events in version order; introduced opens, fixed / last_affected close
        events.sort(key=lambda e: e[0])
        inside = False
        for key, kind, _ in events:
            if kind == "introduced" and vkey >= key:
                inside = True
            elif kind == "fixed" and vkey >= key:
                inside = False
            elif kind == "last_affected" and vkey > key:
                inside = False
        if inside:
            hit = True
            # the event that closes the window this version sits in, if it is a fix
            nxt = next(((kind, v) for k, kind, v in events if k > vkey and kind in ("fixed", "last_affected")), None)
            if nxt and nxt[0] == "fixed":
                fixed.append(nxt[1])
    fixed = sorted(set(fixed), key=lambda v: version_key(ecosystem, v))
    return hit, fixed


# ---------------------------------------------------------------- severity
_CVSS3 = {
    "AV": {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2}, "AC": {"L": 0.77, "H": 0.44},
    "UI": {"N": 0.85, "R": 0.62}, "C": {"H": 0.56, "L": 0.22, "N": 0.0},
}


def _roundup(x: float) -> float:
    i = round(x * 100000)
    return i / 100000.0 if i % 10000 == 0 else (math.floor(i / 10000) + 1) / 10.0


def cvss3_score(vector: str) -> float | None:
    """Base score of a CVSS v3.0/v3.1 vector (FIRST specification, section 7)."""
    parts = dict(p.split(":", 1) for p in vector.split("/")[1:] if ":" in p)
    if not vector.startswith("CVSS:3"):
        return None
    try:
        scope_changed = parts["S"] == "C"
        av, ac, ui = _CVSS3["AV"][parts["AV"]], _CVSS3["AC"][parts["AC"]], _CVSS3["UI"][parts["UI"]]
        pr = {"N": 0.85, "L": 0.68 if scope_changed else 0.62, "H": 0.5 if scope_changed else 0.27}[parts["PR"]]
        c, i, a = (_CVSS3["C"][parts[k]] for k in ("C", "I", "A"))
    except KeyError:
        return None
    iss = 1 - (1 - c) * (1 - i) * (1 - a)
    impact = 7.52 * (iss - 0.029) - 3.25 * (iss - 0.02) ** 15 if scope_changed else 6.42 * iss
    exploit = 8.22 * av * ac * pr * ui
    if impact <= 0:
        return 0.0
    total = 1.08 * (impact + exploit) if scope_changed else impact + exploit
    return _roundup(min(total, 10.0))


def rating(score: float) -> str:
    if score >= 9.0:
        return "critical"
    if score >= 7.0:
        return "high"
    if score >= 4.0:
        return "medium"
    return "low" if score > 0 else "unknown"


def severity_of(vuln: dict, affected: dict | None = None) -> tuple[str, float | None]:
    best = None
    for sev in vuln.get("severity") or []:
        if str(sev.get("type", "")).startswith("CVSS_V3"):
            s = cvss3_score(str(sev.get("score", "")))
            if s is not None and (best is None or s > best):
                best = s
    if best is not None:
        return rating(best), best
    for src in (vuln.get("database_specific") or {}, (affected or {}).get("ecosystem_specific") or {},
                (affected or {}).get("database_specific") or {}):
        label = str(src.get("severity", "")).lower()
        label = {"moderate": "medium", "important": "high"}.get(label, label)
        if label in SEVERITIES:
            return label, None
    return "unknown", None


# ---------------------------------------------------------------- manifest parsers
def _line_of(text: str, needle: str) -> int | None:
    i = text.find(needle)
    return text.count("\n", 0, i) + 1 if i >= 0 else None


_REQ = re.compile(r"^([A-Za-z0-9][A-Za-z0-9._-]*)\s*(\[[^\]]*\])?\s*(===|==)\s*([A-Za-z0-9.!+_-]+)\s*(?:;.*)?$")
_REQ_NAME = re.compile(r"^([A-Za-z0-9][A-Za-z0-9._-]*)")


def parse_requirements(path: str, warnings: list[str], seen: set[str] | None = None) -> list[Package]:
    seen = seen if seen is not None else set()
    real = os.path.realpath(path)
    if real in seen:
        return []
    seen.add(real)
    with open(path, encoding="utf-8", errors="replace") as fh:
        raw_lines = fh.read().splitlines()
    pkgs, buf, start = [], "", 0
    for no, raw in enumerate(raw_lines, 1):
        if not buf:
            start = no
        line = raw.split(" #", 1)[0].rstrip() if not raw.lstrip().startswith("#") else ""
        if line.endswith("\\"):
            buf += line[:-1] + " "
            continue
        line = (buf + line).strip()
        buf = ""
        if not line:
            continue
        if line.startswith(("-r ", "--requirement ", "-r", "--requirement=")):
            ref = re.sub(r"^(-r|--requirement)[= ]?\s*", "", line).strip()
            sub = os.path.join(os.path.dirname(path), ref)
            if os.path.isfile(sub):
                pkgs += parse_requirements(sub, warnings, seen)
            else:
                warnings.append(f"{path}:{start}: included file {ref} not found")
            continue
        if line.startswith("-"):
            continue  # -c, -e, --index-url and friends
        spec = re.sub(r"\s--hash[= ]\S+", "", line)
        m = _REQ.match(spec)
        if m and "*" not in m.group(4):
            pkgs.append(Package("PyPI", m.group(1), m.group(4), path, start))
        else:
            name = _REQ_NAME.match(spec)
            warnings.append(f"{path}:{start}: {name.group(1) if name else spec[:40]} is not pinned with ==, skipped")
    return pkgs


def parse_poetry_lock(path: str, warnings: list[str]) -> list[Package]:
    pkgs, cur, in_pkg = [], {}, False
    with open(path, encoding="utf-8", errors="replace") as fh:
        lines = fh.read().splitlines()

    def flush():
        if cur.get("name") and cur.get("version"):
            pkgs.append(Package("PyPI", cur["name"], cur["version"], path, cur.get("line"),
                                cur.get("category") == "dev"))

    for no, line in enumerate(lines, 1):
        s = line.strip()
        if s == "[[package]]":
            flush()
            cur, in_pkg = {}, True
        elif s.startswith("["):
            in_pkg = False
        elif in_pkg:
            m = re.match(r'^(name|version|category)\s*=\s*"([^"]*)"', s)
            if m:
                cur[m.group(1)] = m.group(2)
                if m.group(1) == "name":
                    cur["line"] = no
    flush()
    return pkgs


def parse_pipfile_lock(path: str, warnings: list[str]) -> list[Package]:
    with open(path, encoding="utf-8") as fh:
        text = fh.read()
    try:
        data = json.loads(text)
    except ValueError as exc:
        raise UsageError(f"{path}: invalid JSON ({exc})") from exc
    pkgs = []
    for section in ("default", "develop"):
        for name, info in (data.get(section) or {}).items():
            ver = str((info or {}).get("version", ""))
            if ver.startswith("=="):
                pkgs.append(Package("PyPI", name, ver[2:], path, _line_of(text, f'"{name}": {{'), section == "develop"))
            else:
                warnings.append(f"{path}: {name} has no pinned version, skipped")
    return pkgs


def parse_package_lock(path: str, warnings: list[str]) -> list[Package]:
    with open(path, encoding="utf-8") as fh:
        text = fh.read()
    try:
        data = json.loads(text)
    except ValueError as exc:
        raise UsageError(f"{path}: invalid JSON ({exc})") from exc
    found: dict[tuple[str, str], Package] = {}
    packages = data.get("packages")
    if isinstance(packages, dict):  # lockfileVersion 2 and 3
        for key, info in packages.items():
            if not key or not isinstance(info, dict) or info.get("link") or "node_modules/" not in key:
                continue
            name = key.rsplit("node_modules/", 1)[1]
            ver = info.get("version")
            if ver and _SEMVER.match(ver):
                found.setdefault((name, ver), Package("npm", name, ver, path, _line_of(text, f'"{key}"'),
                                                      bool(info.get("dev"))))
    else:  # lockfileVersion 1
        def walk(deps: dict) -> None:
            for name, info in (deps or {}).items():
                ver = (info or {}).get("version", "")
                if _SEMVER.match(ver):
                    found.setdefault((name, ver), Package("npm", name, ver, path, _line_of(text, f'"{name}": {{'),
                                                          bool(info.get("dev"))))
                walk(info.get("dependencies"))
        walk(data.get("dependencies"))
    return list(found.values())


def parse_go_mod(path: str, warnings: list[str]) -> list[Package]:
    pkgs, in_block = [], False
    with open(path, encoding="utf-8", errors="replace") as fh:
        for no, raw in enumerate(fh, 1):
            line = raw.split("//", 1)[0].strip()
            if line.startswith("require ("):
                in_block = True
                continue
            if in_block and line == ")":
                in_block = False
                continue
            m = re.match(r"^(?:require\s+)?(\S+)\s+(v\S+)$", line) if (in_block or line.startswith("require ")) else None
            if m:
                pkgs.append(Package("Go", m.group(1), m.group(2).lstrip("v"), path, no))
    return pkgs


def parse_go_sum(path: str, warnings: list[str]) -> list[Package]:
    found: dict[tuple[str, str], Package] = {}
    with open(path, encoding="utf-8", errors="replace") as fh:
        for no, raw in enumerate(fh, 1):
            parts = raw.split()
            if len(parts) != 3:
                continue
            mod, ver = parts[0], parts[1].removesuffix("/go.mod")
            ver = ver.lstrip("v")
            found.setdefault((mod, ver), Package("Go", mod, ver, path, no))
    return list(found.values())


PARSERS = {"poetry.lock": parse_poetry_lock, "Pipfile.lock": parse_pipfile_lock,
           "package-lock.json": parse_package_lock, "npm-shrinkwrap.json": parse_package_lock,
           "go.mod": parse_go_mod, "go.sum": parse_go_sum}


def parse_manifest(path: str, warnings: list[str], seen: set[str] | None = None) -> list[Package]:
    """Parse one file. `seen` is shared between requirements files so `-r` includes are read once."""
    base = os.path.basename(path)
    if base in PARSERS:
        return PARSERS[base](path, warnings)
    if base.endswith(".txt") or base.endswith(".in"):
        return parse_requirements(path, warnings, seen)
    raise UsageError(f"{path}: unsupported file (expected one of {', '.join(MANIFESTS)} or *.txt)")


def discover(paths: list[str], recursive: bool) -> list[str]:
    out = []
    for p in paths:
        if os.path.isfile(p):
            out.append(p)
            continue
        if not os.path.isdir(p):
            raise UsageError(f"{p}: no such file or folder")
        for dirpath, dirnames, filenames in os.walk(p):
            dirnames[:] = sorted(d for d in dirnames if d not in SKIP_DIRS) if recursive else []
            names = set(filenames)
            for f in sorted(filenames):
                if f == "go.sum" and "go.mod" in names:
                    continue  # go.mod is the real requirement set; go.sum also lists old graph entries
                if f in MANIFESTS or fnmatch.fnmatch(f, "requirements*.txt"):
                    out.append(os.path.join(dirpath, f))
    return out


# ---------------------------------------------------------------- advisory sources
class OfflineDB:
    """OSV JSON advisories from folders, single files or the per-ecosystem all.zip exports."""

    def __init__(self, paths: list[str]):
        self.index: dict[tuple[str, str], list[dict]] = {}
        self.count = 0
        for path in paths:
            if os.path.isdir(path):
                for dirpath, _, files in os.walk(path):
                    for f in sorted(files):
                        if f.endswith(".json"):
                            with open(os.path.join(dirpath, f), encoding="utf-8") as fh:
                                self._add(fh.read(), os.path.join(dirpath, f))
            elif zipfile.is_zipfile(path):
                with zipfile.ZipFile(path) as zf:
                    for name in zf.namelist():
                        if name.endswith(".json"):
                            self._add(zf.read(name).decode("utf-8"), f"{path}:{name}")
            elif os.path.isfile(path):
                with open(path, encoding="utf-8") as fh:
                    self._add(fh.read(), path)
            else:
                raise UsageError(f"advisory source {path} does not exist")

    def _add(self, text: str, where: str) -> None:
        try:
            doc = json.loads(text)
        except ValueError as exc:
            raise UsageError(f"{where}: not valid JSON ({exc})") from exc
        docs = doc if isinstance(doc, list) else [doc]
        for v in docs:
            if not isinstance(v, dict) or not v.get("id") or v.get("withdrawn"):
                continue
            self.count += 1
            keys = set()
            for aff in v.get("affected") or []:
                pkg = aff.get("package") or {}
                eco = str(pkg.get("ecosystem", "")).split(":", 1)[0]
                if pkg.get("name"):
                    keys.add((eco, normalize_name(eco, pkg["name"])))
            for k in keys:
                self.index.setdefault(k, []).append(v)

    def lookup(self, packages: list[Package]) -> dict[int, list[dict]]:
        return {i: self.index.get(p.key, []) for i, p in enumerate(packages)}


class OnlineDB:
    """OSV.dev: one querybatch call per 1000 packages, then each advisory fetched once."""

    def __init__(self, opener=None, timeout: float = 30.0):
        self.opener = opener or urllib.request.urlopen
        self.timeout = timeout
        self.cache: dict[str, dict] = {}
        self.calls = 0

    def _request(self, url: str, payload: dict | None = None) -> dict:
        data = json.dumps(payload).encode() if payload is not None else None
        req = urllib.request.Request(url, data=data, method="POST" if data else "GET",
                                     headers={"User-Agent": USER_AGENT, "Content-Type": "application/json"})
        self.calls += 1
        try:
            with self.opener(req, timeout=self.timeout) as resp:
                return json.loads(resp.read().decode("utf-8"))
        except urllib.error.HTTPError as exc:
            raise FetchError(f"OSV API answered HTTP {exc.code} for {url}") from exc
        except (urllib.error.URLError, OSError, ValueError) as exc:
            raise FetchError(f"could not query OSV ({getattr(exc, 'reason', exc)})") from exc

    def lookup(self, packages: list[Package]) -> dict[int, list[dict]]:
        ids: dict[int, list[str]] = {i: [] for i in range(len(packages))}
        pending = [(i, None) for i in range(len(packages))]
        while pending:
            batch, pending = pending[:1000], pending[1000:]
            queries = []
            for i, token in batch:
                p = packages[i]
                q = {"package": {"name": p.name, "ecosystem": p.ecosystem}, "version": p.version}
                if token:
                    q["page_token"] = token
                queries.append(q)
            results = self._request(QUERYBATCH, {"queries": queries}).get("results") or []
            for (i, _), res in zip(batch, results):
                ids[i] += [v["id"] for v in (res or {}).get("vulns") or [] if v.get("id")]
                if (res or {}).get("next_page_token"):
                    pending.append((i, res["next_page_token"]))
        out = {}
        for i, vids in ids.items():
            out[i] = []
            for vid in dict.fromkeys(vids):
                if vid not in self.cache:
                    self.cache[vid] = self._request(VULN_URL + vid)
                out[i].append(self.cache[vid])
        return out


# ---------------------------------------------------------------- audit
def audit(packages: list[Package], db, ignore: set[str]) -> tuple[list[Finding], list[str]]:
    findings, notes = [], []
    hits = db.lookup(packages)
    for i, p in enumerate(packages):
        try:
            version_key(p.ecosystem, p.version)
        except ValueError:
            notes.append(f"{p.source}: {p.name} {p.version} has a version this tool cannot order; check it by hand")
            continue
        for v in hits.get(i, []):
            vid = v["id"]
            if vid in ignore or ignore & set(v.get("aliases") or []):
                continue
            matched, fixed = None, []
            for aff in v.get("affected") or []:
                pkg = aff.get("package") or {}
                eco = str(pkg.get("ecosystem", "")).split(":", 1)[0]
                if (eco, normalize_name(eco, pkg.get("name", ""))) != p.key:
                    continue
                hit, fx = affected_by(p.ecosystem, p.version, aff)
                if hit:
                    matched, fixed = aff, fixed + fx
            if matched is None:
                continue
            sev, score = severity_of(v, matched)
            findings.append(Finding(p, vid, sorted(v.get("aliases") or []), v.get("summary") or
                                    (v.get("details") or "").split("\n", 1)[0][:160], sev, score,
                                    sorted(set(fixed), key=lambda x: version_key(p.ecosystem, x))))
    findings.sort(key=lambda f: (-SEVERITIES.index(f.severity), f.package.source, f.package.name, f.vuln_id))
    return findings, notes


def fails(findings: list[Finding], threshold: str) -> bool:
    need = FAIL_RANK[threshold]
    return any((UNKNOWN_RANK if f.severity == "unknown" else SEVERITIES.index(f.severity)) >= need for f in findings)


# ---------------------------------------------------------------- output
def render_text(findings, packages, files, warnings, notes, mode) -> str:
    out = [f"Audited {len(packages)} pinned package(s) from {len(files)} file(s) against OSV ({mode})"]
    for w in warnings + notes:
        out.append(f"  note: {w}")
    if not findings:
        out.append("No known vulnerabilities.")
        return "\n".join(out)
    out.append("")
    for f in findings:
        p = f.package
        score = f" {f.score}" if f.score is not None else ""
        fix = f"fix: upgrade to {f.fixed[0]}" if f.fixed else "no fixed version listed"
        alias = f" ({', '.join(f.aliases)})" if f.aliases else ""
        out.append(f"{f.severity.upper():<8}{score:<5} {p.ecosystem}/{p.name} {p.version}  {f.vuln_id}{alias}")
        out.append(f"              {f.summary}")
        out.append(f"              {fix}   [{p.source}:{p.line or '?'}]")
    by = {s: sum(f.severity == s for f in findings) for s in reversed(SEVERITIES)}
    pkgs = len({(f.package.ecosystem, f.package.name, f.package.version) for f in findings})
    out.append(f"\n{len(findings)} advisory match(es) in {pkgs} package(s): "
               + ", ".join(f"{n} {s}" for s, n in by.items() if n))
    return "\n".join(out)


def to_sarif(findings: list[Finding]) -> dict:
    rules, index = [], {}
    for f in findings:
        if f.vuln_id not in index:
            index[f.vuln_id] = len(rules)
            rules.append({
                "id": f.vuln_id, "name": f.vuln_id.replace("-", ""),
                "shortDescription": {"text": f.summary or f.vuln_id},
                "helpUri": VIEW_URL + f.vuln_id,
                "help": {"text": f"Upgrade to {f.fixed[0]} or later." if f.fixed else "No fixed version is listed."},
                "properties": {"tags": ["security", "dependency", f.package.ecosystem],
                               "security-severity": str(f.score if f.score is not None else
                                                        {"critical": 9.5, "high": 7.5, "medium": 5.0, "low": 2.0,
                                                         "unknown": 5.0}[f.severity])},
            })
    results = []
    for f in findings:
        loc = {"artifactLocation": {"uri": f.package.source.replace(os.sep, "/")}}
        if f.package.line:
            loc["region"] = {"startLine": f.package.line}
        results.append({
            "ruleId": f.vuln_id, "ruleIndex": index[f.vuln_id],
            "level": "error" if f.severity in ("high", "critical") else "warning" if f.severity != "low" else "note",
            "message": {"text": f"{f.package.name} {f.package.version} is affected by {f.vuln_id}"
                                + (f"; fixed in {f.fixed[0]}" if f.fixed else "")},
            "locations": [{"physicalLocation": loc}],
        })
    return {"$schema": "https://json.schemastore.org/sarif-2.1.0.json", "version": "2.1.0",
            "runs": [{"tool": {"driver": {"name": "osv-dependency-auditor", "version": __version__,
                                          "informationUri": INFO_URI, "rules": rules}},
                      "results": results}]}


def read_ignore(path: str | None) -> set[str]:
    if not path:
        return set()
    try:
        with open(path, encoding="utf-8") as fh:
            return {ln.split("#", 1)[0].strip() for ln in fh if ln.split("#", 1)[0].strip()}
    except OSError as exc:
        raise UsageError(f"cannot read {path}: {exc.strerror}") from exc


def main(argv: list[str] | None = None, opener=None) -> int:
    p = argparse.ArgumentParser(prog="osv-dependency-auditor", description=__doc__)
    p.add_argument("paths", nargs="*", default=["."], help="lockfiles / requirements files or folders (default: .)")
    p.add_argument("--offline", action="append", metavar="PATH",
                   help="OSV advisories: folder of JSON, one JSON file or an ecosystem all.zip (repeatable); "
                        "without it the OSV.dev API is used")
    p.add_argument("-r", "--recursive", action="store_true", help="look for manifests in sub-folders too")
    p.add_argument("--fail-on", choices=list(FAIL_RANK), default="low",
                   help="lowest severity that makes the run fail (default low; unknown counts as medium)")
    p.add_argument("--ignore", action="append", default=[], metavar="ID", help="advisory ID or alias to skip")
    p.add_argument("--ignore-file", help="file of advisory IDs to skip, one per line")
    p.add_argument("--no-dev", action="store_true", help="skip packages marked as dev-only in lockfiles")
    p.add_argument("--json", action="store_true", help="JSON report")
    p.add_argument("--sarif", action="store_true", help="SARIF 2.1.0 report")
    p.add_argument("--timeout", type=float, default=30.0, help="seconds per API request (default 30)")
    p.add_argument("--version", action="version", version=__version__)
    a = p.parse_args(argv)
    try:
        if a.json and a.sarif:
            raise UsageError("choose one of --json and --sarif")
        files = discover(a.paths, a.recursive)
        if not files:
            raise UsageError("no supported dependency files found")
        warnings: list[str] = []
        packages: list[Package] = []
        seen: set[str] = set()
        for f in files:
            packages += parse_manifest(f, warnings, seen)
        if a.no_dev:
            packages = [pk for pk in packages if not pk.dev]
        ignore = set(a.ignore) | read_ignore(a.ignore_file)
        if a.offline:
            db, mode = OfflineDB(a.offline), "offline"
            mode += f", {db.count} advisories"
        else:
            db, mode = OnlineDB(opener, a.timeout), "api.osv.dev"
        findings, notes = audit(packages, db, ignore)
    except (UsageError, FetchError) as exc:
        print(f"osv-dependency-auditor: {exc}", file=sys.stderr)
        return 2
    if a.sarif:
        print(json.dumps(to_sarif(findings), indent=2))
    elif a.json:
        print(json.dumps({"mode": mode, "files": files, "packages": len(packages), "warnings": warnings + notes,
                          "findings": [f.as_dict() for f in findings]}, indent=2))
    else:
        print(render_text(findings, packages, files, warnings, notes, mode))
    return 1 if fails(findings, a.fail_on) else 0


if __name__ == "__main__":
    raise SystemExit(main())
