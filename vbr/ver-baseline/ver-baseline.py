#!/usr/bin/env python3
"""vbr-baseline: export, approve and compare security-relevant Veeam B&R settings via REST API."""

import argparse
import csv
import getpass
import hashlib
import json
import os
import re
import shutil
import socket
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

import requests
import urllib3
from requests.adapters import HTTPAdapter


VERSION = "1.0.0"
SEVERITY_RANK = {"Critical": 0, "High": 1, "Medium": 2, "Info": 3}

CATEGORIES = [
    {"name": "SecuritySettings",    "path": "/api/v1/security/settings", "severity": "Critical", "single": True},
    {"name": "Users",               "path": "/api/v1/security/users", "severity": "Critical"},
    {"name": "Roles",               "path": "/api/v1/security/roles", "severity": "Critical"},
    {"name": "Applications",        "path": "/api/v1/security/applications", "severity": "Critical"},
    {"name": "Credentials",         "path": "/api/v1/credentials", "severity": "Critical"},
    {"name": "CloudCredentials",    "path": "/api/v1/cloudCredentials", "severity": "Critical"},
    {"name": "EncryptionPasswords", "path": "/api/v1/encryptionPasswords", "severity": "Critical"},
    {"name": "KmsServers",          "path": "/api/v1/kmsServers", "severity": "Critical"},
    {"name": "ConfigBackup",        "path": "/api/v1/configBackup", "severity": "Critical", "single": True},
    {"name": "EventForwarding",     "path": "/api/v1/generalOptions/eventForwarding", "severity": "Critical", "single": True},
    {"name": "MalwareSettings",     "path": "/api/v1/malwareDetection/settings/general", "severity": "Critical", "single": True},
    {"name": "MalwareExclusions",   "path": "/api/v1/malwareDetection/backupObjects/exclusions", "severity": "Critical"},
    {"name": "MalwareFileMasks",    "path": "/api/v1/malwareDetection/settings/fileDetection/suspiciousFileMasks", "severity": "High", "single": True},
    {"name": "YaraRules",           "path": "/api/v1/malwareDetection/yaraRules", "severity": "High"},
    {"name": "EmailSettings",       "path": "/api/v1/generalOptions/emailSettings", "severity": "High", "single": True},
    {"name": "Notifications",       "path": "/api/v1/generalOptions/notifications", "severity": "High", "single": True},
    {"name": "ManagedServers",      "path": "/api/v1/backupInfrastructure/managedServers", "severity": "High", "ignore": {"status"}},
    {"name": "Repositories",        "path": "/api/v1/backupInfrastructure/repositories", "severity": "High"},
    {"name": "ScaleOutRepositories", "path": "/api/v1/backupInfrastructure/scaleOutRepositories", "severity": "High"},
    {"name": "Jobs",                "path": "/api/v1/jobs", "severity": "High"},
    {"name": "GlobalVmExclusions",  "path": "/api/v1/globalExclusions/vm", "severity": "High"},
    {"name": "Proxies",             "path": "/api/v1/backupInfrastructure/proxies", "severity": "Medium"},
    {"name": "SecurityAnalyzer",    "path": "/api/v1/securityAnalyzer/bestPractices", "severity": "Medium"},
    {"name": "AnalyzerSchedule",    "path": "/api/v1/securityAnalyzer/schedule", "severity": "Medium", "single": True},
]

VOLATILE_KEYS = {"lastSuccessfulBackup", "lastRun", "nextRun", "progressPercent", "pagination"}
SECRET_KEY_RE = re.compile(r"(password|secret|communitystring|privatekey|passphrase)", re.IGNORECASE)
KEY_FIELDS = ("id", "fileName", "name")
DISPLAY_FIELDS = ("name", "bestPractice", "fileName", "hint", "username", "description", "id")


class ApiError(Exception):
    pass


def die(msg, code=3):
    print(f"ERROR: {msg}", file=sys.stderr)
    sys.exit(code)


def utc_now():
    return datetime.now(timezone.utc)


def ts_label(dt):
    return dt.strftime("%Y-%m-%d %H:%M:%S UTC")


def ts_file(dt):
    return dt.strftime("%Y%m%d-%H%M%S")


# ---------- files and hashes ----------

def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def write_json(path, obj):
    with open(path, "w", encoding="utf-8", newline="\n") as f:
        json.dump(obj, f, indent=2, ensure_ascii=False)
        f.write("\n")


def read_json(path):
    with open(path, encoding="utf-8") as f:
        return json.load(f)


def write_hash_file(path):
    path = Path(path)
    digest = sha256_file(path)
    with open(f"{path}.sha256", "w", encoding="utf-8", newline="\n") as f:
        f.write(f"{digest}  {path.name}\n")
    return digest


def verify_hash_file(path):
    hash_path = Path(f"{path}.sha256")
    if not hash_path.exists():
        die(f"No hash file for {path}")
    expected = hash_path.read_text(encoding="utf-8").split()[0].lower()
    actual = sha256_file(path)
    if expected != actual:
        die(f"Hash mismatch for {path} (expected {expected}, got {actual})")


# ---------- configuration and secrets ----------

def load_env_file(path):
    path = Path(path)
    if not path.exists():
        return
    for line in path.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, value = line.split("=", 1)
        value = value.strip().strip('"').strip("'")
        os.environ.setdefault(key.strip(), value)


class Config:
    def __init__(self):
        e = os.environ.get
        self.host = e("VBR_HOST", "")
        self.port = int(e("VBR_PORT", "9419"))
        self.api_version = e("VBR_API_VERSION", "1.3-rev3")
        self.username = e("VBR_USERNAME", "")
        self.cert_sha256 = e("VBR_CERT_SHA256", "").replace(":", "").lower()
        self.snapshot_dir = e("VBR_SNAPSHOT_DIR", "snapshots")
        self.baseline_dir = e("VBR_BASELINE_DIR", "")
        self.keep_last = int(e("VBR_KEEP_LAST", "10"))

    def require_server(self):
        if not self.host:
            die("VBR_HOST is not set (.env or environment)")
        if not self.username:
            die("VBR_USERNAME is not set (.env or environment)")


def get_password(cfg):
    password = os.environ.get("VBR_PASSWORD")
    if password:
        return password
    if sys.stdin.isatty():
        return getpass.getpass(f"Password for {cfg.username}@{cfg.host}: ")
    die("VBR_PASSWORD is not set (.env or environment)")


# ---------- TLS ----------

class PinnedAdapter(HTTPAdapter):
    def __init__(self, fingerprint):
        self.fingerprint = fingerprint
        super().__init__()

    def init_poolmanager(self, *args, **kwargs):
        kwargs["assert_fingerprint"] = self.fingerprint
        return super().init_poolmanager(*args, **kwargs)


# ---------- REST client ----------

class VbrClient:
    def __init__(self, cfg):
        self.cfg = cfg
        self.base = f"https://{cfg.host}:{cfg.port}"
        self.session = requests.Session()
        self.session.trust_env = False
        if cfg.cert_sha256:
            self.session.mount(self.base, PinnedAdapter(cfg.cert_sha256))
        self.verify = False
        urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)
        self.session.headers.update({"x-api-version": cfg.api_version, "Accept": "application/json"})
        self.password = None

    def login(self):
        if self.password is None:
            self.password = get_password(self.cfg)
        url = f"{self.base}/api/oauth2/token"
        r = self.session.post(url, data={"grant_type": "password", "username": self.cfg.username,
                                         "password": self.password}, timeout=60, verify=self.verify)
        if r.status_code != 200:
            die(f"Login failed: HTTP {r.status_code} {r.text[:200]}")
        self.session.headers["Authorization"] = f"Bearer {r.json()['access_token']}"

    def logout(self):
        try:
            self.session.post(f"{self.base}/api/oauth2/logout", timeout=30, verify=self.verify)
        except requests.RequestException:
            pass

    def _request(self, method, path, **kwargs):
        for attempt in (1, 2):
            r = self.session.request(method, f"{self.base}{path}", timeout=120, verify=self.verify, **kwargs)
            if r.status_code == 401 and attempt == 1:
                self.login()
                continue
            if r.status_code >= 400:
                raise ApiError(f"HTTP {r.status_code}")
            return r.json() if r.content else None

    def get(self, path, params=None):
        return self._request("GET", path, params=params)

    def post(self, path, body=None):
        return self._request("POST", path, json=body)

    def get_all(self, path):
        items, skip, limit = [], 0, 200
        while True:
            page = self.get(path, params={"skip": skip, "limit": limit})
            if page is None:
                return items
            if isinstance(page, list):
                return page
            data = page.get("data", [])
            items.extend(data)
            total = (page.get("pagination") or {}).get("total", len(items))
            skip += len(data)
            if not data or skip >= total:
                return items


# ---------- normalisation ----------

def scalar(v):
    if v is None:
        return None
    if isinstance(v, bool):
        return "true" if v else "false"
    return str(v)


def is_secret_key(k):
    return bool(SECRET_KEY_RE.search(k)) and not k.lower().endswith(("id", "hint"))


def redact(obj):
    if isinstance(obj, dict):
        out = {}
        for k, v in obj.items():
            if is_secret_key(k) and v is not None and not isinstance(v, (dict, list)):
                out[k] = "sha256:" + hashlib.sha256(str(v).encode()).hexdigest()[:16]
            else:
                out[k] = redact(v)
        return out
    if isinstance(obj, list):
        return [redact(x) for x in obj]
    return obj


def flatten(value, prefix="", out=None):
    out = {} if out is None else out
    if isinstance(value, dict):
        for k in sorted(value):
            if k in VOLATILE_KEYS:
                continue
            flatten(value[k], f"{prefix}.{k}" if prefix else k, out)
    elif isinstance(value, list):
        if all(not isinstance(x, (dict, list)) for x in value):
            out[prefix] = "; ".join(sorted(str(scalar(x)) for x in value))
        else:
            out[prefix] = "; ".join(sorted(json.dumps(x, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
                                           for x in value))
    else:
        out[prefix] = scalar(value)
    return out


def first_field(obj, fields):
    for f in fields:
        v = obj.get(f)
        if v not in (None, ""):
            return str(v)
    return None


# ---------- export ----------

def export_snapshot(cfg, out_dir=None, run_analyzer=False):
    cfg.require_server()
    out_dir = Path(out_dir or cfg.snapshot_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    client = VbrClient(cfg)
    client.login()
    data, skipped, server_info = {}, {}, {}
    try:
        if run_analyzer:
            run_security_analyzer(client)
        try:
            server_info = flatten(client.get("/api/v1/serverInfo") or {})
        except (ApiError, ValueError):
            pass
        for cat in CATEGORIES:
            try:
                raw = [client.get(cat["path"])] if cat.get("single") else client.get_all(cat["path"])
            except (ApiError, ValueError, requests.RequestException) as exc:
                skipped[cat["name"]] = str(exc)
                print(f"WARNING: skipped {cat['name']}: {exc}", file=sys.stderr)
                continue
            ignore = cat.get("ignore", set())
            items = {}
            for i, obj in enumerate(raw, 1):
                if not isinstance(obj, dict):
                    continue
                obj = redact(obj)
                key = cat["name"] if cat.get("single") else (first_field(obj, KEY_FIELDS) or f"#{i}")
                base, n = key, 2
                while key in items:
                    key, n = f"{base}#{n}", n + 1
                props = {k: v for k, v in flatten(obj).items() if k.split(".")[-1] not in ignore}
                items[key] = {"_Display": first_field(obj, DISPLAY_FIELDS) or key, **props}
            data[cat["name"]] = dict(sorted(items.items()))
    finally:
        client.logout()

    if not data:
        hint = " HTTP 403 means the account lacks read permission." \
            if any("403" in v for v in skipped.values()) else ""
        die("No category could be read, no snapshot written." + hint)
    forbidden = [k for k, v in skipped.items() if "403" in v]
    if forbidden:
        print(f"WARNING: no permission (HTTP 403) for: {', '.join(forbidden)}", file=sys.stderr)

    now = utc_now()
    snapshot = {
        "Meta": {
            "SchemaVersion": 1,
            "Tool": f"vbr-baseline.py {VERSION}",
            "ApiVersion": cfg.api_version,
            "CreatedUtc": ts_label(now),
            "VbrServer": cfg.host,
            "ServerInfo": server_info,
            "ExportedBy": f"{cfg.username} from {socket.gethostname()}",
            "SkippedCategories": skipped,
        },
        "Data": data,
    }
    safe = re.sub(r"[^A-Za-z0-9._-]", "_", cfg.host)
    path = out_dir / f"snapshot-{safe}-{ts_file(now)}.json"
    write_json(path, snapshot)
    digest = write_hash_file(path)
    print(f"Snapshot written: {path}")
    print(f"SHA256: {digest}")
    return path


def run_security_analyzer(client, timeout=900):
    print("Starting Security & Compliance Analyzer ...")
    client.post("/api/v1/securityAnalyzer/start")
    deadline = time.time() + timeout
    time.sleep(5)
    while time.time() < deadline:
        last = client.get("/api/v1/securityAnalyzer/lastRun") or {}
        if str(last.get("state", "")).lower() in ("stopped", "idle", "finished", "completed"):
            return
        time.sleep(10)
    print("WARNING: analyzer did not finish in time, using the last available results", file=sys.stderr)


# ---------- compare ----------

def norm(v):
    return "<null>" if v is None else str(v)


def summary_of(props):
    return "; ".join(f"{k}={norm(v)}" for k, v in props.items() if k != "_Display")


def severity_of(name):
    for c in CATEGORIES:
        if c["name"] == name:
            return c["severity"]
    return "Medium"


def compare(ref, cur):
    ref_data = (ref or {}).get("Data", {})
    cur_data = cur.get("Data", {})
    ref_skip = (ref or {}).get("Meta", {}).get("SkippedCategories", {})
    cur_skip = cur.get("Meta", {}).get("SkippedCategories", {})
    rows = []

    def row(sev, cat, change, item="", key="", prop="", base="", now=""):
        rows.append({"Severity": sev, "Category": cat, "Change": change, "Item": item, "Key": key,
                     "Property": prop, "Baseline": base, "Current": now})

    for cat in sorted(set(ref_data) | set(cur_data) | set(ref_skip) | set(cur_skip)):
        sev = severity_of(cat)
        in_ref, in_cur = cat in ref_data, cat in cur_data
        if ref is not None and in_ref != in_cur:
            note = f"Not exported in current snapshot: {cur_skip.get(cat, '')}" if in_ref \
                else f"Not exported in baseline: {ref_skip.get(cat, '')}"
            row(sev, cat, "NotCompared", now=note)
            continue
        if not in_cur:
            continue
        r_items, c_items = ref_data.get(cat, {}), cur_data[cat]
        for key in sorted(set(r_items) | set(c_items)):
            if key not in r_items:
                p = c_items[key]
                row(sev, cat, "Added", p.get("_Display", key), key, now=summary_of(p))
            elif key not in c_items:
                p = r_items[key]
                row(sev, cat, "Removed", p.get("_Display", key), key, base=summary_of(p))
            else:
                rp, cp = r_items[key], c_items[key]
                for prop in sorted((set(rp) | set(cp)) - {"_Display"}):
                    a, b = norm(rp.get(prop)), norm(cp.get(prop))
                    if a != b:
                        row(sev, cat, "Changed", cp.get("_Display", key), key, prop, a, b)

    rows.sort(key=lambda r: (SEVERITY_RANK.get(r["Severity"], 9), r["Category"], r["Item"] or "", r["Property"]))
    return rows


def print_summary(rows):
    if not rows:
        print("No differences.")
        return
    counts = {}
    for r in rows:
        counts[r["Severity"]] = counts.get(r["Severity"], 0) + 1
    for sev in sorted(counts, key=lambda s: SEVERITY_RANK.get(s, 9)):
        print(f"{sev:<9} {counts[sev]:>5} difference(s)")


def print_table(rows, width=38):
    if not rows:
        return
    cols = ["Severity", "Category", "Change", "Item", "Property", "Baseline", "Current"]

    def cut(s):
        s = str(s or "")
        return s if len(s) <= width else s[:width - 3] + "..."

    table = [[cut(r[c]) for c in cols] for r in rows]
    widths = [max(len(c), *(len(t[i]) for t in table)) for i, c in enumerate(cols)]
    print("  ".join(c.ljust(w) for c, w in zip(cols, widths)).rstrip())
    print("  ".join("-" * w for w in widths))
    for t in table:
        print("  ".join(v.ljust(w) for v, w in zip(t, widths)).rstrip())


def write_csv(rows, path):
    with open(path, "w", encoding="utf-8", newline="") as f:
        w = csv.DictWriter(f, fieldnames=["Severity", "Category", "Change", "Item", "Key", "Property", "Baseline", "Current"])
        w.writeheader()
        w.writerows(rows)


def exit_code(rows):
    if any(r["Severity"] == "Critical" for r in rows):
        return 2
    return 1 if rows else 0


# ---------- approval chain ----------

def approval_chain(baseline_dir, expected_latest=None):
    baseline_dir = Path(baseline_dir)
    if not baseline_dir.is_dir():
        die(f"Baseline directory not found: {baseline_dir}")
    chain, prev = [], None
    for i, f in enumerate(sorted(baseline_dir.glob("approval-*.json"))):
        rec = read_json(f)
        digest = sha256_file(f)
        rec_prev = rec.get("PreviousApprovalSha256") or None
        pruned = False
        if i == 0:
            pruned = rec_prev is not None
        elif rec_prev != prev:
            die(f"Approval chain broken at {f.name}: expected previous hash '{prev}', record says '{rec_prev}'")
        snap = baseline_dir / rec["SnapshotFile"]
        if not snap.exists():
            die(f"Snapshot {rec['SnapshotFile']} referenced by {f.name} is missing")
        if sha256_file(snap) != rec["SnapshotSha256"]:
            die(f"Snapshot {rec['SnapshotFile']} was modified after approval ({f.name})")
        chain.append({"file": f, "snapshot": snap, "sha256": digest, "record": rec, "pruned": pruned})
        prev = digest
    if expected_latest and chain and chain[-1]["sha256"] != expected_latest.lower():
        die(f"Latest approval hash {chain[-1]['sha256']} does not match the recorded value {expected_latest}")
    return chain


def apply_retention(baseline_dir, keep_last):
    files = sorted(Path(baseline_dir).glob("approval-*.json"))
    for f in files[:max(0, len(files) - keep_last)]:
        rec = read_json(f)
        try:
            f.unlink()
        except OSError as exc:
            print(f"WARNING: could not remove {f.name} (immutable storage?): {exc}", file=sys.stderr)
            continue
        for name in (rec.get("SnapshotFile"), f"{rec.get('SnapshotFile')}.sha256", rec.get("ReviewFile")):
            p = Path(baseline_dir) / name if name else None
            if p and p.exists():
                try:
                    p.unlink()
                except OSError as exc:
                    print(f"WARNING: could not remove {name}: {exc}", file=sys.stderr)
        print(f"Removed old baseline {f.name} (keeping last {keep_last})")


def list_snapshots(snapshot_dir):
    files = [f for f in Path(snapshot_dir).glob("snapshot-*.json") if Path(f"{f}.sha256").exists()]
    return sorted(files, key=lambda f: f.stat().st_mtime, reverse=True)


def pick_snapshot(snapshot_dir, choose_from_list, approved_hashes):
    files = list_snapshots(snapshot_dir)
    if not files:
        die(f"No snapshot found in {snapshot_dir}. Run 'export' first.")
    if not choose_from_list:
        return files[0]
    shown = files[:10]
    print(f"{'Nr':>3}  {'Created':<24}{'Server':<24}{'Skipped':>7}  {'Approved':<9}File")
    for i, f in enumerate(shown, 1):
        meta = read_json(f).get("Meta", {})
        print(f"{i:>3}  {meta.get('CreatedUtc', ''):<24}{str(meta.get('VbrServer', ''))[:22]:<24}"
              f"{len(meta.get('SkippedCategories', {})):>7}  {'yes' if sha256_file(f) in approved_hashes else '':<9}{f.name}")
    print()
    return shown[choose("Snapshot to approve", len(shown)) - 1]


def ask_approvers(approvers, allow_single):
    approvers = [a.strip() for a in approvers or [] if a.strip()]
    needed = 1 if allow_single else 2
    while len(set(approvers)) < needed:
        if not sys.stdin.isatty():
            die("At least two distinct approvers are required (four-eyes). Use --approver twice.")
        name = input(f"Approver {len(set(approvers)) + 1}: ").strip()
        if name and name in approvers:
            print("This person is already listed. A second, different person is required.")
        elif name:
            approvers.append(name)
    return sorted(set(approvers))


def ask_reason(reason):
    while not (reason or "").strip():
        if not sys.stdin.isatty():
            die("A reason is required. Use --reason.")
        reason = input("Reason (e.g. change ticket): ")
    return reason.strip()


def approve(snapshot_path, baseline_dir, approvers, reason, keep_last, allow_single, snapshot_dir, choose_from_list):
    baseline_dir = Path(baseline_dir)
    baseline_dir.mkdir(parents=True, exist_ok=True)
    chain = approval_chain(baseline_dir)

    snapshot_path = Path(snapshot_path) if snapshot_path else pick_snapshot(
        snapshot_dir, choose_from_list, {c["record"]["SnapshotSha256"] for c in chain})
    verify_hash_file(snapshot_path)
    snap_digest = sha256_file(snapshot_path)
    for c in chain:
        if c["record"]["SnapshotSha256"] == snap_digest:
            die(f"{snapshot_path.name} is already approved ({c['file'].name}).")
    created = read_json(snapshot_path).get("Meta", {}).get("CreatedUtc", "")
    print(f"Snapshot: {snapshot_path} (created {created})\n")

    snapshot = read_json(snapshot_path)
    previous = read_json(chain[-1]["snapshot"]) if chain else None
    if chain:
        print(f"Changes since approved baseline {chain[-1]['file'].name}:")
    else:
        print("First baseline: every item is listed as Added. Review the complete list.")

    rows = compare(previous, snapshot)
    print_table(rows)
    print()
    print_summary(rows)
    print()
    if snapshot["Meta"].get("SkippedCategories"):
        print("WARNING: categories not exported: " + ", ".join(snapshot["Meta"]["SkippedCategories"]))

    if input("Type APPROVE to confirm that every change above is known and legitimate: ").strip() != "APPROVE":
        print("Not approved.")
        return None
    approvers = ask_approvers(approvers, allow_single)
    reason = ask_reason(reason)

    now = utc_now()
    stamp = ts_file(now)
    snap_name, review_name = f"snapshot-{stamp}.json", f"review-{stamp}.csv"
    shutil.copyfile(snapshot_path, baseline_dir / snap_name)
    snap_hash = write_hash_file(baseline_dir / snap_name)
    write_csv(rows, baseline_dir / review_name)

    counts = {}
    for r in rows:
        counts[r["Severity"]] = counts.get(r["Severity"], 0) + 1
    record = {
        "SchemaVersion": 1,
        "ApprovedUtc": ts_label(now),
        "ApprovedBy": approvers,
        "ExecutedBy": getpass.getuser(),
        "ExecutedOn": socket.gethostname(),
        "Reason": reason,
        "VbrServer": snapshot["Meta"].get("VbrServer"),
        "SnapshotCreatedUtc": snapshot["Meta"].get("CreatedUtc"),
        "SnapshotFile": snap_name,
        "SnapshotSha256": snap_hash,
        "ReviewFile": review_name,
        "ReviewedDifferences": counts,
        "PreviousApprovalFile": chain[-1]["file"].name if chain else None,
        "PreviousApprovalSha256": chain[-1]["sha256"] if chain else None,
    }
    approval_file = baseline_dir / f"approval-{stamp}.json"
    write_json(approval_file, record)
    digest = sha256_file(approval_file)
    print(f"Approved: {approval_file}")
    print(f"Record this hash outside the Veeam environment (e.g. change ticket): {digest}")
    apply_retention(baseline_dir, keep_last)
    return approval_file


# ---------- interactive check ----------

def choose(prompt, maximum, default=1):
    while True:
        a = input(f"{prompt} [1-{maximum}, Enter = {default}]: ").strip()
        if not a:
            return default
        if a.isdigit() and 1 <= int(a) <= maximum:
            return int(a)
        print("Invalid choice.")


def check(cfg, baseline_dir, snapshot_path=None, expected=None, csv_path=None, out_dir=None, run_analyzer=False):
    chain = approval_chain(baseline_dir, expected)
    if not chain:
        die(f"No approved baseline in {baseline_dir}")
    print(f"Approval chain OK, {len(chain)} baseline(s).\n")
    items = list(reversed(chain))
    print(f"{'Nr':>3}  {'Approved':<24}{'Approved by':<32}{'Server':<24}Reason")
    for i, c in enumerate(items, 1):
        r = c["record"]
        print(f"{i:>3}  {r['ApprovedUtc']:<24}{', '.join(r['ApprovedBy'])[:30]:<32}{str(r.get('VbrServer'))[:22]:<24}{r.get('Reason', '')}")
    print()

    ref_nr = choose("Baseline to compare against", len(items))
    ref = items[ref_nr - 1]
    if not snapshot_path:
        while True:
            a = input(f"Compare with: Enter = current state (new snapshot), or another baseline [1-{len(items)}]: ").strip()
            if not a:
                snapshot_path = export_snapshot(cfg, out_dir, run_analyzer)
                break
            if a.isdigit() and 1 <= int(a) <= len(items) and int(a) != ref_nr:
                n = int(a)
                if n < ref_nr:
                    snapshot_path = items[n - 1]["snapshot"]
                else:
                    snapshot_path, ref = ref["snapshot"], items[n - 1]
                break
            print("Invalid choice.")

    verify_hash_file(snapshot_path)
    print(f"\nReference: baseline approved {ref['record']['ApprovedUtc']} by {', '.join(ref['record']['ApprovedBy'])}")
    print(f"Compared:  {snapshot_path}\n")
    rows = compare(read_json(ref["snapshot"]), read_json(snapshot_path))
    print_table(rows)
    print()
    print_summary(rows)
    if csv_path:
        write_csv(rows, csv_path)
        print(f"CSV written: {csv_path}")
    return exit_code(rows)


def verify(baseline_dir, expected=None):
    chain = approval_chain(baseline_dir, expected)
    if chain and chain[0]["pruned"]:
        print("Oldest baseline references a predecessor that was removed by retention.")
    for c in chain:
        print(f"{c['record']['ApprovedUtc']}  {c['file'].name}  approved by {', '.join(c['record']['ApprovedBy'])}")
    print(f"Chain OK, {len(chain)} approval(s).")
    if chain:
        print(f"Latest approval SHA256: {chain[-1]['sha256']}")


# ---------- CLI ----------

def main():
    p = argparse.ArgumentParser(description="Export, approve and compare Veeam B&R security settings (REST API).")
    p.add_argument("--env-file", default=".env", help="settings file (default: .env)")
    sub = p.add_subparsers(dest="cmd", required=True)

    s = sub.add_parser("export", help="create a snapshot of the current state")
    s.add_argument("--out", help="snapshot folder (default: VBR_SNAPSHOT_DIR)")
    s.add_argument("--run-analyzer", action="store_true", help="run Security & Compliance Analyzer first")

    s = sub.add_parser("approve", help="approve a snapshot as new baseline")
    s.add_argument("snapshot", nargs="?", help="snapshot file (default: newest in VBR_SNAPSHOT_DIR)")
    s.add_argument("--choose", action="store_true", help="list the snapshots and choose one")
    s.add_argument("--baseline-dir")
    s.add_argument("--approver", action="append", help="name of an approver (twice); asked if missing")
    s.add_argument("--reason", help="reason, e.g. change ticket; asked if missing")
    s.add_argument("--keep-last", type=int)
    s.add_argument("--out", help="snapshot folder (default: VBR_SNAPSHOT_DIR)")
    s.add_argument("--allow-single-approver", action="store_true")

    s = sub.add_parser("check", help="choose a baseline and compare")
    s.add_argument("--baseline-dir")
    s.add_argument("--snapshot", help="use an existing snapshot instead of asking")
    s.add_argument("--expected-sha256", help="hash of the latest approval from the change ticket")
    s.add_argument("--csv")
    s.add_argument("--out", help="folder for a new snapshot")
    s.add_argument("--run-analyzer", action="store_true")

    s = sub.add_parser("verify", help="verify the approval chain")
    s.add_argument("--baseline-dir")
    s.add_argument("--expected-sha256")


    args = p.parse_args()
    load_env_file(args.env_file)
    cfg = Config()
    baseline_dir = getattr(args, "baseline_dir", None) or cfg.baseline_dir
    if args.cmd in ("approve", "check", "verify") and not baseline_dir:
        die("Set --baseline-dir or VBR_BASELINE_DIR")

    if args.cmd == "export":
        export_snapshot(cfg, args.out, args.run_analyzer)
    elif args.cmd == "approve":
        approve(args.snapshot, baseline_dir, args.approver, args.reason, args.keep_last or cfg.keep_last,
                args.allow_single_approver, args.out or cfg.snapshot_dir, args.choose)
    elif args.cmd == "check":
        sys.exit(check(cfg, baseline_dir, args.snapshot, args.expected_sha256, args.csv, args.out, args.run_analyzer))
    elif args.cmd == "verify":
        verify(baseline_dir, args.expected_sha256)


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        die("Cancelled", 130)
    except requests.exceptions.SSLError as exc:
        if "fingerprint" in str(exc).lower():
            die("The server certificate does not match VBR_CERT_SHA256.")
        die(f"TLS error: {exc}")
    except requests.RequestException as exc:
        die(f"Connection failed: {exc}")
