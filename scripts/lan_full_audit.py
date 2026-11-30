#!/usr/bin/env python3
"""Read-only, network-free inventory of every tracked file and selected build artifacts.

A hit is a review candidate, not proof that a connection occurs. An empty
inventory is not proof of zero WAN traffic (native, obfuscated and dynamic
destinations require device-side traffic testing). Never print source lines,
credentials, URL paths, query strings, or arbitrary configuration values.
"""
import argparse
import collections
import hashlib
import io
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import zipfile

ROOT = Path(__file__).resolve().parents[1]
DOMAINS = re.compile(
    rb"(?<![a-z0-9_.-])(?:[a-z0-9-]+\.)*(?:signal\.org|signal\.me|signal\.art|signal\.link|signal\.app|"
    rb"signal\.tube|signalcaptchas\.org|debuglogs\.org|google\.com|googleapis\.com|gstatic\.com|"
    rb"googleusercontent\.com|firebaseio\.com|firebaseapp\.com|giphy\.com|stripe\.com|"
    rb"amazonaws\.com|cloudflare\.com|cloudfront\.net|mobilecoin\.com|mobilecoin\.foundation|"
    rb"ntfy\.sh|githubusercontent\.com|github\.com)(?![a-z0-9_.-])", re.I
)
NETWORK = {
    "http_url": rb"(?i)\b(?:https?|wss?)://",
    "socket_url": rb"(?i)\b(?:stuns?|turns?):",
    "native_environment": rb"\b(?:LIBSIGNAL_NET_ENV|Network\.Environment\.(?:PRODUCTION|STAGING)|ConnectionManager_new)\b",
    "http_client": rb"\b(?:OkHttpClient|HttpsURLConnection|HttpURLConnection|URLSession|HttpClient|openConnection)\b",
    "network_socket": rb"\b(?:SocketChannel|DatagramSocket|SSLSocket|InetAddress|DnsResolver|WebSocket|TcpStream|UdpSocket)\b",
    "vendor_sdk": rb"\b(?:FirebaseMessaging|FirebaseApp|GoogleApiAvailability|com\.google\.android\.gms|Giphy|MobileCoin|Stripe)\b",
    "security_service": rb"\b(?:CdsiV2Service|SvrBApi|SecureValueRecoveryV2|KeyTransparencyClient)\b",
    "dynamic_destination": rb"\b(?:signedUploadLocation|resumeUrl|redirectLocation|ProxySelector|setProxy|followRedirects|followSslRedirects)\b",
}
PATTERNS = {name: re.compile(pattern) for name, pattern in NETWORK.items()}
ARCHIVES = {".apk", ".aar", ".jar", ".zip", ".apks", ".aab"}
SOURCE = {".java", ".kt", ".kts", ".rs", ".c", ".cpp", ".h", ".hpp", ".py", ".sh", ".go", ".xml", ".json",
          ".toml", ".yaml", ".yml", ".properties", ".proto", ".gradle", ".md", ".txt", ".html", ".js", ".ts", ".cfg", ".conf"}
LIMIT = 256 * 1024 * 1024


def run_git(root, *args):
    return subprocess.check_output(["git", "-C", str(root), *args], stderr=subprocess.DEVNULL)


def category(label):
    label = "/" + label.replace("\\", "/").lower()
    if any(x in label for x in ("/src/test", "/androidtest/", "/testfixtures/", "/benchmark", "/demo/")):
        return "test_or_demo"
    if any(x in label for x in ("/.github/", "/build-logic/", "/gradle/", "/scripts/")) or label.endswith((".kts", ".gradle", ".properties")):
        return "build_or_tooling"
    if label.endswith((".md", ".txt")):
        return "documentation"
    if "/res/" in label:
        return "resource"
    return "runtime_candidate"


class Audit:
    def __init__(self):
        self.counts = collections.Counter()
        self.findings = []
        self.errors = []
        self.inputs = []
        self.artifacts = []

    def error(self, path, kind):
        self.errors.append({"path": path, "reason": kind})

    def scan(self, label, data, depth=0):
        self.counts["file_or_member_scanned"] += 1
        if len(data) > LIMIT:
            self.error(label, "size_limit_exceeded")
            return
        suffix = Path(label).suffix.lower()
        if suffix in ARCHIVES or data.startswith(b"PK\x03\x04"):
            if depth >= 4:
                self.error(label, "nested_archive_limit")
                return
            try:
                with zipfile.ZipFile(io.BytesIO(data)) as archive:
                    for entry in archive.infolist():
                        if entry.is_dir():
                            continue
                        member = label + "!" + entry.filename
                        if entry.file_size > LIMIT:
                            self.error(member, "size_limit_exceeded")
                            continue
                        try:
                            self.scan(member, archive.read(entry), depth + 1)
                        except (OSError, RuntimeError, ValueError, zipfile.BadZipFile):
                            self.error(member, "unreadable_archive_member")
                return
            except (OSError, RuntimeError, ValueError, zipfile.BadZipFile):
                self.error(label, "unreadable_archive")
                return
        if data.startswith(b"version https://git-lfs.github.com/spec/v1"):
            self.error(label, "git_lfs_pointer_not_materialized")
            return
        binary = b"\0" in data[:8192] or suffix in {".so", ".dex", ".class", ".o", ".a"}
        hosts = collections.Counter(m.group(0).decode("ascii").lower() for m in DOMAINS.finditer(data))
        signals = {name: len(p.findall(data)) for name, p in PATTERNS.items()}
        signals = {key: count for key, count in signals.items() if count}
        if hosts or signals:
            self.findings.append({
                "path": label, "category": "binary" if binary else category(label),
                "known_public_hosts": dict(sorted(hosts.items())), "network_indicators": signals
            })
        self.counts["binary_scanned" if binary else "text_scanned"] += 1

    def file(self, path, label):
        try:
            if path.is_symlink():
                self.counts["symlinks"] += 1
                self.scan(label, os.readlink(path).encode())
                return
            if not path.is_file():
                self.error(label, "missing_tracked_file")
                return
            if path.stat().st_size > LIMIT:
                self.error(label, "size_limit_exceeded")
                return
            self.scan(label, path.read_bytes())
        except OSError:
            self.error(label, "unreadable_file")

    def repository(self, root, prefix):
        try:
            head = run_git(root, "rev-parse", "HEAD").decode().strip()
            index = run_git(root, "ls-files", "--stage", "-z")
        except (OSError, subprocess.CalledProcessError):
            self.error(prefix, "not_a_readable_git_checkout")
            return
        self.inputs.append({"checkout": prefix, "commit": head})
        seen = set()
        for record in index.split(b"\0"):
            if not record:
                continue
            meta, raw = record.split(b"\t", 1)
            rel = os.fsdecode(raw)
            if rel in seen:
                continue
            seen.add(rel)
            label = prefix + "/" + rel
            path = root / rel
            mode = meta.split(b" ", 1)[0]
            self.counts["tracked_entries"] += 1
            if mode == b"160000":
                self.counts["submodules"] += 1
                if (path / ".git").exists():
                    self.repository(path, label)
                else:
                    self.error(label, "submodule_not_initialized")
                continue
            self.file(path, label)
        # Also inspect untracked, non-ignored local overrides (never follow symlinks).
        try:
            for raw in run_git(root, "ls-files", "--others", "--exclude-standard", "-z").split(b"\0"):
                if raw:
                    rel = os.fsdecode(raw)
                    self.counts["untracked_entries"] += 1
                    self.file(root / rel, prefix + "/" + rel)
        except (OSError, subprocess.CalledProcessError):
            self.error(prefix, "untracked_inventory_failed")

    def artifact(self, path, label):
        try:
            if not path.is_file() or path.stat().st_size > LIMIT:
                self.error(label, "missing_or_oversized_artifact")
                return
            data = path.read_bytes()
            self.artifacts.append({"path": label, "size": len(data), "sha256": hashlib.sha256(data).hexdigest()})
            self.scan(label, data)
        except OSError:
            self.error(label, "unreadable_artifact")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, default=ROOT)
    parser.add_argument("--native-source", type=Path, action="append", default=[], help="Local libsignal/RingRTC git checkout (repeatable)")
    parser.add_argument("--artifact", type=Path, action="append", default=[], help="Actual APK/AAR/JAR/native .so (repeatable)")
    parser.add_argument("--gradle-cache", action="store_true", help="Inspect cached libsignal/RingRTC artifacts; cache presence does not prove selection")
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    audit = Audit()
    audit.repository(args.root.resolve(), "signal-app")
    for i, native in enumerate(args.native_source):
        audit.repository(native.resolve(), f"native-source-{i+1}")
    paths = list(args.artifact)
    if args.gradle_cache:
        cache = Path(os.environ.get("GRADLE_USER_HOME", Path.home() / ".gradle")) / "caches/modules-2/files-2.1/org.signal"
        for name in ("libsignal-android", "libsignal-client", "ringrtc-android"):
            base = cache / name
            for ext in ("*.aar", "*.jar", "*.so"):
                paths.extend(sorted(base.rglob(ext)))
        if not paths:
            audit.error("gradle-cache", "no_cached_native_artifacts_found")
    for i, path in enumerate(dict.fromkeys(p.resolve() for p in paths)):
        audit.artifact(path, f"artifact-{i+1}/{path.name}")
    report = {
        "schema": 1, "checkouts": audit.inputs, "counts": dict(audit.counts),
        "artifacts": audit.artifacts, "findings": audit.findings, "coverage_errors": audit.errors,
        "scope": "tracked files, initialized submodules, nonignored untracked files, explicitly selected artifacts",
        "runtime_verified": False,
        "notes": ["Public host strings may be documentation, link identifiers or inactive code.",
                  "No network probes are performed. Verify actual selected native artifacts and WAN-denied device traffic.",
                  "Ignored files are not included unless explicitly supplied as artifacts or native source."]
    }
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(report, ensure_ascii=True, indent=2) + "\n", encoding="utf-8")
    print("LAN source/artifact inventory:", json.dumps(report["counts"], sort_keys=True))
    print("Review candidates:", len(audit.findings), "Coverage errors:", len(audit.errors), "Artifacts:", len(audit.artifacts))
    print("Runtime verification: NOT PERFORMED")
    print("Report:", args.output)
    return 2 if audit.errors else 0


if __name__ == "__main__":
    sys.exit(main())
