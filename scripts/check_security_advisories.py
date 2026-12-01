#!/usr/bin/env python3
"""Narrow, fail-closed adjudication; raw cargo-audit remains independently visible.

Evidence is produced by this reviewed workflow, not accepted from callers. This
does not establish safety for other targets, feature sets, or RUSTFLAGS overrides.
See SECURITY.md for the reviewed source preconditions and admitted/denied split.
"""

import argparse
import copy
import hashlib
import json
from pathlib import Path
import re
import subprocess
import sys
import tomllib
import unittest


ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / ".slop/security"
POLICY = ROOT / ".github/security-advisory-policy.json"
REGISTRY = "registry+https://github.com/rust-lang/crates.io-index"


def require(condition, message):
    if not condition:
        raise ValueError(message)


def digest(data):
    return hashlib.sha256(data).hexdigest()


def command(*args):
    return subprocess.check_output(args, cwd=ROOT, text=True)


def identity():
    return {"commit": command("git", "rev-parse", "HEAD").strip(),
            "lock_sha256": digest((ROOT / "Cargo.lock").read_bytes()),
            "policy_sha256": digest(POLICY.read_bytes())}


def check_graph(text, expected, root=ROOT):
    rows = {re.sub(r" \(\*\)$", "", line.replace(str(root), "<workspace>"))
            for line in text.splitlines()}
    actual = digest(("\n".join(sorted(rows)) + "\n").encode())
    require(actual == expected, "normal/build graph or feature drift")
    contexts = [line.split("|", 1)[1].replace(" (*)", "").split(",")
                for line in rows if line.startswith("faster-hex v0.10.1|")]
    require(contexts and all("alloc" in features for features in contexts),
            "heapless caller is not cfg-excluded in every context")
    return actual


def check_sources(policy, metadata, packages):
    for source in policy["sources"]:
        matches = [p for p in packages if p["name"] == source["name"]
                   and p["version"] == source["version"] and p.get("source") == REGISTRY]
        require(len(matches) == 1 and matches[0]["checksum"] == source["checksum"],
                "reviewed package source/checksum drift: " + source["name"])
        matches = [p for p in metadata["packages"] if p["name"] == source["name"]
                   and p["version"] == source["version"] and p.get("source") == REGISTRY]
        require(len(matches) == 1, "missing reviewed registry source")
        directory = Path(matches[0]["manifest_path"]).parent
        for name, expected in source["files"].items():
            require(digest((directory / name).read_bytes()) == expected,
                    "reviewed caller/backend source drift: " + source["name"] + "/" + name)


def inventory(policy, advisory_db):
    receipt = identity()
    require(receipt["lock_sha256"] == policy["lock_sha256"], "lockfile drift")
    OUT.mkdir(parents=True, exist_ok=True)
    for filename, expected in policy["advisory_sources"].items():
        require(digest((advisory_db / filename).read_bytes()) == expected,
                "reviewed advisory content changed: " + filename)
    receipt["advisory_db_commit"] = command("git", "-C", str(advisory_db), "rev-parse", "HEAD").strip()
    metadata = json.loads(command("cargo", "metadata", "--locked", "--format-version", "1"))
    packages = tomllib.loads((ROOT / "Cargo.lock").read_text())["package"]
    check_sources(policy, metadata, packages)
    receipt["profiles"] = {}
    for name, expected in policy["profiles"].items():
        target = "x86_64-unknown-linux-gnu" if name.endswith("linux") else "aarch64-apple-darwin"
        args = ["cargo", "tree", "--locked", "-p", "mcp-agent-mail", "--target", target,
                "-e", "normal,build", "--prefix", "none", "-f", "{p}|{f}"]
        if name.startswith("portable"):
            args.extend(["--no-default-features", "--features", "portable"])
        tree = command(*args)
        (OUT / (name + "-tree.txt")).write_text(tree)
        receipt["profiles"][name] = check_graph(tree, expected)
    (OUT / "inventory.json").write_text(json.dumps(receipt, indent=2) + "\n")


def check_backend(text):
    backends = set(re.findall(r'^curve25519_dalek_backend="([^"]+)"$', text, re.M))
    require(backends == {"serial"}, "missing serial proof or affected SIMD backend selected")


def record_backend():
    receipt = identity()
    require(command("rustup", "show", "active-toolchain").startswith("nightly-2026-08-31-"),
            "unexpected native compiler toolchain")
    receipt["compiler"] = command("rustc", "-Vv")
    receipt["cfg"] = {}
    for filename in ("curve-native.cfg", "curve-avx512-target.cfg"):
        data = (OUT / filename).read_bytes()
        check_backend(data.decode())
        receipt["cfg"][filename] = digest(data)
    (OUT / "backend.json").write_text(json.dumps(receipt, indent=2) + "\n")


def check_report(report, policy, packages):
    settings = report["settings"]
    require(not settings["ignore"] and not settings["target_arch"] and not settings["target_os"]
            and settings["severity"] is None, "filtered audit report")
    require(set(settings["informational_warnings"]) >= {"unmaintained", "unsound", "notice"},
            "informational advisory category omitted")
    require(bool(report["database"]["last-commit"]), "missing advisory database provenance")
    require(report["lockfile"]["dependency-count"] == len(packages), "audit lockfile count drift")
    vulnerabilities = report["vulnerabilities"]
    entries = [(entry, False) for entry in vulnerabilities["list"]]
    require(vulnerabilities["count"] == len(entries) and vulnerabilities["found"] == bool(entries),
            "inconsistent vulnerability report")
    for category, warnings in report["warnings"].items():
        require(category in {"unmaintained", "unsound", "notice"}, "unadjudicated warning category")
        entries.extend((entry, True) for entry in warnings)
    seen = set()
    for entry, warning in entries:
        advisory, package = entry["advisory"], entry["package"]
        identifier = advisory["id"]
        require(identifier in policy["advisories"], "unadjudicated advisory: " + identifier)
        name, version, disposition = policy["advisories"][identifier]
        require((package["name"], package["version"], package["source"]) == (name, version, REGISTRY),
                "affected package version/source drift: " + identifier)
        require(identifier not in seen, "duplicate advisory")
        require((disposition == "maintenance") == (warning and advisory.get("informational") == "unmaintained"),
                "advisory classification drift: " + identifier)
        seen.add(identifier)
    require(seen == set(policy["advisories"]), "advisory set changed; review policy rather than auto-admit")


def qualify(policy):
    current = identity()
    require(current["lock_sha256"] == policy["lock_sha256"], "lockfile drift")
    receipt = json.loads((OUT / "inventory.json").read_text())
    backend = json.loads((OUT / "backend.json").read_text())
    for key, value in current.items():
        require(receipt[key] == value and backend[key] == value, "evidence belongs to different source")
    require(receipt["profiles"] == policy["profiles"], "inventory profile drift")
    for profile, expected in policy["profiles"].items():
        # Both jobs use GitHub's deterministic checkout layout on Ubuntu.
        tree = (OUT / (profile + "-tree.txt")).read_text()
        check_graph(tree, expected)
    for filename, expected in backend["cfg"].items():
        data = (OUT / filename).read_bytes()
        require(digest(data) == expected, "native backend evidence changed")
        check_backend(data.decode())
    require(set(backend["cfg"]) == {"curve-native.cfg", "curve-avx512-target.cfg"}, "incomplete backend proof")
    packages = tomllib.loads((ROOT / "Cargo.lock").read_text())["package"]
    require((OUT / "cargo-audit.exit").read_text().strip() == "1", "unexpected raw audit result")
    report = json.loads((OUT / "cargo-audit.json").read_text())
    require(report["database"]["last-commit"] == receipt["advisory_db_commit"], "audit/inventory database mismatch")
    check_report(report, policy, packages)
    print("Qualified policy passed for four reviewed normal/build profiles; raw audit still fails.")
    print("Admitted: 4 maintenance notices, 9 heapless prerequisites absent, 1 lru prerequisite absent, 1 serial-contained curve advisory.")
    print("Denied: unknown advisories, versions, sources, features, profiles, or missing native evidence.")


class NegativeGateTests(unittest.TestCase):
    def test_feature_drift(self):
        tree = "faster-hex v0.10.1|alloc,std\n"
        expected = digest(tree.encode())
        check_graph(tree, expected)
        with self.assertRaises(ValueError):
            check_graph(tree.replace("alloc,", ""), expected)

    def test_changed_source(self):
        policy = {"sources": [{"name": "example", "version": "1.0.0", "checksum": "reviewed"}]}
        with self.assertRaises(ValueError):
            check_sources(policy, {}, [{"name": "example", "version": "1.0.0", "source": REGISTRY, "checksum": "changed"}])

    def test_unknown_advisory_and_version(self):
        package = {"name": "example", "version": "1.0.0", "source": REGISTRY}
        entry = {"advisory": {"id": "RUSTSEC-known"}, "package": package}
        policy = {"advisories": {"RUSTSEC-known": ["example", "1.0.0", "serial-backend"]}}
        report = {"settings": {"ignore": [], "target_arch": [], "target_os": [], "severity": None,
                               "informational_warnings": ["unmaintained", "unsound", "notice"]},
                  "database": {"last-commit": "test"}, "lockfile": {"dependency-count": 1},
                  "vulnerabilities": {"count": 1, "found": True, "list": [entry]}, "warnings": {}}
        check_report(report, policy, [package])
        unknown = copy.deepcopy(report)
        unknown["vulnerabilities"]["list"][0]["advisory"]["id"] = "RUSTSEC-unknown"
        with self.assertRaises(ValueError):
            check_report(unknown, policy, [package])
        package["version"] = "1.0.1"
        with self.assertRaises(ValueError):
            check_report(report, policy, [package])

    def test_backend_proof(self):
        check_backend('curve25519_dalek_backend="serial"\n')
        for text in ("", 'curve25519_dalek_backend="simd"\n',
                     'curve25519_dalek_backend="serial"\ncurve25519_dalek_backend="simd"\n'):
            with self.assertRaises(ValueError):
                check_backend(text)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("mode", choices=["inventory", "record-backend", "qualify", "self-test"])
    parser.add_argument("--advisory-db", type=Path, default=OUT / "advisory-db")
    args = parser.parse_args()
    mode = args.mode
    try:
        if mode == "self-test":
            unittest.main(argv=[sys.argv[0]])
        elif mode == "record-backend":
            record_backend()
        else:
            policy = json.loads(POLICY.read_text())
            require(policy["schema"] == 1, "unknown policy schema")
            if mode == "inventory":
                inventory(policy, args.advisory_db)
            else:
                qualify(policy)
    except (ValueError, KeyError, TypeError, OSError, subprocess.CalledProcessError) as error:
        sys.exit("Advisory qualification failed: " + str(error))
