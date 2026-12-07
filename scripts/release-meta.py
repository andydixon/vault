#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Release metadata for build.sh, from `cargo metadata` and the standard
library only (no extra tools):

  release-meta.py sbom PACKAGE TRIPLE OUT       CycloneDX 1.5 JSON for one artefact
  release-meta.py notices PACKAGE OUT [TRIPLE ...]   THIRD_PARTY_NOTICES
  release-meta.py manifest OUT key=value ...    build manifest JSON for one artefact
  release-meta.py version OUT                   version information JSON
  release-meta.py matrix DIST                   DIST/manifests/platform-matrix.md
  release-meta.py verify DIST                   check the JSON in DIST/manifests and each
                                                artefact's recorded SHA-256 and size
  release-meta.py selftest                      check `verify` against temporary files

Dates come from SOURCE_DATE_EPOCH when set, so output is reproducible.
"""

import hashlib
import json
import os
import re
import subprocess
import sys
import time
import uuid
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def build_time():
    t = int(os.environ.get("SOURCE_DATE_EPOCH") or time.time())
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(t))


def metadata(triple=None, *, no_deps=False):
    cmd = ["cargo", "metadata", "--locked", "--format-version", "1"]
    if triple:
        cmd += ["--filter-platform", triple]
    if no_deps:
        cmd.append("--no-deps")
    return json.loads(subprocess.check_output(cmd, cwd=ROOT))


def closure(meta, package):
    """The packages `package` links: normal dependencies, transitively, as
    resolved for the platform the metadata was filtered for. Build scripts'
    and dev dependencies are left out; features are the workspace's
    (shortcut: unified with the desktop's, so the CLI's list can be a
    superset; use `cargo tree -e normal -p` per artefact if that matters)."""
    pkgs = {p["id"]: p for p in meta["packages"]}
    nodes = {n["id"]: n for n in meta["resolve"]["nodes"]}
    root = next(i for i, p in pkgs.items() if p["name"] == package and p["source"] is None)
    seen, todo, edges = set(), [root], {}
    while todo:
        i = todo.pop()
        if i in seen:
            continue
        seen.add(i)
        deps = [d["pkg"] for d in nodes[i]["deps"] if any(k["kind"] is None for k in d["dep_kinds"])]
        edges[i] = deps
        todo += deps
    return root, pkgs, seen, edges


def spdx(lic):
    # Old crates write "MIT/Apache-2.0"; SPDX says "MIT OR Apache-2.0".
    return " OR ".join(x.strip() for x in lic.split("/")) if lic else None


def lock_checksums():
    # Cargo writes these fields as single-line strings in generated package blocks.
    checksums = {}
    for block in (ROOT / "Cargo.lock").read_text().split("\n[[package]]\n")[1:]:
        fields = dict(re.findall(r'^(name|version|source|checksum) = "([^"\n]+)"$', block, re.M))
        if "checksum" in fields:
            checksums[fields["name"], fields["version"], fields["source"]] = fields["checksum"]
    return checksums


def purl(p):
    return f"pkg:cargo/{p['name']}@{p['version']}"


def cdx_component(p, sums, kind="library"):
    c = {"type": kind, "bom-ref": purl(p), "name": p["name"], "version": p["version"], "purl": purl(p)}
    if lic := spdx(p.get("license")):
        c["licenses"] = [{"expression": lic}]
    elif p.get("license_file"):
        c["licenses"] = [{"license": {"name": f"see {Path(p['license_file']).name} in the crate"}}]
    if p.get("description"):
        c["description"] = p["description"].strip()
    if s := sums.get((p["name"], p["version"], p["source"])):
        c["hashes"] = [{"alg": "SHA-256", "content": s}]
    refs = [{"type": "vcs", "url": p["repository"]}] if p.get("repository") else []
    if p["source"] and p["source"].startswith("registry+"):
        refs.append({"type": "distribution", "url": f"https://crates.io/crates/{p['name']}/{p['version']}"})
    if refs:
        c["externalReferences"] = refs
    return c


def sbom(package, triple, out):
    root, pkgs, ids, edges = closure(metadata(triple), package)
    sums = lock_checksums()
    deps = sorted((pkgs[i] for i in ids if i != root), key=lambda p: (p["name"], p["version"]))
    main = cdx_component(pkgs[root], sums, "application")
    bom = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "version": 1,
        "metadata": {
            "timestamp": build_time(),
            "tools": {"components": [{"type": "application", "name": "vault build.sh (scripts/release-meta.py)"}]},
            "component": main,
            "properties": [{"name": "cdx:rust:target", "value": triple}],
        },
        "components": [cdx_component(p, sums) for p in deps],
        "dependencies": sorted(
            ({"ref": purl(pkgs[i]), "dependsOn": sorted({purl(pkgs[d]) for d in edges[i]})} for i in ids),
            key=lambda d: d["ref"],
        ),
    }
    # A serial number derived from the content, so identical builds match.
    digest = hashlib.sha256(json.dumps(bom, sort_keys=True).encode()).hexdigest()
    bom = {"bomFormat": bom.pop("bomFormat"), "specVersion": bom.pop("specVersion"),
           "serialNumber": f"urn:uuid:{uuid.uuid5(uuid.NAMESPACE_URL, digest)}", **bom}
    write_json(out, bom)


def notices(package, out, triples=()):
    deps = {}
    for triple in triples or (None,):
        root, pkgs, ids, _ = closure(metadata(triple), package)
        deps.update((i, pkgs[i]) for i in ids if i != root)
    rows = sorted(deps.values(), key=lambda p: (p["name"], p["version"]))
    me = pkgs[root]
    platforms = "the built targets" if triples else "every supported platform"
    lines = [
        f"Third-party software in {me['name']} {me['version']}",
        "",
        f"{me['name']} is licensed under {me['license']} (see LICENSE). It includes the",
        f"following Rust crates, listed for {platforms} (a given",
        "build links a subset). Each crate's licence text is in its source",
        "distribution on crates.io, at the version shown.",
        "",
    ]
    for p in rows:
        lic = spdx(p.get("license")) or f"see {Path(p.get('license_file') or 'LICENSE').name} in the crate"
        lines += [f"{p['name']} {p['version']}", f"  licence: {lic}"]
        if p.get("repository"):
            lines.append(f"  source:  {p['repository']}")
        lines.append("")
    Path(out).write_text("\n".join(lines))


def git(*args):
    r = subprocess.run(["git", *args], cwd=ROOT, capture_output=True, text=True)
    return r.stdout.strip() if r.returncode == 0 else None


def rustc():
    return subprocess.run(["rustc", "-V"], cwd=ROOT, capture_output=True, text=True).stdout.strip()


def version_info():
    pkg = next(p for p in metadata(no_deps=True)["packages"] if p["name"] == "vault")
    commit = git("rev-parse", "HEAD")
    return {
        "name": pkg["name"],
        "version": pkg["version"],
        "git_commit": commit,
        "git_dirty": bool(git("status", "--porcelain", "--untracked-files=no")) if commit else None,
        "rustc": rustc(),
        "build_date": build_time(),
    }


def artefact_digest(art):
    """The SHA-256 and size a manifest records for the artefact at `art`: a
    file's own, or for a bundle (Vault.app) those of its files' relative names
    and contents."""
    files = sorted(f for f in art.rglob("*") if f.is_file()) if art.is_dir() else [art]
    h = hashlib.sha256()
    for f in files:
        h.update(str(f.relative_to(art)).encode() + b"\0" if art.is_dir() else b"")
        h.update(f.read_bytes())
    return h.hexdigest(), sum(f.stat().st_size for f in files)


def manifest(out, pairs):
    m = dict(kv.split("=", 1) for kv in pairs)
    art = Path(m.pop("path"))
    sha256, size = artefact_digest(art)
    v = version_info()
    doc = {
        "name": m.pop("name"),
        "path": str(art),
        "component": m.pop("component"),
        "version": v["version"],
        "git_commit": v["git_commit"],
        "git_dirty": v["git_dirty"],
        "target": m.pop("target"),
        "platform": m.pop("platform"),
        "features": [f for f in m.pop("features", "").split(",") if f],
        "rustc": v["rustc"],
        "built_with": m.pop("method"),
        "sha256": sha256,
        "size": size,
        "build_date": v["build_date"],
        "sbom": m.pop("sbom"),
        # Compiling and linking proves nothing about running: see docs/PLATFORMS.md.
        "validation": "build only: compiled and linked by build.sh, not executed; runtime status is in docs/PLATFORMS.md",
        **m,
    }
    write_json(out, doc)


def write_json(out, doc):
    Path(out).write_text(json.dumps(doc, indent=2, ensure_ascii=False) + "\n")


# What each component is built for (build.sh's tables), for the matrix.
COMPONENTS = ["cli", "sentinel", "desktop", "installers"]


def matrix(dist):
    dist = Path(dist)
    status = {}
    for f in sorted((dist / "manifests").glob("status-*.tsv")):
        for line in f.read_text().splitlines():
            comp, plat, res, why = (line.split("\t") + [""] * 4)[:4]
            status[(comp, plat)] = (res, why)
    plats = sorted({p for _, p in status})
    out = [
        "# Platform support matrix",
        "",
        f"Generated by build.sh on {build_time()} for vault {version_info()['version']}.",
        "\"built\" means compiled and linked on the build host, not run: runtime",
        "verification is recorded in docs/PLATFORMS.md and docs/PLATFORM_SUPPORT.md.",
        "A blank cell: not built into this dist (not asked for, or the component does",
        "not exist for that platform: docs/BUILDING.md lists which do).",
        "",
        "| Platform | " + " | ".join(COMPONENTS) + " |",
        "|---|" + "---|" * len(COMPONENTS),
    ]
    for p in plats:
        cells = []
        for c in COMPONENTS:
            res, why = status.get((c, p), ("", ""))
            cells.append(f"{res}: {why}" if why else res)
        out.append(f"| {p} | " + " | ".join(cells) + " |")
    (dist / "manifests" / "platform-matrix.md").write_text("\n".join(out) + "\n")


def verify(dist):
    bad = 0
    for f in sorted((Path(dist) / "manifests").rglob("*.json")):
        try:
            doc = json.loads(f.read_text())
        except ValueError as e:
            print(f"invalid JSON: {f}: {e}", file=sys.stderr)
            bad += 1
            continue
        if f.name.endswith(".cdx.json"):
            ok = doc.get("bomFormat") == "CycloneDX" and doc.get("specVersion") == "1.5" and doc.get("components")
            if not ok:
                print(f"not a CycloneDX 1.5 SBOM with components: {f}", file=sys.stderr)
                bad += 1
            else:
                print(f"ok  {f.relative_to(dist)} ({len(doc['components'])} components)")
        elif "sha256" in doc:
            # Paths in a manifest are relative to DIST and stay inside it.
            p = Path(dist) / str(doc.get("path"))
            if Path(dist).resolve() not in p.resolve().parents:
                print(f"manifest names a path outside {dist}: {f}: {doc.get('path')}", file=sys.stderr)
                bad += 1
            elif not p.exists():
                print(f"manifest names a missing artefact: {f}: {doc['path']}", file=sys.stderr)
                bad += 1
            elif (got := artefact_digest(p)) != (doc["sha256"], doc.get("size")):
                print(f"artefact does not match its manifest: {f}: {doc['path']}: recorded sha256 {doc['sha256']} "
                      f"size {doc.get('size')}, found sha256 {got[0]} size {got[1]}", file=sys.stderr)
                bad += 1
            else:
                print(f"ok  {f.relative_to(dist)} (sha256 and size match {doc['path']})")
    return 1 if bad else 0


def selftest():
    """`verify` accepts artefacts that match their manifests (a file and a
    bundle) and rejects a changed, a missing and an outside one."""
    import contextlib, io, tempfile

    def run(dist):
        with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
            return verify(dist)

    def record(dist, name, path):
        sha256, size = artefact_digest(dist / path)
        write_json(dist / "manifests" / f"{name}.json", {"path": path, "sha256": sha256, "size": size})

    with tempfile.TemporaryDirectory() as tmp:
        dist = Path(tmp) / "dist"
        (dist / "manifests").mkdir(parents=True)
        (dist / "cli").mkdir()
        (dist / "cli" / "vault").write_bytes(b"binary")
        (dist / "Vault.app" / "Contents").mkdir(parents=True)
        (dist / "Vault.app" / "Contents" / "Info.plist").write_bytes(b"plist")
        record(dist, "cli", "cli/vault")
        record(dist, "desktop", "Vault.app")
        assert run(dist) == 0, "matching artefacts were rejected"
        (dist / "cli" / "vault").write_bytes(b"binarY")  # same size, other contents
        assert run(dist) == 1, "a changed file was accepted"
        record(dist, "cli", "cli/vault")
        (dist / "Vault.app" / "Contents" / "Info.plist").rename(dist / "Vault.app" / "Contents" / "Other.plist")
        assert run(dist) == 1, "a renamed file in a bundle was accepted"
        record(dist, "desktop", "Vault.app")
        assert run(dist) == 0
        (dist / "cli" / "vault").unlink()
        assert run(dist) == 1, "a missing artefact was accepted"
        (dist / "manifests" / "cli.json").unlink()
        (Path(tmp) / "outside").write_bytes(b"x")
        write_json(dist / "manifests" / "out.json", {"path": "../outside", "sha256": artefact_digest(Path(tmp) / "outside")[0], "size": 1})
        assert run(dist) == 1, "an artefact outside DIST was accepted"
    print("ok  release-meta.py verify self-test")
    return 0


def main(a):
    if len(a) >= 4 and a[1] == "sbom":
        sbom(a[2], a[3], a[4])
    elif len(a) >= 4 and a[1] == "notices":
        notices(a[2], a[3], a[4:])
    elif len(a) >= 3 and a[1] == "manifest":
        manifest(a[2], a[3:])
    elif len(a) == 3 and a[1] == "version":
        write_json(a[2], version_info())
    elif len(a) == 3 and a[1] == "matrix":
        matrix(a[2])
    elif len(a) == 3 and a[1] == "verify":
        return verify(a[2])
    elif len(a) == 2 and a[1] == "selftest":
        return selftest()
    else:
        print(__doc__, file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
