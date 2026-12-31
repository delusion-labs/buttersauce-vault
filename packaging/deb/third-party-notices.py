#!/usr/bin/env python3
"""Emit third-party notices for statically linked runtime Rust crates."""

from __future__ import annotations

import argparse
import hashlib
import json
import subprocess
import sys
from collections import defaultdict
from pathlib import Path

LICENSE_NAMES = (
    "LICENSE",
    "LICENSE.md",
    "LICENSE.txt",
    "LICENSE-MIT",
    "LICENSE-APACHE",
    "LICENSE-APACHE-2.0",
    "LICENSE-MIT.txt",
    "LICENCE",
    "LICENCE.md",
    "LICENCE.txt",
    "COPYING",
    "COPYING.md",
    "COPYING.txt",
    "COPYRIGHT",
    "COPYRIGHT.md",
    "NOTICE",
    "NOTICE.md",
    "NOTICE.txt",
    "UNLICENSE",
)

MPL_MARKERS = ("MPL-2.0", "MPL 2.0", "Mozilla Public License")


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Generate third-party notices from cargo metadata."
    )
    parser.add_argument(
        "--manifest-path",
        required=True,
        help="Cargo.toml used for cargo metadata --manifest-path",
    )
    parser.add_argument(
        "--output",
        required=True,
        help="Destination notices file (plain text)",
    )
    parser.add_argument(
        "--desktop",
        action="store_true",
        help="Include the desktop MPL-2.0 source-availability note",
    )
    parser.add_argument(
        "--repo-root",
        default=None,
        help="Repository root used to exclude first-party path crates",
    )
    return parser.parse_args()


def cargo_metadata(manifest_path: Path) -> dict:
    command = [
        "cargo",
        "metadata",
        "--format-version",
        "1",
        "--offline",
        "--locked",
        "--manifest-path",
        str(manifest_path),
    ]
    completed = subprocess.run(
        command,
        check=False,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    if completed.returncode != 0:
        sys.stderr.write(completed.stderr)
        raise SystemExit(
            f"cargo metadata failed for {manifest_path} (exit {completed.returncode})"
        )
    return json.loads(completed.stdout)


def is_runtime_dep(dep: dict) -> bool:
    kinds = dep.get("dep_kinds") or []
    if not kinds:
        return True
    for kind in kinds:
        name = kind.get("kind")
        if name in (None, "normal"):
            return True
    return False


def first_party(package: dict, repo_root: Path | None, workspace_ids: set[str]) -> bool:
    if package["id"] in workspace_ids:
        return True
    if package.get("source") is None:
        manifest = Path(package["manifest_path"]).resolve()
        if repo_root is not None:
            try:
                manifest.relative_to(repo_root)
                return True
            except ValueError:
                return False
        return True
    return False


def runtime_packages(metadata: dict, repo_root: Path | None) -> list[dict]:
    packages = {pkg["id"]: pkg for pkg in metadata["packages"]}
    workspace_ids = set(metadata.get("workspace_members") or [])
    resolve = metadata.get("resolve") or {}
    nodes = {node["id"]: node for node in resolve.get("nodes") or []}

    roots = [pkg_id for pkg_id in workspace_ids if pkg_id in packages]
    if not roots:
        root_id = resolve.get("root")
        if root_id:
            roots = [root_id]
        else:
            roots = [
                pkg["id"]
                for pkg in metadata["packages"]
                if Path(pkg["manifest_path"]).resolve()
                == Path(metadata["workspace_root"]).resolve() / "Cargo.toml"
                or True
            ]
            roots = [metadata["packages"][0]["id"]] if metadata["packages"] else []

    seen: set[str] = set()
    stack = list(roots)
    selected: dict[str, dict] = {}
    while stack:
        current = stack.pop()
        if current in seen:
            continue
        seen.add(current)
        package = packages.get(current)
        node = nodes.get(current)
        if package is None:
            continue
        if not first_party(package, repo_root, workspace_ids):
            selected[current] = package
        if node is None:
            continue
        for dep in node.get("deps") or []:
            if is_runtime_dep(dep):
                stack.append(dep["pkg"])
    return sorted(selected.values(), key=lambda pkg: (pkg["name"].lower(), pkg["version"]))


def license_files(package: dict) -> list[Path]:
    crate_dir = Path(package["manifest_path"]).resolve().parent
    found: list[Path] = []
    declared = package.get("license_file")
    if declared:
        candidate = Path(declared)
        if not candidate.is_absolute():
            candidate = crate_dir / candidate
        if candidate.is_file():
            found.append(candidate)
    for name in LICENSE_NAMES:
        candidate = crate_dir / name
        if candidate.is_file() and candidate not in found:
            found.append(candidate)
    extra = []
    try:
        for child in sorted(crate_dir.iterdir()):
            if not child.is_file():
                continue
            upper = child.name.upper()
            if upper.startswith("LICENSE") or upper.startswith("LICENCE") or upper.startswith(
                "NOTICE"
            ) or upper.startswith("COPYING"):
                if child not in found:
                    extra.append(child)
    except OSError:
        pass
    found.extend(extra)
    return found


def read_text(path: Path) -> str:
    data = path.read_bytes()
    for encoding in ("utf-8", "utf-8-sig", "latin-1"):
        try:
            return data.decode(encoding)
        except UnicodeDecodeError:
            continue
    return data.decode("utf-8", errors="replace")


def crate_label(package: dict) -> str:
    return f"{package['name']} {package['version']}"


def is_mpl(license_expr: str | None) -> bool:
    if not license_expr:
        return False
    return any(marker in license_expr for marker in MPL_MARKERS)


def render(packages: list[dict], desktop: bool) -> str:
    lines: list[str] = []
    lines.append("THIRD-PARTY NOTICES")
    lines.append("===================")
    lines.append("")
    lines.append(
        "This file lists runtime Rust crates statically linked into the packaged"
    )
    lines.append(
        "binaries, together with each crate's declared license, repository, and"
    )
    lines.append("the text of license or notice files shipped with that crate.")
    lines.append("Identical license texts are stored once and cross-referenced.")
    lines.append("")

    mpl_crates = [pkg for pkg in packages if is_mpl(pkg.get("license"))]
    if desktop or mpl_crates:
        lines.append("MPL-2.0 source availability")
        lines.append("---------------------------")
        lines.append(
            "Some desktop companion crates are licensed under the Mozilla Public"
        )
        lines.append(
            "License 2.0. Those crates are used unmodified. Corresponding source"
        )
        lines.append(
            "code is available from the upstream repositories listed below and"
        )
        lines.append("from https://crates.io for the recorded crate versions.")
        if mpl_crates:
            lines.append("")
            for pkg in mpl_crates:
                repo = pkg.get("repository") or "repository not declared"
                lines.append(f"- {crate_label(pkg)}: {repo}")
        lines.append("")

    lines.append("Runtime crates")
    lines.append("--------------")
    lines.append("")
    for pkg in packages:
        license_expr = pkg.get("license") or "license not declared"
        repo = pkg.get("repository") or "repository not declared"
        lines.append(f"{pkg['name']} {pkg['version']}")
        lines.append(f"  License: {license_expr}")
        lines.append(f"  Repository: {repo}")
        files = license_files(pkg)
        if files:
            lines.append(
                "  License/notice files: " + ", ".join(path.name for path in files)
            )
        else:
            lines.append("  License/notice files: none found in the crate source")
        lines.append("")

    text_users: dict[str, list[str]] = defaultdict(list)
    text_body: dict[str, str] = {}
    text_names: dict[str, set[str]] = defaultdict(set)
    missing: list[str] = []
    for pkg in packages:
        files = license_files(pkg)
        if not files:
            missing.append(crate_label(pkg))
            continue
        for path in files:
            body = read_text(path).replace("\r\n", "\n").strip() + "\n"
            digest = hashlib.sha256(body.encode("utf-8")).hexdigest()
            text_body[digest] = body
            text_users[digest].append(f"{crate_label(pkg)} ({path.name})")
            text_names[digest].add(path.name)

    lines.append("License and notice texts")
    lines.append("------------------------")
    lines.append("")
    if missing:
        lines.append(
            "The following crates did not ship a license or notice file in the"
        )
        lines.append(
            "downloaded crate source. Their declared SPDX license is listed above."
        )
        lines.append("")
        for label in missing:
            lines.append(f"- {label}")
        lines.append("")

    for digest in sorted(text_body, key=lambda item: sorted(text_users[item])[0].lower()):
        users = sorted(set(text_users[digest]), key=str.lower)
        names = ", ".join(sorted(text_names[digest]))
        lines.append(f"Text {digest[:16]} ({names})")
        lines.append("Used by:")
        for user in users:
            lines.append(f"- {user}")
        lines.append("")
        lines.append(text_body[digest].rstrip())
        lines.append("")
        lines.append("-" * 72)
        lines.append("")

    return "\n".join(lines).rstrip() + "\n"


def main() -> None:
    args = parse_args()
    manifest_path = Path(args.manifest_path).resolve()
    if not manifest_path.is_file():
        raise SystemExit(f"manifest not found: {manifest_path}")
    repo_root = Path(args.repo_root).resolve() if args.repo_root else manifest_path.parent
    metadata = cargo_metadata(manifest_path)
    packages = runtime_packages(metadata, repo_root)
    if not packages:
        raise SystemExit("no runtime third-party crates found in cargo metadata")
    output = Path(args.output)
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(render(packages, desktop=args.desktop), encoding="utf-8")
    print(f"wrote {output} ({len(packages)} runtime crates)")


if __name__ == "__main__":
    main()
