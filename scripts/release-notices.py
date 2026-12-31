#!/usr/bin/env python3
"""Collect license metadata and notices for packages in the CLI build."""

import json
import shutil
import sys
from pathlib import Path


def main(metadata_path, build_path, destination):
    metadata = json.loads(metadata_path.read_text(encoding="utf-8"))
    members = set(metadata["workspace_members"])
    packages = {package["id"]: package for package in metadata["packages"]}
    built = set()
    executables = []
    with build_path.open(encoding="utf-8") as messages:
        for line in messages:
            message = json.loads(line)
            if message["reason"] != "compiler-artifact":
                continue
            package_id = message["package_id"]
            built.add(package_id)
            if message["target"]["name"] == "xrustcore" and message["executable"]:
                executables.append((packages[package_id]["version"], message["executable"]))
    if len(executables) != 1:
        raise SystemExit("Expected one xrustcore CLI executable in Cargo build output")

    notices = [
        "XRustCore is licensed under MPL-2.0; see LICENSE.",
        "See BUILD-INFO.txt for the source revision and README.md for source access.",
        "VMess and Sudoku include Go math/rand data (BSD-3-Clause); see licenses/LICENSE-Go.",
        "",
        "The entries below are Cargo packages used in this build, including build tools",
        "and proc macros. License expressions are taken from Cargo metadata.",
        "License and notice files are under licenses/. See licenses/LICENSE-Crates",
        "for texts from upstream revisions whose published crates omit them, and",
        "licenses/rust-toolchain/ for Rust standard library and bundled native code notices.",
        "",
    ]
    for package_id in sorted(built):
        package = packages[package_id]
        name, version = package["name"], package["version"]
        if package_id in members and name.startswith("xrustcore-"):
            continue
        license_expression = package["license"]
        license_file = package["license_file"]
        if not (license_expression or license_file):
            raise SystemExit(f"Missing license metadata: {name} {version}")
        source = Path(package["manifest_path"]).parent
        notice_dir = destination / "licenses" / f"{name}-{version}"
        if notice_dir.exists():
            raise SystemExit(f"Duplicate third-party package: {name} {version}")
        files = {
            path
            for path in source.rglob("*")
            if (
                path.name.upper().startswith(
                    ("LICENSE", "LICENCE", "COPYRIGHT", "NOTICE", "COPYING", "UNLICENSE", "PATENTS")
                )
                or "licenses" in path.relative_to(source).parts[:-1]
            )
            and path.is_file()
        }
        if license_file:
            files.add(source / license_file)
        for path in sorted(files):
            try:
                relative = path.relative_to(source)
            except ValueError:
                relative = Path(path.name)
            if ".." in relative.parts:
                relative = Path(path.name)
            copy = notice_dir / relative
            copy.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(path, copy)
        license_label = license_expression or f"see {license_file}"
        upstream = package["repository"] or package["homepage"] or package["source"] or "in-tree source"
        notices.append(f"{name} {version}: {license_label} ({upstream})")

    (destination / "THIRD_PARTY_NOTICES").write_text(
        "\n".join(notices) + "\n", encoding="utf-8"
    )
    print(*executables[0], sep="\n")


if __name__ == "__main__":
    main(*(Path(argument) for argument in sys.argv[1:]))
