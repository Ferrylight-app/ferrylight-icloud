"""List declared licenses of every locked package including optional build tooling."""
import json
import subprocess
import tomllib

packages = json.loads(subprocess.check_output(["cargo", "metadata", "--locked", "--all-features",
                                              "--format-version=1"]))["packages"]
locked = tomllib.load(open("Cargo.lock", "rb"))["package"]
assert len(locked) == len(packages)
print("# Dependency declarations\n\nIncludes tools and target-specific crates. Sources and checksums are pinned in Cargo.lock.\n")
print("| Crate | Version | Declared license |\n|---|---|---|")
for p in sorted(packages, key=lambda x: (x["name"], x["version"])):
    if p["source"] is None:
        continue
    name, v, license_id = p["name"], p["version"], p["license"]
    assert license_id, name
    print(f"| [{name}](https://crates.io/crates/{name}/{v}) | {v} | {license_id} |")
