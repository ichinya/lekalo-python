"""Verify immutable scanner dependencies and, on releases, the Cargo version."""
import argparse
import json
from pathlib import Path
import re
import sys
import tomllib

ROOT = Path(__file__).resolve().parents[1]
SDK = "lekalo-adapter-sdk-rust"
REPOSITORY = "https://github.com/ichinya/lekalo-adapter-sdk"


def verify(root):
    manifest = (root / "Cargo.toml").read_text(encoding="utf-8")
    lock = (root / "Cargo.lock").read_text(encoding="utf-8")
    sdk = tomllib.loads(manifest)["dependencies"][SDK]
    rev = sdk.get("rev", "")
    if sdk.get("git") != REPOSITORY or not re.fullmatch("[a-f0-9]{40}", rev):
        raise SystemExit("Expected an immutable adapter SDK revision")
    sources = [p.get("source") for p in tomllib.loads(lock)["package"] if p["name"] == SDK]
    if sources != [f"git+{REPOSITORY}?rev={rev}#{rev}"]:
        raise SystemExit("Adapter SDK pin and Cargo.lock disagree")
    for package in ("lekalo-python-fastapi", "lekalo-python-fastmcp"):
        if package in manifest or package in lock or (root / "vendor" / package / "Cargo.toml").exists():
            raise SystemExit(f"{package} must remain outside the scanner build")


def check_tag(tag, metadata):
    versions = [pkg["version"] for pkg in metadata["packages"] if pkg["name"] == "lekalo-target-python"]
    if len(versions) != 1 or tag != "v" + versions[0]:
        raise SystemExit("Release tag differs from the scanner version")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--tag", help="compare a release tag with cargo metadata on stdin")
    options = parser.parse_args()
    verify(ROOT)
    if options.tag is not None:
        check_tag(options.tag, json.load(sys.stdin))
    print(json.dumps({"ok": True, "dependencies": 1}, separators=(",", ":")))
