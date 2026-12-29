"""Build the standalone Lekalo Python package for the Windows x64 AppContainer."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import tempfile
from urllib.request import urlopen
from zipfile import BadZipFile, ZipFile

ROOT = Path(__file__).resolve().parents[1]
CHECKSUMS = {
    "3.13.5": "7d2650fd9d1b9d002d4a315d5f354247fd6a44f30517c7ef577b08f57a0fb6d9",
    "3.13.17": "9e35319bffedab8b36ad44d8f377cb4f1733bcec257a0b6d04d94f01486ddb38",
}
ASSETS = (
    "python.exe", "python313.dll", "python313.zip", "python313._pth",
    "vcruntime140.dll", "vcruntime140_1.dll", "unicodedata.pyd", "LICENSE.txt",
)


def unpack(archive, version, directory):
    # Verify and read the same open file. Only copy the runtime's declared assets.
    with archive.open("rb") as stream:
        if hashlib.file_digest(stream, "sha256").hexdigest() != CHECKSUMS[version]:
            raise ValueError(f"Unexpected SHA-256 for the CPython {version} Windows x64 archive")
        stream.seek(0)
        with ZipFile(stream) as package:
            for name in ASSETS:
                with package.open(name) as source, (directory / name).open("xb") as target:
                    shutil.copyfileobj(source, target)


def build(destination, version, archive=None):
    if version not in CHECKSUMS:
        raise ValueError(f"Unsupported CPython version: {version}")
    if os.path.lexists(destination):
        raise FileExistsError(f"Destination already exists: {destination}")
    destination.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=destination.parent, prefix=".lekalo-build-") as temp:
        stage = Path(temp)
        package = stage / "package"
        interpreter = package / "cpython"
        interpreter.mkdir(parents=True)
        if archive is None:
            archive = stage / "cpython.zip"
            url = f"https://www.python.org/ftp/python/{version}/python-{version}-embed-amd64.zip"
            with urlopen(url, timeout=60) as response, archive.open("xb") as target:
                shutil.copyfileobj(response, target)
        unpack(archive, version, interpreter)

        manifest = json.loads((ROOT / "lekalo.package.json").read_bytes())
        for name in manifest["files"]:
            target = package / name
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(ROOT / name, target)
        manifest["command"][0] = "cpython/python.exe"
        manifest["files"].extend(f"cpython/{name}" for name in ASSETS)
        (package / "lekalo.package.json").write_text(
            json.dumps(manifest, indent=2, ensure_ascii=False), encoding="utf-8"
        )
        package.rename(destination)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--destination", "-Destination", type=Path, required=True)
    parser.add_argument("--archive", "-Archive", type=Path, help="Local CPython embeddable ZIP")
    parser.add_argument("--version", "-Version", metavar="{" + ",".join(CHECKSUMS) + "}", default="3.13.17")
    args = parser.parse_args()
    try:
        build(args.destination, args.version, args.archive)
    except (OSError, ValueError, BadZipFile, KeyError) as error:
        parser.exit(1, f"{error}\n")
