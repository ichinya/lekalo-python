"""Build deterministic executable zip applications for the two package protocols."""
import argparse
import os
from pathlib import Path
import zipfile

ROOT = Path(__file__).resolve().parents[1]


def application(output, files):
    if os.name == "nt":
        # The same launcher that pip installs for Python console entry points.
        from importlib.resources import files as resources
        launcher = resources("pip._vendor.distlib").joinpath("t64.exe").read_bytes()
        header = launcher + b"#!python.exe -I\n"
        output = output.with_suffix(".exe")
    else:
        header = b"#!/usr/bin/env -S python3 -I\n"
    with output.open("wb") as stream:
        stream.write(header)
        with zipfile.ZipFile(stream, "w") as archive:
            for name, source in sorted(files.items()):
                archive.writestr(zipfile.ZipInfo(name), source)
    output.chmod(0o755)


def build(directory):
    directory.mkdir(parents=True, exist_ok=True)
    sources = {"scanner/" + f.name: f.read_text(encoding="utf-8") for f in (ROOT / "scanner").glob("*.py")}
    sources["__main__.py"] = "from scanner.main import main\nraise SystemExit(main())\n"
    application(directory / "lekalo-target-python", sources)
    application(directory / "lekalo-python-discovery", {
        "__main__.py": (ROOT / "services/lekalo-python-discovery.py").read_text(encoding="utf-8")
    })


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--out", type=Path, default=ROOT / "target/debug")
    build(parser.parse_args().out)
