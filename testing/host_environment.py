"""Publish native paths for the staged Python package's host workflow."""
import argparse
import json
import os
import sys
from pathlib import Path
import tempfile


def portable_settings(*, discovery_only):
    portable = Path(os.environ["RUNNER_TEMP"]).resolve() / "lekalo-cpython"
    interpreter = portable / ("lekalo-cpython.exe" if os.name == "nt" else "lekalo-cpython")
    entry = portable / "discovery.py"
    if not interpreter.is_file() or not entry.is_file():
        raise FileNotFoundError("Build the portable CPython directory before selecting discovery")
    services = json.loads(os.environ["LEKALO_SERVICES"])
    values = {}
    if not discovery_only:
        # The Python host suite exercises only Python adoption and evidence.
        services = {k: v for k, v in services.items() if not k.startswith("discovery/")}
        values["LEKALO_PYTHON_INTERPRETER"] = str(interpreter)
        values["LEKALO_PYTHON_ADAPTER_BIN"] = portable / "scanner.pyz"
    services["discovery/python"] = {"command": [str(interpreter), str(entry)]}
    values["LEKALO_SERVICES"] = json.dumps(services, separators=(",", ":"))
    return values


def settings():
    temp = Path(tempfile.gettempdir()).resolve(strict=True)
    suffix = ".exe" if os.name == "nt" else ""
    target = Path("target/debug").resolve()
    cli = target / ("lekalo" + suffix)
    schema_dir = Path(os.environ["RUNNER_TEMP"]).resolve() / "lekalo-schema"
    values = {
        "TEMP": temp, "TMP": temp, "TMPDIR": temp,
        "LEKALO_BIN": cli, "LEKALO_DEBUG_BIN": cli,
        "LEKALO_SDK_ORACLE": target / ("adapter-sdk-oracle" + suffix),
        "LEKALO_TEST_PYTHONPATH": os.pathsep.join((str(Path(__file__).resolve().parent), str(schema_dir))),
    }
    if sys.platform in ("win32", "darwin"):
        values.update(portable_settings(discovery_only=False))
    return values


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--add-discovery", action="store_true",
                        help="Add portable Python discovery to a mixed-language host suite")
    args = parser.parse_args()
    values = portable_settings(discovery_only=True) if args.add_discovery else settings()
    with Path(os.environ["GITHUB_ENV"]).open("a", encoding="utf-8", newline="\n") as output:
        for name, value in values.items():
            if "\n" in str(value) or "\r" in str(value):
                raise ValueError(f"Invalid path for {name}")
            print(f"{name}={value}", file=output)
