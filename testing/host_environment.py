"""Publish native paths for the staged Python package's host workflow."""
import json
import os
import sys
from pathlib import Path
import tempfile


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
        portable = Path(os.environ["RUNNER_TEMP"]).resolve() / "lekalo-cpython"
        interpreter = str(portable / ("lekalo-cpython" + suffix))
        values["LEKALO_PYTHON_INTERPRETER"] = interpreter
        values["LEKALO_PYTHON_ADAPTER_BIN"] = portable / "scanner.pyz"
        # This suite exercises Python adoption and the host's provider checks.
        services = json.loads(os.environ["LEKALO_SERVICES"])
        services = {k: v for k, v in services.items() if not k.startswith("discovery/")}
        services["discovery/python"] = {"command": [interpreter, str(portable / "discovery.py")]}
        values["LEKALO_SERVICES"] = json.dumps(services, separators=(",", ":"))
    return values


if __name__ == "__main__":
    with Path(os.environ["GITHUB_ENV"]).open("a", encoding="utf-8", newline="\n") as output:
        for name, value in settings().items():
            if "\n" in str(value) or "\r" in str(value):
                raise ValueError(f"Invalid path for {name}")
            print(f"{name}={value}", file=output)
