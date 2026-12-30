"""Build the interpreter and pinned entry points for the isolated Lekalo host."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import sysconfig
import zipfile

ROOT = Path(__file__).resolve().parents[1]
EXT = ".exe" if os.name == "nt" else ""
COMMAND = "lekalo-cpython" + EXT
SEARCH = b"python313.zip\n.\n"


def mac_sign(path):
    # dyld validates each native image separately. Finish signing the staged
    # copies before the scanner and discovery headers pin their exact bytes.
    subprocess.run(["codesign", "--force", "--sign", "-", path], check=True)
    subprocess.run(["codesign", "--verify", "--strict", "--all-architectures", path], check=True)


def mac_interpreter(directory):
    prefix = Path(sys.base_prefix)
    library = prefix / "Python"
    binary = prefix / "Resources/Python.app/Contents/MacOS/Python"
    if not binary.is_file() or not library.is_file():
        raise SystemExit("Use the CPython 3.13 macOS framework distribution")
    shutil.copyfile(library, directory / "Python")
    mac_sign(directory / "Python")
    target = directory / COMMAND
    shutil.copyfile(binary, target)
    target.chmod(0o755)
    links = subprocess.check_output(["otool", "-L", str(target)], text=True)
    links = {line.strip().split(" (")[0] for line in links.splitlines()}
    external = [link for link in links if link.endswith("/Python")]
    if not external:
        raise SystemExit("Unexpected CPython framework executable")
    for link in external:
        subprocess.run(["install_name_tool", "-change", link, "@executable_path/Python", target], check=True)
    mac_sign(target)


def interpreter(directory):
    if sys.version_info[:2] != (3, 13) or sys.implementation.name != "cpython":
        raise SystemExit("A CPython 3.13 installation is required")
    if sys.platform == "darwin":
        mac_interpreter(directory)
    else:
        shutil.copyfile(sys.executable, directory / COMMAND)
        (directory / COMMAND).chmod(0o755)

    if os.name == "nt":
        prefix = Path(sys.base_prefix)
        for file in ("python313.dll", "vcruntime140.dll", "vcruntime140_1.dll"):
            if (prefix / file).is_file():
                shutil.copyfile(prefix / file, directory / file)
        for file in ("unicodedata.pyd", "_hashlib.pyd", "libcrypto-3.dll"):
            if (prefix / "DLLs" / file).is_file():
                shutil.copyfile(prefix / "DLLs" / file, directory / file)
    else:
        dynload = Path(sysconfig.get_config_var("DESTSHARED"))
        # dataclasses imports dis through inspect. Some builds ship _opcode
        # as an extension, while others compile it into the interpreter.
        for module in ("_sha2", "_md5", "_sha1", "_sha3", "_blake2", "unicodedata",
                       "math", "_struct", "binascii", "_opcode"):
            source = dynload / (module + sysconfig.get_config_var("EXT_SUFFIX"))
            if source.is_file():
                target = directory / (module + ".so")
                shutil.copyfile(source, target)
                if sys.platform == "darwin":
                    mac_sign(target)

    # Exclude third-party modules, site hooks, tests and native binaries.
    stdlib = Path(sysconfig.get_path("stdlib"))
    with zipfile.ZipFile(directory / "python313.zip", "w") as archive:
        for folder, dirs, files in os.walk(stdlib):
            dirs[:] = sorted(d for d in dirs if d not in {
                "site-packages", "dist-packages", "test", "tests", "__pycache__", "ensurepip",
                "tkinter", "turtledemo", "idlelib", "lib-dynload", "venv",
            } and not d.startswith("."))
            for file in sorted(files):
                path = Path(folder) / file
                if path.suffix == ".py" and not path.is_symlink() and file != "sitecustomize.py":
                    archive.writestr(zipfile.ZipInfo(path.relative_to(stdlib).as_posix()), path.read_bytes())

    assets = {path.name: hashlib.sha256(path.read_bytes()).hexdigest()
              for path in directory.iterdir() if path.name != COMMAND}
    (directory / "lekalo-cpython._pth").write_bytes(SEARCH)
    if os.name == "nt":
        (directory / "python313._pth").write_bytes(SEARCH)
    return b"# lekalo-cpython/1 " + json.dumps(assets, sort_keys=True, separators=(",", ":")).encode() + b"\n"


def build(directory):
    directory.mkdir(parents=True, exist_ok=False)
    header = interpreter(directory)
    app = directory / "scanner.pyz"
    with app.open("wb") as stream:
        stream.write(header)
        with zipfile.ZipFile(stream, "w") as archive:
            archive.writestr(zipfile.ZipInfo("__main__.py"),
                             "from scanner.main import main\nraise SystemExit(main())\n")
            for path in sorted((ROOT / "scanner").glob("*.py")):
                archive.writestr(zipfile.ZipInfo("scanner/" + path.name), path.read_bytes())
    service = directory / "discovery.py"
    service.write_bytes(header + (ROOT / "services/lekalo-python-discovery.py").read_bytes())
    for entry in (app, service):
        protocol = "lekalo.target/v1" if entry == app else "lekalo/runtime/v1"
        request = dict(protocol=protocol, operation="describe", request_id="sha256:" + "0" * 64, input={})
        if entry == app:
            request.update(protocol_version="1.1.0", request_id="req-" + "0" * 64, project_root=".")
            del request["input"]
        result = subprocess.run([directory / COMMAND, "-I", "-S", "-B", entry],
                                input=json.dumps(request).encode(), stdout=subprocess.PIPE,
                                check=True, timeout=30)
        reply = json.loads(result.stdout)
        if reply.get("request_id") != request["request_id"] or "error" in reply:
            raise SystemExit(f"Interpreter smoke test failed for {entry.name}")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", type=Path, required=True)
    build(parser.parse_args().out.resolve())
