"""Verify macOS staging on the other CI platforms with a synthetic framework."""
import hashlib
import json
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch

from scripts import portable


@unittest.skipIf(portable.os.name == "nt", "uses the Unix extension layout")
class MacInterpreter(unittest.TestCase):
    def setUp(self):
        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.out = root / "portable"
        self.out.mkdir()
        framework = root / "Python.framework"
        self.binary = framework / "Resources/Python.app/Contents/MacOS/Python"
        self.binary.parent.mkdir(parents=True)
        self.binary.write_bytes(b"launcher")
        self.library = framework / "Python"
        self.library.write_bytes(b"library")
        for name in ("math", "_opcode"):
            (framework / f"{name}.test.so").write_bytes(name.encode())
        stdlib = root / "stdlib"
        stdlib.mkdir()
        self.enterContext(patch.object(portable.sys, "platform", "darwin"))
        self.enterContext(patch.object(portable.sys, "base_prefix", str(framework)))
        self.enterContext(patch.object(portable.sysconfig, "get_path", return_value=str(stdlib)))
        config = {"DESTSHARED": str(framework), "EXT_SUFFIX": ".test.so"}
        self.enterContext(patch.object(portable.sysconfig, "get_config_var", side_effect=config.get))
        self.enterContext(patch.object(subprocess, "check_output", return_value=f"{self.library} (version)"))

    def test_signs_staged_binaries_before_hashing(self):
        verified = []

        def tool(args, *, check):
            self.assertTrue(check)
            path = args[-1]
            self.assertEqual(path.parent, self.out)
            if args[0] == "install_name_tool":
                path.write_bytes(b"relocated")
            elif args[:2] == ["codesign", "--verify"]:
                self.assertTrue(path.read_bytes().endswith(b"-signed"))
                verified.append(path.name)
            else:
                self.assertEqual(args[:-1], ["codesign", "--force", "--sign", "-"])
                path.write_bytes(path.read_bytes() + b"-signed")

        with patch.object(subprocess, "run", side_effect=tool):
            header = portable.interpreter(self.out)
        self.assertCountEqual(verified, ["Python", "math.so", "_opcode.so", portable.COMMAND])
        self.assertEqual((self.out / portable.COMMAND).read_bytes(), b"relocated-signed")
        assets = json.loads(header.removeprefix(b"# lekalo-cpython/1 "))
        for name, data in [("Python", b"library"), ("math.so", b"math"), ("_opcode.so", b"_opcode")]:
            self.assertEqual(assets[name], hashlib.sha256(data + b"-signed").hexdigest())
        self.assertEqual(self.library.read_bytes(), b"library")
        for name in ("math", "_opcode"):
            self.assertEqual((self.library.parent / f"{name}.test.so").read_bytes(), name.encode())
        self.assertEqual(self.binary.read_bytes(), b"launcher")

    def test_failed_verification_stops_packaging(self):
        def tool(args, *, check):
            if args[:2] == ["codesign", "--verify"]:
                raise subprocess.CalledProcessError(1, args)

        with patch.object(subprocess, "run", side_effect=tool):
            with self.assertRaises(subprocess.CalledProcessError):
                portable.interpreter(self.out)
        self.assertFalse((self.out / "lekalo-cpython._pth").exists())
