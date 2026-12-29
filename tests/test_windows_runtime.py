"""Check the AppContainer package layout offline with a synthetic CPython ZIP."""
import hashlib
import io
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
from zipfile import ZipFile

from scripts import build_windows_runtime as runtime


class WindowsRuntime(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.destination = self.root / "new folder" / "portable"
        self.archive = self.root / "archive.zip"
        self.version = "3.13.17"
        with ZipFile(self.archive, "w") as archive:
            for name in runtime.ASSETS:
                archive.writestr(name, name.encode())
            archive.writestr("not-needed.pyd", b"unused")
        digest = hashlib.sha256(self.archive.read_bytes()).hexdigest()
        self.enterContext(patch.dict(runtime.CHECKSUMS, {self.version: digest}))

    def test_offline_layout(self):
        with patch.object(runtime, "urlopen", side_effect=AssertionError):
            runtime.build(self.destination, self.version, self.archive)
        manifest = json.loads((self.destination / "lekalo.package.json").read_bytes())
        self.assertEqual(manifest["command"], ["cpython/python.exe", "runtime/check.py"])
        self.assertEqual(manifest["files"], [
            "runtime/check.py", "cpython/python.exe", "cpython/python313.dll",
            "cpython/python313.zip", "cpython/python313._pth", "cpython/vcruntime140.dll",
            "cpython/vcruntime140_1.dll", "cpython/unicodedata.pyd", "cpython/LICENSE.txt",
        ])
        self.assertEqual({p.relative_to(self.destination).as_posix()
                          for p in self.destination.rglob("*") if p.is_file()},
                         {"lekalo.package.json", *manifest["files"]})
        for name in runtime.ASSETS:
            self.assertEqual((self.destination / "cpython" / name).read_bytes(), name.encode())
        self.assertEqual((self.destination / "runtime/check.py").read_bytes(),
                         (runtime.ROOT / "runtime/check.py").read_bytes())

    def test_download(self):
        with patch.object(runtime, "urlopen", return_value=io.BytesIO(self.archive.read_bytes())) as get:
            runtime.build(self.destination, self.version)
        get.assert_called_once_with(
            "https://www.python.org/ftp/python/3.13.17/python-3.13.17-embed-amd64.zip", timeout=60
        )
        self.assertTrue((self.destination / "cpython/python.exe").is_file())
        self.assertEqual(list(self.destination.parent.iterdir()), [self.destination])

    def test_refusals_do_not_replace_or_publish(self):
        with patch.object(runtime, "urlopen", side_effect=AssertionError):
            with self.assertRaisesRegex(ValueError, "Unsupported"):
                runtime.build(self.destination, "unknown")
            self.archive.write_bytes(b"corrupt")
            with self.assertRaisesRegex(ValueError, "SHA-256"):
                runtime.build(self.destination, self.version, self.archive)
            self.assertEqual(list(self.destination.parent.iterdir()), [])
            self.destination.mkdir()
            with self.assertRaises(FileExistsError):
                runtime.build(self.destination, self.version)
            self.assertEqual(list(self.destination.iterdir()), [])

    def test_missing_asset_cleans_partially_built_directory(self):
        with ZipFile(self.archive, "w") as archive:
            archive.writestr("python.exe", b"test")
        digest = hashlib.sha256(self.archive.read_bytes()).hexdigest()
        with patch.dict(runtime.CHECKSUMS, {self.version: digest}), self.assertRaises(KeyError):
            runtime.build(self.destination, self.version, self.archive)
        self.assertEqual(list(self.destination.parent.iterdir()), [])
