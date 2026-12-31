"""Portable discovery must preserve the services of a mixed host project."""
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from testing.host_environment import portable_settings


class HostEnvironment(unittest.TestCase):
    def test_scoped_python_and_mixed_services(self):
        services = {"discovery/go": {"command": ["go-discovery"]}, "trace": {"command": ["hlv"]}}
        with tempfile.TemporaryDirectory() as temp, patch.dict(
            os.environ, RUNNER_TEMP=temp, LEKALO_SERVICES=json.dumps(services)
        ):
            with self.assertRaises(FileNotFoundError):
                portable_settings(discovery_only=True)
            folder = Path(temp).resolve() / "lekalo-cpython"
            folder.mkdir()
            interpreter = folder / ("lekalo-cpython.exe" if os.name == "nt" else "lekalo-cpython")
            entry = folder / "discovery.py"
            interpreter.touch()
            entry.touch()
            mixed = portable_settings(discovery_only=True)
            self.assertEqual(list(mixed), ["LEKALO_SERVICES"])
            provider = {"command": [str(interpreter), str(entry)]}
            self.assertEqual(json.loads(mixed["LEKALO_SERVICES"]),
                             {**services, "discovery/python": provider})
            python = portable_settings(discovery_only=False)
            self.assertEqual(json.loads(python["LEKALO_SERVICES"]),
                             {"trace": services["trace"], "discovery/python": provider})
            self.assertEqual(python["LEKALO_PYTHON_INTERPRETER"], str(interpreter))
            self.assertEqual(python["LEKALO_PYTHON_ADAPTER_BIN"], folder / "scanner.pyz")
