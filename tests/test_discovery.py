import json
from pathlib import Path
import subprocess
import sys
import unittest


class Discovery(unittest.TestCase):
    def inspect(self, files):
        request = dict(protocol="lekalo/runtime/v1", request_id="sha256:" + "1" * 64,
                       operation="discovery.inspect", input=dict(schema="lekalo/discovery/v1", files=files))
        script = Path(__file__).resolve().parents[1] / "services/lekalo-python-discovery.py"
        return subprocess.run([sys.executable, "-I", script], input=json.dumps(request).encode(),
                              capture_output=True, timeout=15)

    def test_manifests(self):
        paths = ["pyproject.toml", "pkg/setup.py", "requirements.txt", "pkg/pyproject.toml", "other"]
        reply = self.inspect([dict(path=p) for p in paths])
        self.assertEqual(reply.returncode, 0, reply.stderr)
        result = json.loads(reply.stdout)["result"]
        self.assertEqual([m["path"] for m in result["manifests"]], paths[:-1])
        self.assertEqual([m["path"] for m in result["modules"]], [".", "pkg"])

    def test_rejects_malformed_and_oversized_input(self):
        for files in ([{}], [dict(path="x")] * 10001, [None]):
            reply = self.inspect(files)
            self.assertNotEqual(reply.returncode, 0)
            self.assertEqual(reply.stdout, b"")
