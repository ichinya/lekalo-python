"""Inspect manifest names supplied by the host, without opening project files."""
import json
import sys

PROTOCOL = "lekalo/runtime/v1"
SCHEMA = "lekalo/discovery/v1"
FILES = ["pyproject.toml", "requirements.txt", "setup.py"]


def discover(data):
    files = data.get("files")
    if data.get("schema") != SCHEMA or not isinstance(files, list) or len(files) > 10_000:
        raise ValueError
    result = dict(schema=SCHEMA, manifests=[], managers=[], hints=[], workspaces=[],
                  tools=[], gates=[], modules=[], names=[], refused=[])
    for item in files:
        path = item.get("path")
        if not isinstance(path, str):
            raise ValueError
        directory, slash, name = path.rpartition("/")
        if name in FILES:
            result["manifests"].append(dict(path=path, detail="python"))
        if name == "pyproject.toml":
            result["modules"].append(dict(path=directory if slash else ".", manifest=path,
                                          name=None, standalone=False, priority=50))
    return result


def dispatch(request):
    request_id = request.get("request_id")
    if (request.get("protocol") != PROTOCOL or not isinstance(request_id, str)
            or not request_id.startswith("sha256:") or len(request_id.encode()) != 71):
        raise ValueError
    operation = request.get("operation")
    if operation == "describe":
        result = dict(id="lekalo-python-discovery", version="0.1.0", rules_api=[],
                      capabilities=["discovery/v1"],
                      operations=["discovery.describe", "discovery.inspect"])
    elif operation == "discovery.describe":
        result = dict(schema=SCHEMA, files=FILES, reads=[])
    elif operation == "discovery.inspect":
        result = discover(request.get("input"))
    else:
        raise ValueError
    return dict(protocol=PROTOCOL, request_id=request_id, result=result)


def validate(value, depth=0):
    if isinstance(value, (list, dict)):
        if depth >= 127:
            raise ValueError
        if isinstance(value, dict):
            for key in value:
                key.encode()
            value = value.values()
        for item in value:
            validate(item, depth + 1)
    elif isinstance(value, str):
        value.encode()
    elif isinstance(value, float) and not (-float("inf") < value < float("inf")):
        raise ValueError


if __name__ == "__main__":
    try:
        raw = sys.stdin.buffer.read((8 << 20) + 1)
        if len(raw) > 8 << 20:
            raise ValueError
        request = json.loads(raw.decode("utf-8"))
        validate(request)
        response = json.dumps(dispatch(request), ensure_ascii=False, sort_keys=True,
                              separators=(",", ":"))
        sys.stdout.buffer.write(response.encode())
    except (ValueError, AttributeError, RecursionError):
        sys.exit("Invalid discovery request")
