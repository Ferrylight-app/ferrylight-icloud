"""Black-box test for the example. Pass the built executable as argv[1]."""
import json
import subprocess
import sys

proc = subprocess.Popen([sys.argv[1]], stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True, env={})


def request(method, params, n=None):
    data = dict(jsonrpc="2.0", method=method, params=params)
    if n is not None:
        data["id"] = n
    print(json.dumps(data), file=proc.stdin, flush=True)
    if n is not None:
        reply = json.loads(proc.stdout.readline())
        assert reply["id"] == n and reply["jsonrpc"] == "2.0", reply
        return reply


try:
    assert request("initialize", {}, 20)["error"]["code"] == -32602
    request("notifications/initialized", {})
    assert request("tools/list", {}, 21)["error"]["code"] == -32002
    hello = request("initialize", dict(protocolVersion="2025-11-25", capabilities={},
                                       clientInfo=dict(name="probe", version="1")), 1)
    assert hello["result"]["protocolVersion"] == "2025-11-25"
    request("notifications/initialized", {})
    tools = request("tools/list", {}, 2)["result"]["tools"]
    assert [t["name"] for t in tools] == ["read_sample_page", "read_page"]
    for i, sample in enumerate(["personal", "shared", "short", "end", "401"]):
        params = dict(name="read_sample_page", arguments=dict(sample=sample))
        result = request("tools/call", params, 3+i)["result"]
        with open("fixtures/pages.json") as f:
            expected = next(c["expected"] for c in json.load(f) if c["name"] == sample)
        assert json.loads(result["content"][0]["text"]) == expected
    for args in [dict(sample="../private"), dict(sample="shared", url="invalid"), {}]:
        assert "error" in request("tools/call", dict(name="read_sample_page", arguments=args), 10)
    assert request("ping", {}, 11)["result"] == {}
    for args in [dict(path="/etc/passwd"), dict(url="https://invalid"), dict(page={}, token="x"), dict(page=[])]:
        assert request("tools/call", dict(name="read_page", arguments=args), 22)["error"]["code"] == -32602
    assert request("initialize", {}, 23)["error"]["code"] == -32600
    assert request("unknown", {}, 24)["error"]["code"] == -32601
    print("PASS initialize, tools/list, tools/call, input restrictions, ping")
finally:
    proc.stdin.close()
    assert proc.wait(timeout=5) == 0


def raw(line):
    return subprocess.run([sys.argv[1]], input=line, capture_output=True, timeout=5, env={}, check=True).stdout


assert json.loads(raw(b"{\n"))["error"]["code"] == -32700
assert json.loads(raw(b'{"jsonrpc":"2.0","id":{},"method":"ping"}\n'))["error"]["code"] == -32600
assert raw(b"x" * 65537) == b""
