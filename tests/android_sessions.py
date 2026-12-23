"""Loopback-only differential trace across Android process lifetimes."""
from http.server import BaseHTTPRequestHandler,ThreadingHTTPServer
import secrets,ssl,subprocess,sys,threading,time

events=[]
tokens={}
sequence=[200,503,200,421,200]


class Handler(BaseHTTPRequestHandler):
    def log_message(self,*args):
        pass

    def do_GET(self):
        _,action,owner=self.path.split("/")
        assert owner in ("alpha","beta")
        auth=self.headers.get("Authorization")
        if action=="issue":
            assert not auth
            tokens[owner]=secrets.token_hex(24)
            payload=tokens[owner].encode()
            status=200
        else:
            assert action=="check" and auth=="Bearer "+tokens[owner]
            status=sequence.pop(0) if owner=="alpha" else 200
            payload=b""
        events.append((action,owner,status))
        self.send_response(status)
        self.send_header("Content-Length",str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)


def adb(*args):
    return subprocess.check_output(["adb",*args],timeout=20,text=True)


with ThreadingHTTPServer(("127.0.0.1",0),Handler) as server:
    context=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.minimum_version = ssl.TLSVersion.TLSv1_3
    context.load_cert_chain(sys.argv[1],sys.argv[2])
    server.socket=context.wrap_socket(server.socket,server_side=True)
    threading.Thread(target=server.serve_forever,daemon=True).start()
    adb("reverse","tcp:17988",f"tcp:{server.server_port}")
    try:
        for i in range(1,7):
            adb("shell","am","force-stop","test.projection")
            adb("logcat","-c")
            adb("shell","am","start","-W","-n","test.projection/.SessionProbe","--ei","step",str(i))
            for _ in range(30):
                log=adb("logcat","-d","-s","VaultProbe:I","AndroidRuntime:E")
                assert not any(token in log for token in tokens.values())
                if f"SUCCESS {i}" in log:
                    break
                assert "ERROR" not in log and "FATAL EXCEPTION" not in log, log
                time.sleep(.5)
            else:
                raise RuntimeError(f"Android vault phase {i} timed out")
        assert not sequence
        assert [(a,b) for a,b,_ in events if a=="issue"]==[("issue","alpha"),("issue","beta"),("issue","alpha"),("issue","alpha")]
        assert [(owner,status) for op,owner,status in events if op=="check"]==[
            ("alpha",200), ("beta",200), ("alpha",503), ("beta",200),
            ("alpha",200), ("alpha",421), ("beta",200), ("beta",200),
            ("alpha",200), ("beta",200), ("beta",200),
        ]
    finally:
        adb("reverse","--remove","tcp:17988")
        server.shutdown()
print("PASS Android Keystore restart, account switch, recovery, expiry and remote revocation")
