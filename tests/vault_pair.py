"""Fresh independent D-Bus daemons and vaults. No user login session is inherited."""
import json
import os
from pathlib import Path
import secrets
import ssl
import subprocess
import sys
import tempfile
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

seen = []
revoked = set()
offline = False


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_POST(self):
        self.rfile.read(int(self.headers['Content-Length']))
        val = self.headers.get('Cookie', '')
        assert val.startswith('X-APPLE-WEBAUTH-TOKEN=')
        token = val.split('=', 1)[1]
        seen.append(token)
        self.send_response(503 if offline else 421 if token in revoked else 200)
        self.end_headers()
        self.wfile.write(b'{"zones":[]}')


def host(path):
    path.mkdir(mode=0o700)
    env = dict(HOME=str(path), PATH=os.environ['PATH'], LD_LIBRARY_PATH=os.getenv('LD_LIBRARY_PATH', ''),
               XDG_RUNTIME_DIR=str(path), XDG_DATA_HOME=str(path/'data'), XDG_CONFIG_HOME=str(path/'config'))
    bus = subprocess.Popen(['dbus-daemon','--session','--nofork','--print-address=1'], stdout=subprocess.PIPE, env=env)
    buses.append(bus)
    env['DBUS_SESSION_BUS_ADDRESS'] = bus.stdout.readline().decode().strip()

    def call(*args, body=None, code=0):
        p = subprocess.run(args, env=env, input=body, text=True, capture_output=True, timeout=10,
                           stdin=subprocess.DEVNULL if body is None else None)
        assert p.returncode == code, (args[0], p.returncode)
        if args[0] == sys.argv[1]:
            assert not p.stdout and (not p.stderr if not code else p.stderr.strip().isalpha())
    call('gnome-keyring-daemon','--unlock','--components=secrets',body=secrets.token_hex(16))
    call('gnome-keyring-daemon','--start','--components=secrets')
    return call


def provision(call, owner, ttl=600):
    token = secrets.token_hex(16)
    session = dict(owner=owner, token=token, origin='https://localhost:'+str(server.server_port), expires=int(time.time())+ttl)
    call('secret-tool','store','--label=fixture','application','ferrylight-cloud-test','profile',owner,body=json.dumps(session))
    return token


def check(call, owner, token=None, result=0, count=2):
    seen.clear()
    call(sys.argv[1],'-u',owner,'--test-ca',ca,'--auth-only',code=result)
    assert seen == [token]*count


with tempfile.TemporaryDirectory() as tmp, ThreadingHTTPServer(('127.0.0.1',0),Handler) as server:
    base = Path(tmp)
    ca = base/'cert'
    subprocess.run(['openssl','req','-new','-nodes','-x509','-days','1','-newkey','rsa:2048','-out',ca,'-keyout',base/'key',
                    '-subj','/CN=localhost','-addext','subjectAltName=DNS:localhost'],capture_output=True,check=True)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    ctx.load_cert_chain(ca,base/'key')
    server.socket = ctx.wrap_socket(server.socket,server_side=True)
    threading.Thread(target=server.serve_forever,daemon=True).start()
    buses = []
    try:
        hosts = [host(base/str(i)) for i in range(2)]
        a = [provision(call,"alpha") for call in hosts]
        b = [provision(call,"beta") for call in hosts]
        assert len(set(a+b)) == 4
        for i, call in enumerate(hosts):
            check(call,"alpha",a[i])
            check(call,"beta",b[i])
            offline = True
            check(call,"alpha",a[i],1,1)
            offline = False
            check(call,"alpha",a[i])
        revoked.update(a)
        for i, call in enumerate(hosts):
            check(call,"alpha",a[i],1,1)
            check(call,"alpha",result=1,count=0)
            check(call,"beta",b[i])
            provision(call,"alpha",-1)
            check(call,"alpha",result=1,count=0)
            replacement = provision(call,"alpha")
            check(call,"alpha",replacement)
            call(sys.argv[1],"-u","alpha","--test-ca",ca,"--logout")
            check(call,"alpha",result=1,count=0)
            check(call,"beta",b[i])
        print("PASS independent vaults, switch, offline recovery, expiry, revocation and reprovision")
    finally:
        for bus in buses:
            bus.terminate()
            bus.wait(timeout=5)
        server.shutdown()
