"""Run unmodified pinned CLI. Map only HTTP transport and SMTP endpoints to isolated peers."""
import os
import socket
import sys
import urllib.parse

mail_host=os.environ.get("FL_MAIL_BIND","127.0.0.1")
if mail_host not in ("127.0.0.1","127.0.0.2"):
    raise ValueError("unexpected loopback adapter")
peer,mail = map(int,sys.argv[1:3])
del sys.argv[1:3]
sys.argv[0]="icloudpd"


def guard(event,values):
    if event.startswith("socket.") and inspecting and event!="socket.__new__":
        with open("attempt","ab") as trace:
            trace.write(event.encode())
        raise RuntimeError("network in informational invocation")
    if event=="socket.connect" and values[1] not in (("127.0.0.1",peer),(mail_host,mail)):
        raise RuntimeError("non-local connect")
    if event=="socket.bind" and values[1][0] not in ("127.0.0.1","127.0.0.2"):
        raise RuntimeError("non-local bind")
    if event in ("socket.getaddrinfo","socket.gethostbyname","socket.gethostbyaddr") and values[0] not in ("127.0.0.1","127.0.0.2"):
        raise RuntimeError("non-local DNS")


inspecting=False
sys.addaudithook(guard)
import requests
import smtplib
from icloudpd.cli import cli

if "FL_POLICY_CLOCK" in os.environ:
    # Freeze only the clock dependency of the reference. All selection,
    # transfer and write decisions still run inside the pinned implementation.
    import datetime
    import types
    import icloudpd.base as base
    assert "--keep-icloud-recent-days" in sys.argv
    class Clock(datetime.datetime):
        @classmethod
        def now(cls,tz=None):
            return cls.fromtimestamp(int(os.environ["FL_POLICY_CLOCK"]),tz)
    base.datetime=types.SimpleNamespace(**dict(vars(datetime),datetime=Clock))

send=requests.adapters.HTTPAdapter.send


def local(self,request,**kwargs):
    url=urllib.parse.urlsplit(request.url)
    if url.scheme!="https":
        raise RuntimeError("unexpected transport")
    request.url=f"http://127.0.0.1:{peer}/"+("cn" if url.hostname.endswith(".cn") else "com")+url.path
    return send(self,request,**kwargs)


requests.adapters.HTTPAdapter.send=local
connect=smtplib.SMTP._get_socket


def relay(self,host,port,timeout):
    expected_host=mail_host if "--smtp-host" in sys.argv else "smtp.gmail.com"
    expected_port=mail if "--smtp-port" in sys.argv else 587
    if (host,port)!=(expected_host,expected_port):
        raise RuntimeError("unexpected SMTP")
    self._host=mail_host
    return connect(self,mail_host,mail,4)


smtplib.SMTP._get_socket=relay
# A dotless greeting makes smtplib try to resolve the runner host.
# Keep the DNS prohibition in force and supply a synthetic EHLO name.
socket.getfqdn=lambda *args:"localhost.invalid"
# Only the disposable upstream child sees this parameter. Its process
# command line contains the sentinel throughout, never the supplied value.
if os.environ.get("FL_PIPE_PARAMETER")=="1":
    assert sys.argv.count("--password")==1 and "--smtp-password" not in sys.argv
    index=sys.argv.index("--password")+1
    assert sys.argv[index]=="-"
    sys.argv[index]=sys.stdin.readline().rstrip("\r\n")
    assert sys.argv[index]
if "--smtp-password" in sys.argv:
    sys.argv[sys.argv.index("--smtp-password")+1]=sys.stdin.readline().strip()
# Passive observation of the isolated null backend. Never inspect credentials.
if os.environ.get("FL_PROBE_KEYRING")=="1":
    def observe(frame,event,result):
        if (event=="return" and frame.f_globals.get("__name__")=="keyring.backends.null"
            and frame.f_code.co_name=="get_password" and result is None):
            with open("provider.trace","ab") as trace:
                trace.write(b"miss\n")
    sys.setprofile(observe)
inspecting=os.getenv("FL_INFORMATION")=="1"
sys.exit(cli())
