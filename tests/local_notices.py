"""Loopback-only sink for the installed profile monitor. Never log SMTP traffic."""
import base64
import contextlib
import email
import secrets
import socketserver
import ssl
import threading
import time


@contextlib.contextmanager
def sink(cert,key,*,matrix=None,address="127.0.0.1",port=0,credential=None,literal=False,wire=None):
    assert address in ("127.0.0.1","127.0.0.2")
    observed=[]
    reject=[]
    times=[]
    secret=credential or secrets.token_hex(18)
    # Only paired option probes use a literal, public parameter. All other
    # SMTP trials require the disposable random credential as before.
    if literal: assert matrix in ("pinned","installed")
    expected=b"-" if literal else secret.encode()
    login="user@example.invalid"
    tls=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    tls.minimum_version=ssl.TLSVersion.TLSv1_3
    tls.load_cert_chain(cert,key)

    class Server(socketserver.ThreadingTCPServer):
        daemon_threads=True
        def handle_error(self,request,address):
            observed.append(["unexpected"])

    class SMTP(socketserver.StreamRequestHandler):
        def handle(self):
            self.connection.settimeout(4)
            self.wfile.write(b"220 localhost\r\n")
            authenticated=False
            sender=recipient=None
            for _ in range(16):
                line=self.rfile.readline(512).strip()
                if not line:
                    return
                command=line.split()[0].upper()
                secure=isinstance(self.connection,ssl.SSLSocket)
                if command==b"EHLO":
                    self.wfile.write(b"250-localhost\r\n250 "+(b"AUTH PLAIN" if secure else b"STARTTLS")+b"\r\n")
                elif command==b"STARTTLS":
                    self.wfile.write(b"220 ready\r\n")
                    self.connection=tls.wrap_socket(self.connection,server_side=True)
                    self.rfile=self.connection.makefile("rb")
                    self.wfile=self.connection.makefile("wb",buffering=0)
                elif command==b"AUTH":
                    assert secure and line.startswith(b"AUTH PLAIN ")
                    proof=base64.b64decode(line.split()[2],validate=True)
                    authenticated=proof==b"\0"+login.encode()+b"\0"+expected
                    observed.append(["auth",authenticated])
                    self.wfile.write(b"235 ok\r\n" if authenticated else b"535 denied\r\n")
                elif command==b"RSET":
                    sender=recipient=None
                    self.wfile.write(b"250 reset\r\n")
                elif command==b"QUIT":
                    self.wfile.write(b"221 bye\r\n")
                    return
                elif command in (b"MAIL",b"RCPT"):
                    addr=line.split(b"<")[1].split(b">")[0].decode()
                    if command==b"MAIL":
                        sender=addr
                    else:
                        recipient=addr
                    self.wfile.write(b"250 ok\r\n")
                elif command==b"DATA":
                    self.wfile.write(b"354 go\r\n")
                    lines=[]
                    for _ in range(16):
                        part=self.rfile.readline(512)
                        if part==b".\r\n":
                            break
                        lines.append(part)
                    else:
                        raise ValueError()
                    message=email.message_from_bytes(b"".join(lines))
                    assert sorted(message.keys())==["Date","From","Subject","To"]
                    if wire is not None:
                        import hashlib
                        assert message["From"]==sender=="source@example.invalid"
                        assert message["To"]==recipient=="target@example.invalid"
                        # The public receiver has no client-specific expectation.
                        # Capture the original DATA bytes including Date, plus the
                        # exact subject line and body for separate diagnostics.
                        assert secure and not authenticated and not message.defects
                        raw=b"".join(lines)
                        headers,separator,body=raw.partition(b"\r\n\r\n")
                        assert separator
                        subject,=[h for h in headers.split(b"\r\n") if h.lower().startswith(b"subject:")]
                        status=reject.pop(0) if reject else 250
                        wire.append(["DATA",secure,authenticated,status,
                                     hashlib.sha256(subject+separator+body).hexdigest(),hashlib.sha256(raw).hexdigest()])
                        times.append(time.monotonic_ns())
                        observed.append(["DATA",secure,authenticated,status])
                        if status==0:return
                        self.wfile.write(f"{status} {'ok' if status==250 else 'denied'}\r\n".encode())
                        continue
                    if matrix is not None:
                        assert message["From"]==sender and sender in ("target@example.invalid","source@example.invalid")
                        assert message["To"]==recipient in ("target@example.invalid","alternate@example.invalid")
                        if matrix in ("pinned","retry"):
                            assert message["Subject"]=="icloud_photos_downloader: Two step authentication has expired"
                            assert "alice's two-step authentication has expired" in message.get_payload()
                        else:
                            assert message["Subject"]=="Ferrylight session expired"
                            assert message.get_payload().strip()=="Profile 1 requires sign-in."
                        if matrix=="retry":
                            times.append(time.monotonic_ns())
                            if reject:
                                status=reject.pop(0)
                                observed.append(["refused",secure,authenticated,status])
                                if status==0:return
                                self.wfile.write(f"{status} denied\r\n".encode())
                                continue
                        observed.append(["received",secure,authenticated,sender=="source@example.invalid"])
                        if recipient!="target@example.invalid": observed.append(["alternate"])
                        self.wfile.write(b"250 ok\r\n")
                        continue
                    assert message["From"]==sender=="source@example.invalid"
                    assert message["To"]==recipient=="target@example.invalid"
                    assert message["Subject"]=="Ferrylight session expired"
                    assert message.get_payload().strip()=="Profile 1 requires sign-in."
                    times.append(time.monotonic_ns())
                    if reject:
                        status=reject.pop(0)
                        observed.append(["refused",secure,authenticated,status])
                        if status==0:
                            return
                        self.wfile.write(f"{status} denied\r\n".encode())
                        continue
                    observed.append(["message",secure,authenticated])
                    self.wfile.write(b"250 ok\r\n")
                else:
                    raise ValueError()

    with Server((address,port),SMTP) as server:
        worker=threading.Thread(target=server.serve_forever,daemon=True)
        worker.start()
        try:
            flags=["--smtp-host",address,"--smtp-port",str(server.server_address[1]),
                   "--notification-email","target@example.invalid","--notification-email-from","source@example.invalid"]
            yield observed,flags,["--smtp-username",login,"--smtp-password","-"],secret,reject,times
        finally:
            server.shutdown()
            worker.join(timeout=3)
