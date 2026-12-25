"""Independent, byte-oriented stdout observer. No raw bytes or private paths on disk."""
from datetime import datetime
import hashlib
import os

from option_matrix import stamp


def observe(data, root, ident, side, events):
    raw = hashlib.sha256(data).hexdigest()
    assert data.endswith(b"\n") and b"\r" not in data and b"<root>" not in data
    lines = data[:-1].split(b"\n")
    assert len(lines) == 8 + side
    normalized = hashlib.sha256()
    pcs = b"DEBUG    requestPCS: status=success message=None"
    body = []
    for index, line in enumerate(lines):
        clock = datetime.strptime(line[:19].decode("ascii"), "%Y-%m-%d %H:%M:%S")
        assert line[:20] == clock.strftime("%Y-%m-%d %H:%M:%S ").encode()
        message = line[20:]
        if index == 2:
            prefix = b"DEBUG    Using session file "
            suffix = b"/.pyicloud/alice.session"
            assert message == prefix + os.fsencode(root) + suffix
            message = prefix + b"<root>" + suffix
        body.append(message)
        normalized.update(message + b"\n")
    assert body.count(pcs) == events.count("requestPCS") == side
    assert not side or body[-2] == pcs
    return dict(id=ident, source=stamp("adp-web-access"), side=side, server=list(events),
                raw=raw, out=normalized.hexdigest(), lines=len(lines))
