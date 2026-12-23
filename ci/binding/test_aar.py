"""Mutation checks against the actual distribution, without invoking its code."""
import os
from pathlib import Path
import tempfile
import zipfile
import aar


def check(path,sha):
    original=aar.inspect(path,sha)
    arm="jni/arm64-v8a/"+aar.LIB
    x86="jni/x86_64/"+aar.LIB
    for name,value in [
        (arm,None),(arm,original[x86]),(x86,b"wrong"),("assets/local.json",b"{}"),
        ("META-INF/ferrylight.revision",b"stale"),("classes.jar",b"invalid"),
        (arm,original[arm]+b"-----BEGIN CERTIFICATE-----\nMI"),
        ("AndroidManifest.xml",b"test")
    ]:
        bad=dict(original)
        if value is None:
            bad.pop(name)
        else:
            bad[name]=value
        with tempfile.TemporaryDirectory() as tmp:
            copy=Path(tmp)/aar.AAR
            with zipfile.ZipFile(copy,"w") as archive:
                for k,v in bad.items():
                    archive.writestr(k,v)
            try:
                aar.inspect(copy,sha)
            except (ValueError,zipfile.BadZipFile):
                continue
            raise RuntimeError("Accepted substituted Android component")


if __name__=="__main__":
    check(Path("target/android")/aar.AAR,os.environ["EXPECTED_SHA"])
