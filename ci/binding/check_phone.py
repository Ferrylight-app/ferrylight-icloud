"""Offline digest checks for a standalone release consumer. This does not attest hardware."""
import hashlib
import json
from pathlib import Path
import re
import sys
import zipfile


def require(value):
    if not value:
        raise ValueError("AAR check mismatch")


def digest(data):
    return hashlib.sha256(data).hexdigest()


def unique(items):
    result = dict(items)
    require(len(items) == len(result))
    return result


def metadata(path, revision):
    require(re.fullmatch("[a-f0-9]{40}", revision))
    result = dict(revision=revision, aar=digest(path.read_bytes()))
    with zipfile.ZipFile(path) as aar:
        require(aar.read("META-INF/ferrylight.revision") == (revision+"\n").encode())
        for abi in ("arm64-v8a", "x86_64"):
            result[abi] = digest(aar.read(f"jni/{abi}/libprojection_probe.so"))
    return result


def verify(folder, report, revision, abi):
    import budget
    require(abi in ("arm64-v8a", "x86_64"))
    require((folder/"REVISION").read_text() == revision+"\n")
    expected = metadata(folder/"ferrylight-icloud.aar", revision)
    apk = folder/"check.apk"
    with zipfile.ZipFile(apk) as bundle:
        names = bundle.namelist()
        require(len(names) == len(set(names)))
        require({n for n in names if n.startswith("assets/")} == {"assets/build.json","assets/pages.json"})
        require(json.loads(bundle.read("assets/build.json"), object_pairs_hook=unique) == expected)
        for arch in ("arm64-v8a","x86_64"):
            require(digest(bundle.read(f"lib/{arch}/libprojection_probe.so")) == expected[arch])
    require(report.stat().st_size <= 1048576)
    result = json.loads(report.read_bytes(), object_pairs_hook=unique)
    require(result.pop("phases")==[dict(phase=name,result="PASS") for name in ("initial","reopened")])
    timing=budget.audit(result.pop("timing"),revision,abi)
    print("Page budget",timing["status"])
    api = result.pop("api")
    require(type(api) is int and 26 <= api <= 100 and result.pop("pageBytes") in (4096,16384))
    require(result == dict(
        revision=revision, abi=abi, apk=digest(apk.read_bytes()), native=expected[abi], aar=expected["aar"],
        version="0.1.0-check", checks="projection,cancel,empty-vault,interrupt,profile", result="PASS"))
    print("Matching offline AAR report", revision, abi)
    if abi=="arm64-v8a" and timing["status"]!="pass":
        sys.exit(2 if timing["status"]=="inconclusive" else 1)


if __name__ == "__main__":
    action, source, output, sha, *args = sys.argv[1:]
    if action == "prepare":
        Path(output).write_text(json.dumps(metadata(Path(source), sha)))
    else:
        require(action == "verify")
        verify(Path(source), Path(output), sha, *args)
