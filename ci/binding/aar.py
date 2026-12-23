"""Build and independently reopen the two-ABI AAR. Never distribute peer inputs."""
import hashlib
import io
import os
from pathlib import Path
import struct
import sys
import zipfile

LIB = "libprojection_probe.so"
ABIS = {"arm64-v8a": ("aarch64", 183), "x86_64": ("x86_64", 62)}
SOURCES = Path(__file__).resolve().parents[2] / "clients/android"
AAR = "ferrylight-icloud.aar"
FILES = {"classes.jar", "AndroidManifest.xml", "proguard.txt", "R.txt", "META-INF/ferrylight.revision"}
FILES.update(f"jni/{abi}/{LIB}" for abi in ABIS)


def require(ok):
    if not ok:
        raise ValueError("Invalid Android artifact")


def elf(raw, machine):
    require(raw[:6] == b"\x7fELF\x02\x01" and struct.unpack_from("<HH", raw, 16) == (3, machine))
    base, = struct.unpack_from("<Q", raw, 32)
    width, count = struct.unpack_from("<HH", raw, 54)
    require(width == 56 and 0 < count <= 128 and base + count * width <= len(raw))
    segments = []
    for i in range(count):
        kind, flags, offset, addr, _, size, mem, alignment = struct.unpack_from("<IIQQQQQQ", raw, base + i * width)
        if kind == 1:
            require(size <= mem and offset + size <= len(raw) and alignment >= 16384)
            require((addr-offset) % 16384 == 0 and flags & 3 != 3)
            segments.append(flags)
    require(any(flags & 1 for flags in segments))
    require(b"uniffi_projection_probe_fn_func_direct_session" in raw)


def inspect(path, sha, peer=None):
    with zipfile.ZipFile(path) as aar:
        require(sorted(aar.namelist()) == sorted(FILES))
        require(all(0 <= f.file_size < 32*1024*1024 for f in aar.infolist()))
        blobs = {name: aar.read(name) for name in FILES}
    require(blobs["META-INF/ferrylight.revision"] == (sha+"\n").encode())
    for name in ("AndroidManifest.xml", "proguard.txt"):
        require(blobs[name] == (SOURCES/name).read_bytes())
    require(blobs["R.txt"] == b"")
    with zipfile.ZipFile(io.BytesIO(blobs["classes.jar"])) as jar:
        require("app/ferrylight/icloud/CloudClient.class" in jar.namelist())
        require("app/ferrylight/icloud/DeviceVault.class" in jar.namelist())
        require("uniffi/projection_probe/Vault.class" in jar.namelist())
        require(all(p.startswith(("META-INF/", "app/ferrylight/icloud/", "uniffi/projection_probe/")) for p in jar.namelist()))
        require(all(b"BEGIN CERTIFICATE" not in jar.read(p) for p in jar.namelist()))
    for abi, (_, machine) in ABIS.items():
        raw = blobs[f"jni/{abi}/{LIB}"]
        elf(raw, machine)
        if peer is None:
            require(b"BEGIN CERTIFICATE-----\nMI" not in raw)
        else:
            require(peer in raw)
    return blobs


def pack(out, dest, sha, peer):
    dest.mkdir(exist_ok=True)
    with zipfile.ZipFile(dest/AAR, "w", zipfile.ZIP_DEFLATED) as aar:
        aar.write(out/"classes.jar", "classes.jar")
        aar.writestr("R.txt", b"")
        aar.writestr("META-INF/ferrylight.revision", sha+"\n")
        for name in ("AndroidManifest.xml", "proguard.txt"):
            aar.write(SOURCES/name, name)
        for abi, (arch, _) in ABIS.items():
            aar.write(out.parent/f"bridge/{arch}-linux-android/release/{LIB}", f"jni/{abi}/{LIB}")
    inspect(dest/AAR, sha, peer)
    if peer:
        try:
            inspect(dest/AAR, sha)
        except ValueError:
            return
        raise RuntimeError("Test certificate accepted in release AAR")
    (dest/"SHA256SUMS").write_text(hashlib.sha256((dest/AAR).read_bytes()).hexdigest()+"  "+AAR+"\n")


def consumer(out, dest, sha, peer):
    blobs = inspect(dest/AAR, sha, peer)
    with zipfile.ZipFile(out/"jvm/jna.aar") as jna, zipfile.ZipFile(out/"check.apk","a") as apk:
        (out/"jna-android.jar").write_bytes(jna.read("classes.jar"))
        (out/"consumer-api.jar").write_bytes(blobs["classes.jar"])
        for abi in ABIS:
            apk.writestr(f"lib/{abi}/libjnidispatch.so",jna.read(f"jni/{abi}/libjnidispatch.so"))
            apk.writestr(f"lib/{abi}/{LIB}",blobs[f"jni/{abi}/{LIB}"])
            if peer is None:
                with zipfile.ZipFile(out.parent/"device-kit"/"Ferrylight-Offline-Check.apk") as timers:
                    for side in ("base","current"):
                        path=f"lib/{abi}/libtimer_{side}.so"
                        apk.writestr(path,timers.read(path))


if __name__ == "__main__":
    action, base, mode = sys.argv[1:]
    out = Path(base)
    release = out.parent/"android"
    sha = os.environ["EXPECTED_SHA"]
    require(mode in ("release","peer"))
    peer = (out/"peer.pem").read_bytes() if mode == "peer" else None
    dest = out/"private" if peer else release
    if action == "pack":
        pack(out,dest,sha,peer)
    elif action == "consumer":
        consumer(out,dest,sha,peer)
    else:
        raise ValueError("Unknown operation")
