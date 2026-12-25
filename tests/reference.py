"""Optional differential test. Supply the pinned upstream src and dependencies via PYTHONPATH."""
import json
import subprocess
import sys

from pyicloud_ipd.services.photos import PhotoAsset
from pyicloud_ipd.version_size import AssetVersionSize, LivePhotoVersionSize

count = 0
for kind, media in (("image", "public.jpeg"), ("image", "com.adobe.raw-image"), ("video", "com.apple.quicktime-movie")):
    for override in (False, True):
        master = {"itemType": {"value": media}}
        asset = {}
        for n, field in enumerate(("resOriginal", "resOriginalAlt", "resJPEGFull", "resJPEGMed", "resJPEGThumb",
                                   "resOriginalVidCompl", "resVidMed", "resVidSmall"), 1):
            for dest, size in [(master, n), (asset, n + 10)] if override else [(master, n)]:
                dest[field + "Res"] = {"value": dict(size=size, downloadURL="https://example.invalid", fileChecksum="x",
                                                      sha256="0" * 64)}
                dest[field + "FileType"] = {"value": media}
        ref = PhotoAsset({"fields": master}, {"fields": asset}).versions
        row = dict(id="a", kind=kind, master=master, asset=asset)
        page = dict(status=200, zone="PrimarySync", changes=[row], token="t1")
        data = json.dumps(dict(libraries=[dict(zone="PrimarySync", indexed=True, pages=[page])]))
        for key in [*AssetVersionSize, *LivePhotoVersionSize]:
            version = ("live-" if isinstance(key, LivePhotoVersionSize) else "") + key.name.lower()
            result = subprocess.run([sys.argv[1], "--id", "a", "--size", version, "--dry-run"],
                                    input=data, text=True, capture_output=True, timeout=5)
            if key in ref:
                assert result.returncode == 0 and json.loads(result.stdout) == {"planned": ref[key].size}, (kind, version)
            else:
                assert result.returncode == 1 and result.stderr.strip() == "Missing", (kind, version)
            count += 1
print(f"PASS {count} version selections against PhotoAsset.versions")

import base64
import plistlib
from icloudpd.xmp_sidecar import build_metadata

count = 0
for hidden in (0, 1):
    for deleted in (0, 1):
        for favorite in (0, 1):
            for millis, offset in [(-1000, 3600), (0, -18000), (1700000000000, 20700)]:
                fields = {k: {"value": v} for k, v in dict(isHidden=hidden, isDeleted=deleted, isFavorite=favorite,
                                                          assetDate=millis, timeZoneOffset=offset).items()}
                location = {"lat": 0.0, "lon": -13.25}
                encoded = base64.b64encode(plistlib.dumps(location)).decode()
                ref = build_metadata({"fields": {**fields, "locationEnc": {"value": encoded}}})
                row = dict(id="a", kind="image", master={}, asset={**fields, "location": {"value": location}})
                page = dict(status=200, zone="PrimarySync", changes=[row], token="t1")
                data = json.dumps(dict(libraries=[dict(zone="PrimarySync", indexed=True, pages=[page])]))
                collection = "recently-deleted" if deleted else "hidden" if hidden else "visible"
                result = subprocess.run([sys.argv[1], "--id", "a", "--collection", collection, "--metadata"],
                                        input=data, text=True, capture_output=True, timeout=5, check=True)
                actual = json.loads(result.stdout)
                assert actual["rating"] == ref.Rating
                assert (actual["latitude"], actual["longitude"]) == (ref.GPSLatitude, ref.GPSLongitude)
                assert actual["utcMillis"] == int(ref.CreateDate.timestamp() * 1000)
                assert actual["offsetSeconds"] == ref.CreateDate.utcoffset().total_seconds()
                count += 1
print(f"PASS {count} normalized metadata projections against build_metadata")

import datetime
import hashlib
from pathlib import Path
from tempfile import TemporaryDirectory
from requests import Response
from icloudpd.download import download_response_to_path

count = 0
for length in (16383, 16384, 16385):
    content = bytes(i % 256 for i in range(length))
    for mode in ("continue", "restart200", "restart206", "split"):
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            part = root / "ref.part"
            output = root / "ref.bin"
            partial = b"" if mode == "split" else content[:100]
            part.write_bytes(partial)
            chunks = {
                "continue": [(206, 100, content[100:])],
                "restart200": [(200, 0, content)],
                "restart206": [(206, 0, content)],
                "split": [(206, 0, content[:100]), (206, 100, content[100:])],
            }[mode]
            replies = []
            for index, (status, start, body) in enumerate(chunks):
                response = Response()
                response.status_code = status
                response._content = body
                response._content_consumed = True
                if status == 206:
                    response.headers["Content-Range"] = f"bytes {start}-{start + len(body) - 1}/{length}"
                done = download_response_to_path(response, str(part), bool(start), str(output),
                                                 datetime.datetime(2020, 1, 1, tzinfo=datetime.timezone.utc), length)
                assert done == (index == len(chunks) - 1)
                replies.append(dict(status=status, offset=start, total=length, body=list(body)))
            manifest = dict(size=length, sha256=hashlib.sha256(content).hexdigest())
            row = dict(id="a", kind="image", master={"resOriginalRes": {"value": manifest}}, asset={})
            page = dict(status=200, zone="PrimarySync", changes=[row], token="t1")
            data = dict(libraries=[dict(zone="PrimarySync", indexed=True, pages=[page])],
                        partial=list(partial), responses=replies)
            subprocess.run([sys.argv[1], "--id", "a", "--directory", tmp, "--name", "rust.bin"],
                           input=json.dumps(data), text=True, capture_output=True, timeout=5, check=True)
            assert (root / "rust.bin").read_bytes() == output.read_bytes() == content
            count += 1
print(f"PASS {count} binary transfers against download_response_to_path with explicit append policy")
