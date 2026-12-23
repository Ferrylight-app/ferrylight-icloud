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
