"""Generate and independently parse companion files using the pinned upstream reader dependencies."""
import base64
from datetime import datetime
import json
from pathlib import Path
import plistlib
import subprocess
import sys
import tempfile
from xml.etree import ElementTree as ET

import piexif
import logging
from network import JPEG
from icloudpd.exif_datetime import set_photo_exif
from icloudpd.xmp_sidecar import build_metadata,generate_xml


def encoded(value):
    return {"value":base64.b64encode(value).decode()}


def project(fields, mode, root, code=0):
    row=dict(id="a",kind="image",asset=fields,master={})
    page=dict(zone="PrimarySync",status=200,token="final",changes=[row])
    data=dict(libraries=[dict(zone="PrimarySync",indexed=True,pages=[page])])
    output=subprocess.run([sys.argv[1],"--id","a","--sidecar",mode,"--name","item","--directory",str(root)],
                          input=json.dumps(data),text=True,capture_output=True,timeout=4)
    assert output.returncode==code,(mode,output.stderr)
    assert "private" not in output.stdout+output.stderr


def tags(xml):
    return {entry.tag:entry.text for entry in ET.fromstring(xml).iter() if not list(entry) and entry.text}


for millis,offset in [(-1,3600),(0,-18000),(951782400010,0),(1700000000000,20700)]:
    with tempfile.TemporaryDirectory() as temp:
        root=Path(temp)
        loc={"lat":0.0,"lon":-13.25}
        fields={"assetDate":{"value":millis},"timeZoneOffset":{"value":offset},"isFavorite":{"value":1},
                "captionEnc":encoded("private <&> 🐋\x01".encode()),"extendedDescEnc":encoded(b"caption & text"),
                "location":{"value":loc}}
        expected=build_metadata({"fields":{**fields,"locationEnc":encoded(plistlib.dumps(loc))}})
        project(fields,"xmp",root)
        actual=tags((root/"item.xmp").read_bytes())
        assert actual==tags(ET.tostring(generate_xml(expected))),actual
        project(fields,"exif",root)
        exif=piexif.load((root/"item.exif").read_bytes())["Exif"]
        assert exif[piexif.ExifIFD.DateTimeOriginal].decode()==expected.CreateDate.strftime("%Y:%m:%d %H:%M:%S")
        assert exif[36868]==exif[36867]==piexif.load((root/"item.exif").read_bytes())["0th"][306]
        reference=root/"reference.jpg"
        reference.write_bytes(JPEG)
        set_photo_exif(logging.getLogger(),str(reference),expected.CreateDate.strftime("%Y:%m:%d %H:%M:%S"))
        tags_upstream=piexif.load(str(reference))
        assert tags_upstream["0th"][306]==tags_upstream["Exif"][36867]==tags_upstream["Exif"][36868]==exif[36867]
        assert int(exif[piexif.ExifIFD.SubSecTimeOriginal])==millis%1000
        prior=(root/"item.xmp").read_bytes()
        project(fields,"xmp",root,1)
        assert (root/"item.xmp").read_bytes()==prior
for changes in [{"assetDate":{"value":2**62}},{"captionEnc":{"value":"?"}},{"location":{"value":{"lat":91,"lon":0}}}]:
    with tempfile.TemporaryDirectory() as temp:
        project(changes,"xmp",temp,1)
        assert not list(Path(temp).iterdir())
with tempfile.TemporaryDirectory() as temp:
    project({},"exif",temp,1)
    assert not list(Path(temp).iterdir())
print("PASS EXIF and XMP round trips against piexif and upstream metadata")
