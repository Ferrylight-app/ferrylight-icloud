"""Verify the complete noninteractive representation of pinned mobile observations."""
import base64
import datetime
import json
from pathlib import Path
from observations import digest, observation

JSON={k+".success" for k in ("albums","people","write","storage","since","album-create","album-add")}
REPORTS=JSON|{"session.success","login.success","relogin.success","argv.0","fixtures.error"}
IMAGE="fixtures.success"


def require(ok):
    if not ok:
        raise ValueError("invalid mobile report")


def fields(key):
    raw=Path("tests/mobile_fields.json").read_bytes()
    require(digest(raw)=="fbe49ea5d902fcc93cf1a02ed5107dbe25bfb961cb13054d30408aed0f13ddb2")
    ref=json.loads(raw)
    if key=="storage.success":
        quota=ref["quota"]
        return dict(quota,available=max(0,quota["capacity"]-quota["used"]))
    if key=="album-add.success":
        return dict(ref["membership"],state="confirmed")
    if key in ("since.success","album-create.success"):
        # Provider IDs differ. Resolve the local ID from the same parent and title.
        key_bytes=json.dumps(["alice",ref["folder"],ref["title"]],separators=(",",":")).encode()
        return dict(album=digest(key_bytes),changed=True)
    stats=dict(ref["inventory"],folders=0)
    if key=="write.success":
        stats.update(ref["walk"])
        return dict(receipt="Uploaded",duplicate=True,inventory=stats,
                    event=dict(ref["event"],digest=digest(b"synthetic")))
    stats.update(images=1,videos=0,live=0,heic=0,missingFingerprint=1,pages=2,duplicates=0)
    if key=="albums.success":
        smart=["Time-lapse","Videos","Slo-mo","Favorites","Panoramas","Screenshots","Live","Hidden","Recently Deleted","Bursts"]
        return dict(inventory=stats,names=dict(user=["Work","Family/Trip"],smart=smart))
    require(key=="people.success")
    return dict(inventory=stats,groups=[dict(id=k,kind=k,title=k.title(),art="YXJ0",members=["visible"])
                                       for k in ("memory","person","pet")])


def effects(key):
    return dict(session=key in ("login.success","session.success"),
                restore=key not in ("login.success","session.success"),
                range=2 if key=="write.success" else 0,upload=2 if key=="write.success" else 0,
                modify=int(key in ("since.success","album-create.success","album-add.success")))


def result(key,data):
    return observation((0,json.dumps(data,sort_keys=True,separators=(",",":"))+"\n","",effects(key)))


def expected(key):
    require(key in REPORTS)
    if key in JSON:
        return result(key,fields(key))
    if key=="argv.0":
        # Complete reviewed usage, including write confirmation and separate legacy usage.
        return dict(observation((0,"","",[])),out="a284d229355f2bc5c9d83dbba25a858d11cf92d7dd73d6e4f2ea258bbdfbaff5")
    if key=="fixtures.error":
        return observation((1,"","Fixture destination must be a private directory\n",[]))
    out="Fixture sign-in complete. Session saved in Secret Service.\n"
    if key=="relogin.success":
        out="Trusted fixture sign-in complete. New session saved in Secret Service.\n"
    err="Stop active sources before switching sessions.\n" if key=="session.success" else ""
    return observation((0,out,err,effects(key)))


def verify(key,value):
    require(value==expected(key))


def image(proof):
    require(__debug__)
    from mobile_contract import decode_tiles
    require(type(proof) is dict and set(proof)=={"bytes","epoch","data","created"})
    require(all(type(proof[k]) is int for k in ("bytes","epoch","created")))
    require(type(proof["data"]) is str and len(proof["data"])<=16384)
    raw=base64.b64decode(proof["data"],validate=True)
    require(proof["bytes"]==len(raw) and 334<len(raw)<=8192 and raw.endswith(b"\xff\xd9"))
    require(0<proof["epoch"]==proof["created"]-86400<4102444800)
    date=datetime.datetime.fromtimestamp(proof["epoch"]+18000,datetime.timezone.utc)
    stamp=date.strftime("%Y:%m:%d %H:%M:%S").encode()
    header=raw[:334]
    # Pins every segment, quantization and Huffman table, offset and absence of GPS.
    require(stamp in header and digest(header.replace(stamp,b"DATE"))==
            "a2305875732715b3b6d9bd31c76babe5f94c7e2478d52680599c4b651c675fb4")
    require(raw[334:348]==bytes.fromhex("ffda000c03010002000300003f00"))
    try:
        decode_tiles(raw)
    except (IndexError,AssertionError) as err:
        raise ValueError("invalid JPEG scan") from err
    return jpeg(len(raw))


def jpeg(length):
    return observation((0,"ferrylight-live-$TIME.jpg\n","",["capture-epoch",-86400,"jpeg",length,"00f00140",True]))


def validate(row):
    key=row["case"]
    if key==IMAGE:
        require(row["reference"]==jpeg(4761))
        require(row["candidate"]==image(row.get("jpeg")))
    else:
        verify(key,row["candidate"])
        require(row["reference"]["effects"]==row["candidate"]["effects"])
    require(row["reference"]["code"]==row["candidate"]["code"])
