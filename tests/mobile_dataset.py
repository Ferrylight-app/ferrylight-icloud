"""One reproducible, synthetic network model shared by isolated mobile clients."""
import base64
import hashlib
import json
import struct
from pathlib import Path

EPOCH = 1700000000
FILE = "ferrylight-live-a.jpg"
CASES = {
    "storage": ["live-check", "--storage"],
    "albums": ["live-check", "--albums"],
    "people": ["live-check", "--people"],
    "summary": ["live-check"],
    "shape": ["contract-check", "--session", "snapshot"],
    "cut": ["contract-check", "--session", "snapshot"],
    "late-video": ["live-check", "--write", "media"],
    "transport": ["contract-check", "--session", "snapshot"],
    "write-metadata": ["live-check", "--write", "media"],
    "help": ["--help"],
    "terminal": ["session", "login"],
    "pipeline": ["live-check", "--write", "media"],
}


def sha(b):
    return hashlib.sha256(b).hexdigest()


def digest(value):
    return sha(json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False).encode())


def picture():
    # One 8x8 grayscale block, zero DC and EOB. UTC DateTimeOriginal and OffsetTimeOriginal.
    def segment(tag, data):
        return bytes([255, tag]) + struct.pack(">H", len(data) + 2) + data

    entry = lambda *values: struct.pack("<HHII", *values)
    exif = (b"Exif\0\0II*\0\x08\0\0\0\x01\0" + entry(0x8769, 4, 1, 26) + bytes(4)
            + b"\x02\0" + entry(0x9003, 2, 20, 56) + entry(0x9011, 2, 7, 76)
            + bytes(4) + b"2023:11:14 22:13:20\0+00:00\0")
    table = b"\x01" + bytes(16)
    return (b"\xff\xd8" + segment(225, exif) + segment(219, b"\0" + bytes([1])*64)
            + segment(192, bytes([8, 0, 8, 0, 8, 1, 1, 17, 0]))
            + segment(196, b"\0" + table + b"\x10" + table)
            + segment(218, bytes([1, 1, 0, 0, 63, 0])) + b"\x3f\xff\xd9")


def media(case):
    if case=="late-video":
        raw=Path(__file__).with_name("pattern.mp4").read_bytes()
        assert sha(raw)=="2b64848ce90e26ca043edff227d6668c82f9fd2a90df36ed0513109f371ce84d"
        return FILE[:-3]+"mp4",raw
    return FILE,picture()


def dataset(case):
    zone = dict(zoneName="PrimarySync", zoneType="REGULAR_CUSTOM_ZONE")

    def row(t, key, **fields):
        return dict(recordName=key, recordType="CPL"+t, recordChangeTag="tag", zoneID=zone,
                    fields={k: dict(value=v) for k,v in fields.items()})

    encode = lambda s: base64.b64encode(s.encode()).decode()
    resource = dict(size=len(picture()), downloadURL="https://p99-icloud.icloud-content.com/thumb",
                    fileChecksum=base64.b64encode(hashlib.sha256(picture()).digest()).decode())
    master = lambda key,name: row("Master",key,filenameEnc=encode(name),itemType="public.jpeg",
                                 resOriginalRes=resource,resJPEGThumbRes=resource)
    rows = [master("master","sample.jpg"),row("Asset","first",masterRef=dict(recordName="master"),assetDate=EPOCH*1000),
            row("Album","album",albumType=0,albumNameEnc=encode("Blue")),
            row("ContainerRelation","first-IN-album",containerId="album",itemId="first",position=1),
            row("ContainerRelation","missing-IN-album",containerId="album",itemId="missing",position=2),
            row("Person","person",manualSortOrder=2),row("FaceCrop","crop",personRef=dict(recordName="person"))]
    addition = [master("um",FILE),row("Asset","up",masterRef=dict(recordName="um"),assetDate=EPOCH*1000,locationTest=1)]
    name,raw=media(case)
    if case=="late-video":
        original=dict(size=len(raw),downloadURL="https://p99-icloud.icloud-content.com/movie",
                      fileChecksum=base64.b64encode(hashlib.sha256(raw).digest()).decode())
        addition=[row("Master","um",filenameEnc=encode(name),itemType="public.mpeg-4",resOriginalRes=original,resJPEGThumbRes=resource),
                  row("Asset","up",masterRef=dict(recordName="um"),assetDate=EPOCH*1000)]
    if case in ("albums","people"):
        for record in rows:
            for field in record["fields"].values():
                field["type"]={dict:"REFERENCE",str:"STRING",int:"INT64"}[type(field["value"])]
    return dict(case=case,argv=CASES[case],epoch=EPOCH,media=sha(raw),zone=zone,initial=rows,addition=addition,
                fault={"cut":"200-length-plus-one","late-video":"v3-v3b-v4","shape":"string","transport":"503","write-metadata":"200-409-tombstone"}.get(case,"none"),
                quota=dict(storageUsageInfo=dict(totalStorageInBytes=1000000,usedStorageInBytes=42),
                           storageUsageByMedia=[dict(mediaKey="PHOTO",usageInBytes=42)],
                           familyStorageUsageInfo=dict(familyMembers=[dict(usageInBytes=42)])))


def respond(model,state,path,body,partial=False):
    """State is owned by a single run. Cleanup is a simulated external event."""
    from copy import deepcopy
    rows = model["initial"]
    addition=deepcopy(model["addition"])
    if state.get("located"):
        addition[1]["fields"]["locationTest"]=dict(value=1)
        addition[1]["recordChangeTag"]="late"
    zone = model["zone"]
    case = model["case"]
    if path.endswith("/storageUsageInfo"):
        return 200, model["quota"]
    if path.endswith("/zones/list"):
        return 200, dict(zones=[] if "/shared/" in path or model["fault"]=="absent" else [dict(zoneID=zone)])
    if path.endswith("/records/query"):
        q=body["query"]
        if case=="cut":
            part=b'{"records":[]}'
            state.update(body=sha(part),sent=len(part),declared=len(part)+1)
            return 200,part
        if case=="shape":
            return 200,dict(records="changed")
        if case=="transport":
            return int(model["fault"]),{}
        if q["recordType"]=="CheckIndexingState":
            return 200,dict(records=[dict(recordName="state",zoneID=zone,fields=dict(state=dict(value="FINISHED")))])
        page = next((f["fieldValue"]["value"] for f in q.get("filterBy",[]) if f["fieldName"]=="startRank"),0)
        data = rows[:2] if q["recordType"].startswith("CPLAssetAnd") else rows[2:3]
        return 200,dict(records=[] if page else data,syncToken="v1")
    if path.endswith("/changes/zone"):
        req = body["zones"][0]
        cursor = req.get("syncToken")
        data = [] if cursor else rows
        token = "v2"
        if state.get("commits"):
            if case=="late-video" and cursor=="v3":
                asset=addition[1]
                asset["fields"]["locationTest"]=dict(value=1)
                asset["recordChangeTag"]="late"
                state["located"]=True
                data,token=[asset],"v3b"
            elif cursor=="v3b" or (cursor=="v3" and state["commits"]==2):
                state["removed"]=True
                data,token=[dict(recordName="up",zoneID=zone,deleted=True)],"v4"
            else:
                data,token=[addition[1]],"v3"
        types=req.get("desiredRecordTypes")
        data=[r for r in data if not types or r.get("deleted") or r["recordType"] in types]
        return 200,dict(zones=[dict(zoneID=zone,records=data,syncToken=token,moreComing=False)])
    if path.endswith("/records/lookup"):
        if case=="albums":
            assert body["records"]==[dict(recordName="missing")]
            state["missing"]=state.get("missing",0)+1
            fault=model["fault"]
            if fault=="denied":
                return 200,dict(records=[dict(recordName="missing",serverErrorCode="ACCESS_DENIED")])
            if fault=="foreign":
                return 200,dict(records=[dict(recordName="missing",zoneID=dict(zoneName="other"),serverErrorCode="NOT_FOUND")])
            if fault=="wrong-id":
                return 200,dict(records=[dict(recordName="unrelated",serverErrorCode="NOT_FOUND")])
            if fault=="ambiguous":
                return 200,dict(records=[])
        available={r["recordName"]:r for r in rows+(addition if state.get("commits") else [])}
        found=[]
        for r in body["records"]:
            key=r["recordName"]
            value=available.get(key,dict(recordName=key,serverErrorCode="NOT_FOUND"))
            if state.get("removed") and key=="up":
                value=dict(value,fields=dict(value["fields"],isDeleted=dict(value=1)))
            found.append(value)
        return 200,dict(records=found)
    if path.endswith("/thumb"):
        return (206 if partial else 200),picture()
    if path.endswith("/movie"):
        return 200,media(case)[1]
    assert case in ("write-metadata","late-video")
    if path.endswith("/createUploadUrl"):
        return 200,dict(uploadUrls={k:"https://p99-icloud.icloud-content.com/blob" for k in body["assets"]})
    if path.endswith("/blob"):
        assert body==media(case)[1]
        state.setdefault("transfers",[]).append(sha(body))
        return 200,dict(singleFile=dict(receipt="fixture",size=len(body)))
    if path.endswith("/putAsset"):
        n=state.get("commits",0)
        assert n<(1 if case=="late-video" else 2) and len(state["transfers"])==n+1
        state["commits"]=n+1
        return (409 if n else 200),[dict(cplMaster="um",cplAsset="up")]
    raise ValueError("unexpected synthetic route")
