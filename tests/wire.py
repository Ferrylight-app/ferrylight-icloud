"""One synthetic dataset served to the HTTPS consumer and the pinned Python implementation."""
import base64
import json
import os
from types import SimpleNamespace

PRIMARY = "PrimarySync"
VISIBLE = "CPLAssetAndMasterByAssetDateWithoutHiddenOrDeleted"
HIDDEN = "CPLAssetAndMasterHiddenByAssetDate"
DELETED = "CPLAssetAndMasterDeletedByExpungedDate"
SMART = "CPLAssetAndMasterInSmartAlbumByAssetDate"
ALBUM = "CPLContainerRelationLiveByAssetDate"


def zones(db, mode):
    names = [PRIMARY, "SharedSync-owned"] if db == "private" else ["SharedSync-guest"]
    if mode == "revoked" and db == "shared":
        names = []
    data = [dict(zoneID=dict(zoneName=name, zoneType="REGULAR_CUSTOM_ZONE")) for name in names]
    if data and db == "shared" and mode != "missing-owner":
        data[0]["zoneID"]["ownerRecordName"] = "friend"
    if mode == "duplicate-zone":
        data += data
    return dict(zones=data+[dict(deleted=True), dict(serverErrorCode="NOT_FOUND")])


def answer(db, op, data, mode="wire"):
    if op == "zones/list":
        return zones(db, mode)
    count = op == "internal/records/query/batch"
    req = data["batch"][0] if count else data
    zone = req["zoneID"]
    assert zone in [row["zoneID"] for row in zones(db, mode)["zones"] if "zoneID" in row]
    q = req["query"]
    kind = q["recordType"]
    if kind == "CheckIndexingState":
        state = "RUNNING" if mode == "partial-index" else "FINISHED"
        return dict(records=[dict(fields={"state":{"value":state}})])
    if count:
        key, = q["filterBy"]["fieldValue"]["value"]
        assert kind == "HyperionIndexCountLookup"
        n = {"CPLAssetByAssetDateWithoutHiddenOrDeleted": 3, "CPLAssetHiddenByAssetDate": 1,
             "CPLAssetDeletedByExpungedDate": 1, "CPLAssetInSmartAlbumByAssetDate:Video": 1,
             "CPLContainerRelationNotDeletedByAssetDate:x": 2, "CPLContainerRelationNotDeletedByAssetDate:y": 1}[key]
        return dict(batch=[dict(records=[dict(fields={"itemCount":{"value":n+int(mode=="bad-count")}})])])
    filters = {f["fieldName"]:f["fieldValue"]["value"] for f in q.get("filterBy",[])}
    parent = filters.get("parentId")
    marker = req.get("continuationMarker")
    if kind == "CPLAlbumByPositionLive":
        def folder(key, title, child=False):
            fields = {"albumNameEnc":{"value":base64.b64encode(title.encode()).decode()},
                      "albumType":{"value":3 if child else 0}}
            if parent:
                fields["parentId"]={"value":"absent" if mode=="orphan" else parent}
            return dict(recordName=key, recordType="CPLAlbum", fields=fields)
        if not marker:
            return dict(records=[folder("x","Trip") if parent else folder("f","Family",True)], continuationMarker="next")
        assert marker=="next"
        result = dict(records=[] if parent else [folder("y","Work")])
        if mode=="stale-folder":
            return {"serverErrorCode":"CHANGE_TOKEN_EXPIRED"}
        if mode=="repeat-folder":
            result["continuationMarker"]="next"
        return result
    assert kind in (VISIBLE,HIDDEN,DELETED,SMART,ALBUM)
    keys = {VISIBLE:["b","a","v"], HIDDEN:["h"], DELETED:["d"], SMART:["v"], ALBUM:["v","a"] if parent=="x" else ["b"]}[kind]
    if kind==SMART:
        assert filters["smartAlbum"]=="VIDEO"
    pos=filters["startRank"]
    if pos>=len(keys):
        return dict(records=[], syncToken="final")
    key=keys[0 if mode=="repeat-asset" else pos]
    master="m"+key
    fields={"masterRef":{"value":{"recordName":master}}, "isDeleted":{"value":int(key=="d")},
            "isHidden":{"value":int(key=="h")}, "assetDate":{"value":1234}}
    rows=[dict(recordName=key,recordType="CPLAsset",fields=fields)]
    if mode!="no-master":
        rows.append(dict(recordName=master,recordType="CPLMaster",fields={"itemType":{"value":"public.movie" if key=="v" else "public.jpeg"}}))
    result=dict(records=rows)
    if pos+1<len(keys):
        result["continuationMarker"]=f"after{pos}"
    return result


def compare(run):
    result=json.loads(run("--inspect-libraries"))
    assert [(z["name"],z["kind"],z["count"]) for z in result]==[
        (PRIMARY,"personal",3),("SharedSync-owned","owned",3),("SharedSync-guest","invited",3)]
    crawl=json.loads(run("--crawl"))
    assert crawl==dict(visible=["b","a","v"],hidden=["h"],deleted=["d"],videos=["v"])
    albums=json.loads(run("--list-albums"))
    assert albums["user"]==["Work","Family/Trip"] and "Videos" in albums["smart"]
    assert json.loads(run("--list-albums","--library","SharedSync-guest"))["user"]==[]
    assert json.loads(run("--album","Videos","--album","Hidden"))==[["v"],["h"]]
    assert json.loads(run("--album","Family/Trip","--album","Work"))==[["v","a"],["b"]]
    if os.getenv("COMPARE_REFERENCE")!="1":
        return
    from pyicloud_ipd.services.photos import PhotoLibrary, PhotosService, PhotoAlbum
    class Session:
        def post(self,url,data,headers):
            db,op=url.split("?",1)[0].split("/",1)
            reply=answer(db,op,json.loads(data))
            return SimpleNamespace(json=lambda:reply)
    session=Session()
    service=SimpleNamespace(session=session,get_service_endpoint=lambda db:db)
    ids=[z for db in ("private","shared") for z in PhotosService._fetch_zone_ids(service,db)]
    assert [z["zoneName"] for z in ids]==[z["name"] for z in result]
    lib=PhotoLibrary("private",{},session,ids[0],"private",check_indexing_state=False)
    hierarchy=lib._fetch_folders()
    assert [name for name,_ in hierarchy]==albums["user"]
    def listing(spec):
        group=PhotoAlbum({},session,"private","trace",zone_id=ids[0],**spec)
        expected=len(group)
        keys=[item._asset_record["recordName"] for item in group.photos]
        assert len(keys)==expected
        return keys
    for name,spec in [("visible",lib.WHOLE_COLLECTION),("hidden",lib.SMART_FOLDERS["Hidden"]),
                      ("deleted",lib.RECENTLY_DELETED),("videos",lib.SMART_FOLDERS["Videos"])]:
        assert listing(spec)==crawl[name]
    for path,record in hierarchy:
        key=record["recordName"]
        spec=dict(list_type=ALBUM,obj_type="CPLContainerRelationNotDeletedByAssetDate:"+key,
                  query_filter=[dict(fieldName="parentId",fieldValue=dict(type="STRING",value=key),comparator="EQUALS")])
        assert listing(spec)==json.loads(run("--album",path))[0]
    print("PASS zone, hierarchy, counts and ordered phase IDs against pinned PhotosService and PhotoAlbum")
