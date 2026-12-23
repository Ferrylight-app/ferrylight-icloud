"""Recompute the installed half. A private baseline is always separate."""
import re
from pathlib import Path
from delivery import require

# SHA-256 of exact public CLI stdout, independently checked against the
# synthetic fields by the producer. No serialized results are replayed.
OUTPUT = {
    "storage": "bb77b609b3e3009aa869d80b40756dde655d6f6a12f1d896d072c80df7c63f79",
    "albums": "62a1573c7b9ece64a85bee57c51a5e27377be4fb439d9aada96eeb3fd851733f",
    "people": "c77100cf80d3fd9ebe303454e63b3c0ca35437cd7b0b1ba5a0281a58c7239177",
    "summary": "217b8b48698b23ee87e09ccc6d273aa0c850afdb7916c9e4f4fa62f11897e89a",
    "shape": "d727421fe1a8d7b7dbf2698ac535b866a31961cc4ebb443e41e0c54c5f35d68e",
    "transport": "bac42ea1fd5e26609bfcfd117af216bed0e3ca363faaf68d4b9eab0d93e0d3e0",
    "write-metadata": "2acc6a3c82176bc49c5f14b20a75d7bcd02d085bd2d7740afb1cae09f9491a29",
    "help": "ce069d0943a1491fe7e59db3242ca0903946b9b6a57e987fc341bf0e54cd5f78",
    "terminal": "fcb0aff0084cae810fea97648a95985bff76af343fa85628c8413652d512c2b8",
    "pipeline": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
}


def routes():
    setup="setup.icloud.com"
    db="/database/1/com.apple.photos.cloud/production/private/"
    cloud="p99-ckdatabasews.icloud.com"
    def call(endpoint,status=200,host=setup):
        return ["POST",host,"/setup/ws/1/"+endpoint,status]
    def data(endpoint,status=200):
        return ["POST",cloud,db+endpoint,status]
    def put(endpoint,status=200):
        return ["POST","p99-photosupload.icloud.com","/photosupload/"+endpoint,status]
    def media(status):
        return ["GET","p99-icloud.icloud-content.com","/thumb",status]
    validate,quota=call("validate"),call("storageUsageInfo")
    query,lookup,delta=data("records/query"),data("records/lookup"),data("changes/zone")
    transfer=[quota,query,put("createUploadUrl"),["POST","p99-icloud.icloud-content.com","/blob",200]]
    check=[lookup,media(200),lookup]
    return {
        "storage":[validate,quota,call("storageUsageInfo",host="p00-setup.icloud.com")],
        "albums":[validate,delta,query,query],"people":[validate,delta],
        "summary":[validate,data("zones/list"),["POST",cloud,db.replace("/private/","/shared/")+"zones/list",200]]
                  +[query]*6+[lookup,lookup,media(206),media(200),delta,delta],
        "shape":[validate,query],"transport":[validate,data("records/query",503)],
        "write-metadata":[validate,delta,lookup]+transfer+[put("putAsset")]+check+[delta,lookup,lookup]
                         +transfer+[put("putAsset",409)]+check+[lookup,validate,delta,lookup],
        "help":[],"pipeline":[],
        "terminal":[["POST","idmsa.apple.com","/appleauth/auth/signin/"+k,200] for k in ("init","complete")]
                   +[call("accountLogin"),validate],
    }


def validate(report,direct):
    from mobile_dataset import FILE, EPOCH, CASES, dataset, digest, picture, sha
    metadata={k:direct[k] for k in ("revision","run","attempt","archive","program")}
    rows=report["cases"]
    require(report==dict(metadata,cases=rows) and set(rows)==set(CASES)==set(OUTPUT))
    require(OUTPUT["help"]==sha(Path("src/bin/mobile-help.txt").read_bytes()))
    ids=set()
    server=routes()
    media=sha(picture())
    files=digest({"media/"+FILE:media,"media/capture-epoch":sha(str(EPOCH).encode())})
    for name,row in rows.items():
        key=row["id"]
        require(re.fullmatch("[a-f0-9]{32}",key) and key not in ids)
        ids.add(key)
        effect=dict(transfers=[media,media],commits=2,removed=True) if name=="write-metadata" else {}
        err={"pipeline":b"An interactive terminal is required for hidden password and 2FA input.\n",
             "terminal":b"Apple ID: \nPassword: \n"}.get(name,b"")
        code={"shape":3,"transport":5,"pipeline":2}.get(name,0)
        expected=dict(id=key,input=digest(dataset(name)),code=code,stdout=OUTPUT[name],stderr=sha(err),
                      server=server[name],files=files,effects=digest(effect))
        if digest(row)!=digest(expected):
            raise ValueError("installed mobile mismatch "+name+" "+",".join(k for k in expected if row.get(k)!=expected[k]))
    return rows
