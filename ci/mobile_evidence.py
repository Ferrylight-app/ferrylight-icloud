"""Recompute the installed half. A private baseline is always separate."""
import re
from pathlib import Path
from delivery import require

# SHA-256 of exact public CLI stdout, independently checked against the
# synthetic fields by the producer. No serialized results are replayed.
SOURCE="6cc05a48c0224d1d80d6fbcc3aee131a13fba2af"
REFERENCE_SHA256="184e3809ce69ebdcb13653c81006c86ed8845ae87f9dfb9d97d96dab45672dee"
# The local adapter ran these exact inputs. This pin cannot prove a JVM run in CI.
INPUTS = {
    "storage": "088b50d80088c3f6b5fae335f16f6bc39894166595f7f87befe8197bb30c757a",
    "albums": "0c07f2a68adebf1d1fca6f8e5c5dc47e66c4f25b351329b025e491c1a2dde9ce",
    "people": "e72badb2863f22e9f434255bbb90cad7621b605faf547c46aecd04bd4308eade",
    "summary": "6101e8d47b4edb66aa1fd5d470668e5d5fd00344321fbda03a6455fe2e7ee58e",
    "shape": "9ae76fa1f2bde827fd0cca65f248b1006bfe3de388cdab4a945b2f86a9e4b76c",
    "cut": "8f8d510e3cce8ac2dea3b484c81903dc3363c2d4918cb30d9043b5e9bf478fa0",
    "late-video": "2209c154d6ae7458a9a76b2f6c0dec03a0f314387487a0bb22e2e811724851c9",
    "transport": "1ed9ff0270821f258d330323625ba53945e2f191967022080ce31936bb93f8a6",
    "write-metadata": "150e7ba8accca535605749cbc8955d0ee2717ecefe2464b8c1366e40391c02eb",
    "help": "de61b9f403b4a78111416d86c5771cc4bbacdd6543ba211628a848660f6fd226",
    "terminal": "4522147fc85f34e5151cf75ada4870bc713907e38c09a55f2c01e3b4d09eaeb0",
    "pipeline": "10516fd98ae72f49e0ff0493122f7d250538e289aab27ae4cf447aacce8928b1"
}

OUTPUT = {
    "cut": "e08285a9da975e29c43a0d5b35ae0bf235d90945781c412507fcf3154d51e791",
    "late-video": "cf7e096052243d682b9a0576329185faa81844009355267bbdb3533643014d05",
    "storage": "bb77b609b3e3009aa869d80b40756dde655d6f6a12f1d896d072c80df7c63f79",
    "albums": "63272e35fef85e4fec702ba3596649ddc944f25900670169462b1380c8d6cdb7",
    "people": "f0d2d46592457c9d37471f00f3023b4ae3f925d0eeccc678fa382993fe8f2a7a",
    "summary": "924e2837bdd39a3465535b6f0c17d3f95b9a37287622ca1cfb074dbd0deeeef6",
    "shape": "f78a9329b4d1f7b42d0482695083a5e19ec89256ac7f56f8145d8654f6010c30",
    "transport": "6baa5ad2a687adf827ab196aa47fbff7964a3c286c0c2e75078e0675d28f960d",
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
    zones=[validate,data("zones/list"),["POST",cloud,db.replace("/private/","/shared/")+"zones/list",200]]
    return {
        "cut":[validate,query],
        "late-video":[validate]+transfer+[put("putAsset"),lookup,["GET","p99-icloud.icloud-content.com","/movie",200],lookup,
                                        validate]+[delta,lookup,lookup]*2+[validate,delta,lookup],
        "storage":[validate,quota,call("storageUsageInfo",host="p00-setup.icloud.com")],
        "albums":zones+[delta,query,query,lookup],"people":zones+[delta],
        "summary":[validate,data("zones/list"),["POST",cloud,db.replace("/private/","/shared/")+"zones/list",200]]
                  +[query]*6+[lookup,lookup,media(206),media(200),delta,delta],
        "shape":[validate,query],"transport":[validate,data("records/query",503)],
        "write-metadata":[validate,delta,lookup]+transfer+[put("putAsset")]+check+[delta,lookup,lookup]
                         +transfer+[put("putAsset",409)]+check+[lookup,validate,delta,lookup],
        "help":[],"pipeline":[],
        "terminal":[["POST","idmsa.apple.com","/appleauth/auth/signin/"+k,200] for k in ("init","complete")]
                   +[call("accountLogin"),validate],
    }


def commands(name,args,movie_digest,job):
    if name in ("help","pipeline"):
        return [["--mobile",*args]]
    words=[args]
    if name in ("cut","shape","transport"):
        words=[["contract-check","--session","_","--compat-json"]]
    elif name=="terminal":
        words.append(["session","status"])
    elif name=="late-video":
        words=[["live-check","--write","ferrylight-live-a.mp4",job,movie_digest,"--confirm-write"],
               ["live-check","--observe-location",job],["live-check","--observe-cleanup",job]]
    elif name=="write-metadata":
        words.append(["live-check","--observe-cleanup",job])
    return [["--mobile","--local-ca","_","--port","_",*w,"--profile","_"] for w in words]


def validate(report,direct):
    from mobile_dataset import media, EPOCH, CASES, dataset, digest, sha
    metadata={k:direct[k] for k in ("revision","run","attempt","archive","program")}
    rows=report["cases"]
    require(report==dict(metadata,cases=rows) and set(rows)==set(CASES)==set(OUTPUT))
    require(OUTPUT["help"]==sha(Path("src/bin/mobile-help.txt").read_bytes()))
    ids=set()
    server=routes()
    require(set(INPUTS)==set(rows))
    require(digest([SOURCE,REFERENCE_SHA256,INPUTS])=="afaa3bc3d071ce61d63aa1ec8d0349e04c004d845de70d84cf88f83d4e1ebedb")
    for name,row in rows.items():
        key=row["id"]
        require(re.fullmatch("[a-f0-9]{32}",key) and key not in ids)
        ids.add(key)
        filename,payload=media(name)
        h=sha(payload)
        files=digest({"media/"+filename:h,"media/capture-epoch":sha(str(EPOCH).encode())})
        require(INPUTS[name]==digest(dataset(name)))
        effect={
            "write-metadata":dict(transfers=[h,h],commits=2,removed=True),
            "albums":dict(missing=1),
            "late-video":dict(transfers=[h],commits=1,located=True,removed=True),
            "cut":dict(body=sha(b'{"records":[]}'),sent=14,declared=15),
        }.get(name,{})
        err={"pipeline":b"An interactive terminal is required for hidden password and 2FA input.\n",
             "terminal":b"Apple ID: \nPassword: \n"}.get(name,b"")
        code={"cut":5,"shape":3,"transport":5,"pipeline":2}.get(name,0)
        job="af529923-3683-8124-a38e-b823ee037231"
        if name=="write-metadata":
            raw=sha(("mobile-v1/"+filename+"/"+h).encode())
            job=f"{raw[:8]}-{raw[8:12]}-8{raw[13:16]}-a{raw[17:20]}-{raw[20:32]}"
        expected=dict(command=digest(commands(name,CASES[name],h,job)),
                      profile="unused" if name in ("help","pipeline") else "absent-cleared",id=key,input=digest(dataset(name)),code=code,stdout=OUTPUT[name],stderr=sha(err),
                      server=server[name],files=files,effects=digest(effect))
        if digest(row)!=digest(expected):
            raise ValueError("installed mobile mismatch "+name+" "+",".join(k for k in expected if row.get(k)!=expected[k]))
    return rows
