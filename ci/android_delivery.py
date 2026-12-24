"""Cross-check a separate APK, three processes, the TLS peer and pulled bytes."""
import copy
import hashlib
import json
import os
from pathlib import Path
import re
import sys
import zipfile


PHASES=("initial","reopened","resumed")
# code accepted, authenticated, profile alias exists
LOGIN_STATES=[
    [[False,False,False],[False,False,False],[True,False,False],[False,False,False],[True,True,True]],
    [[False,False,True],[False,False,True],[False,True,True]],
    [[False,False,False],[False,False,False]],
]
JNA="3809247e9b804a05ed8377b87d545cf5b5e97f960f75e725bc8497b40260e417"
TRACES=[
    "login:130:vault login:130:code login:1:trust restore:1:vault login:0:login delta:1:delta delta:0:delta",
    "restore:1:validate restore:1:validate restore:0:restore account:0:quota delta:0:delta original:1:original original:130:original",
    "original:0:original upload:0:readback upload:0:readback favorite:1:records/modify favorite:0:delta favorite:1:records/lookup local-logout:0:local-logout restore:1:vault",
]


def require(condition):
    if not condition:
        raise ValueError("Invalid Android transfer evidence")


def sha(blob):
    return hashlib.sha256(blob).hexdigest()


def requests():
    start="init complete:409 accountLogin "
    phases=[start+start+"securitycode trust:403 "+start+"securitycode trust accountLogin "+"validate zone lookup "*2,
            "validate validate:403 validate validate storageUsageInfo validate zone zone lookup "+"validate lookup media "*2,
            "validate lookup "+"media:206 "*3+"validate storageUsageInfo query createUploadUrl upload putAsset lookup readback lookup "+
            "validate lookup readback lookup validate lookup modify:409 validate lookup modify zone lookup validate lookup"]
    return [x if ":" in x else x+":200" for phase in phases for x in phase.split()]


def validate_phase(value, phase, pid, nonce, apk, aar_hash, native, source, media):
    i = PHASES.index(phase)
    row = dict(loginStates=LOGIN_STATES[i], nonce=nonce, pid=pid, phase=phase, trace=TRACES[i].split(),
               keystore=i!=2, native=native, jna=JNA, apk=apk, aar=aar_hash, media=media if i==2 else "",
               source=source, received=int(i>0))
    require(json.dumps(value, sort_keys=True) == json.dumps(row, sort_keys=True))


def validate(data,who,aar_hash,native):
    require(set(data)=={"identity","apk","phases","server","file","input","pids","abi"})
    require(data["identity"]==who and data["abi"]=="x86_64")
    for value in (data["input"],data["file"],data["apk"],aar_hash,native):
        require(re.fullmatch("[0-9a-f]{64}",value))
    require(len({data["input"],data["file"],data["apk"],aar_hash,native,JNA})==6)
    pids=data["pids"]
    require(type(pids) is list and all(type(pid) is int and 0<pid<2**31 for pid in pids) and len(set(pids))==len(pids)==3)
    peer=data["server"]
    nonce=peer["nonce"]
    require(re.fullmatch("[0-9a-f]{32}",nonce))
    expected=dict(nonce=nonce,requests=requests(),media=data["file"],size=137957,upload=[data["input"]],
                  ranges=[[0,65536],[65536,131072],[131072,137957]],checks=[data["input"]]*2,writes=1,
                  registrations=1,cursors=[None,None,0,1,2])
    require(json.dumps(peer,sort_keys=True)==json.dumps(expected,sort_keys=True))
    require(type(data["phases"]) is list and len(data["phases"])==3)
    for i,phase in enumerate(PHASES):
        validate_phase(data["phases"][i], phase, pids[i], nonce, data["apk"], aar_hash, native, data["input"], data["file"])
    return {"session","rejection","isolation","data","write"}


def controls(data,*args):
    def reject(item,key,value):
        old=item[key]
        item[key]=value
        try:
            validate(data,*args)
        except (KeyError,ValueError,TypeError):
            return
        finally:
            item[key]=old
        raise AssertionError("Android evidence mutation accepted")
    for i,phase in enumerate(data["phases"]):
        for field in ("native","jna","aar","nonce","source","media","apk"):
            reject(phase,field,"a"*64)
        reject(phase,"loginStates",[])
        for state in phase["loginStates"]:
            for index in range(3):
                reject(state,index,not state[index])
        reject(phase,"keystore",int(phase["keystore"]))
        reject(phase,"received",bool(phase["received"]))
        for j in range(len(phase["trace"])):
            reject(phase,"trace",phase["trace"][:j]+phase["trace"][j+1:])
        reject(data,"phases",data["phases"][:i]+data["phases"][i+1:])
    reject(data,"identity",dict(data["identity"],run="stale"))
    reject(data,"pids",[1,1,1])
    for key in ("file","input"):
        reject(data,key,"f"*64)
    peer=data["server"]
    for key in ("ranges","requests","cursors","checks","upload"):
        for i in range(len(peer[key])):
            reject(peer,key,peer[key][:i]+peer[key][i+1:])
    for key in ("writes","registrations"):
        for value in (True,0,2):
            reject(peer,key,value)


def collect(root,sdk,destination):
    from binding import aar
    from gate import identity,decode,encode
    who=identity()
    blobs=aar.inspect(sdk,who["sha"])
    library=blobs["jni/x86_64/"+aar.LIB]
    apk=root/"probe.apk"
    with zipfile.ZipFile(apk) as archive:
        require(not any(x.endswith(("local.json",".pem","new.jpg")) for x in archive.namelist()))
        require(sha(archive.read("lib/x86_64/libjnidispatch.so"))==JNA)
        require(archive.read("lib/x86_64/"+aar.LIB)==library)
    read=lambda file:decode((root/file).read_bytes())
    pulled=(root/"received.bin").read_bytes()
    require(len(pulled)==137957)
    data=dict(identity=who,apk=sha(apk.read_bytes()),abi="x86_64",server=read("server.json"),
              input=sha((root/"new.jpg").read_bytes()),file=sha(pulled),
              phases=[read(phase+".json") for phase in PHASES],pids=[int((root/(phase+".pid")).read_text()) for phase in PHASES])
    args=(who,sha(sdk.read_bytes()),sha(library))
    validate(data,*args)
    controls(copy.deepcopy(data),*args)
    destination.write_bytes(encode(data))


if __name__=="__main__":
    collect(*map(Path,sys.argv[1:]))
