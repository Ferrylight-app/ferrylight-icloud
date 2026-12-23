"""Reversible orphan quarantine in a private, disposable flat mirror. No network access."""
import argparse
import itertools
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import stat
import sys
import unicodedata

STATE=".ferrylight-mirror.json"
MEDIA=set("3g2 3gp arw avi avif bmp cr2 cr3 crw dng gif heic heif jpeg jpg jxl m4v mov mp4 mpeg mpg nef nrw orf png raf raw rw2 tif tiff webp".split())


class Args(argparse.ArgumentParser):
    def error(self, message):
        self.exit(2,"Invalid arguments\n")


def check(ok):
    if not ok:
        raise ValueError()


def unique(rows):
    obj=dict(rows)
    check(len(rows)==len(obj))
    return obj


def encoded(value):
    return json.dumps(value,sort_keys=True,allow_nan=False,separators=(",",":")).encode()


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def key(name):
    return digest(name.encode())


def media(name):
    check(type(name) is str and 0<len(name.encode())<=180)
    check(not name.startswith(".") and name.strip()==name)
    check(not any(c in '<>:"/\\|?*' or unicodedata.category(c).startswith("C") for c in name))
    main=name[:-4] if name.lower().endswith(".xmp") else name
    return Path(main).suffix.lower()[1:] in MEDIA


def inventory(doc,keep):
    check(set(doc)=={"visible","hidden","cursor"} and type(doc["cursor"]) is str and doc["cursor"])
    ids=set()
    files={}
    records=set()
    folded={}
    for section in ("visible","hidden"):
        block=doc[section]
        rows=block["records"]
        check(type(rows) is list and type(block["count"]) is int and len(rows)==block["count"]<=1024)
        for row in rows:
            check(set(row)=={"record","id","names"})
            for value in (row["record"],row["id"]):
                check(re.fullmatch("[a-zA-Z0-9_-]{1,120}",value))
            check(row["record"] not in records)
            records.add(row["record"])
            owner=key(row["id"])
            check(owner not in ids)
            ids.add(owner)
            check(type(row["names"]) is list and 0<len(row["names"])<=8)
            for raw in row["names"]:
                check(media(raw))
                name=raw if keep else raw.encode("ascii","ignore").decode()
                check(media(name))
                for item in (name,name+".xmp"):
                    folded_name=unicodedata.normalize("NFC",item).casefold()
                    check(folded.setdefault(folded_name,item)==item)
                    files.setdefault(item,set()).add(owner)
    check(ids)
    return ids,files


def read(fd,name,limit):
    with os.fdopen(os.open(name,os.O_NOFOLLOW|os.O_NONBLOCK|os.O_RDONLY,dir_fd=fd),"rb") as stream:
        m=os.fstat(stream.fileno())
        check(stat.S_ISREG(m.st_mode) and m.st_nlink==1 and m.st_uid==os.geteuid() and m.st_size<=limit)
        data=stream.read(limit+1)
        check(len(data)==m.st_size)
        return data


def write_state(fd,state):
    name=".pending-"+secrets.token_hex(16)
    raw=encoded(state)
    check(len(raw)<=524288)
    with os.fdopen(os.open(name,os.O_CREAT|os.O_EXCL|os.O_WRONLY,0o600,dir_fd=fd),"wb") as stream:
        stream.write(raw)
        stream.flush()
        os.fsync(stream.fileno())
    os.replace(name,STATE,src_dir_fd=fd,dst_dir_fd=fd)
    os.fsync(fd)


def process(fd,a,doc):
    check(set(doc) in ({"before","after"},{"before","after","receipts"}) and encoded(doc["before"])==encoded(doc["after"]))
    receipts=doc.get("receipts",{})
    check(type(receipts) is dict)
    ids,files=inventory(doc["before"],a.keep_unicode_in_filenames)
    scope=digest(encoded([a.username,a.library,a.keep_unicode_in_filenames]))
    try:
        prior=json.loads(read(fd,STATE,524288),object_pairs_hook=unique)
        check(prior["scope"]==scope and prior["version"]==1)
        initial=False
    except FileNotFoundError:
        prior=dict(version=1,scope=scope,files={})
        initial=True
    tracked=prior["files"]
    check(isinstance(tracked,dict))
    adopt=initial and a.prune_orphans_adopt_existing
    moves={}
    retained={}
    changed=[]
    budget=128*1024*1024
    local=set()
    with os.scandir(fd) as entries:
        names=[entry.name for entry in itertools.islice(entries,2049)]
    check(len(names)<=2048)
    check(set(receipts)<=set(names) and set(receipts)<=set(files))
    planned={unicodedata.normalize("NFC",name).casefold():name for name in files}
    for name in sorted(names):
        if name.startswith(".") or not media(name):
            continue
        canon=unicodedata.normalize("NFC",name).casefold()
        check(canon not in local and planned.get(canon,name)==name)
        local.add(canon)
        identity=key(name)
        record=tracked.get(identity)
        if record is None and not adopt and name not in receipts:
            continue
        content=read(fd,name,min(budget,16*1024*1024))
        budget-=len(content)
        actual=digest(content)
        if name in receipts:
            check(actual==receipts[name])
        if record is not None:
            check(type(record["owners"]) is list and record["owners"])
            if record["digest"]!=actual:
                changed.append(name)
                retained[identity]=record
                continue
        owners=files.get(name,set()) | (set(record["owners"]) & ids if record else set())
        if owners:
            retained[identity]=dict(owners=sorted(owners),digest=actual)
        else:
            moves[name]=actual
    state=dict(version=1,scope=scope,files=retained)
    check(len(encoded(state))<=524288)
    proof=digest(encoded([prior,state,doc,moves,sorted(changed)]))
    result=dict(confirm=proof,quarantine=sorted(moves),changed=sorted(changed),tracked=len(retained))
    if a.dry_run:
        return result
    check(secrets.compare_digest(proof,a.confirm_write))
    if moves:
        # A fresh private directory avoids replacing any prior quarantine.
        hold=".ferrylight-orphans-"+secrets.token_hex(16)
        os.mkdir(hold,0o700,dir_fd=fd)
        os.fsync(fd)
        other=os.open(hold,os.O_DIRECTORY|os.O_NOFOLLOW,dir_fd=fd)
        try:
            for name in sorted(moves):
                check(digest(read(fd,name,16*1024*1024))==moves[name])
                os.rename(name,name,src_dir_fd=fd,dst_dir_fd=other)
                os.fsync(other)
                os.fsync(fd)
            result["batch"]=hold
        finally:
            os.close(other)
    write_state(fd,state)
    return result


def main():
    p=Args(allow_abbrev=False)
    p.add_argument("-d","--directory",required=True,type=Path)
    p.add_argument("-u","--username",required=True)
    p.add_argument("--library",required=True)
    p.add_argument("--prune-orphans",required=True,action="store_true")
    p.add_argument("--prune-orphans-adopt-existing",action="store_true")
    p.add_argument("--keep-unicode-in-filenames",action="store_true")
    p.add_argument("--folder-structure",required=True,choices=["none"])
    p.add_argument("--log-level",choices=["error"])
    mode=p.add_mutually_exclusive_group(required=True)
    mode.add_argument("--dry-run",action="store_true")
    mode.add_argument("--confirm-write")
    a=p.parse_args()
    if (os.getenv("FERRYLIGHT_TEST_MIRROR")!="disposable" or not re.fullmatch("fixture-[a-z0-9-]{1,48}",a.username)
            or not re.fullmatch("SharedSync-[A-Za-z0-9_-]{1,64}",a.library)):
        return 2
    raw=sys.stdin.buffer.read(1048577)
    check(len(raw)<=1048576)
    doc=json.loads(raw,object_pairs_hook=unique)
    check(a.directory.is_absolute() and a.directory.resolve(strict=True)==a.directory)
    fd=os.open(a.directory,os.O_DIRECTORY|os.O_NOFOLLOW)
    try:
        m=os.fstat(fd)
        check(m.st_uid==os.geteuid() and m.st_mode&0o077==0)
        fcntl.flock(fd,fcntl.LOCK_EX|fcntl.LOCK_NB)
        output=process(fd,a,doc)
        if not (a.log_level=="error" and a.dry_run):
            print(json.dumps(output,ensure_ascii=True))
    finally:
        os.close(fd)
    return 0


if __name__=="__main__":
    try:
        sys.exit(main())
    except KeyboardInterrupt:
        sys.exit(130)
    except Exception:
        sys.exit("Mirror check failed")
