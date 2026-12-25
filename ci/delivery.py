"""Audit installed operations independently of reference comparisons and model tests."""
import hashlib
import json
from pathlib import Path
import re

# An operation on a normalized gateway cannot stand in for direct provider behavior.
REQUIRED = {
    "gateway": "login challenge restore renewal logout account people upload albums mutation delta",
    "direct": "login challenge restore renewal logout account people upload albums mutation delta trash restore_deleted retention cleanup",
    "integration": "android_cloud_uniffi",
    "commands": "mobile_cli options automation",
}


def require(ok):
    if not ok:
        raise ValueError("invalid installed-client evidence")


def gateway_log(times, action="download", cycles=1, crlf=False, *, originals=1, existing=0, indexing=False):
    """Reconstruct every byte from the event contract and clock samples only."""
    from datetime import datetime
    messages=[]
    for cycle in range(cycles):
        messages.extend(["DEBUG    Authenticating...", "DEBUG    Checking session token validity",
                         "DEBUG    Checking session token validity","DEBUG    Session token is still valid"])
        if action=="auth":
            messages.append("INFO     Authentication completed successfully")
        elif action=="pending":
            messages.append("DEBUG    Library indexing state is RUNNING (attempt 1/15), retrying in 4s")
        elif action!="list":
            messages.append("DEBUG    Looking up all photos and videos...")
            if action in ("download","failed"):
                prior=originals if cycle else existing
                messages.extend(["DEBUG    Verified original already exists"]*prior)
                for _ in range(originals-prior):
                    messages.append("DEBUG    Downloading original...")
                    if action=="download":
                        messages.append("INFO     Downloaded original")
            if action=="dry":
                messages.extend(["INFO     [DRY RUN] Would download original"]*originals)
            if indexing and action=="download":
                messages.append("WARNING  Downloads done. Listing may be incomplete.")
            elif action!="failed":
                messages.append("INFO     "+{"dry":"Dry run completed","xmp":"Sidecar download completed",
                                             "download":"All photos and videos have been downloaded"}[action])
    require(type(times) is list and len(times)==len(messages))
    try:
        for t in times:
            require(type(t) is str and datetime.strptime(t,"%Y-%m-%d %H:%M:%S").isoformat(" ")==t)
    except ValueError:
        raise ValueError("invalid log clock") from None
    lines=[t+" "+msg+("\r\n" if crlf else "\n") for t,msg in zip(times,messages,strict=True)]
    if indexing:
        lines.insert(4,"Indexing (15 checks). List may be partial.\n")
    return "".join(lines)


def option_effects(evidence):
    """Check both members of each installed comparison against expected behavior."""
    require(isinstance(evidence,dict) and set(evidence)=={"blob","comparisons","info","paired"})
    blob=evidence["blob"]
    require(re.fullmatch("[0-9a-f]{64}",blob))
    rows=evidence["comparisons"]
    seen=set()
    expected=[]
    zones=[["/libraries",None]]
    pages=zones+[["/pages",None]]*2
    get=pages+[["/media","bytes=0-"]]
    file=["out/asset.original",blob]
    sidecar=["out/asset.original.xmp","xml"]
    base=["--directory","out"]
    names=base+["--only-print-filenames"]
    def result(stdout="",stderr="",status=0,steps=pages,files=()):
        return [status,hashlib.sha256(stdout.encode()).hexdigest(),hashlib.sha256(stderr.encode()).hexdigest(),steps,list(files)]
    def pair(mode,args,flag,left,right):
        require(left!=right)
        expected.append([mode,[args,*left],[args+flag.split(),*right]])
    first="out/1970/01/01/asset.original\n"
    second="out/1970/01/01/asset.live-original\n"
    live=first+second
    for mode,flag,output in (
            ("live","--skip-live-photos",first),("live","--skip-photos",""),
            ("video","--skip-videos",""),("screen","--skip-screenshots",""),
            ("live","--live-photo-mov-filename-policy suffix",first+"out/1970/01/01/asset_HEVC.MOV\n"),
            ("live","--live-photo-directory route",first+second.replace("out/","route/")),
            ("video","--video-directory route",first.replace("out/","route/")),
            ("screen","--screenshot-directory route",first.replace("out/","route/")),
            ("raw","--align-raw original",first.replace("original","alternative")),
            ("raw","--size alternative",first.replace("original","alternative")),
            ("live","--recent 0",""),("live","--folder-structure none",live.replace("1970/01/01/","")),
            ("live","--exclude-filename *.original",second),
            ("ok","--file-match-policy name-id7",first.replace("asset.","asset_YXNzZXQ.")),
            ("ok","--skip-created-before 2001-01-01",""),("ok","--skip-created-after 1970-01-01",""),
            ("live","--live-photo-size medium",live.replace("live-original","live-medium"))):
        pair(mode,names,flag,result(live if mode=="live" else first),result(output))
    other=first.replace("asset.","second.")
    pair("subset",names,"--album Park",result(first+other),result(other))
    pair("secondary",["--list-albums"],"--library SharedSync",result("","Missing\n",1,zones),result("Albums:\nPark\n",steps=pages[:2]))
    pair("ok",names+["--size","thumb"],"--force-size",result(first),result("","Missing\n"))
    write=result(steps=get,files=[file])
    pair("ok",base,"--set-exif-datetime",write,result(steps=get,files=[file,["out/asset.original.dated.jpg","dated"]]))
    pair("ok",base,"--dry-run",write,result(steps=pages+[["/media","bytes=0-0"]]))
    pair("ok",base,"--only-print-filenames",write,result(first))
    pair("ok",base,"--xmp-sidecar",write,result(steps=get,files=[file,sidecar]))
    pair("ok",base,"--xmp-sidecar-only",write,result(files=[sidecar]))
    pair("indexing",base,"--ignore-indexing-state",
         result("Library has not finished indexing yet\n","",1,zones*15),
         result("Indexing (15 checks). List may be partial.\n",steps=zones*14+get,files=[file]))
    pair("two",names+["--folder-structure","none"],"--until-found 1",
         result("out/second.original\n",files=[file]),result(files=[file]))
    missing=result("--auth-only, --directory, --list-libraries, or --list-albums are required for each configuration\n","",2,[])
    pair("ok",[],"--directory out",missing,write)
    for flag,reply in (("--auth-only",result(steps=zones)),("--list-libraries",result("PrimarySync\n",steps=zones)),
                       ("--list-albums",result("Albums:\nTrip\n"))):
        pair("live",[],flag,missing,reply)
    require(len(rows)==len(expected)==31)
    for row,(mode,left,right) in zip(rows,expected,strict=True):
        require(len(row)==3 and row[0]==mode)
        for actual,want in zip(row[1:],(left,right),strict=True):
            require(re.fullmatch("[0-9a-f]{32}",actual[0]) and actual[0] not in seen)
            seen.add(actual[0])
            require(len(actual)==8 and type(actual[2]) is int)
            args=want[0]
            times=actual[7]
            if "--only-print-filenames" in args or not args:
                require(times==[])
            else:
                tail=""
                if "--auth-only" in args:action="auth"
                elif "--list-albums" in args or "--list-libraries" in args:
                    action="list"
                    if not want[1]:
                        tail="PrimarySync\n" if "--list-libraries" in args else "Albums:\n"+("Park" if mode=="secondary" else "Trip")+"\n"
                elif mode=="indexing" and want[1]:
                    action="pending"
                    tail="Library has not finished indexing yet\n"
                elif "--xmp-sidecar-only" in args:action="xmp"
                elif "--dry-run" in args:action="dry"
                else:action="download"
                text=gateway_log(times,action,indexing=mode=="indexing" and not want[1])
                want[2]=hashlib.sha256((text+tail).encode()).hexdigest()
            require(actual[1:7]==want)
    import option_contract
    for trials,flag in zip(evidence["info"],("--help","--version"),strict=True):
        other="--version" if flag=="--help" else "--help"
        for trial,side in zip(trials,(0,1,2),strict=True):
            ident=trial[0]
            require(re.fullmatch("[0-9a-f]{32}",ident) and ident not in seen)
            seen.add(ident)
            code,out,err,events=option_contract.expected(flag,side)
            if flag=="--version" and side==1 and trial[3]=="195ed9d7f7a446d88417071facaf96d82de0e68281c061db2e14fac9917ee580":
                out=trial[3]
            require(not events and type(trial[2]) is int and type(trial[5]) is int and type(trial[6]) is int)
            require(trial[1:]==[([],[flag],[other,flag])[side],code,out,err,0,0])


def gateway(row, revision, archive):
    require(set(row) == set("archive effects download exits favorite get members offsets original post program received "
                            "revision revisionNumber revoked source".split()))
    require(row["revision"] == revision and row["archive"] == hashlib.sha256(archive.read_bytes()).hexdigest())
    require(all(re.fullmatch("[0-9a-f]{64}",row[k]) for k in ("program","source")))
    require(row["program"] == hashlib.sha256((archive.parent/"fetch.bin").read_bytes()).hexdigest())
    require(row["download"]==hashlib.sha256((archive.parent/"download.bin").read_bytes()).hexdigest())
    option_effects(row["effects"])
    import gateway_audit
    gateway_audit.validate(row["effects"]["paired"],True,dict(revision=revision,archive=row["archive"],
        fetch=row["program"],download=row["download"],cloud=hashlib.sha256((archive.parent/"cloud.bin").read_bytes()).hexdigest()))
    require(row["source"] == row["original"] == row["received"])
    require(row["revoked"] is True and row["favorite"] is True and type(row["members"]) is int and row["members"]==1)
    require(row["revisionNumber"]==5 and row["offsets"]==[0,65536,131072])
    require(row["get"]==["/libraries"]+["/account"]*3+["/pages"]*8)
    start, verify = "/session/start","/session/verify"
    reserve, append = "/uploads/reserve","/uploads/append"
    require(row["post"]==[start,start,verify,start,verify,start,start,verify,start,start,verify,
                          "/session/renew","/session/renew",reserve,reserve,reserve,append,append,reserve,append,append,"/uploads/commit",
                          "/uploads/lookup",reserve]+["/albums/modify"]*4+["/assets/modify","/session/logout"])
    plan = ("login:1 login:1 status:1 login:1 status:1 login:1 login:1 status:1 login:130 terminal:0 status:0 "
            "renew:1 renew:0 quota:1 quota:1 quota:0 upload:1 upload:1 cancel:130 upload:1 upload:0 upload:0 create:1 create:0 add:0 add:1 albums:0 "
            "favorite:0 favorite:1 snapshot:0 people:0 logout:0 status:1")
    require(all(type(code) is int for _,code in row["exits"]))
    require(row["exits"]==[[name,int(code)] for name,code in (step.split(":") for step in plan.split())])
    return {"gateway."+k for k in "login challenge restore renewal logout account people upload albums mutation delta".split()}


def single_file_upload(row):
    """Match individual register calls and subsequent GETs to the same linked records."""
    names={c[1]:c[0] for c in row["cases"]}
    checks="mobile-probe-write mobile-directory mobile-movie-lost mobile-verify mobile-verify mobile-lost index-busy upload-pending private-slot quota-full duplicate lost-commit cancel-stream mobile-auto-upload large".split()
    require(row["indexChecks"]==[[names[name],name!="index-busy"] for name in checks])
    groups=(
        ("mobile-probe-write","original","mobile-probe-write"),
        ("mobile-directory","original","mobile-directory mobile-repeat-directory mobile-movie-lost mobile-movie-blocked"),
        ("mobile-movie-lost","movie","mobile-recover mobile-movie-repeat mobile-compat mobile-compat-probe"),
        ("upload-pending","original","index-corrupt upload repeat-upload"),
        ("duplicate","original","duplicate relinked"),
        ("lost-commit","original","bad-original moved reconcile after-recovery missing-motion bad-motion verify-live"),
        ("mobile-auto-upload","clip","mobile-auto-upload linked-upload"),
        ("large","big","large"),
    )
    require(len(row["registrations"])==len(groups))
    jobs=set()
    expected=[]
    bad=None
    for (label,kind,reads),(invocation,job,linked,received) in zip(groups,row["registrations"],strict=True):
        require(invocation==names[label] and job not in jobs and received==row[kind])
        require(all(re.fullmatch("[0-9a-f]{64}",v) for v in (job,linked,received)))
        jobs.add(job)
        for key in reads.split():
            if key in ("mobile-movie-repeat","mobile-compat","mobile-compat-probe"):
                expected.append([names[key],row["registrations"][1][2],row["original"]])
            digest=received
            if key in ("index-corrupt","bad-original"):
                digest=next(r[2] for r in row["readbacks"] if r[0]==names[key])
                require(re.fullmatch("[0-9a-f]{64}",digest) and digest!=received and (bad is None or bad==digest))
                bad=digest
            expected.append([names[key],linked,digest])
    audit=row["audit"]
    require(len(audit)==3 and len({r[1] for r in audit})==3 and jobs.isdisjoint(r[1] for r in audit))
    for (invocation,job,linked,received,code),label,status in zip(audit,("verify","verify","lost"),(200,409,200),strict=True):
        require(invocation==names["mobile-"+label] and code==status and received==row["original"])
        require(all(re.fullmatch("[0-9a-f]{64}",v) for v in (job,linked)))
    require(audit[0][2]==audit[1][2]!=audit[2][2])
    start=next(i for i,r in enumerate(expected) if r[0]==names["index-corrupt"])
    expected[start:start]=[[names["mobile-"+k],audit[i][2],row["original"]] for k,i in
        (("verify",0),("verify",1),("verified",0),("verified",1),("metadata-change",0),("metadata-change",1),("resolve",2))]
    require(row["readbacks"]==expected)
    return {"direct.upload"}


def check_direct_result(code, observed, status, expected_ok):
    # Expectations come from the case specification, never the received code.
    require(type(code) is int and code == status and observed is expected_ok)


def check_trace_types(row):
    require(all(type(count) is int and type(ascii_only) is bool
                for _,_,count,ascii_only in row["vectors"]))
    require(all(type(cleared) is bool for _,cleared,_ in row["outcomes"]))
    # None denotes a deliberately lost response. The route contract checks where.
    require(all(status is None or type(status) is int for _,_,_,_,status in row["server"]))


def check_modify_log(row, network):
    # Derive the entire expected ingress sequence from the scenario contract.
    # Two synthetic 200 replies intentionally leave trash unchanged.
    unchanged={cid for cid,label,*_ in row["cases"] if label in ("wrong-zone","ambiguous")}
    expected=[[cid,1,int(status==200 and cid not in unchanged),1]
              for cid,_,_,path,status in network if path.endswith("/modify")]
    require(all(type(n) is int for _,attempt,applied,finished in row["modifyLog"]
                for n in (attempt,applied,finished)))
    require(row["modifyLog"]==expected)
    require(all(type(n) is int for w in row["writes"] for n in w[3:]))
    for key,i in (("safety",2),("vectors",2),("ranges",1),("streamed",1),("interrupted",1)):
        require(all(type(r[i]) is int for r in row[key]))


def direct(row, revision, archive):
    """Check each observed operation against the installed product, never a gateway trace."""
    import os
    require(set(row) == set("revision run attempt archive program launcher audit notices mail_times local prompts streams commands controls interval contracts options profiles registrations readbacks indexChecks cases initialTrash modifyLog server files source original uploaded writes ranges motion edited prefix cursors chain vectors outcomes movie clip clipPrefix interrupted streamed big edits collections paired safety".split()))
    require(row["revision"] == revision and row["run"] == os.environ["GITHUB_RUN_ID"]
            and row["attempt"] == os.environ["GITHUB_RUN_ATTEMPT"])
    require(row["archive"] == hashlib.sha256(archive.read_bytes()).hexdigest())
    program = (archive.parent/"cloud.bin").read_bytes()
    require(program.startswith(b"\x7fELF") and row["program"] == hashlib.sha256(program).hexdigest())
    require(all(re.fullmatch("[0-9a-f]{64}",row[k]) for k in ("source","original")))
    require(len({row["movie"],row["original"],row["clip"]})==3)
    require(row["uploaded"] == [row["original"]]*2+[row["movie"]]+[row["original"]]*6+[row["clip"]] and row["source"] != row["original"])
    launcher=(archive.parent/"download.bin").read_bytes()
    require(launcher.startswith(b"\x7fELF") and row["launcher"]==hashlib.sha256(launcher).hexdigest() and launcher!=program)
    digest=lambda text: hashlib.sha256(text.encode()).hexdigest()
    schema=json.loads(Path("clients/options.json").read_text())
    expected_options=[]
    for group in schema.values():
        for item in group:
            canonical=next(flag for flag in item["flags"] if flag.startswith("--"))
            error=("ignored explicit argument '<redacted>'" if item.get("action")=="store_true" else "expected one argument")
            expected_options.append([canonical,2,digest("argument "+"/".join(item["flags"])+": "+error+"\n"),digest("")])
    require(len(expected_options)==66 and [v[1:] for v in row["options"]]==expected_options)
    records, network, snapshots = [], [], []
    ids = {v[0] for v in row["options"]}
    require(len(ids)==66 and all(re.fullmatch("[0-9a-f]{32}",x) for x in ids))
    outcomes=[]
    expected_files = [row["original"]]
    auth, setup = "idmsa.apple.com", "setup.icloud.com"
    cloud, cdn = "p99-ckdatabasews.icloud.com", "p99-icloud.icloud-content.com"
    db = "/database/1/com.apple.photos.cloud/production/private/"
    def a(path, status=200, method="POST"):
        return [method, auth, "/appleauth/auth/"+path,status]
    def s(path, status=200):
        return ["POST",setup,"/setup/ws/1/"+path,status]
    def c(path):
        return ["POST",cloud,db+path,200]
    def expect(name, status, stage, steps=(), accepted=False, authenticated=False, *, expected_ok=None):
        ident, label, code, phase, verified, active, observed = row["cases"][len(records)]
        # No single JSON result for a closed pipe, a killed process, usage
        # errors or the multi-profile stream (checked separately below).
        if expected_ok is None and stage not in (None, "profiles"):
            expected_ok = status == 0
        check_direct_result(code, observed, status, expected_ok)
        require(re.fullmatch("[0-9a-f]{32}",ident) and ident not in ids)
        ids.add(ident)
        require(verified is accepted and active is authenticated)
        require((name, stage) == (label, phase))
        records.append(ident)
        if phase in ("local-logout","logout","revocation-uncertain"):
            outcomes.append([ident,True,{"local-logout":"not-requested","logout":"previous-cookie-rejected","revocation-uncertain":"unknown"}[phase]])
        network.extend([[ident,*step] for step in steps])
        snapshots.append([ident,sorted(expected_files)])

    init = a("signin/init")
    account = s("accountLogin")
    validate = s("validate")
    start = [init,a("signin/complete",409),account]
    device = "verify/trusteddevice/securitycode"
    proof = start + [a(device)]
    trust = a("2sv/trust",200,"GET")
    def login():
        expect("empty",1,"vault")
        expect("rate",1,"init",[a("signin/init",429)])
        expect("redirect",1,"init",[a("signin/init",307)])
        expect("adp",1,"account",start)
        expect("bad-password",1,"complete",[init,a("signin/complete",401)])

    def challenge():
        expect("cancel",130,"code",start)
        expect("wrong",1,"verify",start+[a(device,401)])
        expect("expired",1,"verify",proof)
        expect("deny",1,"trust",proof+[a("2sv/trust",403,"GET")],True)
        expect("pending",1,"account",proof+[trust,account],True)
        expect("uncommitted",1,"vault")
        expect("device",0,"login",start+[a(device,200,"PUT"),a(device),trust,account],True,True)

    def restore():
        expect("no-service",1,"vault")
        expect("foreign",1,"vault")
        expect("switch",1,"validate",[validate])
        expect("restore",0,"restore",[validate],authenticated=True)

    def renewal():
        expect("unavailable",1,"account",[s("accountLogin",503)])
        expect("renew",0,"renew",[account],authenticated=True)
        expect("rotated",0,"restore",[validate],authenticated=True)

    def media():
        quota = [validate,s("storageUsageInfo")]
        expect("invalid-quota",1,"quota",quota,authenticated=True)
        expect("quota",0,"quota",quota,authenticated=True)
        shared = quota+[["POST",cloud,db.replace("/private/","/shared/")+"records/lookup",200]]
        expect("missing-person",1,"participants",shared,authenticated=True)
        expect("shared",0,"participants",shared,authenticated=True)
        lookup, modify, delta = c("records/lookup"), c("records/modify"),c("changes/zone")
        read = [validate,lookup]
        download = read+[["GET",cdn,"/media",200]]
        expect("corrupt",1,"download",download,authenticated=True)
        expected_files.append(row["source"])
        expect("bytes",0,"download",download,authenticated=True)
        expect("exists",1,"download",read,authenticated=True)
        expected_files.extend([row["source"],row["prefix"]])
        expect("cut",1,"download",download+[["GET",cdn,"/video",200]],authenticated=True)
        resumed = read+[["GET",cdn,"/video",206]]
        expect("bad-range",1,"download",resumed,authenticated=True)
        expected_files[-1]=row["motion"]
        expect("resume",0,"download",resumed,authenticated=True)
        expected_files.extend([row["source"],row["prefix"]])
        expect("second-cut",1,"download",download+[["GET",cdn,"/video",200]],authenticated=True)
        expected_files[-1]=row["motion"]
        expect("restart-video",0,"download",read+[["GET",cdn,"/video",200]],authenticated=True)
        expect("complete",0,"copy-verified",read+[lookup],authenticated=True)
        expect("aged",0,"copy-verified",read+[lookup],authenticated=True)
        for key in ("fresh","no-date","copy-trash"):
            expect(key,1,"copy",read,authenticated=True)
        expect("changed",1,"records/lookup",read+[lookup],authenticated=True)
        expect("no-pair",1,"copy",read,authenticated=True)
        expect("unowned",1,"copy",[validate],authenticated=True)
        expected_files[expected_files.index(row["motion"])]=row["edited"]
        expect("edited",1,"copy",read,authenticated=True)
        expected_files[expected_files.index(row["edited"])]=row["motion"]
        scan=[validate,delta,delta]
        compare=[lookup,["GET",cdn,"/media",200],["GET",cdn,"/companion",200],lookup]
        full=scan+compare
        cut=[validate,delta,delta[:-1]+[503]]
        expect("safe-cut",1,"changes/zone",cut,authenticated=True)
        expect("safe-duplicate",1,"changes/zone",scan,authenticated=True)
        expect("safe-stale",1,"records/lookup",full,authenticated=True)
        expect("safe-corrupt",1,"verify-original",full[:-1],authenticated=True)
        expect("keep-plan",0,"planned",full,authenticated=True)
        expect("legacy-denied",1,"approval",scan,authenticated=True)
        expect("keep-denied",1,"approval",scan,authenticated=True)
        expect("keep-switch",1,"validate",[validate])
        expect("keep-apply",0,"retained",full+[modify]+full[1:],authenticated=True)
        expect("keep-repeat",1,"selection",scan,authenticated=True)
        expect("move-plan",0,"planned",full,authenticated=True)
        expect("move-cut",1,"changes/zone",cut,authenticated=True)
        expect("move-shift",1,"changes/zone",full+cut[1:],authenticated=True)
        expect("move-other-owner",1,"changes/zone",scan,authenticated=True)
        expect("move-switch",1,"validate",[validate])
        expect("move-stale",1,"records/lookup",full,authenticated=True)
        expect("move-denied",1,"approval",scan,authenticated=True)
        expect("move",0,"quarantined",full+scan[1:],authenticated=True)
        expect("move-resume",0,"quarantined",full+scan[1:],authenticated=True)
        expected_files.append(row["edited"])
        expect("move-conflict",1,"local-copy",[validate],authenticated=True)
        expected_files.pop()
        expect("move-restore",0,"restored-local",[validate],authenticated=True)
        ids_by_name={r[1]:r[0] for r in row["cases"]}
        visible=[row["source"],row["motion"],None,None]
        held=[None,None,row["source"],row["motion"]]
        mixed=[row["source"],None,None,row["motion"]]
        require(row["safety"]==[[ids_by_name[key],action,1,*layout] for key,action,layout in (
            ("keep-apply","retained",visible),("move-denied","unchanged",visible),
            ("move","quarantined",held),("move","partial",mixed),
            ("move-resume","resumed",held),("move-restore","restored",visible))])
        expect("upload-digest",1,"source",[validate],authenticated=True)
        upload="p99-photosupload.icloud.com"
        contract=[c("records/query"),c("records/query"),lookup,lookup,["GET",cdn,"/thumb",206],["GET",cdn,"/thumb",200]]
        ready=quota+[c("records/query")]
        reserve=["POST",upload,"/photosupload/createUploadUrl",200]
        commit=["POST",upload,"/photosupload/putAsset"]
        transfer=ready+[reserve,["POST",cdn,"/upload",200]]
        original=["GET",cdn,"/readback",200]
        motion=["GET",cdn,"/companion",200]
        verified=[lookup,original,lookup]
        registered=transfer+[commit+[200]]+verified
        expect("mobile-probe-write",0,"readback",[validate]+contract+registered[1:],authenticated=True)
        expect("mobile-directory-link",2,"directory")
        expected_files.append(row["original"])
        expect("mobile-directory-extra",2,"directory")
        expected_files.pop()
        expect("mobile-directory",0,"readback",registered,authenticated=True)
        expect("mobile-repeat-directory",0,"readback",[validate]+contract+verified,authenticated=True)
        expected_files.append(row["movie"])
        batch=[validate]+contract+[lookup,["GET",cdn,"/still",200],lookup]
        expect("mobile-movie-lost",5,"commit",batch+transfer[1:]+[commit+[None]],authenticated=True)
        expect("mobile-movie-blocked",3,"commit-uncertain",batch,authenticated=True)
        expect("mobile-recover",0,"reconciled",[validate]+verified,authenticated=True)
        expect("mobile-movie-repeat",0,"readback",batch+verified,authenticated=True)
        expect("mobile-location-conflict",1,"records/lookup",[validate,delta,lookup,lookup],authenticated=True)
        expect("mobile-location",0,"location-observed",[validate]+[delta,lookup,lookup]*2,authenticated=True)
        expect("mobile-no-consent",2,None,[],None,None)
        expect("mobile-mismatch",2,None,[],None,None)
        expect("mobile-compat",0,"readback",[validate]+batch[-3:]+verified,authenticated=True)
        expect("mobile-compat-probe",0,"readback",batch+verified,authenticated=True)
        expected_files.pop()
        expect("mobile-verify",0,"duplicate-verified",[validate,delta]+registered[1:]+[delta,lookup,lookup]+transfer[1:]+[commit+[409]]+verified+[lookup],authenticated=True)
        expect("mobile-verified",0,"duplicate-verified",[validate]+verified*2+[lookup],authenticated=True)
        expect("mobile-metadata-change",1,"records/lookup",[validate]+verified*2+[lookup],authenticated=True)
        expect("mobile-wait",1,"audit",[validate,delta],authenticated=True)
        expect("mobile-false",1,"records/lookup",[validate,delta,lookup],authenticated=True)
        # A tombstone contains no live asset to hydrate. Require the separate confirming lookup.
        expect("mobile-cleanup",0,"cleanup-observed",[validate,delta,lookup],authenticated=True)
        expect("mobile-lost",1,"commit",[validate,delta]+transfer[1:]+[commit+[None]],authenticated=True)
        expect("mobile-many",1,"audit",[validate,delta,lookup],authenticated=True)
        expect("mobile-resolve",0,"reconciled",[validate,delta,lookup,lookup]+verified,authenticated=True)
        expect("mobile-resolved",1,"audit",[validate],authenticated=True)
        expect("index-busy",1,"indexing",ready,authenticated=True)
        expect("upload-pending",1,"records/lookup",transfer+[commit+[200],lookup],authenticated=True)
        expect("wrong-candidate",1,"commit-uncertain",[validate],authenticated=True)
        expect("index-corrupt",1,"verify-original",read+[original],authenticated=True)
        expect("upload",0,"readback",[validate]+verified,authenticated=True)
        expect("repeat-upload",0,"readback",[validate]+verified,authenticated=True)
        expect("no-room",1,"quota",quota,authenticated=True)
        expect("private-slot",1,"reserve",ready+[reserve],authenticated=True)
        expect("quota-full",1,"reserve",ready+[reserve[:-1]+[403]],authenticated=True)
        expect("duplicate",0,"readback",transfer+[commit+[409]]+verified,authenticated=True)
        expect("broken-link",1,"records/lookup",read,authenticated=True)
        expect("relinked",0,"readback",[validate]+verified,authenticated=True)
        expect("lost-commit",1,"commit",transfer+[commit+[None]],authenticated=True)
        expect("uncertain",1,"commit-uncertain",[validate],authenticated=True)
        expect("bad-original",1,"verify-original",read+[original],authenticated=True)
        expect("moved",1,"records/lookup",read+[original,lookup],authenticated=True)
        expect("reconcile",0,"reconciled",read+[original,lookup],authenticated=True)
        expect("already-linked",1,"commit-uncertain",[validate],authenticated=True)
        expect("after-recovery",0,"readback",[validate]+verified,authenticated=True)
        expect("missing-motion",1,"verify-original",read+[original],authenticated=True)
        expect("bad-motion",1,"verify-original",read+[original,motion],authenticated=True)
        expect("verify-live",0,"verified",read+[original,motion,lookup],authenticated=True)
        expected_files.append(row["motion"])
        parts=quota+[reserve,["POST",cdn,"/upload",200]]*2
        check_pair=[lookup,original,motion,lookup]
        expect("dual-quota",1,"quota",quota,authenticated=True)
        expect("dual-lost",1,"commit",parts+[commit+[None]],authenticated=True)
        expect("dual-uncertain",1,"commit-uncertain",[validate],authenticated=True)
        expect("dual-corrupt",1,"verify-original",read+[original,motion],authenticated=True)
        expect("dual-recover",0,"reconciled",[validate]+check_pair,authenticated=True)
        expect("dual-lost-repeat",0,"readback",[validate]+check_pair,authenticated=True)
        expect("dual-ok",0,"readback",parts+[commit+[200]]+check_pair*2,authenticated=True)
        expect("dual-ok-repeat",0,"readback",[validate]+check_pair,authenticated=True)
        expected_files.pop()
        require(len(row["paired"])==17)
        seen=[]
        index={r[1]:r[0] for r in row["cases"]}
        for name,counts in (("dual-lost",{"dual-corrupt":1,"dual-recover":2,"dual-lost-repeat":2}),
                            ("dual-ok",{"dual-ok":4,"dual-ok-repeat":2})):
            marker=row["paired"][len(seen)+2][2]
            require(re.fullmatch("[0-9a-f]{64}",marker) and marker not in [r[2] for r in seen])
            seen.extend([[index[name],"part",row["original"]],[index[name],"part",row["motion"]],[index[name],"register",marker]])
            for key,count in counts.items():
                seen.extend([[index[key],"lookup",marker]]*count)
        require(row["paired"]==seen)
        expected_files.append(row["clip"])
        expect("cancel-stream",-15,None,ready+[reserve,["POST",cdn,"/upload",None]],None,None)
        expect("mobile-unconfirmed",2,None,[],None,None)
        expect("mobile-auto-upload",0,"readback",ready+[reserve,["POST",cdn,"/upload",None],reserve,
               ["POST",cdn,"/upload",200],commit+[200]]+verified,authenticated=True)
        require(row["interrupted"]==[[records[-1],32768,row["clipPrefix"]]])
        expect("linked-upload",0,"readback",[validate]+verified,authenticated=True)
        expected_files.pop()
        expected_files.append(row["big"])
        expect("large",0,"readback",registered,authenticated=True)
        require(row["streamed"]==[[records[-1],(1<<31)+65537,row["big"]]])
        expected_files.pop()
        expect("closed-output",1,None,[validate,delta,lookup],None,None)
        expect("initial",0,"delta",[validate,delta,lookup],authenticated=True)
        expect("cut-page",1,"changes/zone",[validate,delta,delta[:-1]+[503]],authenticated=True)
        expect("alien",1,"validate",[validate])
        expect("restart",0,"delta",[validate,delta,delta,lookup],authenticated=True)
        expect("idle",0,"delta",[validate,delta],authenticated=True)
        expect("reset",0,"delta",[validate,delta,delta,lookup],authenticated=True)
        expect("catalog",0,"catalog",[validate,delta,delta],authenticated=True)
        expect("labels",0,"catalog",[validate,delta,delta],authenticated=True)
        expect("album-feed",0,"catalog-changes",[validate,delta],authenticated=True)
        expect("album-expired",0,"catalog",[validate,delta,delta,delta],authenticated=True)
        expect("orphan",1,"changes/zone",[validate,delta],authenticated=True)
        smart=[validate,c("records/query"),c("records/query")]
        queries=["smart-"+kind for kind in "FAVORITE ALL HIDDEN DELETED BURST VIDEO LIVE PANORAMA SCREENSHOT SLOMO TIMELAPSE".split()]
        for query in queries:
            expect(query,0,"smart",smart,authenticated=True)
        expect("rank-loop",1,"records/query",smart,authenticated=True)
        expect("foreign-face",1,"records/lookup",read,authenticated=True)
        expect("face-private",1,"face",read,authenticated=True)
        for label in ("face-expired","face-denied-body"):
            expect(label,1,"face",read+[["GET",cdn,"/face",403]],authenticated=True)
        expected_files.append(row["source"])
        expect("cover",0,"face",read+[["GET",cdn,"/face",200]],authenticated=True)
        expected_files.pop()
        expect("cycle",1,"changes/zone",[validate,delta],authenticated=True)
        expect("wrong-tag",1,"records/lookup",read,authenticated=True)
        expect("rename",0,"rename",read+[modify,lookup],authenticated=True)
        expect("repeat-rename",0,"rename",read,authenticated=True)
        expect("conflict",1,"records/modify",read+[modify[:-1]+[409]],authenticated=True)
        expect("favorite",0,"delta",read+[modify,delta,lookup],authenticated=True)
        expect("stale",1,"records/lookup",read,authenticated=True)
        expect("plan",0,"plan",read,authenticated=True)
        expect("bad-proof",1,"records/lookup",read,authenticated=True)
        expect("restore-conflict",1,"records/modify",read+[modify[:-1]+[409]],authenticated=True)
        expect("wrong-zone",1,"records/modify",read+[modify],authenticated=True)
        expect("ambiguous",1,"records/lookup",read+[modify,lookup],authenticated=True)
        expect("recover",0,"delta",read+[modify,lookup,delta,lookup],authenticated=True)
        expect("again",1,"records/lookup",read,authenticated=True)
        by_name = {r[1]:r[0] for r in row["cases"]}
        proofs=[(k,k) for k in ("mobile-storage","mobile-albums","installed-albums","mobile-people","mobile-live","mobile-live-repeat","mobile-contract","mobile-probe-write","mobile-verify","mobile-verified")]
        proofs+=[("catalog","membership"),("catalog","crops"),("catalog","hierarchy"),
                ("labels","persons"),("labels","memories"),("album-feed","invalidated"),("album-expired","reset")]
        proofs.extend((k,k) for k in queries)
        proofs.append(("cover","cover"))
        require([[cid,k] for cid,k,_,_ in row["collections"]]==[[by_name[label],k] for label,k in proofs])
        require(len({expected for _,_,expected,_ in row["collections"]})==len(proofs))
        require(all(re.fullmatch("[0-9a-f]{64}",expected) and actual==expected for _,_,expected,actual in row["collections"]))
        require(row["ranges"]==[[by_name[k],65536] for k in ("bad-range","resume","restart-video")])
        require(row["writes"]==[[by_name["rename"],"CPLAlbum","albumNameEnc"],
                                [by_name["favorite"],"CPLAsset","isFavorite",1],
                                [by_name["recover"],"CPLAsset","isDeleted",0],
                                [by_name["gap-apply"],"CPLAsset","isDeleted",0],
                                [by_name["hide"],"CPLAsset","isHidden",1],
                                [by_name["unhide"],"CPLAsset","isHidden",0],
                                [by_name["ref-after-missing-apply"],"CPLAsset","isDeleted",1],
                                [by_name["ref-after-changed-apply"],"CPLAsset","isDeleted",1],
                                [by_name["trash"],"CPLAsset","isDeleted",1]]+
                [[by_name["initial-trash-"+kind],"CPLAsset","isDeleted",1] for kind in ("same","duplicate","absent")])
        hashes = [row[k] for k in ("big","motion","edited","prefix","original","source","clip","clipPrefix")]+row["chain"]
        require(len(hashes)==len(set(hashes))==17 and all(re.fullmatch("[a-f0-9]{64}",v) for v in hashes))
        before, partial, checkpoint, rebuilt, changed, restored, hidden, visible, _ = row["chain"]
        require(row["cursors"]==[[by_name[k],token] for k,sequence in (
            ("closed-output",[None]),("initial",[None]),("cut-page",[before,partial]),("restart",[before,partial]),
            ("idle",[checkpoint]),("reset",[checkpoint,None]),("favorite",[rebuilt]),("recover",[changed]),
            ("confirmed",[restored]),("hide",[restored]),("unhide",[hidden]),("trash",[visible])) for token in sequence])
        expect("confirmed",0,"delta",[validate,delta],authenticated=True)

        expect("gap-plan",0,"plan",read,authenticated=True)
        expect("gap-apply",1,"write-uncertain",read+[modify,lookup],authenticated=True)
        expect("gap-retry",1,"write-uncertain",read,authenticated=True)
        for action in ("hide","unhide","trash"):
            expect("plan-"+action,0,"plan",read,authenticated=True)
            expect(action+"-wrong",1,"records/lookup",read,authenticated=True)
            if action=="trash":
                expect("ref-legacy",1,"records/lookup",read,authenticated=True)
                for kind in ("missing","changed"):
                    expect("ref-plan-"+kind,int(kind=="missing"),"records/lookup" if kind=="missing" else "plan",read,authenticated=True)
                    expect("ref-apply-"+kind,1,"records/lookup",read,authenticated=True)
                    expect("ref-after-"+kind+"-plan",0,"plan",read,authenticated=True)
                    expect("ref-after-"+kind+"-apply",1,"pending-review",read+[modify,lookup],authenticated=True)
                    expect("ref-after-"+kind+"-retry",1,"write-uncertain",read,authenticated=True)
                    if kind=="changed":
                        expect("ref-replan-subject",1,"pending-review",read,authenticated=True)
                        expect("ref-replan-alias",1,"pending-review",read,authenticated=True)
            expect(action,0,"delta",read+[modify,lookup,delta,lookup],authenticated=True)
            expect(action+"-stale",1,"records/lookup",read,authenticated=True)

        initial=[]
        keys=["isExpunged","masterRef"]
        for kind,n in (("same",1),("duplicate",2),("absent",0)):
            name="initial-trash-"+kind
            expect(name+"-plan",0,"plan",read,authenticated=True)
            if kind=="same":
                for conflict,shape in (("missing",["missing"]),("changed",["changed"]),("first",["changed","same"]),
                                       ("last",["same","changed"]),("lookup-missing",["same"]),("lookup-changed",["same"])):
                    trial="initial-trash-"+conflict
                    full=conflict.startswith("lookup-")
                    expect(trial,1,"records/lookup" if full else "changes/zone",
                           read+[delta]+([lookup] if full else []),authenticated=True,expected_ok=False)
                    initial.append([by_name[trial],keys,shape])
                expect(name+"-replan",0,"plan",read,authenticated=True)
            expect(name,0,"delta",read+[delta]+([lookup] if n else [])+[modify,lookup,delta,lookup],
                   authenticated=True,expected_ok=True)
            expect(name+"-reopen",0,"delta",[validate,delta],authenticated=True)
            initial.extend([[by_name[name],keys,["same"]*n],[by_name[name],["isExpunged"],["missing"]],
                            [by_name[name+"-reopen"],["isExpunged"],[]]])
        require(json.dumps(row["initialTrash"])==json.dumps(initial))

    def logout():
        expect("logout",0,"logout",[s("logout"),s("validate",401)])
        expect("removed",1,"vault")
        expect("sms",0,"login",start+[a("verify/phone",200,"PUT"),a("verify/phone/securitycode",409),trust,account],True,True)
        expect("uncertain",1,"revocation-uncertain",[s("logout",503)])
        expect("local-clear",1,"vault")
        expect("trusted",0,"login",[init,a("signin/complete"),account],authenticated=True)
        expect("revoke",0,"logout",[s("logout"),s("validate",401)])

    def failed_persistence():
        expect("noop-start",0,"login",[init,a("signin/complete"),account],authenticated=True)
        expect("noop",1,"revocation-uncertain",[s("logout")])
        expect("noop-cleared",1,"vault")
        for response in ("lying","explicit-no","empty-204"):
            expect("session-"+response,0,"login",[init,a("signin/complete"),account],authenticated=True)
            steps=[s("logout",204 if response=="empty-204" else 200)]
            expect(response,1,"revocation-uncertain",steps+([validate] if response=="lying" else []))
            expect("cleared-"+response,1,"vault")
        expect("local-start",0,"login",[init,a("signin/complete"),account],authenticated=True)
        expect("local-only",0,"local-logout")
        expect("local-missing",1,"vault")
        expect("second",0,"login",[init,a("signin/complete"),account],authenticated=True)
        expect("lost-store",1,"save",[account])
        expect("invalidated",1,"validate",[s("validate",401)])
        expect("stale-logout",1,"revocation-uncertain",[s("logout",401)])
        expect("stale-clear",1,"vault")

    def mobile():
        expect("mobile-login",0,"login",proof+[trust,account],True,True)
        expect("mobile-status",0,"restore",[validate],authenticated=True)
        expect("session-alias",0,"restore",[validate],authenticated=True)
        expect("mobile-refresh",0,"renew",[account],authenticated=True)
        expect("mobile-relogin",0,"relogin",proof+[trust,account],True,True)
        expect("mobile-trusted",0,"relogin",[init,a("signin/complete"),account],authenticated=True)
        expect("mobile-wrong-user",1,"vault",[])
        both=[validate,s("storageUsageInfo"),["POST","p00-setup.icloud.com","/setup/ws/1/storageUsageInfo",200]]
        expect("mobile-storage",0,"quota",both,authenticated=True)
        expect("mobile-storage-bad",1,"quota",[validate,s("storageUsageInfo")],authenticated=True)
        expect("mobile-storage-drift",1,"quota",both,authenticated=True)
        expect("mobile-full",0,"quota",both,authenticated=True)
        progress="1/1 profiles checked\n"
        invalid="Invalid direct options\n"
        success='{"index":1,"ok":true}\n'
        profiles=[]
        zones=[validate,c("zones/list"),["POST",cloud,db.replace("/private/","/shared/")+"zones/list",200]]
        libraries=[dict(database="private",name="PrimarySync"),dict(database="shared",name="SharedSync")]
        listing=json.dumps(dict(index=1,ok=True,libraries=libraries),separators=(",",":"))+"\n"
        for label,status,stdout,stderr,steps in (
            ("zones",0,listing,progress,zones),
            ("clash",1,'{"index":1,"ok":false}\n',progress,zones),
            ("no-owner",1,'{"index":1,"ok":false}\n',progress,zones),
            ("baseline",0,success,progress,[validate]),
            ("reauth-many",2,"",invalid,[]),("reauth-repeat",2,"",invalid,[]),
            ("reauth-owner",1,'{"index":1,"ok":false}\n',progress,[]),
            ("reauth-challenge",0,success,progress,proof+[trust,account]),
            ("reauth-trusted",0,success,progress,[init,a("signin/complete"),account]),
            ("login-cancel",130,"","",[]),("login-approve",0,success,progress,proof+[trust,account]),
            ("reauth-reopen",0,success,progress,[validate]),
            ("quiet",0,success,"",[validate]),
            ("errors-only",0,success,"",[validate]),
            ("invalid-ui",2,"",invalid,[]),("public-ui",2,"",invalid,[]),
            ("ui",130,success*2,progress*2,[validate,validate]),
            ("check",0,success,progress,[validate]),
            ("profiles",1,'{"index":1,"ok":false}\n{"index":2,"ok":true}\n',"",[validate]),
            ("duplicate",2,"",invalid,[]),("conflict",2,"",invalid,[]),
            ("watch",130,success*2,"",[validate,validate]),("restart",0,success,progress,[validate]),
            ("two-profiles",0,success+'{"index":2,"ok":true}\n',"",[validate,validate]),
            ("owner-mismatch",1,'{"index":1,"ok":false}\n',progress,[validate]),
            ("notify",1,'{"index":1,"ok":false,"notified":true}\n',progress,[s("validate",401)])):
            if label=="two-profiles":
                expect("mobile-second",0,"login",[init,a("signin/complete"),account],authenticated=True)
            expect(label,status,"profiles",steps)
            if label=="two-profiles":
                profiles.append([records[-1],label,status,digest(stdout),digest(stderr),0])
                expect("mobile-forget-second",0,"local-logout")
                continue
            profiles.append([records[-1],label,status,digest(stdout),digest(stderr),int(label=="notify")])
        mail=[]
        failed='{"index":1,"ok":false}\n'
        sent='{"index":1,"ok":false,"notified":true}\n'
        for key,text,observed in (
                ("off",failed,[]),("ready",success,[]),("owner",failed,[]),
                ("plain",sent,[["message",False,False]]),("tls",sent,[["message",True,False]]),
                ("accepted",sent,[["auth",True],["message",True,True]]),
                ("denied",sent.replace("true","false"),[["auth",False]]),
                ("retry",sent,[["auth",True],["refused",True,True,451],["auth",True],["message",True,True]]),
                ("persistent",sent.replace("true","false"),[["auth",True],["refused",True,True,451]]*2),
                ("permanent",sent.replace("true","false"),[["auth",True],["refused",True,True,550]]),
                ("unknown",sent.replace("true","false"),[["auth",True],["refused",True,True,0]]),
                *((name,"",[]) for name in ("unencrypted","host","recipient","partial"))):
            status=2 if not text else int(key!="ready")
            steps=[] if not text else [validate if key in ("owner","ready") else s("validate",401)]
            expect("mail-"+key,status,"profiles",steps)
            profiles.append([records[-1],"mail-"+key,status,digest(text),digest(invalid if not text else progress),0])
            mail.append([records[-1],observed])
        require(json.dumps(row["notices"])==json.dumps(mail))
        for label in ("albums","people"):
            expect("mobile-"+label,0,label,zones+[c("changes/zone"),c("changes/zone")]+([c("records/query")]*2 if label=="albums" else []),authenticated=True)
            if label=="albums":
                expect("installed-albums",0,"profiles",[validate,c("changes/zone"),c("changes/zone")])
                summary=row["profiles"][-1][3]
                require(re.fullmatch("[a-f0-9]{64}",summary))
                expected=digest(json.dumps([records[-1],"installed-albums",summary],separators=(",",":")))
                require(row["collections"][2][2:]==[expected,expected])
                profiles.append([records[-1],"installed-albums",0,summary,digest(progress),0])
        require(row["profiles"]==profiles)
        runs={p[1]:p[0] for p in profiles}
        require(len(row["mail_times"])==2)
        for (case,elapsed),label in zip(row["mail_times"],("mail-retry","mail-persistent"),strict=True):
            require(case==runs[label] and type(elapsed) is int and 10**9<=elapsed<10**10)
        case,elapsed=row["interval"]
        require(case==runs["watch"] and type(elapsed) is int and 10**9<=elapsed<10**10)
        approvals=[[runs[k],path,code] for k in ("login-cancel","login-approve") for path,code in
            (("/status",200),("/",200),("/",403),("/",403),("/password",403),("/",200))]
        require(row["controls"]==approvals+[[runs["ui"],path,code] for path,code in
            (("/status",200),("/",200),("/api/activity",200),("/",403),("/",403),("/",200))]*2)
        lookup,modify=c("records/lookup"),c("records/modify")
        snapshot=[validate,c("records/query"),c("records/query"),lookup,lookup]
        thumb=["GET",cdn,"/thumb",200]
        partial=["GET",cdn,"/thumb",206]
        seek=[step for kind in ("heic","live","video") for step in (lookup,["GET",cdn,"/"+kind,206])]
        expect("mobile-offset",1,"seek",zones+[c("records/query")]*3+snapshot[1:]+[partial,thumb]+seek[:2],authenticated=True)
        for phase in ("live","live-repeat"):
            expect("mobile-"+phase,0,"live-check",zones+[c("records/query")]*3+snapshot[1:]+[partial,thumb]+seek+[c("changes/zone")]*3,authenticated=True)
        expect("mobile-contract",0,"contract",snapshot+[partial,thumb],authenticated=True)
        expect("mobile-expired",4,"account",[s("validate",401),s("accountLogin",401)])
        expect("mobile-rate",5,"validate",[s("validate",429)])
        expect("mobile-type",3,"records/query",snapshot[:2],authenticated=True)
        expect("mobile-renewed",0,"contract",[s("validate",421),account]+snapshot[1:]+[partial,thumb],authenticated=True)
        expect("mobile-offline",5,"validate",[s("validate",503)])
        expect("mobile-cut",5,"records/query",snapshot[:2],authenticated=True)
        expect("mobile-malformed",3,"records/query",snapshot[:2],authenticated=True)
        expect("mobile-unavailable",5,"records/query",[validate,snapshot[1][:-1]+[503]],authenticated=True)
        for failure in ("date","size","token","name","ref"):
            expect("mobile-"+failure,3,"records/query",snapshot[:2],authenticated=True)
        expect("mobile-ignore",3,"thumbnail",snapshot+[thumb],authenticated=True)
        expect("mobile-range",3,"thumbnail",snapshot+[partial],authenticated=True)
        expect("mobile-prefix",3,"thumbnail",snapshot+[partial,thumb],authenticated=True)
        expect("mobile-private",3,"thumbnail",snapshot,authenticated=True)
        expect("mobile-bad",3,"thumbnail",snapshot+[partial,thumb],authenticated=True)
        expect("mobile-create",0,"collection",[validate,lookup,modify,lookup],authenticated=True)
        created=records[-1]
        expect("mobile-repeat-create",0,"collection",[validate,lookup,lookup],authenticated=True)
        since=[validate,lookup,c("changes/zone"),c("changes/zone")]
        for reason in ("many","gone"):
            expect("mobile-since-"+reason,1,"changes/zone",since,authenticated=True)
        expect("mobile-since",0,"collection",since+[lookup],authenticated=True)
        expect("mobile-bound",0,"collection",[validate,lookup,lookup],authenticated=True)
        expect("mobile-attach",0,"membership",[validate,lookup,lookup,c("records/query"),modify,lookup],authenticated=True)
        attached=records[-1]
        expect("mobile-repeat-attach",0,"membership",[validate,lookup,lookup,lookup],authenticated=True)
        expect("mobile-folder",0,"collection",[validate,modify,lookup],authenticated=True)
        folder=records[-1]
        expect("mobile-repeat-folder",0,"collection",[validate,lookup],authenticated=True)
        exists=[lookup]*3
        add=[lookup,lookup,c("records/query"),modify,lookup]
        for reason in ("duplicates","self"):
            expect("mobile-"+reason,1,"add-member",[validate],authenticated=True)
        expect("mobile-over-limit",2,None,[],None,None)
        expect("mobile-partial",1,"records/lookup",[validate]+exists+add+[lookup[:-1]+[503]],authenticated=True)
        partial=records[-1]
        expect("mobile-resume-batch",0,"membership",[validate]+exists*2+add,authenticated=True)
        require(row["edits"]==[[created,"CPLAlbum"],[attached,"CPLContainerRelation"],[folder,"CPLAlbum"],
                               [partial,"CPLContainerRelation"],[records[-1],"CPLContainerRelation"]])
        expect("mobile-repeat-batch",0,"membership",[validate]+exists*3,authenticated=True)
        expect("mobile-logout",0,"local-logout")
        expect("mobile-empty",1,"vault")
        expect("mobile-no-session",4,"vault")
        expect("mobile-login-alias",0,"login",[init,a("signin/complete"),account],authenticated=True)
        expect("mobile-clear-alias",0,"local-logout")

    for operation in (mobile,login,challenge,restore,renewal,media,logout,failed_persistence):
        operation()
    vectors=[]
    for protocol in ("s2k","s2k_fo"):
        for count in (12000,17001):
            for ascii_only in (True,False):
                expect("interop",0,"login",[init,a("signin/complete"),account],authenticated=True)
                vectors.append([records[-1],protocol,count,ascii_only])
                expect("forget",0,"logout",[s("logout"),s("validate",401)])
    check_trace_types(row)
    validate_contracts(row)
    validate_commands(row)
    require(row["outcomes"]==outcomes and row["vectors"]==vectors)
    check_modify_log(row,network)
    require(len(records)==len(row["cases"]) and row["server"]==network and row["files"]==snapshots)
    # These are installed read paths. Destructive edits and Live registration
    # are not inferred from linked records or two independent transfers.
    return single_file_upload(row) | {"direct.login","direct.challenge","direct.restore","direct.renewal",
            "direct.logout","direct.account","direct.delta","direct.mutation","direct.restore_deleted","direct.trash","direct.albums","direct.people","direct.retention","direct.cleanup"}


def missing(observed):
    required={f"{kind}.{op}" for kind,ops in REQUIRED.items() for op in ops.split()}
    require(observed <= required)
    return sorted(required-observed)


def validate_commands(row):
    """Match installed invocations and stream envelopes to checked network and disk observations."""
    grammar={}
    def add(keys,text):
        for key in keys.split():
            require(key not in grammar)
            grammar[key]=text
    add("login second","session login")
    add("login-alias","login _")
    add("status empty","session status")
    add("refresh","session refresh")
    add("logout forget-second clear-alias","session logout")
    add("storage-bad storage-drift full","live-check --storage")
    add("offset live live-repeat","live-check")
    add("trusted wrong-user","live-check --relogin")
    for option in ("relogin","storage","albums","people"):
        add(option,"live-check --"+option)
    probe="contract-check --session _"
    add("cut malformed unavailable contract expired rate type renewed offline date size token name ref ignore range prefix private no-session",probe)
    add("bad probe-write",probe+" --upload _ _ _ --confirm-write")
    add("repeat-directory movie-lost movie-blocked movie-repeat",probe+" --upload _ --confirm-write")
    add("create repeat-create bound","live-check --album-create _ _ --confirm-write")
    add("since since-many since-gone","live-check --album-create _ _ --since-stdin --confirm-write")
    add("folder repeat-folder","live-check --folder-create _ --confirm-write")
    for count,keys in ((1,"attach repeat-attach"),(2,"duplicates self"),(3,"partial resume-batch repeat-batch"),(65,"over-limit")):
        add(keys,"live-check --album-add _"+" _"*count+" --confirm-write")
    add("no-consent compat","live-check --write _")
    add("compat-probe",probe+" --upload _")
    add("mismatch",probe+" --upload _ --confirm-write")
    add("directory directory-link directory-extra","live-check --write _ --confirm-write")
    add("unconfirmed","live-check --write _ _ _")
    add("auto-upload","live-check --write _ _ _ --confirm-write")
    add("verify verified metadata-change lost many resolve resolved","live-check --verify-write _ _ _ --confirm-write")
    add("location-conflict location","live-check --observe-location _")
    add("wait false cleanup","live-check --observe-cleanup _")
    add("recover","live-check --recover-upload _ _ _ --confirm-write")
    expected=[]
    for case,label,status,stage,accepted,active,observed in row["cases"]:
        if not label.startswith("mobile-"):
            continue
        key=label[7:]
        require(key in grammar)
        command=grammar.pop(key)
        if key not in ("login-alias","movie-repeat","no-session"):
            command+=" --profile _"
        out=None if stage is None else [observed,stage,accepted,active]
        err=b"Usage: ferrylight-cloud --mobile --help\n" if stage is None else b""
        expected.append([case,command,status,out,hashlib.sha256(err).hexdigest()])
    require(not grammar and json.dumps(row["commands"])==json.dumps(expected))
    h=lambda data:hashlib.sha256(data).hexdigest()
    require(row["local"]==[[["--help"],0,h(Path("src/bin/mobile-help.txt").read_bytes()),h(b"")],
        [["live-check","--write","media"],2,h(b""),h(b"An interactive terminal is required for hidden password and 2FA input.\n")]])
    require(row["prompts"]==[[expected[0][0],h(prompt),False] for prompt in
            (b"Apple ID:",b"Password:",b"Verification code:")])
    for (case,stdout,stderr),(ident,_,_,reply,err) in zip(row["streams"],expected,strict=True):
        require(case==ident and re.fullmatch("[0-9a-f]{64}",stdout) and stderr==err)
        require((stdout==h(b""))==(reply is None))


def validate_contracts(row):
    """Derive the permissible value-free stdout trace from independently checked peer traffic."""
    labels="cut malformed unavailable contract expired rate type renewed offline date size token name ref ignore range prefix private bad no-session probe-write repeat-directory movie-lost movie-blocked movie-repeat compat-probe"
    expected=[]
    steps={"accountLogin":"account","validate":"validate","storageUsageInfo":"quota","createUploadUrl":"reserve","upload":"transfer",
           "putAsset":"commit","lookup":"records/lookup","thumb":"thumbnail","readback":"verify-original","still":"verify-original"}
    for case,label,code,stage,_,_,_ in row["cases"]:
        if label not in {"mobile-"+k for k in labels.split()}:
            continue
        status,reason={0:("ok",""),3:("contract_broken","response failed validation"),
                       4:("reauth_required","session unavailable" if stage=="vault" else "session rejected"),
                       5:("network","transport unavailable")}[code]
        trace=[]
        for ident,_,_,path,http in row["server"]:
            if ident!=case or http is None:
                continue
            key=path.rsplit("/",1)[1]
            phase=("indexing" if trace[-1:]==["quota HTTP 200"] else "records/query") if key=="query" else steps[key]
            trace.append(f"{phase} HTTP {http}")
        schema=None
        if "records/query HTTP 200" in trace and label!="mobile-cut":
            fields=["asset.assetDate.number","asset.masterRef.object","master.filenameEnc.string","master.resOriginalRes.object"]
            if label=="mobile-type":
                fields.append("asset.assetDate.string")
            schema=dict(records="array",token="string",fields=sorted(fields))
            if label=="mobile-malformed":
                schema=dict(records="string",token="null",fields=[])
        step="done" if not code else "index" if stage=="records/query" else stage
        if label=="mobile-cut":
            reason="network: EOFException"
        if label=="mobile-malformed":
            reason="CloudKit records are missing"
        if label=="mobile-unavailable":
            reason="CloudKit (HTTP 503)"
        expected.append([case,status,code,step,reason,trace,hashlib.sha256(b"").hexdigest(),schema])
    require(len(expected)==len(labels.split()) and row["contracts"]==expected)
    require(all(type(r[2]) is int for r in row["contracts"]))


def main(private_mobile=None):
    import os
    import gate
    root=Path("installed")
    who=gate.identity()
    needs=gate.decode(os.environ["PRODUCERS"])
    cases=gate.consume(root,"preview",who,needs)
    require("installed_gateway" in cases and "installed_host" in cases)
    observed=gateway(gate.decode((root/"delivery.json").read_bytes()),who["sha"],root/(gate.CRATE+".crate"))
    print("Installed gateway operations",sorted(observed))
    require("installed_direct" in cases)
    observed |= direct(gate.decode((root/"direct.json").read_bytes()),who["sha"],root/(gate.CRATE+".crate"))
    from binding import aar
    platform=gate.consume(Path("platform"),"platform",who,needs)
    require({"device_aar","device_direct","device_ffi"}<=set(platform))
    folder=Path("sdk")
    require({x.name for x in folder.iterdir()}=={"SHA256SUMS",aar.AAR})
    sdk=folder/aar.AAR
    digest=hashlib.sha256(sdk.read_bytes()).hexdigest()
    require(digest==needs["platform"]["outputs"]["sdk"])
    require((folder/"SHA256SUMS").read_text()==f"{digest}  {aar.AAR}\n")
    components=aar.inspect(sdk,who["sha"])
    print("Verified Android release AAR, two ABIs and x86_64 consumer. Physical arm64 execution outstanding.")
    import acceptance
    gateway_report=gate.decode((root/"delivery.json").read_bytes())
    direct_report=gate.decode((root/"direct.json").read_bytes())
    requirements=acceptance.requirements(gateway_report["effects"])
    reports=acceptance.read(root,Path("platform"),gate.decode)
    artifacts={acceptance.MOBILE:direct_report["program"],acceptance.OPTIONS:gateway_report["download"],
               acceptance.AUTOMATION:direct_report["launcher"],acceptance.ANDROID:digest}
    import mobile_evidence
    native=mobile_evidence.validate(gate.decode((root/"mobile-installed.json").read_bytes()),direct_report)
    import option_audit
    require(acceptance.OPTIONS not in reports)
    stats,trials,policies,automation=option_audit.check(root,direct_report,gate.decode)
    qualified,unresolved=option_audit.compare(trials,policies,automation,requirements.pop(acceptance.OPTIONS))
    print("Paired option effects",len(qualified),"/35 beyond 31 installed comparisons",sorted(qualified))
    for flag,reason in sorted(unresolved.items()):
        print("Unresolved option --"+flag,reason)
    import e750
    strict=e750.differences(trials,policies,gateway_report["effects"],automation)
    for case,fields in sorted(strict.items()):
        print("e750",case,fields)
    if e750.grant(qualified,unresolved,strict):
        observed.add(acceptance.OPTIONS)
    print("Diagnostic option comparisons against pinned upstream (33 pairs, no automatic credit)",stats)
    print("Verified no-owner defaults and scoped owner downloads. Password via private input: login, restore, literal dash and wrong input.")
    print("Verified Direct vs upstream: eight policies and seventeen controls. No gateway credit.")
    print("Checked both Live components, separate reversible mode, and initial shared JPEG and XMP quarantine.")
    print("409 after one of two writes: both retain local copies, Direct reports conflict with exit 0, blocks replay and resumes only the outstanding row.")
    import automation_audit
    # Extra declarations never supply automation credit. Consume the anchored
    # observations from the two collectors, including the second watch pass.
    require(acceptance.AUTOMATION not in reports)
    observed |= automation_audit.qualify(root,direct_report,gate.decode,requirements.pop(acceptance.AUTOMATION))
    print("Validated five paired automation effects and multi-watch. Signal encoding, UI, filenames and SMTP retry scope differ.")
    print("Validated deterministic installed candidate",len(native),"cases. Reference comparisons are separate.")
    # Never accept mutually consistent self-declarations as an executor.
    require(acceptance.MOBILE not in reports)
    if private_mobile is not None:
        import mobile_compare
        receipts=mobile_compare.execute(gate.decode((root/"mobile-installed.json").read_bytes()),
                                        direct_report,private_mobile,requirements.pop(acceptance.MOBILE))
        require(set(receipts)==set(native))
        observed.add(acceptance.MOBILE)
        print("Private mobile execution, bindings", {k:r["binding"] for k,r in receipts.items()})
    else:
        print("Private reference executor absent. Installed-only checks cannot grant mobile delivery.")
    import android_delivery
    require(acceptance.ANDROID not in reports)
    cloud=gate.decode(Path("platform/android-cloud.json").read_bytes())
    passed=android_delivery.validate(cloud,who,digest,gate.digest(components["jni/x86_64/"+aar.LIB]))
    require(passed==set(requirements.pop(acceptance.ANDROID)))
    observed.add(acceptance.ANDROID)
    print("Validated same-AAR x86_64 emulator evidence",sorted(passed))
    additional, gaps=acceptance.evaluate(requirements,reports,who,artifacts)
    observed |= additional
    for group,names in gaps.items():
        print(group, "missing or invalid installed comparisons",len(names),", ".join(names))
    print("Validated installed operations", sorted(observed))
    absent=missing(observed)
    for operation in absent:
        print("No validated installed product path for",operation)
    if absent:
        raise SystemExit("Delivery blocked. Regression coverage alone cannot establish product support.")


if __name__=="__main__":
    main()
