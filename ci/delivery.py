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


def gateway(row, revision, archive):
    require(set(row) == set("archive exits favorite get members offsets original post program received "
                            "revision revisionNumber revoked source".split()))
    require(row["revision"] == revision and row["archive"] == hashlib.sha256(archive.read_bytes()).hexdigest())
    require(all(re.fullmatch("[0-9a-f]{64}",row[k]) for k in ("program","source")))
    require(row["program"] == hashlib.sha256((archive.parent/"fetch.bin").read_bytes()).hexdigest())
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
    checks="mobile-probe-write mobile-directory index-busy upload-pending private-slot quota-full duplicate lost-commit cancel-stream mobile-auto-upload large".split()
    require(row["indexChecks"]==[[names[name],name!="index-busy"] for name in checks])
    groups=(
        ("mobile-probe-write","original","mobile-probe-write"),
        ("mobile-directory","original","mobile-directory mobile-repeat-directory"),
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
            digest=received
            if key in ("index-corrupt","bad-original"):
                digest=row["readbacks"][len(expected)][2]
                require(re.fullmatch("[0-9a-f]{64}",digest) and digest!=received and (bad is None or bad==digest))
                bad=digest
            expected.append([names[key],linked,digest])
    require(row["readbacks"]==expected)
    return {"direct.upload"}


def direct(row, revision, archive):
    """Check each observed operation against the installed product, never a gateway trace."""
    import os
    require(set(row) == set("revision run attempt archive program launcher options profiles registrations readbacks indexChecks cases server files source original uploaded writes ranges motion edited prefix cursors chain vectors outcomes clip clipPrefix interrupted streamed big edits collections paired safety".split()))
    require(row["revision"] == revision and row["run"] == os.environ["GITHUB_RUN_ID"]
            and row["attempt"] == os.environ["GITHUB_RUN_ATTEMPT"])
    require(row["archive"] == hashlib.sha256(archive.read_bytes()).hexdigest())
    program = (archive.parent/"cloud.bin").read_bytes()
    require(program.startswith(b"\x7fELF") and row["program"] == hashlib.sha256(program).hexdigest())
    require(all(re.fullmatch("[0-9a-f]{64}",row[k]) for k in ("source","original")))
    require(row["uploaded"] == [row["original"]]*5+[row["clip"]] and row["source"] != row["original"])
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
    def expect(name, status, stage, steps=(), accepted=False, authenticated=False):
        ident, label, code, phase, verified, active = row["cases"][len(records)]
        require(re.fullmatch("[0-9a-f]{32}",ident) and ident not in ids)
        ids.add(ident)
        require(type(code) is int and verified is accepted and active is authenticated)
        require((name, status, stage) == (label, code, phase))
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
        contract=[c("records/query"),c("records/query"),lookup,lookup,["GET",cdn,"/thumb",200]]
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
        proofs=[(k,k) for k in ("mobile-albums","installed-albums","mobile-people","mobile-contract","mobile-probe-write")]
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
                                [by_name["trash"],"CPLAsset","isDeleted",1]])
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
            expect(action,0,"delta",read+[modify,lookup,delta,lookup],authenticated=True)
            expect(action+"-stale",1,"records/lookup",read,authenticated=True)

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
        expect("mobile-storage",0,"quota",[validate,s("storageUsageInfo")],authenticated=True)
        progress="1/1 profiles checked\n"
        invalid="Invalid direct options\n"
        success='{"index":1,"ok":true}\n'
        profiles=[]
        for label,status,stdout,stderr,steps in (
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
        for label in ("albums","people"):
            expect("mobile-"+label,0,label,[validate,c("changes/zone"),c("changes/zone")],authenticated=True)
            if label=="albums":
                expect("installed-albums",0,"profiles",[validate,c("changes/zone"),c("changes/zone")])
                summary=row["profiles"][-1][3]
                require(re.fullmatch("[a-f0-9]{64}",summary))
                expected=digest(json.dumps([records[-1],"installed-albums",summary],separators=(",",":")))
                require(row["collections"][1][2:]==[expected,expected])
                profiles.append([records[-1],"installed-albums",0,summary,digest(progress),0])
        require(row["profiles"]==profiles)
        lookup,modify=c("records/lookup"),c("records/modify")
        snapshot=[validate,c("records/query"),c("records/query"),lookup,lookup]
        thumb=["GET",cdn,"/thumb",200]
        expect("mobile-contract",0,"contract",snapshot+[thumb],authenticated=True)
        expect("mobile-private",1,"thumbnail",snapshot,authenticated=True)
        expect("mobile-bad",1,"thumbnail",snapshot+[thumb],authenticated=True)
        expect("mobile-create",0,"collection",[validate,lookup,modify,lookup],authenticated=True)
        created=records[-1]
        expect("mobile-repeat-create",0,"collection",[validate,lookup,lookup],authenticated=True)
        expect("mobile-attach",0,"membership",[validate,lookup,lookup,c("records/query"),modify,lookup],authenticated=True)
        attached=records[-1]
        expect("mobile-repeat-attach",0,"membership",[validate,lookup,lookup,lookup],authenticated=True)
        expect("mobile-folder",0,"collection",[validate,modify,lookup],authenticated=True)
        folder=records[-1]
        expect("mobile-repeat-folder",0,"collection",[validate,lookup],authenticated=True)
        exists=[lookup]*3
        add=[lookup,lookup,c("records/query"),modify,lookup]
        expect("mobile-partial",1,"records/lookup",[validate]+exists+add+[lookup[:-1]+[503]],authenticated=True)
        partial=records[-1]
        expect("mobile-resume-batch",0,"membership",[validate]+exists*2+add,authenticated=True)
        require(row["edits"]==[[created,"CPLAlbum"],[attached,"CPLContainerRelation"],[folder,"CPLAlbum"],
                               [partial,"CPLContainerRelation"],[records[-1],"CPLContainerRelation"]])
        expect("mobile-repeat-batch",0,"membership",[validate]+exists*3,authenticated=True)
        expect("mobile-logout",0,"local-logout")
        expect("mobile-empty",1,"vault")

    for operation in (mobile,login,challenge,restore,renewal,media,logout,failed_persistence):
        operation()
    vectors=[]
    for protocol in ("s2k","s2k_fo"):
        for count in (12000,17001):
            for ascii_only in (True,False):
                expect("interop",0,"login",[init,a("signin/complete"),account],authenticated=True)
                vectors.append([records[-1],protocol,count,ascii_only])
                expect("forget",0,"logout",[s("logout"),s("validate",401)])
    require(row["outcomes"]==outcomes and row["vectors"]==vectors)
    require(len(records)==len(row["cases"]) and row["server"]==network and row["files"]==snapshots)
    # These are installed read paths. Destructive edits and Live registration
    # are not inferred from linked records or two independent transfers.
    return single_file_upload(row) | {"direct.login","direct.challenge","direct.restore","direct.renewal",
            "direct.logout","direct.account","direct.delta","direct.mutation","direct.restore_deleted","direct.trash","direct.albums","direct.people","direct.retention","direct.cleanup"}


def missing(observed):
    required={f"{kind}.{op}" for kind,ops in REQUIRED.items() for op in ops.split()}
    require(observed <= required)
    return sorted(required-observed)


if __name__=="__main__":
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
    aar.inspect(sdk,who["sha"])
    print("Verified Android release AAR, two ABIs and x86_64 consumer. Physical arm64 execution outstanding.")
    print("Validated installed operations", sorted(observed))
    absent=missing(observed)
    for operation in absent:
        print("No validated installed product path for",operation)
    if absent:
        raise SystemExit("Delivery blocked. Regression coverage alone cannot establish product support.")
