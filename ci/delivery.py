"""Audit installed operations independently of reference comparisons and model tests."""
import hashlib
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


def direct(row, revision, archive):
    """Check each observed operation against the installed product, never a gateway trace."""
    import os
    require(set(row) == set("revision run attempt archive program cases server files source original uploaded".split()))
    require(row["revision"] == revision and row["run"] == os.environ["GITHUB_RUN_ID"]
            and row["attempt"] == os.environ["GITHUB_RUN_ATTEMPT"])
    require(row["archive"] == hashlib.sha256(archive.read_bytes()).hexdigest())
    program = (archive.parent/"cloud.bin").read_bytes()
    require(program.startswith(b"\x7fELF") and row["program"] == hashlib.sha256(program).hexdigest())
    require(all(re.fullmatch("[0-9a-f]{64}",row[k]) for k in ("source","original")))
    require(row["uploaded"] == [row["original"]] and row["source"] != row["original"])
    records, network, snapshots = [], [], []
    ids = set()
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
        expect("quota",0,"quota",[validate,s("getStorageUsage")],authenticated=True)
        lookup, modify = c("records/lookup"), c("records/modify")
        download = [validate,lookup,["GET",cdn,"/media",200]]
        expect("corrupt",1,"download",download,authenticated=True)
        expected_files.append(row["source"])
        expect("bytes",0,"download",download,authenticated=True)
        expect("exists",1,"download",download,authenticated=True)
        expect("upload-digest",1,"source",[validate],authenticated=True)
        expect("upload",0,"readback",[validate,c("assets/upload"),["POST",cdn,"/upload",200],modify,lookup],authenticated=True)
        expect("favorite",0,"records/lookup",[validate,lookup,modify,lookup],authenticated=True)
        expect("stale",1,"records/lookup",[validate,lookup],authenticated=True)

    def logout():
        expect("logout",0,"logout",[s("logout")])
        expect("removed",1,"vault")
        expect("sms",0,"login",start+[a("verify/phone",200,"PUT"),a("verify/phone/securitycode",409),trust,account],True,True)
        expect("uncertain",1,"revocation-uncertain",[s("logout",503)])
        expect("local-clear",1,"vault")
        expect("trusted",0,"login",[init,a("signin/complete"),account],authenticated=True)
        expect("revoke",0,"logout",[s("logout")])

    def failed_persistence():
        expect("second",0,"login",[init,a("signin/complete"),account],authenticated=True)
        expect("lost-store",1,"save",[account])
        expect("invalidated",1,"validate",[s("validate",401)])
        expect("stale-logout",1,"revocation-uncertain",[s("logout",401)])
        expect("stale-clear",1,"vault")

    for operation in (login,challenge,restore,renewal,media,logout,failed_persistence):
        operation()
    require(len(records)==len(row["cases"]) and row["server"]==network and row["files"]==snapshots)
    # Quota, single JPEG creation and a favorite readback cover only parts of their groups.
    return {"direct.login","direct.challenge","direct.restore","direct.renewal","direct.logout"}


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
    print("Validated installed operations", sorted(observed))
    absent=missing(observed)
    for operation in absent:
        print("No validated installed product path for",operation)
    if absent:
        raise SystemExit("Delivery blocked. Regression coverage alone cannot establish product support.")
