"""Destructive checks on a private copy of this run's actual package."""
from pathlib import Path
import shutil
import io
import tarfile
import sys
import tempfile

import gate


def reject(root, sha):
    try:
        gate.archive(root, sha)
    except ValueError:
        return
    raise RuntimeError("archive substitution accepted")


def test(source, sha):
    import delivery
    row=gate.decode((source/"delivery.json").read_bytes())
    package=source/(gate.CRATE+".crate")
    delivery.gateway(row,sha,package)
    direct = gate.decode((source/"direct.json").read_bytes())
    delivery.direct(direct,sha,package)
    import option_audit
    reports=[gate.decode((source/("option-"+side+".json")).read_bytes()) for side in ("reference","installed")]
    _,measured,paired_policies,paired_auth=option_audit.check(source,direct,gate.decode)
    import automation_audit as auto
    import acceptance
    required=acceptance.requirements(row["effects"])[acceptance.OPTIONS]
    passed,gaps=option_audit.compare(measured,paired_policies,paired_auth,required)
    assert {"version","help","temp-suffix","no-progress-bar","delete-list","prune-orphans","watch-with-interval"}<=passed
    assert len(passed)==35 and not gaps
    import e750
    strict=e750.differences(measured,paired_policies,row["effects"],paired_auth)
    import test_e750
    name="delete-after-download"
    ref,denied=[r["cases"][name][1] for r in measured]
    for change in (dict(status=True),dict(status=2),dict(err=gate.digest(b"Invalid arguments\n")),
                   dict(out=gate.digest(b"unexpected")),dict(server=[["/libraries",None]]),
                   dict(files=[["out/item","f"*64]]),dict(profile=True)):
        test_e750.reject(option_audit.media,name,1,ref,dict(denied,**change))
    test_e750.controls(source,measured,paired_policies,row["effects"],paired_auth,passed)
    print("e750 measured differences",len(strict))
    for side,report in enumerate(paired_policies):
        rows=report["edges"]
        e750.edges(gate.decode(gate.encode(rows)),side)
        assert any(r["step"]=="repeat" and r["requests"]==[] for r in rows)
        i=next(i for i,r in enumerate(rows) if r["requests"]==[200,409,200])
        for codes in ([200,409.0,200],[200,409,200.0],[200,True,200],None,{}, "200,409,200",
                      [409,200,200],[200,409],[200,409,200,200]):
            altered=rows[:i]+[dict(rows[i],requests=codes)]+rows[i+1:]
            test_e750.reject(e750.edges,gate.decode(gate.encode(altered)),side)
        if side:
            for step,change in (("repeat",dict(status=0)),("replan",dict(requests=[200])),
                                ("resume",dict(requests=[200,200,200]))):
                i=next(i for i,r in enumerate(rows) if r["reason"]=="other" and r["step"]==step)
                test_e750.reject(e750.edges,rows[:i]+[dict(rows[i],**change)]+rows[i+1:],side)
                test_e750.reject(e750.edges,rows[:i]+rows[i+1:],side)
        for bad in (rows[:-1], [dict(rows[0],status=True),*rows[1:]], [dict(rows[0],requests=[]),*rows[1:]]):
            try:
                e750.edges(bad,side)
            except ValueError:
                continue
            raise RuntimeError("accepted incomplete or altered conflict evidence")
    assert auto.qualify(source,direct,gate.decode,acceptance.EXTRA[acceptance.AUTOMATION])=={acceptance.AUTOMATION}
    runs=auto.check(source,direct,gate.decode)
    smtp=runs[1]["cases"]["notification-retry"]
    assert smtp[1]["id"]!=smtp[2]["id"] and smtp[1]["argv"]==smtp[2]["argv"]
    for bad in (smtp[:2]+smtp[3:],smtp[:1]+smtp[1:3][::-1]+smtp[3:],
                smtp[:2]+[smtp[2]]+smtp[2:],
                [smtp[0],dict(smtp[1],mail=smtp[1]["mail"]+smtp[2]["mail"]),*smtp[3:]]):
        test_e750.reject(auto.login,"notification-retry",bad,False)
    for i in range(1,5):
        for copies in (0,2):
            bad=list(smtp)
            bad[i]=dict(smtp[i],mail=smtp[i]["mail"]*copies)
            test_e750.reject(auto.login,"notification-retry",bad,False)
    for group in ("cases","fresh"):
        observed=[r for rows in measured[1][group].values() for r in rows if r.get("port") is not None]
        assert len(observed)==(3 if group=="cases" else 6)
        assert all(r["body"]==r["out"] for r in observed)
    for role in ("cloud","fetch","download"):
        blob=(source/(role+".bin")).read_bytes()
        old=blob.replace(direct["archive"].encode(),b"0"*64)
        for spoof in (old,blob+old,blob+b"fl-package-v1-"+b"0"*64):
            try:
                auto.identity(spoof,direct["archive"],gate.digest(spoof))
            except ValueError:
                continue
            raise RuntimeError("accepted mixed package "+role)
    def reject_run(item,key,wrong):
        old=item[key]
        item[key]=wrong
        try:
            auto.audit(runs,direct)
        except (ValueError,TypeError,KeyError,IndexError):
            return
        finally:
            item[key]=old
        raise RuntimeError("accepted automation substitution "+str(key))
    for side,run in enumerate(runs):
        for key in ("program","revision","attempt","run"):
            reject_run(run,key,"other")
        for name,rows in run["cases"].items():
            reject_run(run["cases"],name,rows[:-1])
            for i,observation in enumerate(rows):
                swaps=dict(argv=observation["argv"]+["--extra"],source="0"*64,status=bool(observation["status"]),
                           server=observation["server"]+["extra"],id=rows[i-1]["id"])
                for field in ("provider","summary","passes","interrupted"):
                    if field in observation:
                        swaps[field]=None
                swaps.update(out="a"*64,err="b"*64)
                if name in auto.SYNC:
                    swaps.update(after=[],before=["extra"],signal=True)
                else:
                    swaps["ui"]=[["/code",True]]
                for key in ("delay","intervals","mail"):
                    if observation.get(key):
                        swaps[key]=[True]
                for key,value in swaps.items():
                    changed=dict(observation,**{key:value})
                    changed["seal"]=auto.seal(run["revision"],run["program"],i,changed)
                    reject_run(rows,i,changed)
    if row!=gate.decode((source/"delivery.json").read_bytes()):
        raise RuntimeError("automation checks changed the gateway report")
    import policy_audit
    pairs=[gate.decode((source/("policy-"+side+".json")).read_bytes()) for side in ("reference","installed")]
    witness=gate.decode((source/"policy-links.json").read_bytes())
    def reject_policy(item,key,value):
        original=item[key]
        item[key]=value
        try:
            policy_audit.audit(pairs,direct,witness)
        except ValueError:
            return
        finally:
            item[key]=original
        raise RuntimeError("accepted policy comparison substitution "+key)
    for report in pairs:
        for key in ("revision","run","attempt","program"):
            reject_policy(report,key,"other")
        for name,rows in report["cases"].items():
            reject_policy(report["cases"],name,rows[:-1])
            for key,val in (("after",[]),("before",[]),("server",["invented"]),("status",7),("source","0"*64),
                            ("id",pairs[1]["cases"]["partial"][0]["id"] if report is pairs[0] else pairs[0]["cases"]["partial"][0]["id"]),
                            ("trashed",["other"]),("absent",["other"])):
                reject_policy(rows[-1],key,val)
            if report is pairs[1]:
                for key,val in (("completed",100),("items",["extra"]),("options",["--extra"]),("writes",["other"])):
                    reject_policy(rows[-1],key,val)
            else:
                reject_policy(rows[-1],"argv",rows[-1]["argv"]+["--extra"])
    for steps in pairs[1]["cases"].values():
        for observed in steps:
            for field in ("out","projection","used"):
                reject_policy(observed,field,"a"*64)
    assert len(pairs[1]["cases"]["partial"])==11
    for name in ("auto-delete","prune-orphans-adopt-existing"):
        hold,undo=pairs[1]["cases"][name][-2:]
        reject_policy(undo,"after",hold["before"] if name=="auto-delete" else hold["after"])
        reject_policy(hold,"after",hold["before"])
    partial,repeat,_,resume=pairs[1]["cases"]["partial"][-4:]
    reject_policy(partial,"status",1)
    reject_policy(partial,"completed",True)
    reject_policy(repeat,"writes",["asset","asset"])
    reject_policy(resume,"after",resume["after"][:-1])
    reject_policy(witness,"cases",{})
    for plan in ("preview","replan"):
        rows=pairs[1]["cases"]["partial"]
        old=next(r["out"] for r in rows if r["step"]==plan)
        assert any(r["used"]==old for r in rows)
        forged=[dict(r,out="f"*64) if r["step"]==plan else dict(r,used="f"*64) if r["used"]==old else r for r in rows]
        reject_policy(pairs[1]["cases"],"partial",forged)
    for item in pairs[1]["cases"]["partial"]:
        if item["completed"] is not None:
            for bad in (bool(item["completed"]),float(item["completed"]),str(item["completed"]),-1,3):
                reject_policy(item,"completed",bad)
            if item["stage"]!="planned":
                reject_policy(item,"out","a"*64)
            if item["step"]=="partial":
                fake=dict(item,completed=2,writes=["asset","second"],trashed=["passet","psecond"],
                          out=policy_audit.digest(b'{"ok":false,"stage":"inspect","completed":2,"total":2}\n'))
                reject_policy(pairs[1]["cases"],"partial",[fake if x is item else x for x in pairs[1]["cases"]["partial"]])
    policy=gate.decode((source/"policies.json").read_bytes())
    for field,spoof in (("revision","other"),("run","other"),("attempt","other"),("program",direct["program"]),
                        ("cases",{k:v for k,v in policy["cases"].items() if k!="adopt"})):
        try:
            option_audit.policies(dict(policy,**{field:spoof}),direct)
        except ValueError:
            continue
        raise RuntimeError(f"accepted policy substitution {field}")
    for name,policy_case in policy["cases"].items():
        for key,value in (("calls",policy_case["calls"][:-1] if policy_case["calls"] else [["GET","media",200]]),
                          ("files",[]),("writes",2),("code",3),("flags",[]),("id",""),("stage","invalid")):
            cases=dict(policy["cases"])
            cases[name]=dict(policy_case,**{key:value})
            try:
                option_audit.policies(dict(policy,cases=cases),direct)
            except ValueError:
                continue
            raise RuntimeError(f"accepted policy substitution {name} {key}")
    adp=gate.decode((source/"adp-witness.json").read_bytes())
    def reject_change(row,field,value):
        saved=row[field]
        row[field]=value
        try:
            option_audit.audit(reports,direct,adp)
        except ValueError:
            pass
        else:
            raise RuntimeError("option substitution accepted "+str(field))
        finally:
            row[field]=saved
    import option_fresh
    for report in reports:
        watch=report["cases"]["watch-with-interval"][1]
        for end in ((8,11,13) if report is reports[0] else (5,6,7)):
            reject_change(watch,"server",watch["server"][:end])
        for name in ("adp-web-access","webui-api","webui-host"):
            reject_change(report["cases"][name][1],"out","0"*64)
            if report is reports[0]:
                for observed in report["cases"][name]:
                    reject_change(observed,"raw","0"*64)
                    reject_change(observed,"stream","f"*64)
        for name,rows in report["fresh"].items():
            reject_change(report["fresh"],name,rows[:1])
            for side,item in enumerate(rows):
                changes=dict(argv=item["argv"]+["--foreign"],status=True,source="0"*64,
                             server=item["server"][:-1] or ["invented"],ui=[["/wrong",200]],mail=[[0,"auth",False,"extra"]])
                if "reopen" in item:
                    check=item["reopen"]
                    for change in (dict(server=[]),dict(status=False),dict(id=item["id"]),dict(argv=check["argv"][:-1])):
                        forged=dict(item,reopen=dict(check,**change))
                        forged["binding"]=option_fresh.binding(report,name,side,forged)
                        reject_change(rows,side,forged)
                if report is reports[1]:
                    changes["out"]="a"*64
                    changes["guards"]=[["foreign-host",405]]
                    if "stdin" in item: changes["stdin"]=dict(item["stdin"],status=False)
                for field,value in changes.items():
                    forged=dict(item,**{field:value})
                    forged["binding"]=option_fresh.binding(report,name,side,forged)
                    reject_change(rows,side,forged)
    for item in reports[1]["preflight"].values():
        for key,value in (("status",0),("mail",[["received"]]),("server",["validate"]),("files",[["other"]])):
            reject_change(item,key,value)
    for group in reports[0]["info"]:
        for trial in group:
            for field,value in ((1,["--unknown"]),(2,False),(3,"f"*64),(4,"f"*64),(5,1),(6,1)):
                reject_change(trial,field,value)
    for step in reports[1]["checkpoints"]:
        for field,value in (("calls",[]),("path","wrong"),("content","a"*64),("status",False)):
            reject_change(step,field,value)
    for report in reports:
        for terminal in report["tty"]:
            reject_change(terminal,"progress",not terminal["progress"])
            reject_change(terminal,"progress",int(terminal["progress"]))
            reject_change(terminal,"clock",["invalid"])
            reject_change(terminal,"files",[])
            reject_change(terminal,"server",[])
        cases=report["cases"]
        reject_change(cases["watch-with-interval"][1],"watch",None)
        for base,item in cases.values():
            reject_change(item,"source","0"*64)
            reject_change(item,"argv",item["argv"]+["--foreign"])
            reject_change(item,"id",base["id"])
        for name,field,value in (("smtp-no-tls","mail",[]),("threads-num","peak",2),
                                 ("cookie-directory","profile",False),
                                 ("adp-web-access","server",[]),("mfa-no-auto-push","server",[])):
            reject_change(cases[name][1],field,value)
    import mobile_evidence
    paired=gate.decode((source/"mobile-installed.json").read_bytes())
    rows=mobile_evidence.validate(paired,direct)
    for name,evidence in rows.items():
        try:
            mobile_evidence.validate(dict(paired,cases={k:v for k,v in rows.items() if k!=name}),direct)
        except ValueError:
            pass
        else:
            raise RuntimeError("installed case omission accepted "+name)
        for key in ("code","stdout","stderr","server","files","input","effects","id","command","profile"):
            fake={**evidence,key:dict(code=7,server=evidence["server"][:-1] or [["unexpected"]],id="bad").get(key,"a"*64)}
            try:
                mobile_evidence.validate(dict(paired,cases={**rows,name:fake}),direct)
            except ValueError:
                continue
            raise RuntimeError("installed pair accepted substitution "+name+" "+key)
    name=next(k for k,v in rows.items() if v["server"])
    altered=[r[:] for r in rows[name]["server"]]
    altered[0][-1]=float(altered[0][-1])
    try:
        mobile_evidence.validate(dict(paired,cases={**rows,name:dict(rows[name],server=altered)}),direct)
    except ValueError:
        pass
    else:
        raise RuntimeError("floating mobile status accepted")
    for key in ("revision","archive","program","run","attempt"):
        try:
            mobile_evidence.validate({**paired,key:"stale"},direct)
        except ValueError:
            continue
        raise RuntimeError("accepted stale pair")
    # These numeric substitutions compare equal in Python.
    for field,index,value in (("vectors",3,True),("vectors",3,False),("outcomes",1,True),("server",4,200)):
        changed=[r[:] for r in direct[field]]
        target=next(r for r in changed if r[index]==value)
        target[index]=float(value) if field=="server" else int(value)
        try:
            delivery.direct(dict(direct,**{field:changed}),sha,package)
        except ValueError:
            continue
        raise RuntimeError("untyped Direct trace accepted")
    # int(True) compares equal to True. Exercise the validator directly
    # rather than relying on Python container equality to detect this edit.
    for field in (4,5,6):
        for value in (False,True):
            target=next(r for r in direct["cases"] if r[field] is value)
            changed=[r[:] for r in direct["cases"]]
            next(r for r in changed if r[0]==target[0])[field]=int(value)
            try:
                delivery.direct(dict(direct,cases=changed),sha,package)
            except ValueError:
                continue
            raise RuntimeError("numeric Direct boolean accepted")
    # Python equality treats True as 1, so bypass the equality guard here.
    for key,index in (("writes",3),("modifyLog",1),("modifyLog",2),("modifyLog",3),
                      ("safety",2),("vectors",2),("ranges",1),("streamed",1),("interrupted",1)):
        for value in {r[index] for r in direct[key] if len(r)>index}:
            changed=[r[:] for r in direct[key]]
            target=next(r for r in changed if len(r)>index and r[index]==value)
            target[index]=bool(value) if value in (0,1) else float(value)
            try:
                delivery.direct(dict(direct,**{key:changed}),sha,package)
            except ValueError:
                continue
            raise RuntimeError("non-integer Direct counter accepted")
    applied=next(r for r in direct["modifyLog"] if r[2]==1)
    denied=next(r[0] for r in direct["cases"] if r[1]=="initial-trash-missing")
    def substitute(ticket):
        return [ticket if r is applied else r for r in direct["modifyLog"]]
    for bad in (row, dict(direct,run="old"),
                dict(direct,modifyLog=[]),
                dict(direct,modifyLog=substitute([applied[0],0,0,0])),
                dict(direct,modifyLog=substitute([applied[0],1,1,0])),
                dict(direct,modifyLog=substitute([applied[0],1,0,1])),
                dict(direct,modifyLog=direct["modifyLog"]+[[denied,1,0,0]]), dict(direct,attempt="0"), dict(direct,revision="old"),
                dict(direct,program=row["program"]),dict(direct,archive="other"),
                dict(direct,cases=[direct["cases"][0]]+direct["cases"][:-1]),
                dict(direct,cases=[r[:-1] for r in direct["cases"]]),
                dict(direct,cases=[[*r[:-1],False] if r[1]=="trash" else r for r in direct["cases"]]),
                dict(direct,cases=[[*r[:-1],True] if r[1]=="ref-after-changed-apply" else r for r in direct["cases"]]),
                dict(direct,cases=[[*r[:2],1,*r[3:]] if r[1]=="initial" else r for r in direct["cases"]]),
                dict(direct,cases=[[*r[:-1],False] if r[1]=="closed-output" else r for r in direct["cases"]]),
                dict(direct,server=direct["server"][1:]),dict(direct,files=direct["files"][::-1]),
                dict(direct,initialTrash=direct["initialTrash"][1:]),
                dict(direct,initialTrash=[[cid,["isExpunged"],shape] for cid,_,shape in direct["initialTrash"]]),
                dict(direct,initialTrash=[[cid,keys,shape[::-1]] for cid,keys,shape in direct["initialTrash"]]),
                dict(direct,cases=[[*r[:-1],True] if r[1]=="initial-trash-first" else r for r in direct["cases"]]),
                dict(direct,cursors=direct["cursors"][1:]),dict(direct,chain=direct["chain"][::-1]),
                dict(direct,outcomes=direct["outcomes"][1:]),
                dict(direct,edited=direct["motion"]),
                dict(direct,writes=[w for w in direct["writes"] if w[0]!=next(c[0] for c in direct["cases"] if c[1]=="gap-apply")]),
                dict(direct,server=[e for e in direct["server"] if e[0]!=next(c[0] for c in direct["cases"] if c[1]=="gap-retry")]),
                dict(direct,launcher=direct["program"]),dict(direct,options=direct["options"][1:]),
                dict(direct,controls=direct["controls"][1:]),dict(direct,interval=[direct["interval"][0],0]),
                dict(direct,notices=[[key,[]] for key,_ in direct["notices"]]),
                dict(direct,notices=[[key,[["message",True,True]]] for key,_ in direct["notices"]]),
                dict(direct,prompts=[[case,label,True] for case,label,_ in direct["prompts"]]),
                dict(direct,local=direct["local"][:1]),
                dict(direct,streams=direct["streams"][::-1]),
                dict(direct,mail_times=[]),
                dict(direct,mail_times=[[case,999999999] for case,_ in direct["mail_times"]]),
                dict(direct,notices=[[case,events[:2]] for case,events in direct["notices"]]),
                dict(direct,commands=direct["commands"][1:]),
                dict(direct,commands=[[c,"session login",*r] for c,_,*r in direct["commands"]]),
                dict(direct,commands=[[*r[:3],None,r[4]] for r in direct["commands"]]),
                dict(direct,contracts=direct["contracts"][:-1]),
                dict(direct,contracts=[[*r[:-1],None] for r in direct["contracts"]]),
                dict(direct,contracts=[[*r[:5],r[5][:-1],*r[6:]] for r in direct["contracts"]]),
                dict(direct,contracts=[[r[0],"ok",0,"done","",*r[5:]] for r in direct["contracts"]]),
                dict(direct,server=[e for e in direct["server"] if e[4]!=206]),
                dict(direct,profiles=direct["profiles"][::-1]),
                dict(direct,profiles=[[*v[:-1],0] for v in direct["profiles"]]),
                dict(direct,indexChecks=direct["indexChecks"][1:]),
                dict(direct,indexChecks=[[case,True] for case,_ in direct["indexChecks"]]),
                dict(direct,registrations=direct["registrations"]+[direct["registrations"][0]]),
                dict(direct,registrations=[[name,direct["registrations"][0][1],linked,digest]
                                           for name,_,linked,digest in direct["registrations"]]),
                dict(direct,audit=direct["audit"][:-1]),
                dict(direct,audit=[[*r[:4],200] for r in direct["audit"]]),
                dict(direct,server=[e for e in direct["server"] if e[0]!=next(c[0] for c in direct["cases"] if c[1]=="mobile-resolve")]),
                dict(direct,server=[e for e in direct["server"] if e[3]!="/heic"]),
                dict(direct,server=[e for e in direct["server"] if not (e[3].endswith("/lookup") and e[0]==next(c[0] for c in direct["cases"] if c[1]=="mobile-cleanup"))]),
                dict(direct,readbacks=direct["readbacks"][:-1]),
                dict(direct,readbacks=[[*direct["readbacks"][0][:2],direct["clip"]],*direct["readbacks"][1:]]),
                dict(direct,readbacks=[[name,linked,direct["original"] if name==next(c[0] for c in direct["cases"] if c[1]=="index-corrupt") else h]
                                       for name,linked,h in direct["readbacks"]]),
                dict(direct,safety=direct["safety"][:-1]),dict(direct,paired=direct["paired"][1:]),
                dict(direct,paired=[[*direct["paired"][0][:2],direct["motion"]],*direct["paired"][1:]]),
                dict(direct,edits=[]),dict(direct,streamed=[]),
                dict(direct,collections=direct["collections"][1:]),
                dict(direct,collections=[[*direct["collections"][0][:3],"0"*64],*direct["collections"][1:]]),
                dict(direct,interrupted=[]),dict(direct,clipPrefix=direct["clip"]),
                dict(direct,writes=direct["writes"][:-1]),dict(direct,ranges=[]),dict(direct,vectors=direct["vectors"][:-1]),
                dict(direct,motion=direct["prefix"]),dict(direct,uploaded=[direct["source"]])):
        try:
            if bad==direct:
                raise RuntimeError("ineffective archive mutation")
            delivery.direct(bad,sha,package)
        except (ValueError,TypeError,IndexError):
            continue
        raise RuntimeError("unbound direct observations accepted")
    import copy
    for item in range(2):
        for side in range(3):
            for field in range(7):
                mutated=copy.deepcopy(row["effects"])
                trial=mutated["info"][item][side]
                trial[field]=99 if field in (2,5,6) else "changed"
                try:
                    delivery.option_effects(mutated)
                except ValueError:
                    continue
                raise RuntimeError("incorrect information command accepted")
    pairs=row["effects"]["comparisons"]
    for i,pair in enumerate(pairs):
        for side in (1,2):
            for field in (2,3,4,5,6):
                altered=list(pair[side])
                if field==2:
                    altered[field]=9
                elif field in (3,4):
                    altered[field]="0"*64
                else:
                    altered[field]=altered[field][:-1] if altered[field] else [["unexpected",None]]
                modified=list(pair)
                modified[side]=altered
                try:
                    delivery.option_effects(dict(row["effects"],comparisons=pairs[:i]+[modified]+pairs[i+1:]))
                except ValueError:
                    continue
                raise RuntimeError(f"option pair {i} side {side} field {field} accepted substitution")
    for variant in (pairs[:-1], [[m,a,a] for m,a,b in pairs], [[m,a,[*b[:5],[],[]]] for m,a,b in pairs]):
        try:
            delivery.gateway(dict(row,effects=dict(row["effects"],comparisons=variant)),sha,package)
        except ValueError:
            continue
        raise RuntimeError("incorrect option effect accepted")
    for key in row:
        changed=dict(row)
        del changed[key]
        for bad in (changed,dict(row,**{key:None})):
            try:
                delivery.gateway(bad,sha,package)
            except (TypeError,ValueError):
                continue
            raise RuntimeError("incomplete delivery observation accepted")
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        name = gate.CRATE + ".crate"
        for path in ("COMMIT", "SHA256SUMS", name):
            shutil.copyfile(source/path, root/path)
        gate.archive(root, sha)
        original = (root/name).read_bytes()
        # A re-sealed archive may preserve Cargo.toml.orig but enable a build hook in Cargo.toml.
        with tarfile.open(source/name,"r:gz") as src, tarfile.open(root/name,"w:gz") as dest:
            for entry in src:
                data=src.extractfile(entry).read()
                if entry.name==gate.CRATE+"/Cargo.toml":
                    modified=data.replace(b"build = false",b'build = "src/lib.rs"')
                    assert modified!=data
                    data=modified
                    entry.size=len(data)
                dest.addfile(entry,io.BytesIO(data))
        (root/"SHA256SUMS").write_text("".join(
            f"{gate.digest((root/p).read_bytes())}  {p}\n" for p in ("COMMIT", name)))
        reject(root,sha)
        shutil.copyfile(source/"SHA256SUMS",root/"SHA256SUMS")
        (root/name).write_bytes(original + b"bad")
        reject(root, sha)
        (root/name).write_bytes(original)
        (root/"SHA256SUMS").write_bytes(b"")
        reject(root, sha)
        other = ("0" if sha[0] != "0" else "1")+sha[1:]
        (root/"COMMIT").write_text(other+"\n")
        (root/"SHA256SUMS").write_text("".join(
            f"{gate.digest((root/p).read_bytes())}  {p}\n" for p in ("COMMIT", name)))
        reject(root, other)


if __name__ == "__main__":
    test(Path(sys.argv[1]), sys.argv[2])
    from test_acceptance import exercise
    import delivery
    folder=Path(sys.argv[1])
    blob=folder/(gate.CRATE+".crate")
    gw=gate.decode((folder/"delivery.json").read_bytes())
    native=gate.decode((folder/"direct.json").read_bytes())
    exercise(delivery.gateway(gw,sys.argv[2],blob)|delivery.direct(native,sys.argv[2],blob),gw["effects"])
