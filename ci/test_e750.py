"""Private in-memory controls only. Never write fixtures into a preview."""
from copy import deepcopy
from pathlib import Path
import e750
import gateway_audit as ga


def reject(call,*args):
    try:
        call(*args)
    except (ValueError,TypeError,KeyError,IndexError):
        return
    raise RuntimeError("invalid paired observation accepted")


def gateway_controls(source,left,right,options=(None,None),policies=(None,None),mail=(None,None)):
    ga.compare(left,right)
    for index,(name,report) in enumerate(zip(("reference","installed"),(left,right),strict=True)):
        witness=source/(name+"-streams.jsonl")
        ga.streams(witness,report,options[index],policies[index],mail[index])
        context={k:v for k,v in report.items() if k not in ("cases","variants","edges")}
        for key,val in (("intervals",[]),("status",False),("signal",False),("files",{})):
            clone=deepcopy(report)
            clone["edges"]["second"][0][key]=val
            reject(ga.validate,clone,index,context)
        for key,val in (("out","0"*64),("err","f"*64),("files",{})):
            clone=deepcopy(report)
            clone["edges"]["user"][1][key]=val
            reject(ga.streams,witness,clone,options[index],policies[index],mail[index])
        clone=deepcopy(report)
        del clone["edges"]["cancel"]
        reject(ga.validate,clone,index,context)
        for flag,pair in ga.all_pairs(report).items():
            group="cases" if flag in report["cases"] else "variants"
            fewer=report[group].copy()
            del fewer[flag]
            reject(ga.validate,dict(report,**{group:fewer}),index,context)
            for i,r in enumerate(pair):
                clone=deepcopy(report)
                target=clone[group][flag][i]
                target["out"]="0"*64
                target["seal"]=ga.bind(clone,flag,i,target)
                reject(ga.streams,witness,clone,options[index],policies[index],mail[index])
        for k,v in dict(argv=[],input="0"*64,server=[],mail=["forged"],status=False,signal=True,
                        before=[["unexpected","hash"]],files=[["fake","hash"]],paths=["wrong"],err="1"*64).items():
            clone=deepcopy(report)
            flag="--skip-live-photos"
            target=clone["cases"][flag][0]
            target[k]=v
            target["seal"]=ga.bind(clone,flag,0,target)
            reject(ga.validate,clone,index,context)
        if policies[index]:
            for step in ("first","repeat"):
                clone=deepcopy(policies[index])
                next(x for x in clone["edges"] if x["step"]==step)["stdout"]="0"*64
                reject(ga.streams,witness,report,options[index],clone,mail[index])
    reject(ga.compare,left,dict(right,attempt=str(int(right["attempt"])+1)))
    reject(ga.validate,dict(right,cloud="0"*64),True,{"cloud":right["cloud"]})


def controls(root,reports,policies,effects,automation,passed):
    gateway_controls(root,reports[0]["gateway"],effects["paired"],reports,policies,[r["smtp"] for r in automation])
    public_controls(root,reports,policies,effects,automation)
    # A coordinated replacement can preserve equality and both self-seals.
    # Neither journal is constructed from the reports under test.
    for step in ("first","repeat"):
        forged=deepcopy(policies)
        for side,role in enumerate(("reference","installed")):
            item=next(x for x in forged[side]["edges"] if x["step"]==step)
            item["stdout"]="f"*64
            gateway=effects["paired"] if side else reports[0]["gateway"]
            reject(ga.streams,root/(role+"-streams.jsonl"),gateway,reports[side],forged[side],automation[side]["smtp"])
    for side,role in enumerate(("reference","installed")):
        clone=deepcopy(effects["paired"] if side else reports[0]["gateway"])
        for flag,rows in clone["cases"].items():
            for i,row in enumerate(rows):
                row["out"]="f"*64
                row["seal"]=ga.bind(clone,flag,i,row)
        reject(ga.streams,root/(role+"-streams.jsonl"),clone,reports[side],policies[side],automation[side]["smtp"])
    ident={k:reports[1][k] for k in ("revision","run","attempt")}
    gw=effects["paired"]
    ident.update(launcher=gw["download"],program=gw["cloud"],archive=gw["archive"])
    chain(root,ident)


def tty_controls(ref,candidate):
    import option_audit as oa
    def validate(left,right):
        seen=set()
        oa.terminal(left,True,seen)
        oa.terminal(right,False,seen,left)
    validate(ref,candidate)
    for i in (0,1):
        for role in (0,1):
            for key,wrong in (("progress",int(not i)),("clock",[]),("err","f"*64),("out","0"*64)):
                both=deepcopy([ref,candidate])
                both[role][i][key]=wrong
                reject(validate,*both)
        swapped=deepcopy(candidate)
        swapped[i]["clock"][0]="2000-01-01 01:02:03" if ref[i]["clock"][0]!="2000-01-01 01:02:03" else "2001-01-01 01:02:03"
        reject(validate,ref,swapped)


def split_notification(rows):
    """Model the two-invocation control once, even on an already split archive."""
    import automation_audit as aa,secrets
    first=["refused",True,False,451]
    second=["message",True,False]
    r=rows[1]
    if [x["step"] for x in rows]=="foreign retry permanent unknown logout".split():
        assert r["mail"]==[first,second] and len(r["delay"])==1
        recv=r["mail"].pop()
        r["delay"]=[]
        rows.insert(2,dict(r,id=secrets.token_hex(16),step="redeliver",mail=[recv]))
        r["out"]=aa.line(dict(index=1,ok=False,notified=False))
    assert [x["step"] for x in rows]=="foreign retry redeliver permanent unknown logout".split()
    assert [x["mail"] for x in rows[1:3]]==[[first],[second]]
    assert rows[1]["id"]!=rows[2]["id"] and not any(x["delay"] for x in rows[1:3])


def chain(src,ident,*,repeat=True):
    """Separate, disposable schema control. Never return evidence or grant a release."""
    import gate,automation_audit as aa,option_audit as oa,delivery,acceptance
    import tempfile,shutil,secrets,json
    from option_fresh import binding
    from option_matrix import INCOMPLETE
    from stream_capture import footprint
    from policy_pairs import NAMES
    def read(name):return gate.decode((tmp/name).read_bytes())
    def write(name,d): (tmp/name).write_bytes(json.dumps(d).encode())
    def sha(name):return gate.digest((tmp/name).read_bytes())
    def verify():
        gate.archive(tmp,ident['revision'])
        z=read('delivery.json')
        delivery.gateway(z,ident['revision'],tmp/(gate.CRATE+'.crate'))
        stats,o,p,h=oa.check(tmp,ident,gate.decode)
        qualified,missing=oa.compare(o,p,h,acceptance.requirements(z['effects'])[acceptance.OPTIONS])
        gaps=e750.differences(o,p,z['effects'],h)
        print('effects',len(qualified),'remaining',len(gaps),'grant',e750.grant(qualified,missing,gaps),flush=True)
        return e750.grant(qualified,missing,gaps)
    with tempfile.TemporaryDirectory() as temp:
        tmp=Path(temp)
        names=("COMMIT SHA256SUMS option-reference.json option-installed.json automation-reference.json automation-installed.json "
                                    "policy-reference.json policy-installed.json policy-links.json policy-stops.json policies.json delivery.json "
                                    "reference-streams.jsonl installed-streams.jsonl adp-witness.json download.bin cloud.bin fetch.bin").split()
        for f in names+[gate.CRATE+'.crate']: shutil.copyfile(src/f,tmp/f)
        assert sha('download.bin')==ident['launcher'] and sha('cloud.bin')==ident['program']
        assert sha(gate.CRATE+'.crate')==ident['archive']
        if not repeat:
            verify()
        d=read('delivery.json')
        ref=read('option-reference.json')
        cand=read('option-installed.json')
        for trials,prior in zip(d['effects']['info'],ref['info'],strict=True):
            for row,other in zip(trials,prior,strict=True):row[1:]=other[1:]
        gw=d['effects']['paired']
        for name,rows in ga.all_pairs(gw).items():
            for i,r in enumerate(rows):
                for f in ['out','err','files','status','paths','signal','mail']:r[f]=ga.all_pairs(ref['gateway'])[name][i][f]
                r['seal']=ga.bind(gw,name,i,r)
        for name,rows in gw["edges"].items():
            for i,r in enumerate(rows):
                base=ref["gateway"]["edges"][name][i]
                assert r["id"]!=base["id"] and r["argv"]==base["argv"] and r["source"]==base["source"]
                for k in ("out","err","files","status","signal"): r[k]=base[k]
        write('delivery.json',d)
        for r,other in zip(cand['tty'],ref['tty'],strict=True):
            for k in ('out','err','files'):r[k]=other[k]
            r['clock']=other['clock'].copy()
        tty_controls(ref['tty'],cand['tty'])
        # Keep invocation IDs, transport-specific checks, authentication state and
        # the additional Direct guard executions. Hypothesize equality only here.
        for name,pair in cand['fresh'].items():
            for i,r in enumerate(pair):
                base=ref['fresh'][name][i]
                assert r['argv']==base['argv'] and r['ui']==base['ui'] and r['id']!=base['id']
                r.update(out=base['out'],err=base['err'],body=base['body'])
                if 'reopen' in r:
                    for key in ('out','body','err'):r['reopen'][key]=base['reopen'][key]
                r['binding']=binding(cand,name,i,r)
        for name,pair in cand['cases'].items():
            for i,r in enumerate(pair):
                base=ref['cases'][name][i]
                assert r['argv']==base['argv'] and r['id']!=base['id']
                r.update(out=base['raw'],body=base['raw'],err=base['err'],status=base['status'],files=base['files'],mail=base['mail'])
                if name in NAMES and (i or name.startswith("delete-list") or name=="prune-orphans-adopt-existing"):r["server"]=base["server"]
                if not i and name in INCOMPLETE:r['server']=[["POST","validate",200]]
        write('option-installed.json',cand)
        a=read('automation-installed.json')
        rows=a['cases']['notification-retry']
        split_notification(rows)
        once=deepcopy(rows)
        split_notification(rows)
        assert rows==once
        for i,r in enumerate(rows):r['seal']=aa.seal(ident['revision'],a['program'],i,r)
        write('automation-installed.json',a)
        if repeat:
            # Exercise an archive where SMTP is already aligned, retaining
            # every other report and both original observation journals.
            with tempfile.TemporaryDirectory() as partial:
                peer=Path(partial)
                for f in names+[gate.CRATE+'.crate']:
                    shutil.copyfile(tmp/f if f=='automation-installed.json' else src/f,peer/f)
                chain(peer,ident,repeat=False)
        p=read('policy-installed.json')
        # Keep the independent Direct preloads, stale plan and resume rows intact.
        for r,other in zip(p["public"],read("policy-reference.json")["public"],strict=True):
            for k in ("stdout","stderr"):r[k]=other[k]
        write("policy-installed.json",p)
        for r,other in zip(a["smtp"],read("automation-reference.json")["smtp"],strict=True):
            for k in ("out","err","wire"):r[k]=other[k]
        write("automation-installed.json",a)
        public={r["id"]:r for r in p["public"]+a["smtp"]}
        stream=tmp/'installed-streams.jsonl'
        forged=deepcopy(gw)
        row=next(iter(forged['cases'].values()))[0]
        row['out']=('1' if row['out'][0]=='0' else '0')+row['out'][1:]
        reject(ga.streams,stream,forged,cand,p,a["smtp"])
        lines=[json.loads(line) for line in stream.read_bytes().splitlines()]
        for r in lines:
            if r[3] in ("public409","smtp"):
                m=public[r[4][0]]
                keys=("stdout","stderr") if r[3]=="public409" else ("out","err")
                r[-2:]=[m[k] for k in keys]
                continue
            if r[3]=='gateway':m=next(x for x in ga.all_pairs(gw)[r[4][1]] if x['id']==r[4][0])
            elif r[3]=='tty':
                m=next(x for x in cand['tty'] if x['id']==r[4][0])
                r[4]=[m['id'],m['argv'],m['clock'],m['progress']]
            elif r[3]=='edge':m=gw['edges'][r[4][1]][r[4][2]]
            elif r[3]=='observation':
                group,name,i,ident_row=r[4]
                if group in ('public409','smtp'):m=public[ident_row]
                else:m=gw['edges'][name][i] if group=='edge' else cand['cases' if group=='option' else 'fresh'][name][i]
                assert ident_row==m['id']
                r[-3:]=[m['status'],footprint(m,group,name,i),m['source']]
                continue
            elif r[3]=='option':m=cand['cases'][r[4][1]][r[4][2]]
            elif r[3]=='fresh':
                _,name,i,_=r[4]
                m=cand['fresh']['password'][i][name] if name in ('reopen','stdin') else cand['fresh'][name][i]
            else:continue
            r[-3]=m['status']
            r[-2:]=[m['out'],m['err']]
        stream.write_text(''.join(json.dumps(r)+'\n' for r in lines))
        def manifest():
            return gate.encode(dict(identity=ident,job="option-control",files={f.name:sha(f.name) for f in tmp.iterdir()}))
        anchor=gate.digest(manifest())
        gate.verify(manifest(),anchor,ident,"option-control")
        assert verify()
        if repeat:
            chain(tmp,ident,repeat=False)
        # Each journal is independently covered by the same external receipt.
        for role in ("installed","reference"):
            path=tmp/(role+"-streams.jsonl")
            original=path.read_bytes()
            entries=[json.loads(line) for line in original.splitlines()]
            reopen,=[item for item in entries if item[3]=="fresh" and item[4][1]=="reopen"]
            reopen[-2]=("1" if reopen[-2][0]=="0" else "0")+reopen[-2][1:]
            filename="option-"+role+".json"
            saved=(tmp/filename).read_bytes()
            report=read(filename)
            # Join the independent witness to exactly one trial, then verify its role.
            (case,side,owner),=[(case,side,row) for case,pair in report["fresh"].items()
                                for side,row in enumerate(pair) if row.get("reopen",{}).get("id")==reopen[4][0]]
            assert (case,side)==("password",2)
            owner["reopen"]["out"]=owner["reopen"]["body"]=reopen[-2]
            owner["binding"]=binding(report,"password",2,owner)
            entry,=[line for line in entries if line[3]=="observation" and line[4]==["fresh","password",2,owner["id"]]]
            entry[-2]=footprint(owner,"fresh","password",2)
            write(filename,report)
            path.write_text("".join(json.dumps(item)+"\n" for item in entries))
            ga.streams(path,gw if role=="installed" else ref["gateway"],report,read("policy-"+role+".json"),read("automation-"+role+".json")["smtp"])
            reject(gate.verify,manifest(),anchor,ident,"option-control")
            path.write_bytes(original)
            (tmp/filename).write_bytes(saved)
            gate.verify(manifest(),anchor,ident,"option-control")
        # Changing the journal together with the report cannot satisfy the original receipt.
        altered=next(row for row in lines if row[3]=='option')
        altered[-2]='1'*64
        stream.write_text(''.join(json.dumps(r)+'\n' for r in lines))
        cand['cases'][altered[4][1]][altered[4][2]]['out']=altered[-2]
        write('option-installed.json',cand)
        reject(gate.verify,manifest(),anchor,ident,"option-control")
        print("isolated compatibility control passed, no delivery credit")


def public_controls(root,reports,policies,effects,automation):
    for side,role in enumerate(("reference","installed")):
        gateway=effects["paired"] if side else reports[0]["gateway"]
        log=root/(role+"-streams.jsonl")
        p=policies[side]
        mail=automation[side]["smtp"]
        ga.streams(log,gateway,reports[side],p,mail)
        for i in range(4):
            for k in (4,5):
                mutated=deepcopy(mail)
                old=mutated[i]["wire"][0][k]
                mutated[i]["wire"][0][k]=("0" if old[0]!="0" else "1")+old[1:]
                reject(ga.streams,log,gateway,reports[side],p,mutated)
            for field in ("out","err","status","wire"):
                mutated=deepcopy(mail)
                old=mutated[i][field]
                mutated[i][field]=("0" if old[0]!="0" else "1")+old[1:] if field in ("out","err") else 0 if field=="status" else old*2
                reject(ga.streams,log,gateway,reports[side],p,mutated)
        for i in range(3):
            for field in ("stdout","stderr","requests","before","trace"):
                altered=deepcopy(p)
                item=altered["public"][i]
                old=item[field]
                item[field]=("0" if old[0]!="0" else "1")+old[1:] if field in ("stdout","stderr") else {"foreign":""} if field=="before" else old+[409]
                reject(ga.streams,log,gateway,reports[side],altered,mail)
        check_public_actions(p["public"],side)
        reject(e750.public,p["public"][:-1],side,set())
        reject(e750.public,p["public"][::-1],side,set())


def check_public_actions(rows,side):
    # First, repeat and disabled, with the conflict on the middle object.
    # An authentic pair must pass the same validator irrespective of wording.
    e750.public(rows,side,set())
    tested=set()
    for i,r in enumerate(rows):
        if r["size"]==3 and r["position"]==1 and r["reason"] in ("retry","other","object"):
            tested.add((r["reason"],r["step"]))
            altered=deepcopy(rows)
            trace=altered[i]["trace"]
            action=next((x for x in trace if x.startswith("conflict-")),trace[-1])
            trace.remove(action)
            reject(e750.public,altered,side,set())
    assert len(tested)==9
