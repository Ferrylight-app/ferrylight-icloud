"""In-memory reachability test. These rows are never written to producer artifacts."""
import copy
import operation_contract as operation
import acceptance as a
import delivery
import option_contract as options
import json
from pathlib import Path


def exercise(base,effects):
    assert set(delivery.missing(base))==set(a.EXTRA)|{a.OPTIONS}
    required=a.requirements(effects)
    identity={"sha":"unit-only","run":"unit","attempt":"0"}
    artifacts={k:a.digest(["unit",k]) for k in required}
    reports={}
    switches={k for group in json.loads(Path("clients/options.json").read_text()).values()
              for item in group if item.get("action")=="store_true" for k in item["flags"]}
    for key,table in required.items():
        reports[key]={}
        for name,steps in table.items():
            if key==a.OPTIONS:
                plan=[options.operands(name,i,name in switches) for i in (0,1)]
                source=a.digest(["option-v2",a.SOURCE[key],name,plan])
            if key!=a.OPTIONS:
                source,argv,code,out,err,channels=operation.contract(key,name,a.digest)
            ref,actual,observations=[],[],[]
            for side in range(2 if key==a.OPTIONS else 1):
                rid=lambda tag:a.digest([source,side,tag])[:32]
                run=dict(id=rid("client"),input=source,events=[] if key==a.OPTIONS else steps.split(),files=a.digest([]),
                         stdout=a.digest([side,name]),stderr=a.digest(""),
                         code={"shape":3,"transport":5,"multi-sync":1,"watch-sync":130,"rejection":1}.get(name,0),
                         argv=([name] if key!=a.OPTIONS or side else []))
                if key==a.OPTIONS:
                    code,out,err,events=options.paired(name,side)
                    channels=options.probes(events)
                    argv=plan[side]
                    run.update(argv=argv,code=code,stdout=out,stderr=err,events=events,files=a.digest(channels["disk"]))
                else:
                    run.update(argv=argv,code=code,stdout=out,stderr=err,files=a.digest(channels["files"]))
                actual.append(run)
                ref.append(dict(run,id=rid("reference")))
                observations.append(dict(id=run["id"],input=source,events=run["events"],files=run["files"],
                                         binding=a.digest([identity,artifacts[key],key,name,run])))
                if key==a.OPTIONS:
                    observations[-1]["channels"]=channels
                else:
                    observations[-1]["observers"]=[operation.observers(identity,artifacts[key],key,name,r,channels,a.digest)
                                                   for r in (ref[0],run)]
            reports[key][name]=dict(identity=identity,source=a.SOURCE[key],artifact=artifacts[key],case=name,input=source,
                                    reference=ref,actual=actual,observations=observations)

    def evaluate(data):
        return a.evaluate(required,data,identity,artifacts)[0]

    assert not evaluate({})
    assert len(base|evaluate(reports))==30 and not delivery.missing(base|evaluate(reports))
    for group,scenarios in required.items():
        def reject(data):
            assert delivery.missing(base|evaluate(data))==[group]
        reject({k:v for k,v in reports.items() if k!=group})
        for case in scenarios:
            row=reports[group].pop(case)
            reject(reports)
            reports[group][case]=row
            if group!=a.OPTIONS:
                for field in ("stdout","stderr","files","argv","input","code","events","observers"):
                    forged=copy.deepcopy(row)
                    left,right,obs=forged["reference"][0],forged["actual"][0],forged["observations"][0]
                    channels=operation.contract(group,case,a.digest)[-1]
                    if field=="observers":
                        channels["server"]=["unrelated"]
                    else:
                        value={"code":9,"events":right["events"][:-1],"argv":right["argv"]+["--unexpected"]}.get(field,a.digest("forged"))
                        left[field]=right[field]=value
                        if field in obs:
                            obs[field]=value
                        if field=="input":
                            forged["input"]=value
                    obs["binding"]=a.digest([identity,artifacts[group],group,case,right])
                    obs["observers"]=[operation.observers(identity,artifacts[group],group,case,r,channels,a.digest) for r in (left,right)]
                    reject({**reports,group:{**reports[group],case:forged}})
            if group==a.OPTIONS:
                # Recreate a consistent forgery, including both independent
                # channels and the binding. stdout alone cannot prove a flag.
                for attack in ("argv","input"):
                    forged=copy.deepcopy(row)
                    if attack=="input":
                        forged["input"]=a.digest("different dataset")
                    for side,run in enumerate(forged["actual"]):
                        obs=forged["observations"][side]
                        if attack=="argv":
                            run["argv"]=[run["argv"][0],"--unexpected",*run["argv"][1:]]
                        run["input"]=obs["input"]=forged["input"]
                        forged["reference"][side]=dict(run,id=forged["reference"][side]["id"])
                        obs["binding"]=a.digest([identity,artifacts[group],group,case,run])
                    reject({**reports,group:{**reports[group],case:forged}})
                erased=copy.deepcopy(row)
                for side,actual in enumerate(erased["actual"]):
                    actual.update(events=[],stdout=a.digest([side,"forged"]),files=a.digest([]))
                    erased["reference"][side].update(events=[],stdout=actual["stdout"],files=actual["files"])
                    erased["observations"][side].update(events=[],files=actual["files"],channels=options.probes([]),
                        binding=a.digest([identity,artifacts[group],group,case,actual]))
                reject({**reports,group:{**reports[group],case:erased}})
                for side in range(2):
                    for field in ("stdout","stderr","events","code","files","channels"):
                        forged=copy.deepcopy(row)
                        obs=forged["observations"][side]
                        actual=forged["actual"][side]
                        if field=="channels":
                            obs["channels"]={}
                        else:
                            if field=="events":
                                value=actual[field][:-1] if actual[field] else ["server:unexpected"]
                            else:
                                value=9 if field=="code" else a.digest(["substitution"])
                            actual[field]=forged["reference"][side][field]=value
                            if field in ("files","events"):
                                obs[field]=value
                        obs["binding"]=a.digest([identity,artifacts[group],group,case,actual])
                        reject({**reports,group:{**reports[group],case:forged}})
            for field in ("source","artifact","identity","observations","actual","reference"):
                changed=copy.deepcopy(row)
                if field=="identity":
                    changed[field]["sha"]="stale"
                elif field in ("artifact","source"):
                    changed[field]="0"*64
                elif field=="observations":
                    changed[field]=[]
                else:
                    changed[field][0]["files"]="0"*64
                reject({**reports,group:{**reports[group],case:changed}})
