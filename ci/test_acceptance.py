"""In-memory reachability test. These rows are never written to producer artifacts."""
import copy
import acceptance as a
import delivery


def exercise(base,effects):
    assert set(delivery.missing(base))==set(a.EXTRA)|{a.OPTIONS}
    required=a.requirements(effects)
    identity={"sha":"unit-only","run":"unit","attempt":"0"}
    artifacts={k:a.digest(["unit",k]) for k in required}
    reports={}
    for key,table in required.items():
        reports[key]={}
        for name,steps in table.items():
            source=a.digest(["input",key,name])
            ref,actual,observations=[],[],[]
            for side in range(2 if key==a.OPTIONS else 1):
                rid=lambda tag:a.digest([source,side,tag])[:32]
                run=dict(id=rid("client"),input=source,events=steps.split(),files=a.digest([]),
                         stdout=a.digest([side,name]),stderr=a.digest(""),
                         code={"shape":3,"transport":5,"multi-sync":1,"watch-sync":130,"rejection":1}.get(name,0),
                         argv=([name] if key!=a.OPTIONS or side else []))
                actual.append(run)
                ref.append(dict(run,id=rid("reference")))
                observations.append(dict(id=run["id"],input=source,events=run["events"],files=run["files"],
                                         binding=a.digest([identity,artifacts[key],key,name,run])))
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
