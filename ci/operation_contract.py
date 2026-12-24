"""Public observer contracts. The signed-off inputs contain no credentials or private paths."""
import hashlib
import json

# Values are sanitized operands in their actual command positions.
AUTOMATION = {
    "multi-sync": ("gateway -u a --directory a -u b --directory b -u c --directory c", 1,
                   ["a:complete","b:denied","c:complete","b:resumed"],
                   ["a/get","b/403","c/get","b/get"],["a","b","c"],[],[]),
    "providers": ("direct -u a --auth-only --password-provider console --mfa-provider console",0,
                  ["a:authenticated"],["a/challenge","a/trust","a/validate"],[],["missing","prompt","mfa","store","restore"],[]),
    "web-login": ("direct -u a --auth-only --password-provider webui --mfa-provider webui --webui-host 127.0.0.1",0,
                  ["a:authenticated"],["csrf/403","approve/200","a/challenge","a/trust","a/validate"],[],["prompt","mfa","restore","logout"],[]),
    "watch-sync": ("gateway -u a --directory a --watch-with-interval 1",130,
                   ["a:downloaded","a:interrupted","a:unchanged"],["a/get","a/delta","a/reopen"],["a"],[],[]),
    "notification-retry": ("direct -u a --auth-only --smtp-host _ --smtp-port _ --notification-email _",1,
                           ["a:expired","a:notified"],["a/401"],[],[],["a/tls/451","a/tls/250"]),
}
ANDROID = {
    "session": ("login restore",0,["login","mfa","validate"],["store","reopen"]),
    "rejection": ("login",1,["login","mfa","trust/403"],["empty"]),
    "data": ("snapshot delta download cancel restart",0,["snapshot","delta","get","range"],["restore"]),
    "write": ("upload lookup",0,["reserve","transfer","commit","lookup","409","lookup"],["restore"]),
    "isolation": ("restore switch logout",0,["validate","switch/403"],["restore","clear","empty"]),
}


def expected(name,digest):
    """Normalized streams and distinct observer channels for both executions."""
    if name in AUTOMATION:
        args,code,lines,server,files,vault,sink=AUTOMATION[name]
    else:
        args,code,server,vault=ANDROID[name]
        lines=[name, "denied" if code else "complete"]
        files=["a"] if name=="data" else []
        sink=[]
    manifest=[[owner,digest(["synthetic-media-v1",owner])] for owner in files]
    channels=dict(server=server,files=manifest,vault=vault,sink=sink)
    stdout="".join(json.dumps(line)+"\n" for line in lines)
    return args.split(),code,hashlib.sha256(stdout.encode()).hexdigest(),hashlib.sha256(b"").hexdigest(),channels


def contract(key,name,digest):
    """Pin each sanitized case independently of its producer."""
    if key=="commands.mobile_cli":
        from mobile_dataset import dataset, picture, sha, EPOCH, FILE
        model=dataset(name)
        args=model["argv"]
        code={"shape":3,"transport":5,"pipeline":2}.get(name,0)
        files={"media/"+FILE:sha(picture()),"media/capture-epoch":sha(str(EPOCH).encode())}
        facts={
            "storage":[42,1000000,999958,[42],[42],False,False],
            "albums":[1,2,1,1],
            "people":[1,1,1],
            "summary":[3,6,2,3,0,0,0,3],
            "shape":["contract_broken",3,"index","CloudKit records are missing"],
            "transport":["network",5,"index","CloudKit (HTTP 503)"],
            "terminal":["hidden","saved","reopened"],
            "pipeline":["rejected-before-network"],
            "help":["usage","session","contract-check","live-check","fixtures"],
            "write-metadata":[sha(picture()),200,409,EPOCH*1000,True,"cleanup-observed"]
        }
        channels=dict(files=files,server={
            "storage":["validate","setup","p00-setup"],
            "people":["validate","zone","person","crop"],
            "albums":["validate","zone","member","missing"],
            "summary":["main","hidden","deleted","zone","range"],
            "shape":["validate","query:string"],
            "transport":["validate","query:503","body-cut"],
            "terminal":["signin","account","validate"],
            "write-metadata":["reserve","transfer","200","delta","reserve","transfer","409","lookup","cleanup"]
        }.get(name,[]),vault=["saved","reopened"] if name=="terminal" else [],sink=[])
        # The semantic projection is additional to the actual raw stream digests.
        return digest(model),args,code,digest(facts[name]),digest(["prompt"] if name=="terminal" else []),channels
    args,code,out,err,channels=expected(name,digest)
    return digest(["observation-v1",key,name,args]),args,code,out,err,channels


def observers(identity,artifact,key,name,run,channels,digest):
    return {k:dict(data=v,seal=digest([identity,artifact,key,name,run,k,v])) for k,v in channels.items()}
