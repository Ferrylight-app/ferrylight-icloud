"""Plan or confirm verified backup actions on the disposable local HTTPS profile."""
import argparse
from datetime import datetime, timedelta
import json
import math
import os
from pathlib import Path
import stat
import subprocess
import sys
import time


class Arguments(argparse.ArgumentParser):
    def error(self, message):
        self.exit(2, "Invalid arguments\n")


def entries(path, allow, maximum):
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW), "rb") as stream:
        if not stat.S_ISREG(os.fstat(stream.fileno()).st_mode):
            raise ValueError()
        data = stream.read(65537)
        if len(data) > 65536:
            raise ValueError()
    records = {}
    for line in data.decode("utf-8-sig").splitlines():
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        parts = line.split("\t")
        if len(parts) not in (2,3) or not parts[1].strip().isascii() or not parts[1].strip().isdigit():
            raise ValueError()
        name = parts[0].strip()
        if not name.strip() or name in records or len(records)>=maximum or len(name.encode())>120:
            raise ValueError()
        text = parts[2].strip() if len(parts)==3 else ""
        stamp = None
        if text:
            try:
                sec = float(text)
            except ValueError:
                parsed = datetime.fromisoformat(text.replace("Z","+00:00"))
                if parsed.tzinfo is None:
                    raise ValueError()
                sec = parsed.timestamp()
            if not math.isfinite(sec) or not 1e9 <= sec <= 4102444800:
                raise ValueError()
            stamp = round(sec*1000)
        elif not allow:
            raise ValueError()
        records[name] = dict(size=int(parts[1]),millis=stamp)
    if not records:
        raise ValueError()
    return records


def policy():
    """Bind one approval to ordered durable receipts and complete provider traversals."""
    import fcntl
    import re
    p=Arguments(allow_abbrev=False)
    p.add_argument("--direct-policy",action="store_true")
    p.add_argument("--as-of",type=int)
    p.add_argument("--client",required=True)
    p.add_argument("--local-ca")
    p.add_argument("--port",type=int)
    p.add_argument("-u","--username",required=True)
    p.add_argument("-d","--directory",required=True,type=Path)
    p.add_argument("--asset-id",default=[],action="append")
    p.add_argument("--master-id",default=[],action="append")
    p.add_argument("--downloaded-name",default=[],action="append")
    p.add_argument("--delete-list-max",type=int)
    p.add_argument("--delete-list-allow-undated",action="store_true")
    p.add_argument("--prune-orphans-adopt-existing",action="store_true")
    p.add_argument("--library",default="PrimarySync")
    p.add_argument("--shared-owner")
    p.add_argument("--mirror-file",action="append",default=[])
    p.add_argument("--show-quarantine",action="store_true")
    p.add_argument("--restore",action="store_true")
    actions=p.add_mutually_exclusive_group(required=True)
    actions.add_argument("--delete-list",type=Path)
    actions.add_argument("--delete-after-download",action="store_true")
    actions.add_argument("--keep-icloud-recent-days",type=int)
    actions.add_argument("--auto-delete",action="store_true")
    actions.add_argument("--prune-orphans",action="store_true")
    p.add_argument("--folder-structure",choices=["none"])
    mode=p.add_mutually_exclusive_group()
    mode.add_argument("--dry-run",action="store_true")
    mode.add_argument("--confirm-write")
    a=p.parse_args()
    cleanup=a.auto_delete or a.prune_orphans
    columns=(a.asset_id,a.master_id,a.downloaded_name)
    count=len(a.asset_id)
    review=a.confirm_write=="-"
    if review and (not a.delete_after_download or count or a.folder_structure!="none"
                   or not sys.stdin.isatty() or not sys.stderr.isatty()):
        return 2
    implicit=not a.dry_run and a.confirm_write is None
    if implicit:
        if count or a.restore: return 2
        a.dry_run=True
    shared=a.library!="PrimarySync"
    if (a.as_of is not None and (a.keep_icloud_recent_days is None or not 0<a.as_of<=int(time.time()))
        or count>100 or any(len(c)!=count or len(set(c))!=count for c in columns)
        or count>1 and cleanup
        or (a.show_quarantine or a.mirror_file) and (not cleanup or a.prune_orphans_adopt_existing)
        or a.mirror_file and (not shared or len(a.mirror_file)>8 or
            any(not re.fullmatch("[A-Za-z0-9_][A-Za-z0-9_.-]{0,119}",v) for v in a.mirror_file))
        or shared and (not a.prune_orphans or not re.fullmatch("SharedSync-[A-Za-z0-9_-]{1,100}",a.library)
                       or not re.fullmatch("[A-Za-z0-9_-]{1,128}",a.shared_owner or ""))
        or not shared and a.shared_owner is not None
        or a.restore and (a.auto_delete and not a.show_quarantine or not cleanup or a.dry_run or a.prune_orphans_adopt_existing and not shared)
        or a.prune_orphans_adopt_existing and not a.prune_orphans
        or not a.delete_list and (a.delete_list_max is not None or a.delete_list_allow_undated)
        or (a.port is None)!=(a.local_ca is None) or a.port is not None and not 1024<=a.port<=65535
        or not re.fullmatch("[A-Za-z0-9_]{1,48}",a.username)
        or not all(re.fullmatch("[A-Za-z0-9_-]{1,128}",v) for v in a.master_id+a.asset_id)
        or not all(re.fullmatch("[A-Za-z0-9_-][A-Za-z0-9_.-]{0,119}",v) for v in a.downloaded_name)
        or not a.dry_run and not review and not re.fullmatch("[a-f0-9]{64}",a.confirm_write)):
        return 2
    rows={}
    params=[]
    if a.prune_orphans_adopt_existing:
        op="plan-adopt" if a.dry_run else "apply-adopt"
    elif cleanup:
        op="restore-local" if a.restore else "plan-cleanup" if a.dry_run else "quarantine"
    else:
        op="plan-retention" if a.dry_run else "apply-retention"
        # Explicit snapshots may only make the elapsed age smaller.
        days=a.keep_icloud_recent_days or 0
        if not 0<=days<=36500:
            return 2
        params=[str(int(time.time())//86400*86400000)]
        if a.keep_icloud_recent_days is not None:
            # icloudpd subtracts local datetimes with the same timezone.
            # Bind the offset correction to the proof. A skipped or repeated
            # local boundary needs review rather than guessing a fold.
            now=a.as_of or int(time.time())
            wall=datetime.fromtimestamp(now)-timedelta(days=days)
            first=int(wall.replace(fold=0).timestamp())
            second=int(wall.replace(fold=1).timestamp())
            if first!=second or first<=0 or datetime.fromtimestamp(first)!=wall:
                return 2
            adjustment=first-(now-days*86400)
            params=[f"elapsed:{days}:{a.as_of or 0}:{adjustment}"]
        if a.delete_list:
            limit=50 if a.delete_list_max is None else a.delete_list_max
            if not 1<=limit<=100:
                return 2
            rows=entries(a.delete_list,a.delete_list_allow_undated,limit)
            if count and list(rows)!=a.downloaded_name:
                return 2
            op="plan-list" if a.dry_run else "apply-list"
    path=Path.cwd()/a.directory
    if path.resolve(strict=True)!=path:
        return 2
    peer=[] if not a.local_ca else ["--local-ca",str(Path(a.local_ca).resolve(strict=True)),"--port",str(a.port)]
    fd=os.open(path,os.O_DIRECTORY|os.O_NOFOLLOW)
    try:
        info=os.fstat(fd)
        if info.st_uid!=os.geteuid() or info.st_mode&0o077:
            return 2
        fcntl.flock(fd,fcntl.LOCK_EX|fcntl.LOCK_NB)
        zone=[a.library]+(["--shared-owner",a.shared_owner] if shared else [])
        if review:
            # One locked directory and one authenticated native operation.
            # The confirmation stays on the terminal, never in argv.
            child=subprocess.run([a.client,"direct",*peer,a.username,"review-backup",*zone],
                                 cwd=f"/proc/self/fd/{fd}",pass_fds=(fd,))
            return 130 if child.returncode==-2 else child.returncode
        # No raw record IDs are required on the command line. The native
        # library checks every page and the zone owner before returning names.
        discovered=None
        if not count:
            kind=("adopt" if a.prune_orphans_adopt_existing else "missing" if shared else
                  "trash" if cleanup else "backup" if implicit and a.delete_after_download else "active")
            scan=subprocess.run([a.client,"direct",*peer,a.username,"policy-index",*zone,kind],
                                cwd=f"/proc/self/fd/{fd}",pass_fds=(fd,),stdin=subprocess.DEVNULL,capture_output=True)
            if scan.returncode or scan.stderr:
                print('{"ok":false,"stage":"inventory"}')
                return 1
            reply=json.loads(scan.stdout)
            discovered=reply["targets"]
            if reply.get("ok") is not True or reply.get("stage")!="inventory":
                return 1
            if rows:
                by_name={r[2]:r for r in discovered}
                if len(by_name)!=len(discovered) or not rows.keys()<=by_name.keys():
                    print('{"ok":false,"stage":"selection"}')
                    return 1
                discovered=[by_name[name] for name in rows]
            count=len(discovered)
            if count==0:
                if not a.dry_run: return 1
                print('{"ok":true,"stage":"skipped","completed":0}')
                return 0
            if count>100 or cleanup and count>1 or any(len(set(c))!=count for c in zip(*discovered,strict=True)):
                print('{"ok":false,"stage":"selection"}')
                return 1
        def invoke(item,action,proof=None):
            asset,master,name=item
            cmd=[a.client,"direct",*peer,a.username,action,*zone,asset,master,name,*params]
            if rows:
                cmd.extend([str(rows[name]["size"]),str(rows[name]["millis"] or 0)])
            if proof is not None:
                cmd.append(proof)
            if a.restore and a.prune_orphans_adopt_existing:
                cmd.append("--restore-adoption")
            if a.delete_after_download:
                cmd.append("--download-once")
            if a.auto_delete and not a.show_quarantine:
                cmd.append("--unlink-trash")
            if a.show_quarantine or a.mirror_file:
                cmd.extend(["--show-quarantine",*a.mirror_file])
            return subprocess.run(cmd,cwd=f"/proc/self/fd/{fd}",pass_fds=(fd,),stdin=subprocess.DEVNULL,
                                  stdout=subprocess.PIPE if count>1 or a.delete_after_download else None)
        targets=discovered or list(zip(*columns,strict=True))
        def retry_later(proc,result):
            return (a.delete_after_download and proc.returncode==1 and result.get("ok") is False
                    and result.get("stage")=="records/modify" and result.get("deleteFailure") in ("retry","unconfirmed"))
        if count==1:
            single=invoke(targets[0],op,a.confirm_write)
            if a.delete_after_download:
                if retry_later(single,json.loads(single.stdout or b"{}")):
                    print('{"ok":false,"stage":"conflict","completed":0,"total":1,"unconfirmed":1}')
                    return 0
                sys.stdout.buffer.write(single.stdout)
            return 130 if single.returncode==-2 else single.returncode
        # A partial traversal or one unowned file invalidates the entire preflight.
        import hashlib
        def report(stage,completed=0,**more):
            ok=stage in ("planned","retained","skipped")
            print(json.dumps(dict(ok=ok,stage=stage,completed=completed,total=count,**more),separators=(",",":")))
            return 0 if stage=="conflict" else int(not ok)
        proofs=[]
        for item in targets:
            pre=invoke(item,op.replace("apply-","plan-"))
            if pre.returncode:
                return report("preflight")
            reply=json.loads(pre.stdout)
            if a.delete_after_download and reply.get("stage")=="skipped" and reply.get("ok") is True:
                proofs.append(None)
                continue
            proof=reply.get("confirmation","")
            if reply.get("stage")!="planned" or not re.fullmatch("[a-f0-9]{64}",proof):
                return report("preflight")
            proofs.append(proof)
        scope=[a.username,zone,targets,params,rows,a.delete_list_max,a.delete_list_allow_undated,a.keep_icloud_recent_days,proofs]
        confirmation=hashlib.sha256(json.dumps(scope,separators=(",",":")).encode()).hexdigest()
        if all(x is None for x in proofs):
            return report("skipped",skipped=count) if a.dry_run else report("preflight")
        if a.dry_run:
            return report("planned",confirmation=confirmation)
        if confirmation!=a.confirm_write:
            return report("approval")
        completed=conflicts=0
        skipped=proofs.count(None)
        details={"skipped":skipped} if skipped else {}
        for item,proof in zip(targets,proofs,strict=True):
            if proof is None:
                continue
            applied=invoke(item,op,proof)
            result=json.loads(applied.stdout) if applied.stdout else {}
            if retry_later(applied,result):
                conflicts+=1
                continue
            if applied.returncode or result.get("stage")!="retained" or result.get("ok") is not True:
                if result.get("deleteFailure") in ("rejected","unknown","null","truncated","invalid"):
                    details["failure"]=result["deleteFailure"]
                return report("inspect",completed,unconfirmed=count-completed-skipped,**details)
            completed+=1
        if conflicts:
            return report("conflict",completed,unconfirmed=conflicts,**details)
        return report("retained",completed,**details)
    finally:
        os.close(fd)


def run():
    if sys.argv[1:2]==["--direct-policy"]:
        return policy()
    p=Arguments(allow_abbrev=False)
    p.add_argument("--client",required=True,type=Path)
    p.add_argument("--test-ca",required=True)
    p.add_argument("-u","--username",required=True)
    p.add_argument("-d","--directory",required=True)
    actions=p.add_mutually_exclusive_group(required=True)
    actions.add_argument("--delete-list",type=Path)
    actions.add_argument("--delete-after-download",action="store_true")
    actions.add_argument("--keep-icloud-recent-days",type=int)
    actions.add_argument("--auto-delete",action="store_true")
    p.add_argument("--delete-list-max",type=int)
    p.add_argument("--delete-list-allow-undated",action="store_true")
    p.add_argument("--downloaded-name",action="append")
    p.add_argument("--asset-id")
    p.add_argument("--restore",action="store_true")
    p.add_argument("--log-level",choices=["error"])
    mode=p.add_mutually_exclusive_group(required=True)
    mode.add_argument("--dry-run",action="store_true")
    mode.add_argument("--confirm-write")
    a=p.parse_args()
    if os.environ.get("FERRYLIGHT_TEST_VAULT")!="disposable":
        return 2
    if not a.delete_list and (a.delete_list_max is not None or a.delete_list_allow_undated):
        return 2
    if not a.auto_delete and (a.asset_id or a.restore):
        return 2
    limit=50 if a.delete_list_max is None else a.delete_list_max
    if not 1<=limit<=100:
        return 2
    if a.auto_delete:
        if not a.asset_id or not a.downloaded_name or len(a.downloaded_name)!=1:
            return 2
        request=dict(op="cleanup",key=a.asset_id,name=a.downloaded_name[0],confirm=a.confirm_write,restore=a.restore,preview=a.dry_run)
    else:
        request=dict(op="retention",limit=limit,confirm=a.confirm_write,before=2**63-1)
        if a.delete_list:
            if a.downloaded_name:
                return 2
            rows=entries(a.delete_list,a.delete_list_allow_undated,limit)
            request.update(names=list(rows),targets=rows)
        else:
            if not a.downloaded_name or len(a.downloaded_name)>limit:
                return 2
            request.update(names=a.downloaded_name)
            if a.keep_icloud_recent_days is not None:
                if not 0<=a.keep_icloud_recent_days<=36500:
                    return 2
                # Stable until next UTC midnight. A changed cutoff invalidates confirmation.
                request.update(before=(int(time.time())//86400-a.keep_icloud_recent_days)*86400000)
    cmd=[str(a.client.resolve(strict=True)),"-u",a.username,"--test-ca",a.test_ca,
         "--test-operation","--directory",a.directory]
    result=subprocess.run(cmd,input=json.dumps(request).encode(),capture_output=True,timeout=60)
    if result.returncode:
        return result.returncode
    if not (a.log_level=="error" and a.dry_run):
        sys.stdout.buffer.write(result.stdout)
    return 0


if __name__=="__main__":
    try:
        sys.exit(run())
    except (ValueError,OSError,OverflowError):
        sys.exit(2)
    except subprocess.TimeoutExpired:
        sys.exit(1)
