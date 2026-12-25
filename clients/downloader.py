"""One CLI for installed backends. Choose the transport explicitly before any user options."""
from pathlib import Path
import argparse
import json
import os
import sys


# Public option definitions from icloudpd 1.36.2 (MIT, see
# icloudpd-LICENSE.md). Regenerate with tests/option_schema.py.

BUNDLED=globals().get("BUNDLED", {})
GROUPS=json.loads(OPTIONS if BUNDLED else Path(__file__).with_name("options.json").read_text(encoding="utf-8"))
SWITCHES={"--download-visible","--allow-loopback","--resume","--restore"}
VALUES={"--media-origin","--media-ip","--test-ca","--session","--timeout-ms","--download","--downloaded-name","--asset-id","--confirm-write"}
LABEL={}
for actions in GROUPS.values():
    for item in actions:
        (SWITCHES if item.get("action")=="store_true" else VALUES).update(item["flags"])
        for flag in item["flags"]:
            LABEL[flag]="/".join(item["flags"])


def compatibility_help():
    sections={
        "GLOBAL":"Applied for all user settings.",
        "COMMON":"If specified before the first username, then used as defaults for settings for all users.",
        "USER":"Can be specified for setting user configuration only.",
    }
    parts=["usage: icloudpd [GLOBAL] [COMMON] [<USER> [COMMON] <USER> [COMMON] ...]"]
    for group,actions in GROUPS.items():
        parser=argparse.ArgumentParser(add_help=False,allow_abbrev=False)
        if hasattr(parser,"color"):
            parser.color=False
        for item in actions:
            options=item.copy()
            parser.add_argument(*options.pop("flags"),**options)
        # Render only the actions, independent of the localized section title.
        lines=parser.format_help().splitlines()
        first=next(i for i,line in enumerate(lines) if line.startswith("  -"))
        parts.append(group+" options. "+sections[group]+"\n"+"\n".join(lines[first:]))
    return "\n\n".join(parts)


def validate(args, options=None):
    gateway=options is not None
    if options is None:
        options={}
    cursor=iter(args)
    for arg in cursor:
        flag,sep,value=arg.partition("=")
        if flag in SWITCHES:
            if sep:
                # Only quote a closed vocabulary of public boolean and
                # validation words. Never interpolate arbitrary operands.
                public=("true","false","yes","no","on","off","0","1",
                        "valid","invalid","good","bad","unknown","none")
                word=next((v for v in public if value==v),"<redacted>")
                return "argument "+LABEL.get(flag,flag)+": ignored explicit argument "+repr(word)
        elif flag in VALUES:
            if not sep:
                value=next(cursor,None)
                if value is None or value.startswith("-") and value!="-" and not value[1:].isdigit():
                    return "argument "+LABEL.get(flag,flag)+": expected one argument"
            if flag in ("-p","--password","--smtp-password") and value!="-":
                raise ValueError()
        else:
            raise ValueError()
        if gateway and flag in options and ("--delete-list" in options or "--keep-icloud-recent-days" in options or
                                any(a.partition("=")[0] in ("--delete-list","--keep-icloud-recent-days") for a in args)):
            raise ValueError()
        options[flag]=value
    interval=options.get("--watch-with-interval","0")
    if "--delete-list" in options and interval.isdigit() and int(interval):
        return "--delete-list cannot be used with --watch-with-interval (the list would run again every interval)"
    if "--mfa-no-auto-push" in options and options.get("--mfa-provider")=="webui":
        return ("--mfa-no-auto-push cannot be combined with --mfa-provider webui, "
                "which always sends the prompt to your devices")
    if "--prune-orphans-adopt-existing" in options and "--prune-orphans" not in options:
        return ("--prune-orphans-adopt-existing requires --prune-orphans, --folder-structure none, "
                "original photo/video sizes, live photos enabled, --align-raw as-is, "
                "--file-match-policy name-size-dedup-with-suffix and --live-photo-mov-filename-policy suffix")
    return None


def gateway_policy(options):
    # No gateway operation grants arbitrary list or age-based changes.
    # Perform bounded local validation before reporting that refusal.
    import stat
    import math
    from datetime import datetime
    common={"--username","--allow-loopback","--session","--library"}
    if not options.get("--username") or not options.get("--session") or "--allow-loopback" not in options:
        raise ValueError()
    if "--keep-icloud-recent-days" in options:
        days=options["--keep-icloud-recent-days"]
        if (options.keys()-common-{"--keep-icloud-recent-days","--directory","--folder-structure"}
                or not options.get("--directory") or not days.isascii() or not days.isdecimal() or len(days)>9):
            raise ValueError()
    else:
        if options.keys()-common-{"--delete-list","--delete-list-max","--delete-list-allow-undated"}:
            raise ValueError()
        limit=options.get("--delete-list-max","50")
        if not limit.isascii() or not limit.isdecimal() or not 1<=int(limit)<=100000:
            raise ValueError()
        path=options["--delete-list"]
        if not path or path in (".","..","-") or Path(path).name!=path:
            raise ValueError()
        with os.fdopen(os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK),"rb") as stream:
            meta=os.fstat(stream.fileno())
            if not stat.S_ISREG(meta.st_mode) or meta.st_uid!=os.geteuid() or meta.st_nlink!=1 or meta.st_mode&0o022:
                raise ValueError()
            data=stream.read(65537)
        if len(data)>65536:
            raise ValueError()
        count=0
        for line,row in enumerate(data.decode("utf-8-sig").splitlines(),1):
            if not row.strip() or row.lstrip().startswith("#"):
                continue
            fields=row.split("\t")
            if len(fields) not in (2,3) or not fields[0].strip() or not fields[1].strip().isdecimal():
                raise ValueError()
            date=fields[2].strip() if len(fields)==3 else ""
            if date:
                try:
                    seconds=float(date)
                except ValueError:
                    if datetime.fromisoformat(date.replace("Z","+00:00")).tzinfo is None:
                        raise ValueError() from None
                else:
                    if not math.isfinite(seconds):
                        raise ValueError()
            elif "--delete-list-allow-undated" not in options:
                print(f"Cannot use --delete-list: <redacted>:{line}: no DATE (a line without it can match another "
                      "photo with the same name and size; add the date or use --delete-list-allow-undated)")
                return 2
            count+=1
        if not count:
            raise ValueError()
        if count>int(limit):
            print(f"Delete list has {count} entries, more than --delete-list-max {int(limit)}")
            return 2
    print("Denied",file=sys.stderr)
    return 1


def missing_action(flags):
    # A complete owner selector by itself has no operation to execute.
    seen=set()
    cursor=iter(flags)
    for token in cursor:
        flag,sep,value=token.partition("=")
        if flag=="-u":
            flag="--username"
        if flag in seen:
            return False
        seen.add(flag)
        if token=="--allow-loopback":
            continue
        if flag not in ("--session","--username"):
            return False
        if not sep:
            value=next(cursor,"")
        if not value or value.startswith("-"):
            return False
    return "--username" in seen


def download_defaults(flags):
    # icloudpd collects common settings before the first owner. Only inert
    # defaults can finish without a profile, never an action or credential.
    seen=set()
    cursor=iter(flags)
    for token in cursor:
        flag,sep,value=token.partition("=")
        if flag=="-d":
            flag="--directory"
        if flag in seen:
            return False
        seen.add(flag)
        if token in ("--allow-loopback","--no-progress-bar"):
            continue
        if flag not in ("--directory","--folder-structure","--session"):
            return False
        if not sep:
            value=next(cursor,"")
        if not value or value.startswith("-") or flag=="--folder-structure" and value!="none":
            return False
    return "--directory" in seen


def main(args):
    if args in (["--help"],["-h"]):
        print("downloader.py BIN_DIRECTORY gateway|cloud|direct|sync|automation|retention|mirror [OPTIONS]")
        print("Backend --help describes the icloudpd compatibility target. See docs/options.md for supported combinations.\nUse a trusted absolute installation directory.")
        return 0
    if len(args)==2 and args[1]=="gateway":
        args=[*args,"--help"]
    if len(args)<3 or len(args)>1024:
        raise ValueError()
    directory,mode,*flags=args
    root=Path(directory)
    if not root.is_absolute() or mode not in ("gateway","cloud","direct","sync","automation","retention","mirror"):
        raise ValueError()
    if mode=="gateway" and all(arg in ("--version","--help","-h") for arg in flags):
        first=LABEL[flags[0]]
        for arg in flags[1:]:
            if LABEL[arg]!=first:
                print(f"argument {LABEL[arg]}: not allowed with argument {first}")
                return 2
        flags=flags[:1]
    if flags in (["--help"],["-h"]):
        if mode=="direct":
            print("direct -u PROFILE -d DIR [--folder-structure none] [--asset-id ID --master-id ID --downloaded-name FILE] "
                  "(--delete-after-download | --keep-icloud-recent-days DAYS [--as-of EPOCH_SECONDS] | --delete-list TSV "
                  "[--delete-list-allow-undated] [--delete-list-max N] | --auto-delete | --prune-orphans "
                  "[--prune-orphans-adopt-existing | --mirror-file NAME ...]) [--show-quarantine] (--dry-run | --confirm-write HASH) [--restore] "
                  "[--library SharedSync-ID --shared-owner OWNER]\nRepeat all three item arguments for a retention batch (up to 100).\nUse --confirm-write - for terminal review of newly downloaded originals with --folder-structure none --delete-after-download.")
            print("direct -u PROFILE [-u PROFILE ...] (--auth-only | --list-albums | --list-libraries) [--password-provider keyring|console|parameter|webui [--password - | --password-stdin] [--mfa-provider console|webui [--mfa-no-auto-push]] [--cookie-directory PRIVATE_DIRECTORY] [--adp-web-access] [--webui-api]] [--watch-with-interval SECONDS [--webui-api [--webui-host 127.0.0.1]]] [--print-webui-url] [--notification-script ABSOLUTE_PATH] [--smtp-host 127.0.0.1 --smtp-port PORT --notification-email ADDRESS [--smtp-retry | --notification-label PUBLIC_ALIAS] [--notification-email-from ADDRESS] [--smtp-username ADDRESS --smtp-password - | --smtp-no-tls]] [--no-progress-bar] [--log-level LEVEL] [--library PrimarySync] [--domain com|cn]")
            return 0
        if mode=="sync":
            print("sync -u PROFILE -d PRIVATE_CACHE [-u PROFILE -d PRIVATE_CACHE ...] [--watch-with-interval SECONDS] [--no-progress-bar]")
            return 0
        print(compatibility_help())
        return 0
    if flags==["--version"]:
        # Report this package's version, never a placeholder upstream build.
        import tomllib
        if BUNDLED:
            package=dict(name="ferrylight-icloud",version=VERSION)
        else:
            manifest=Path(__file__).resolve().parents[1]/"Cargo.toml"
            with manifest.open("rb") as stream:
                package=tomllib.load(stream)["package"]
        print(f'{package["name"]} {package["version"]} (compatibility target icloudpd 1.36.2)')
        return 0
    direct=mode=="direct"
    if direct and any(x.partition("=")[0]=="--client" for x in flags):
        raise ValueError()
    policy=direct and any(x.partition("=")[0] in ("--auto-delete","--delete-list","--delete-after-download",
                                             "--keep-icloud-recent-days","--prune-orphans") for x in flags)
    if direct:
        mode="retention" if policy else "automation"
    opts={}
    reason=None if direct else validate(flags,opts if mode=="gateway" else None)
    if reason:
        print(reason)
        return 2
    cloud=str(root/"ferrylight-cloud")
    if mode=="gateway":
        if "--delete-list" in opts or "--keep-icloud-recent-days" in opts:
            return gateway_policy(opts)
        if missing_action(flags):
            print("--auth-only, --directory, --list-libraries, or --list-albums are required for each configuration")
            return 2
        if download_defaults(flags):
            return 0
        cmd=[str(root/"ferrylight-fetch")]
        if any(f in ("--xmp-sidecar","--xmp-sidecar-only") for f in flags):
            cmd.append("--keep-existing-xmp")
        # Keep the low-level binary quiet by default. The public launcher
        # selects the same global logging option as the reference CLI.
        if not any(k.partition("=")[0]=="--log-level" for k in flags):
            cmd+=["--log-level","error" if "--no-progress-bar" in flags else "debug"]
        if "--use-os-locale" in flags:
            import locale
            flags.remove("--use-os-locale")
            try:
                locale.setlocale(locale.LC_ALL,"")
            except locale.Error:
                print("Default locale",file=sys.stderr)
        import calendar, json
        os.environ["FERRYLIGHT_MONTHS"]=json.dumps(list(calendar.month_name)[1:])
        if "--only-print-filenames" in flags and not any(flag.partition("=")[0]=="--folder-structure" for flag in flags):
            flags=["--folder-structure","{:%Y/%m/%d}",*flags]
        # Keep the native catalog-only preview available outside this adapter.
        flags=[item for flag in flags for item in
               ([flag,"--probe-media"] if flag=="--dry-run" else [flag])]
    elif mode=="cloud":
        cmd=[cloud]
    else:
        sync=mode=="sync"
        if sync:
            mode="automation"
        if BUNDLED:
            cmd=[sys.executable,"-I","-S","-B","-c",BUNDLED[mode]]
        else:
            script=Path(__file__).resolve().with_name(mode+".py")
            cmd=[sys.executable,"-I",str(script)]
        if direct:
            cmd.append("--direct-policy" if policy else "--direct-profiles")
        if sync:
            cmd.append("--sync-catalog")
        if mode!="mirror":
            cmd.extend(["--client",cloud])
    os.execv(cmd[0],[*cmd,*flags])


if __name__=="__main__":
    try:
        sys.exit(main(sys.argv[1:]))
    except (OSError,ValueError):
        print("Invalid arguments",file=sys.stderr)
        sys.exit(2)
