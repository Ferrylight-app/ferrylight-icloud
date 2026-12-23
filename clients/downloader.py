"""One CLI for installed backends. Choose the transport explicitly before any user options."""
from pathlib import Path
import os
import sys


SWITCHES=set("""
--auth-only --adp-web-access -l --list-albums --list-libraries --skip-videos
--skip-screenshots --skip-live-photos --xmp-sidecar --xmp-sidecar-only --force-size
--auto-delete --prune-orphans --prune-orphans-adopt-existing --set-exif-datetime
--smtp-no-tls --delete-after-download --dry-run --keep-unicode-in-filenames
--skip-photos --delete-list-allow-undated --ignore-indexing-state --help -h --version
--use-os-locale --only-print-filenames --no-progress-bar --webui-api --mfa-no-auto-push
--allow-loopback --resume --restore
""".split())
VALUES=set("""
-d --directory --cookie-directory --size --live-photo-size --recent --until-found
-a --album --library --live-photo-directory --screenshot-directory --video-directory
--folder-structure --smtp-username --smtp-password --smtp-host --smtp-port
--notification-email --notification-email-from --notification-script --keep-icloud-recent-days
--live-photo-mov-filename-policy --align-raw --file-match-policy --skip-created-before
--skip-created-after --delete-list --delete-list-max --exclude-filename --temp-suffix
-u --username -p --password --log-level --threads-num --domain --watch-with-interval
--password-provider --mfa-provider --webui-host --test-ca --session --timeout-ms
--download --downloaded-name --asset-id --confirm-write
""".split())
LABEL={alias:"/".join(group) for group in [
    ("-d","--directory"),("-a","--album"),("-u","--username"),("-p","--password"),
    ("-l","--list-albums"),("--help","-h")] for alias in group}


def validate(args):
    options={}
    cursor=iter(args)
    for arg in cursor:
        flag,sep,value=arg.partition("=")
        if flag in SWITCHES:
            if sep:
                # Preserve the parser's stream and option label without
                # disclosing the rejected value, even for an empty operand.
                return "argument "+LABEL.get(flag,flag)+": ignored explicit argument '<redacted>'"
        elif flag in VALUES:
            if not sep:
                value=next(cursor,None)
                if value is None or value.startswith("-") and value!="-" and not value[1:].isdigit():
                    return "argument "+LABEL.get(flag,flag)+": expected one argument"
            if flag in ("-p","--password","--smtp-password") and value!="-":
                raise ValueError()
        else:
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


def main(args):
    if args in (["--help"],["-h"]):
        print("downloader.py BIN_DIRECTORY gateway|cloud|automation|retention|mirror [OPTIONS]")
        print("Use a trusted absolute installation directory. See docs/options.md for supported combinations.")
        return 0
    if len(args)<3 or len(args)>1024:
        raise ValueError()
    directory,mode,*flags=args
    root=Path(directory)
    if not root.is_absolute() or mode not in ("gateway","cloud","automation","retention","mirror"):
        raise ValueError()
    if flags in (["--help"],["-h"]):
        print("usage: downloader.py BIN_DIRECTORY",mode,"[OPTIONS]")
        print("Ferrylight offline adapter. Compatibility target icloudpd 1.36.2.")
        print("Option inventory by backend. Only documented combinations are supported.")
        inventory=Path(__file__).resolve().parents[1]/"docs/options.md"
        for line in inventory.read_text(encoding="utf-8").splitlines()[7:]:
            _,aliases,syntax,backend=line.split(" | ")
            print(f"  {aliases:<36} {syntax}  [{backend}]")
        return 0
    if flags==["--version"]:
        # Report this package's version, never a placeholder upstream build.
        import tomllib
        manifest=Path(__file__).resolve().parents[1]/"Cargo.toml"
        with manifest.open("rb") as stream:
            package=tomllib.load(stream)["package"]
        print(f'{package["name"]} {package["version"]} (compatibility target icloudpd 1.36.2)')
        return 0
    reason=validate(flags)
    if reason:
        print(reason)
        return 2
    cloud=str(root/"ferrylight-cloud")
    if mode=="gateway":
        cmd=[str(root/"ferrylight-fetch")]
        # Keep the native catalog-only preview available outside this adapter.
        flags=[item for flag in flags for item in
               ([flag,"--probe-media"] if flag=="--dry-run" else [flag])]
    elif mode=="cloud":
        cmd=[cloud]
    else:
        script=Path(__file__).resolve().with_name(mode+".py")
        cmd=[sys.executable,"-I",str(script)]
        if mode!="mirror":
            cmd.extend(["--client",cloud])
    os.execv(cmd[0],[*cmd,*flags])


if __name__=="__main__":
    try:
        sys.exit(main(sys.argv[1:]))
    except (OSError,ValueError):
        print("Invalid arguments",file=sys.stderr)
        sys.exit(2)
