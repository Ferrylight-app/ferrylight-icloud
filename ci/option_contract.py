"""One-variable supplemental experiments. Never a source of measured results."""
import hashlib
from pathlib import Path
import tomllib

# The two columns describe the required *observations* without and with
# the argument. Each entry is scoped to a separate disposable fixture.
# Provider, HTTP, sandbox and sink probes run outside the process under test.
SCENARIOS = {
    "adp-web-access": ("provider:adp-denied", "provider:adp-approved server:validated"),
    "auto-delete": ("server:tombstone disk:retained", "server:tombstone disk:quarantined disk:restorable"),
    "cookie-directory": ("provider:default-vault", "provider:private-vault provider:reopen provider:default-untouched"),
    "delete-after-download": ("disk:verified server:present", "disk:verified server:trash server:reread"),
    "delete-list": ("server:present", "disk:list-read server:trash server:reread server:other-retained"),
    "delete-list-allow-undated": ("disk:list-read server:undated-retained", "disk:list-read server:undated-trash server:reread"),
    "delete-list-max": ("server:limit-refused", "server:within-limit server:trash server:reread"),
    "domain": ("provider:com server:validated", "provider:cn server:validated"),
    "keep-icloud-recent-days": ("disk:verified server:old-retained", "disk:verified server:old-trash server:recent-retained server:reread"),
    "keep-unicode-in-filenames": ("disk:ascii", "disk:unicode disk:digest"),
    "log-level": ("server:validated console:progress", "server:validated console:errors-only"),
    "mfa-no-auto-push": ("provider:push provider:verified", "provider:no-push provider:verified"),
    "mfa-provider": ("provider:console-code provider:trusted", "provider:web-code provider:trusted provider:reopen"),
    "no-progress-bar": ("server:validated console:progress", "server:validated console:quiet"),
    "notification-email": ("provider:expired sink:none", "provider:expired sink:tls sink:recipient sink:delivered"),
    "notification-email-from": ("provider:expired sink:default-from sink:delivered", "provider:expired sink:custom-from sink:delivered"),
    "notification-script": ("provider:expired sink:none", "provider:expired sink:private-hook sink:one-exit"),
    "password": ("provider:missing", "provider:parameter provider:verified provider:reopen"),
    "password-provider": ("provider:keyring-miss", "provider:prompt provider:verified provider:reopen"),
    "prune-orphans": ("server:complete disk:orphan", "server:complete disk:quarantined disk:unmanaged-retained"),
    "prune-orphans-adopt-existing": ("disk:unmanaged", "disk:matched disk:adopted disk:unmatched-retained"),
    "smtp-host": ("provider:expired sink:default-host", "provider:expired sink:custom-host sink:delivered"),
    "smtp-no-tls": ("provider:expired sink:tls sink:delivered", "provider:expired sink:plain sink:no-credentials sink:delivered"),
    "smtp-password": ("provider:expired sink:auth-denied", "provider:expired sink:tls sink:authenticated sink:delivered"),
    "smtp-port": ("provider:expired sink:default-port", "provider:expired sink:custom-port sink:delivered"),
    "smtp-username": ("provider:expired sink:anonymous", "provider:expired sink:tls sink:authenticated sink:delivered"),
    "temp-suffix": ("disk:default-part disk:digest", "disk:custom-part disk:digest disk:no-part"),
    "threads-num": ("server:serial disk:digest", "server:overlap disk:digest"),
    "use-os-locale": ("disk:default-date", "disk:localized-date disk:digest"),
    "username": ("provider:missing-owner", "provider:selected-owner server:scoped disk:digest"),
    "watch-with-interval": ("server:snapshot disk:digest", "server:snapshot disk:digest clock:interval server:delta console:interrupted"),
    "webui-api": ("browser:not-found", "browser:status browser:activity browser:csrf-denied"),
    "webui-host": ("browser:default", "browser:loopback browser:host-denied browser:status"),
}
INFO={"help","version"}


def sha(data):
    return hashlib.sha256(data.encode()).hexdigest()


def expected(flag,side):
    """Fixed status, verbatim stream hashes and ordered observer requirements."""
    name=flag.removeprefix("--")
    out=err=""
    status=0
    events=[]
    if name in INFO:
        if not side:
            status,err=2,"Invalid arguments\n"
        elif name=="version":
            pkg=tomllib.loads(Path("Cargo.toml").read_text())["package"]
            out=f'{pkg["name"]} {pkg["version"]} (compatibility target icloudpd 1.36.2)\n'
        else:
            # Reviewed full gateway help, C locale, COLUMNS=80 and Python 3.12.
            return 0,"48164be536e0926a1bf3093c189ff431a0f01a82abe34dcfc52c5273c89e3ca0",sha(""),[]
    else:
        events=SCENARIOS[name][side].split()
        if "provider:expired" in events:
            status=1
            sent="sink:delivered" in events or "sink:one-exit" in events
            out='{"index":1,"ok":false'+(',"notified":true' if sent else '')+'}\n'
        elif not side and name in ("password","password-provider","username","adp-web-access","delete-list-max"):
            status=1
        elif "console:interrupted" in events:
            status=130
        elif "console:progress" in events:
            err="1/1 profiles checked\n"
    return status,sha(out),sha(err),events


def probes(events):
    result={k:[] for k in ("disk","server","provider","sink","browser","console","clock")}
    for event in events:
        channel,detail=event.split(":")
        result[channel].append(detail)
    return result
