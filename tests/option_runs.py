"""Record only public option names from checked subprocesses, never operands or output."""
import os
from pathlib import Path


def inventory():
    rows=Path("docs/options.md").read_text().splitlines()[7:]
    aliases={alias:row.split(" | ")[0] for row in rows for alias in row.split(" | ")[1].split()}
    if len(set(aliases.values()))!=66:
        raise ValueError("invalid inventory")
    return aliases


def observed(args):
    ledger=os.getenv("FL_OPTION_LOG")
    if ledger:
        aliases=inventory()
        keys={aliases[k] for value in args if (k:=str(value).split("=",1)[0]) in aliases}
        with open(ledger,"a") as out:
            for name in sorted(keys):
                print(name,file=out)


if __name__=="__main__":
    actual=set(Path(os.environ["FL_OPTION_LOG"]).read_text().splitlines())
    missing=actual.symmetric_difference(inventory().values())
    if missing:
        raise ValueError(sorted(missing))
    print("PASS 66 option groups exercised in installed fixture scenarios")
