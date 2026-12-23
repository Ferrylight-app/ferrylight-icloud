"""A preview can be checked but cannot be promoted until every contract has evidence."""
from pathlib import Path
import sys

rows = [line.split(" | ") for line in Path("docs/contract.md").read_text().splitlines()
        if " | " in line][1:]
options = Path("docs/options.md").read_text().splitlines()[7:]
if len(rows) != 35 or len(options) != 66 or any(len(row) != 5 for row in rows):
    sys.exit("Review contract inventory counts")
for *_, evidence in rows:
    if evidence != "pending" and not Path(evidence.removeprefix("tested ")).is_file():
        sys.exit(f"Missing test: {evidence}")
if "--check" not in sys.argv:
    pending = [row[0] for row in rows if row[-1] == "pending"]
    print("Missing contracts:", ", ".join(pending), flush=True)
    sys.exit("Release disabled until differential, security and platform reports are verified")
