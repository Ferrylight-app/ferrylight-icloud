"""Require both process-death matrices. These do not grant deletion parity."""
import json
import re
from delivery import require


def audit(report, native):
    cases = report["cases"]
    require(report == dict(cases=cases, program=native["launcher"],
                           **{k: native[k] for k in ("revision", "run", "attempt")}))
    groups = {"auto-delete": ["asset.JPG", "asset.JPG.mov"],
              "prune-orphans-adopt-existing": ["asset.JPG", "extra.JPG", "extra.JPG.xmp"]}
    require(set(cases) == set(groups))
    ids = set()
    for name, names in groups.items():
        check = [["POST", "validate", 200]]
        zone = [["POST", "zone", 200]] * 2
        lookup = [["POST", "lookup", 200]]
        if name == "auto-delete":
            read = zone + lookup + [["GET", "asset", 200], ["GET", "motion", 200]] + lookup + zone
        else:
            check.append(["POST", "list", 200])
            read = zone + zone
        points = [(c, i) for c in (False, True) for i in range(1, len(names) + int(not c))]
        for row, (conflict, i) in zip(cases[name], points, strict=True):
            steps = row["steps"]
            require(row == dict(conflicts=conflict, point=i, steps=steps))
            require(type(row["point"]) is int and row["conflicts"] is conflict)
            prefix, suffix = names[:i], names[i:]
            expected = [("apply", i, 247, prefix), ("apply", 0, 0, names), ("apply", 0, 0, names),
                        ("restore", i, 247, suffix)]
            if conflict:
                expected.append(("restore", 0, 1, suffix))
            expected.extend([("restore", 0, 0, []), ("restore", 0, 1, []), ("apply", i, 247, prefix)])
            if conflict:
                expected.append(("restore", 0, 1, prefix))
            expected.append(("restore", 0, 0, []))
            for step, (action, stop, status, held) in zip(steps, expected, strict=True):
                ident = step["id"]
                require(re.fullmatch("[0-9a-f]{32}", ident) and ident not in ids)
                ids.add(ident)
                calls = check + (read if action == "apply" else [])
                target = dict(id=ident, action=action, stop=stop, status=status,
                              held=held, calls=calls, preserved=True, writes=0)
                require(json.dumps(step, sort_keys=True) == json.dumps(target, sort_keys=True))
