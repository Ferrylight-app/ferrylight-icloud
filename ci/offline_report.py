"""Validate exactly one OfflineCheck report from each fresh process."""
import json
import re


def check(rows, pid, seen, phase, revision, launch):
    if not pid.isascii() or not pid.isdecimal() or str(int(pid)) != pid or pid == "0" or pid in seen:
        raise ValueError("expected a fresh process")
    if not re.fullmatch("[a-f0-9]{32}",launch) or launch in seen:
        raise ValueError("expected a fresh launch")
    expected = dict(version="0.1.0-check",revision=revision,abi="x86_64",phase=phase,result="PASS")
    envelope = dict(expected,launch=launch,pid=int(pid))

    def unique(items):
        if len(dict(items)) != len(items):
            raise ValueError("duplicate report key")
        return dict(items)

    shapes=[]
    for line in rows:
        try:
            row=json.loads(line,object_pairs_hook=unique)
        except (ValueError,RecursionError):
            shapes.append("invalid")
            continue
        if not isinstance(row,dict):
            shapes.append("non-object")
            continue
        mismatch=[k for k,v in envelope.items() if type(row.get(k)) is not type(v) or row.get(k)!=v]
        shapes.append("match" if not mismatch and len(row)==len(envelope) else f"keys={len(row)} mismatch={mismatch}")
    if shapes!=["match"]:
        raise ValueError(f"{phase} expected one report, got {len(rows)}, shapes={shapes}")
    seen.update((pid,launch))
    return expected
