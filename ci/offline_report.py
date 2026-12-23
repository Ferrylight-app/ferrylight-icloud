"""Validate exactly one OfflineCheck report from each fresh process."""
import json


def check(rows, pid, seen, phase, revision):
    if not pid.isascii() or not pid.isdecimal() or str(int(pid)) != pid or pid == "0" or pid in seen:
        raise ValueError("expected a fresh process")
    if len(rows) != 1:
        raise ValueError(f"{phase} expected one report, got {len(rows)}")

    def unique(items):
        if len(dict(items)) != len(items):
            raise ValueError("duplicate report key")
        return dict(items)

    result = json.loads(rows[0], object_pairs_hook=unique)
    if result != dict(version="0.1.0-check",revision=revision,abi="x86_64",phase=phase,result="PASS"):
        raise ValueError("unexpected offline result")
    seen.add(pid)
    return result
