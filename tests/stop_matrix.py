"""Stop the disposable Linux child between renameat2 and directory sync."""
import secrets
import stat
import subprocess
import tempfile
from pathlib import Path


def snapshot(folder):
    result = {}
    for path in folder.iterdir():
        info = path.lstat()
        assert stat.S_ISREG(info.st_mode) and info.st_nlink == 1
        result[path.name] = (info.st_dev, info.st_ino, info.st_nlink, path.read_bytes())
    assert len({v[:2] for v in result.values()}) == len(result)
    return result


def exercise(folder, chosen, attempt, apply, restore, trace):
    initial = snapshot(folder)
    labels = {v[:2]: k for k, v in initial.items()}
    assert {k: initial[k][-1] for k in chosen} == chosen
    rows = []
    with tempfile.TemporaryDirectory(dir=folder.parent) as work:
        hook = Path(work).resolve() / "stop.so"
        subprocess.run(["rustc", "--edition", "2021", "--crate-type", "cdylib", "-C", "panic=abort",
                        "-C", "opt-level=s", Path(__file__).with_name("support") / "stop.rs", "-o", hook], check=True)

        def observe():
            now = snapshot(folder)
            assert sorted(now.values()) == sorted(initial.values())
            held = []
            for key, entry in now.items():
                original = labels[entry[:2]]
                if key != original:
                    assert key.startswith(".hold-") and original in chosen
                    held.append(original)
            return sorted(held)

        def step(action, stop=0, conflict=False, repeat=False):
            args = restore if action == "restore" else apply
            status = 247 if stop else int(conflict or repeat)
            before = snapshot(folder)
            extras = dict(LD_PRELOAD=str(hook), FL_STOP_MOVE=str(stop)) if stop else {}
            ident, code, writes, reply = attempt(args, status, inject=extras)
            calls = trace()
            assert not any(path == "modify" for _, path, _ in calls)
            if conflict or repeat:
                assert before == snapshot(folder)
            if not status:
                assert reply["stage"] == ("restored-local" if action == "restore" else "quarantined")
            return dict(id=ident, action=action, stop=stop, status=code, held=observe(),
                        calls=calls, preserved=True, writes=writes)

        def block(steps):
            key = observe()[0]
            target = folder / key
            with target.open("xb") as out:
                out.write(secrets.token_bytes(125))
            entry = snapshot(folder)[key]
            initial[key + ".foreign"] = entry
            labels[entry[:2]] = key
            steps.append(step("restore", conflict=True))
            target.rename(Path(work) / ("saved-" + secrets.token_hex(8)))
            del labels[entry[:2]]
            del initial[key + ".foreign"]

        n = len(chosen)
        for conflicts in (False, True):
            for point in range(1, n + int(not conflicts)):
                assert snapshot(folder) == initial
                steps = [step("apply", point)]
                assert len(steps[-1]["held"]) == point
                steps.append(step("apply"))
                complete = snapshot(folder)
                steps.append(step("apply"))
                assert complete == snapshot(folder) and steps[-1]["held"] == sorted(chosen)
                steps.append(step("restore", point))
                assert len(steps[-1]["held"]) == n - point
                if conflicts:
                    block(steps)
                steps.append(step("restore"))
                assert snapshot(folder) == initial
                steps.append(step("restore", repeat=True))
                steps.append(step("apply", point))
                assert len(steps[-1]["held"]) == point
                if conflicts:
                    block(steps)
                steps.append(step("restore"))
                assert snapshot(folder) == initial
                rows.append(dict(conflicts=conflicts, point=point, steps=steps))
    return rows
