"""Verify version sources independently from CLI formatting and output."""
import ast
import hashlib
import json
from pathlib import Path
import subprocess
import tomllib

from observations import UPSTREAM


def metadata(root):
    assert subprocess.check_output(["git","-C",str(root),"rev-parse","HEAD"],text=True).strip()==UPSTREAM
    def source(name):
        raw=subprocess.check_output(["git","-C",str(root),"show",UPSTREAM+":"+name])
        assert raw==(root/name).read_bytes()
        return raw
    project=tomllib.loads(source("pyproject.toml").decode())["project"]
    module=source("src/foundation/__init__.py")
    call,=[n.value for n in ast.parse(module).body if isinstance(n,ast.Assign) and
           any(isinstance(v,ast.Name) and v.id=="version_info" for v in n.targets)]
    assert isinstance(call.func,ast.Name) and call.func.id=="VersionInfo" and not call.args
    return dict(name=project["name"],release=project["version"],revision=UPSTREAM,
                module=hashlib.sha256(module).hexdigest(),
                build={item.arg:ast.literal_eval(item.value) for item in call.keywords})


def verify():
    import foundation
    root=Path(foundation.__file__).resolve().parents[2]
    actual=metadata(root)
    assert actual==json.loads(Path("tests/upstream_build.json").read_bytes())
    assert foundation.version_info._asdict()==actual["build"]
