"""Reproduce the MIT-licensed icloudpd parser metadata from the pinned source.
No parser invocation, engine execution, captured output or environment expansion.
"""
import argparse
import json
from pathlib import Path
import sys
import icloudpd.cli as cli


def schema():
    groups={}
    for name,add in (("GLOBAL",cli.add_global_options),("COMMON",cli.add_options_for_user),("USER",cli.add_user_option)):
        parser=add(argparse.ArgumentParser(add_help=False,allow_abbrev=False))
        actions=[]
        for item in parser._actions:
            options=dict(flags=item.option_strings,dest=item.dest,help=item.help)
            if item.nargs==0:
                options["action"]="store_true"
            elif isinstance(item,argparse._AppendAction):
                options["action"]="append"
            else:
                assert isinstance(item,argparse._StoreAction)
            for attr in ("choices","metavar","default"):
                v=getattr(item,attr)
                if v is not None and (attr!="default" or "%(default)" in item.help):
                    options[attr]=v
            actions.append(options)
        groups[name]=actions
    return json.dumps(groups,indent=2,ensure_ascii=True)+"\n"


if __name__=="__main__":
    if sys.argv[1:]==["--verify"]:
        assert schema()==Path("clients/options.json").read_text()
    else:
        sys.stdout.write(schema())
