"""Unsupported arguments must fail without opening a session or writing output."""
import sys
from pathlib import Path
import tempfile,subprocess,os
with tempfile.TemporaryDirectory() as root:
    home=Path(root)
    env=dict(PATH=str(home),HOME=root,DBUS_SESSION_BUS_ADDRESS='unix:path='+root+'/no-socket')
    cases=0
    rows=[row for row in Path('docs/options.md').read_text().splitlines() if row.startswith('options_set_exif_datetime ') or row.endswith((' | fixture mirror subset', ' | fixture automation subset', ' | fixture retention subset'))]
    for row in rows:
        key,aliases,contract,_=row.split(' | ')
        for alias in aliases.split():
            for binary,args in [('cloud',['--test-ca',str(home/'not-a-ca')]),('fetch',['--allow-loopback','--session',str(home/'no-session'),'-d',root])]:
                if binary=="fetch" and alias=="--set-exif-datetime":continue
                value=[] if "action='store_true'" in contract else ['synthetic-invalid-argument']
                if binary=="fetch" and alias=="--keep-unicode-in-filenames":
                    value=[alias]
                proc=subprocess.run([str((Path(sys.argv[1])/('ferrylight-'+binary)).absolute()),'-u','fixture-test',*args,alias,*value],env=env,capture_output=True,timeout=3)
                assert proc.returncode==2 and not proc.stdout and proc.stderr==b'Invalid arguments\n',(binary,alias,proc.returncode)
                assert not list(home.iterdir())
                cases+=1
    assert len(rows)==29 and cases==59
    print("PASS 59 native flag rejections with no output files or vault")
