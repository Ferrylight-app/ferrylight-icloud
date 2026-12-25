"""Public noninteractive contract. Optional isolated reference executable stays outside CI."""
from pathlib import Path
import json
import subprocess
import sys
import tempfile

CASES = [
    ["--help"], [], ["unknown"], ["session"], ["session","other"], ["session","login"],
    ["session","login","x"], ["contract-check"], ["contract-check","--upload","missing"], ["login"],
    ["live-check"], ["live-check","--storage"], ["live-check","--albums"], ["live-check","--people"],
    ["live-check","--relogin"], ["live-check","--bad"], ["fixtures"],
]


EXTRA = [
    ["--version"],
    ["help"],
    ["-h"],
    ["session", "--help"],
    ["session", "status"],
    ["session", "login", "--help"],
    ["live-check", "--help"],
    ["contract-check", "--help"],
    ["contract-check", "--session", "missing"],
    ["live-check", "--write", "out"],
    ["live-check", "--storage", "x"],
    ["login", "missing"],
    ["live-check", "--albums", "--people"],
    ["live-check", "--relogin", "--storage"],
    ["session", "logout"],
    ["contract-check", "--session", "missing", "--upload", "missing"],
    ["--help", "x"],
    ["live-check", "--timeline"],
    ["live-check", "--upload", "missing"],
]
EDGES = [["live-check",op,*suffix] for op in ("--album-create","--album-add","--write")
         for suffix in ([],["f"],["f","value"],["f","value","since"],["f","value","since","extra"],
                        ["empty"],["empty","foo"],["abc","--bad"])]


def run(command, args, setup=False):
    with tempfile.TemporaryDirectory() as work:
        path=Path(work)
        if setup:
            (path/"empty").mkdir()
            (path/"invalid").write_bytes(b"{}")
        result=subprocess.run([str(Path(command).resolve(strict=True)),*args],cwd=work,
                              env={"HOME":work,"PATH":"/usr/bin:/bin"},stdin=subprocess.DEVNULL,
                              capture_output=True,timeout=20)
        if setup:
            assert sorted(x.name for x in path.iterdir())==["empty","invalid"]
            assert not list((path/"empty").iterdir()) and (path/"invalid").read_bytes()==b"{}"
        else:
            assert not list(path.iterdir())
        return result.returncode,result.stdout,result.stderr


def shape(result):
    code,out,err=result
    return code,bool(out),bool(err)


def decode_tiles(image):
    """Decode the fixture's baseline 4:2:0 scan including per-channel prediction."""
    scan=image.split(bytes.fromhex("ffda000c03010002000300003f00"),1)[1][:-2]
    assert scan.replace(b"\xff\x00",b"").find(b"\xff")==-1
    bits="".join(f"{n:08b}" for n in scan.replace(b"\xff\x00",b"\xff"))
    index=0
    def read(count):
        nonlocal index
        index+=count
        assert index<=len(bits)
        return int(bits[index-count:index],2)
    dc=[0]*3
    for channel in (0,0,0,0,1,2)*300:
        symbol=read(2)
        assert symbol<3
        width=(0,9,10)[symbol]
        if width:
            value=read(width)
            dc[channel]+=value if value>=1<<(width-1) else value+1-(1<<width)
        assert abs(dc[channel])==256 and read(1)==0
    assert len(bits)-index<8 and not bits[index:].strip("1")


def fixture(binary):
    import re
    from datetime import datetime,timezone
    import time
    with tempfile.TemporaryDirectory() as work:
        root=Path(work)
        def invoke(*args):
            return subprocess.run([str(Path(binary).resolve(strict=True)),"--mobile",*args],
                                  cwd=root,stdin=subprocess.DEVNULL,capture_output=True,timeout=10)
        before=int(time.time())
        p=invoke("fixtures","sample")
        assert p.returncode==0 and not p.stderr
        assert re.fullmatch(rb"ferrylight-live-[0-9]{8}-[0-9]{6}\.jpg\n",p.stdout)
        name=p.stdout.decode().strip()
        created=int(datetime.strptime(name,"ferrylight-live-%Y%m%d-%H%M%S.jpg").replace(tzinfo=timezone.utc).timestamp())
        assert before<=created<=int(time.time())
        dest=root/"sample"
        epoch=dest/"capture-epoch"
        assert epoch.read_bytes()==f"{created-86400}\n".encode()
        image=(dest/name).read_bytes()
        assert image.startswith(b"\xff\xd8\xff\xe1") and image.endswith(b"\xff\xd9")
        assert b"Exif\0\0" in image and b"+05:00\0" in image
        assert bytes.fromhex("ffc000110800f0014003012200021101031101") in image
        assert bytes.fromhex("ffda000c03010002000300003f00") in image
        assert datetime.fromtimestamp(created-86400+18000,timezone.utc).strftime("%Y:%m:%d %H:%M:%S").encode() in image
        decode_tiles(image)
        offset=image.index(bytes.fromhex("ffda000c03010002000300003f00"))+14
        for broken in (image[:-20]+image[-2:],image[:offset]+b"\xc0"+image[offset+1:]):
            try:
                decode_tiles(broken)
            except AssertionError:
                continue
            raise AssertionError("corrupt JPEG accepted")
        (root/"blocked").write_bytes(b"sentinel")
        p=invoke("fixtures","blocked")
        assert p.returncode==1 and not p.stdout and p.stderr==b"Fixture destination must be a private directory\n"
        assert (root/"blocked").read_bytes()==b"sentinel"
        p=invoke("fixtures","another")
        assert p.returncode==0 and not p.stderr
        another=(root/"another"/p.stdout.decode().strip()).read_bytes()
        assert image.split(b"\xff\xda",1)[1]!=another.split(b"\xff\xda",1)[1]
        (root/"alias").symlink_to(dest)
        for arg in ("sample","alias","../untrusted/missing"):
            p=invoke("fixtures",arg)
            assert p.returncode==1 and not p.stdout and arg.encode() not in p.stderr
        assert (dest/name).read_bytes()==image and epoch.read_bytes()==f"{created-86400}\n".encode()
        assert len(list(dest.iterdir()))==2
        for args in (["--write","sample"],["--album-create","folder","title","since"],
                     ["--album-add","album","one","two"],["--album-add","album"]):
            p=invoke("live-check",*args)
            assert p.returncode==2 and not p.stdout and p.stderr.startswith(b"An interactive terminal")
        assert invoke("live-check","--write","missing").stderr.startswith(b"Usage:")
        assert not (root/"missing").exists()
        (dest/"copy.MP4").write_bytes(b"fixture")
        (root/"empty").mkdir()
        for folder,status in (("sample",4),("alias",2),("empty",2),("missing",2)):
            p=invoke("contract-check","--session","missing","--upload",folder)
            assert p.returncode==status and (not p.stderr if status==4 else not p.stdout)
        (dest/"linked.jpg").symlink_to(dest/"copy.MP4")
        assert invoke("contract-check","--session","missing","--upload","sample").returncode==2
        print("PASS offline JPEG fixture, epoch, isolated album commands and no-clobber publication")


if __name__=="__main__":
    assert len(sys.argv) in (2,3)
    fixture(sys.argv[1])
    exact=0
    from observations import MOBILE,observation,save,invocation
    import mobile_pairs
    mobile_pairs.check(sys.argv[1])
    reference=json.loads(Path("tests/mobile_reference.json").read_bytes())
    assert reference["source"]==MOBILE and [r["args"] for r in reference["rows"]]==CASES+EXTRA+EDGES
    for i,args in enumerate(EXTRA+EDGES,start=len(CASES)):
        fixture="edge" if i>=len(CASES)+len(EXTRA) else "empty"
        launch=invocation(["--mobile",*args],fixture)
        result=run(sys.argv[1],["--mobile",*args],i>=len(CASES)+len(EXTRA))
        candidate=observation((*result,[]))
        expected=reference["rows"][i]["result"]
        save(dict(group="mobile_cli",case="argv."+str(i),source=MOBILE,reference=expected,candidate=candidate),reference["rows"][i]["run"],launch)
        assert candidate==expected,i
    for i,args in enumerate(CASES):
        launch=invocation(["--mobile",*args],"empty")
        result=run(sys.argv[1],["--mobile",*args])
        save(dict(group="mobile_cli",case="argv."+str(i),source=MOBILE,
                  reference=reference["rows"][i]["result"],candidate=observation((*result,[]))),reference["rows"][i]["run"],launch)
        expected=(0,True,False) if args==["--help"] else (1 if args==["session","login"] else 2,False,True)
        assert shape(result)==expected
        if args==["--help"]:
            import re
            assert set(re.findall(rb"--[a-z-]+",result[1])) >= {
                b"--write",b"--write-big-video",b"--albums",b"--people",b"--storage",b"--relogin",
                b"--album-create",b"--album-add",b"--session",b"--upload",b"--test-ca",b"--confirm-write"}
            assert result[1]==Path("src/bin/mobile-help.txt").read_bytes()
            for phrase in (b"--profile PROFILE",b"--local-ca CA --port PORT",b"--album-create FOLDER JOB",b"--album-add ALBUM ASSET",
                           b"--write FILE JOB SHA256",b"--write-live JOB JPG SHA256 SLOT MOV SHA256",b"session logout (local only)",
                           b"session login",b"login <session-file>",b"contract-check --session <session-file> [--upload <dir>]",
                           b"--album-create <folderId> <name> [<since>]",b"--album-add <albumId> <assetId>...",
                           b"fixtures <dir>",b"--write <fixtures-dir>",b"Append --confirm-write",b"unavailable"):
                assert phrase in result[1]
        if len(sys.argv)==3:
            baseline=run(sys.argv[2],args)
            assert shape(baseline)==expected
            exact+=int(result==baseline)
    for name in ("missing","session-name","path/to/input"):
        code,out,err=run(sys.argv[1],["--mobile","contract-check","--session",name])
        result=json.loads(out)
        assert not err and code==result["exitCode"]==4 and result["status"]=="reauth_required"
        assert name.encode() not in out
    for name in ("a","b","a"*256):
        for prefix in (["session"],["session","login"],["live-check"],["contract-check"]):
            code,out,err=run(sys.argv[1],["--mobile",*prefix,"never-echo-"+name])
            assert code==2 and not out and err.startswith(b"Usage: ") and b"never-echo" not in err
    if len(sys.argv)==3:
        print(f"Reference matched 17 exit and stream presence checks. Exact streams {exact}/17")
        assert exact==len(CASES)
    else:
        print("PASS 17 noninteractive mobile command exit and stream presence checks")
