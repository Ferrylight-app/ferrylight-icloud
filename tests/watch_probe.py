"""Measure scheduler decisions independently of the real TLS/vault run."""
import contextlib
import importlib.util
import io
import logging
from pathlib import Path
from types import SimpleNamespace
import time
from unittest.mock import patch

from observations import observation


def experiment(interval, epoch):
    from pinned_engine import oracle
    import icloudpd.base as engine
    import tempfile
    spec=importlib.util.spec_from_file_location("adapter",Path("clients/automation.py"))
    adapter=importlib.util.module_from_spec(spec)
    spec.loader.exec_module(adapter)
    results=[]
    for side in ("reference","candidate"):
        elapsed=0
        attempts=[]
        waits=[]
        def attempt():
            attempts.append(elapsed)
            if len(attempts)>3:
                raise AssertionError("extra attempt")
            return len(attempts)==1
        def sleep(seconds):
            nonlocal elapsed
            assert seconds==1
            if len(attempts)==3:
                raise KeyboardInterrupt
            elapsed+=seconds
            waits.append(seconds)
        if side=="reference":
            def login(seen):
                if attempt():
                    raise engine.PyiCloudFailedLoginException("unavailable")
            clock=SimpleNamespace(sleep=sleep,time=lambda:epoch+elapsed,monotonic=lambda:elapsed)
            with tempfile.TemporaryDirectory() as work, patch.object(engine,"time",clock), \
                    patch.object(logging.Formatter,"converter",staticmethod(lambda _:time.gmtime(epoch+elapsed))):
                code,out,err,seen,_=oracle(["-d",work,"--dry-run","--no-progress-bar",
                    "--password-provider","keyring","--watch-with-interval",str(interval)],failure=login)
                assert seen.count("index")==2 and not list(Path(work).iterdir())
        else:
            profile=SimpleNamespace(webui_api=False,no_progress_bar=True,log_level="error",
                                    watch_with_interval=interval,username="alice",directory="unused")
            def sync(cmd,env,feed):
                return "retry" if attempt() else "idle"
            feed=adapter.Feed()
            def wait(seconds):
                nonlocal elapsed
                assert type(seconds) is int and seconds>0
                if len(attempts)==3:
                    feed.stop.set()
                    return True
                elapsed+=seconds
                waits.append(seconds)
                return False
            clock=SimpleNamespace(monotonic=lambda:elapsed,strftime=lambda fmt:time.strftime(fmt,time.gmtime(epoch+elapsed)))
            with patch.object(adapter,"time",clock),patch.object(adapter,"sync_once",sync), \
                    patch.object(adapter,"Feed",return_value=feed),patch.object(feed.resume,"wait",wait), \
                    contextlib.redirect_stdout(io.StringIO()) as stdout,contextlib.redirect_stderr(io.StringIO()) as stderr:
                code=adapter.watch(profile,[(profile,{},[])],None)
                assert feed.snapshot["cycles"]==2
                out,err=stdout.getvalue(),stderr.getvalue()
        assert code==130 and attempts==[0,interval,2*interval] and sum(waits)==2*interval
        results.append(dict(starts=attempts,waits=waits,elapsed=elapsed,streams=observation((code,out,err,[]))))
    assert results[0]["streams"]==results[1]["streams"]
    return results


def probes():
    return [experiment(interval,epoch) for interval,epoch in ((1,1700000000),(3,1735689599))]
