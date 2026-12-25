import unittest
from copy import deepcopy
from paired import control_tail, choose, audit, TEMPLATE, validate, EXPECTED, METRICS, PAIRS, ROUNDS, assess, summarize


def case(loss=0):
    row = dict(left=dict(metrics=[100]*5), right=dict(metrics=[100+loss]*3+[100-loss, 100]))
    return summarize([row]*PAIRS)


class Controls(unittest.TestCase):
    def test_each_budget(self):
        for metric in METRICS:
            for loss, status in [(10, 0), (11, 1)]:
                summary = {k: case() for k in ROUNDS}
                for key in ROUNDS[1:]:
                    summary[key][metric]["delta"] = loss / (-100 if metric == "pages_per_second" else 100)
                self.assertEqual(assess(summary)[0], status)
                summary["control"][metric]["spread"] = .101
                self.assertEqual(assess(summary)[0], 2)

    def test_burst_report_keeps_both_sides_and_ties(self):
        item=dict(metrics=[100]*5,preemptions=1,minor_faults=2,major_faults=0,samples=[100]*4950+[120]*50)
        rows=[dict(order=["right","left"],left=item,right=dict(item,samples=item["samples"][::-1]))]
        before=deepcopy(rows)
        right,left=control_tail(rows)
        self.assertEqual((right["side"],right["above"]),("right",[50]+[0]*9))
        self.assertEqual((left["side"],left["above"]),("left",[0]*9+[50]))
        self.assertEqual(before,rows)

    def test_process_time_excludes_parent_decode(self):
        from unittest.mock import patch
        import paired
        data = dict(samples=[100]*5000, metrics=[100,100,100,10000000,4000], peak_KiB=4000, digest=EXPECTED)
        raw = paired.json.dumps(data).encode()
        now = 0
        loads = paired.json.loads

        def decode(value):
            nonlocal now
            now += 900
            return loads(value)

        def child(*args, **kwargs):
            nonlocal now
            now += 100
            return raw

        with (patch.object(paired.time, "monotonic_ns", lambda: now),
              patch.object(paired.subprocess, "check_output", child),
              patch.object(paired.json, "loads", decode)):
            result = paired.measure("synthetic")
        self.assertEqual(result["elapsed_ns"], 100)
        self.assertEqual(result["samples"], data["samples"])
        self.assertEqual(result["metrics"], data["metrics"])

    def test_raw(self):
        data = dict(samples=[100]*5000, metrics=[100,100,100,10000000,4000], peak_KiB=4000, digest=EXPECTED)
        validate(data)
        for i in range(5):
            metrics = data["metrics"].copy()
            metrics[i] += 1
            with self.assertRaises(ValueError):
                validate(dict(data, metrics=metrics))

    def test_full_report_is_recomputed(self):
        measurement = dict(preemptions=0, minor_faults=1, major_faults=0, elapsed_ns=1000000, cpu_ns=990000, samples=[100]*5000, metrics=[100, 100, 100, 10000000, 4000], peak_KiB=4000, digest=EXPECTED)
        rounds = {key: [dict(left=measurement, right=measurement,
                             order=["left", "right"] if i % 2 == 0 else ["right", "left"])
                        for i in range(PAIRS)] for key in ROUNDS}
        report = dict(template=TEMPLATE, expected=EXPECTED, samples=5000, warmup=500, rust="rustc 1.91.1 (test)",
                      arch="x86_64", binaries=["a"*64, "b"*64], cpu=0, rounds=rounds,
                      summary={k: summarize(rows) for k, rows in rounds.items()}, outcome="pass", reasons=[])
        middle = deepcopy(report)
        for group in middle["rounds"].values():
            for row in group:
                row["order"].reverse()
        def bundle(item):
            return dict(series=[item,middle,report],statuses=[0,0,0], preflight=dict(cpu=0,seconds=[3,5],affinity=[0],
                        machine=dict(model="test",kernel="test",allowed=[0],quota="max",siblings="0"),before={"0":[0]*8},after={"0":[1]*8}))
        audit(bundle(report))
        for key in ("machine","affinity","seconds"):
            bad=bundle(report)
            del bad["preflight"][key]
            with self.assertRaises(ValueError):
                audit(bad)
        with self.assertRaises(ValueError):
            audit(dict(series=[report],statuses=[0]))
        with self.assertRaises(ValueError):
            audit({**bundle(report), "series":[report]*3})
        for key, value in (("summary", {}), ("warmup", 0), ("expected", "bad"), ("outcome", "inconclusive")):
            with self.assertRaises(ValueError):
                audit(bundle({**report, key:value}))
        rounds["control"][0]["order"].reverse()
        with self.assertRaises(ValueError):
            audit(bundle(report))
        for key in ("machine","affinity","seconds"):
            bad=bundle(report)
            del bad["preflight"][key]
            with self.assertRaises(ValueError):
                audit(bad)
        rounds["control"][0]["order"].reverse()
        rounds["repeat"].pop()
        with self.assertRaises(ValueError):
            audit(bundle(report))
        for key in ("machine","affinity","seconds"):
            bad=bundle(report)
            del bad["preflight"][key]
            with self.assertRaises(ValueError):
                audit(bad)

    def test_cpu_preflight(self):
        before = {"2":[0]*8, "10":[0]*8}
        after = {"2":[1]*8, "10":[1]*8}
        self.assertEqual(choose(before,after),"10")
        after["10"][7] = 100
        self.assertEqual(choose(before,after),"2")
        with self.assertRaises(ValueError):
            choose(before,before)
        with self.assertRaises(ValueError):
            choose(before,{})

    def test_decisions(self):
        clean = {k: case() for k in ROUNDS}
        self.assertEqual(assess(clean), (0, []))
        self.assertEqual(assess(dict(clean, control=case(11)))[0], 2)
        self.assertEqual(assess(dict(clean, repeat=case(11)))[0], 2)
        self.assertEqual(assess(dict(clean, candidate=case(10), repeat=case(10)))[0], 0)
        both = dict(clean, candidate=case(11), repeat=case(11))
        self.assertEqual(assess(both), (1, list(METRICS[:4])))
        self.assertEqual(assess(dict(both, control=case(15)))[0], 2)
        with self.assertRaises(ValueError):
            summarize([])


if __name__ == "__main__":
    unittest.main()
