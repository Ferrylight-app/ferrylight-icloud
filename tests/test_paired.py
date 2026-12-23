import unittest
from paired import validate, EXPECTED, METRICS, PAIRS, ROUNDS, assess, summarize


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

    def test_raw(self):
        data = dict(samples=[100]*5000, metrics=[100,100,100,10000000,4000], peak_KiB=4000, digest=EXPECTED)
        validate(data)
        for i in range(5):
            metrics = data["metrics"].copy()
            metrics[i] += 1
            with self.assertRaises(ValueError):
                validate(dict(data, metrics=metrics))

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
