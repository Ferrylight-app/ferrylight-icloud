import unittest
from paired import METRICS, PAIRS, ROUNDS, assess, summarize


def case(loss=0):
    row = dict(left=dict(metrics=[100]*5), right=dict(metrics=[100+loss]*3+[100-loss, 100]))
    return summarize([row]*PAIRS)


class Controls(unittest.TestCase):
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
