import json
import unittest
from offline_report import check


class Launch(unittest.TestCase):
    def test_restart(self):
        rev = "a"*40
        row = dict(version="0.1.0-check",revision=rev,abi="x86_64",phase="initial",result="PASS")
        seen = set()
        first = json.dumps(row)
        check([first],"101",seen,"initial",rev)
        fresh = json.dumps(dict(row,phase="reopened"))
        for pid, rows in (("101",[fresh]),("102",[first]),("102",[]),("102",[fresh,fresh]),
                          ("102",[fresh.replace(rev,"b"*40)]),("102",['{"phase":"initial",'+fresh[1:]])):
            with self.subTest(pid=pid,rows=rows), self.assertRaises(ValueError):
                check(rows,pid,seen,"reopened",rev)
        check([fresh],"102",seen,"reopened",rev)
        self.assertEqual(seen,{"101","102"})


if __name__ == "__main__":
    unittest.main()
