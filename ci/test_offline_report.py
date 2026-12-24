import json
import unittest
from offline_report import check


class Launch(unittest.TestCase):
    def test_restart(self):
        rev = "a"*40
        row = dict(version="0.1.0-check",revision=rev,abi="x86_64",phase="initial",result="PASS",pid=101,launch="b"*32)
        seen = set()
        first = json.dumps(row)
        check([first],"101",seen,"initial",rev,row["launch"])
        second=dict(row,phase="reopened",pid=102,launch="c"*32)
        fresh=json.dumps(second)
        for pid, rows in (("101",[fresh]),("102",[first]),("102",[]),("102",[fresh,fresh]),
                          ("102",[fresh.replace(rev,"b"*40)]),("102",['{"phase":"initial",'+fresh[1:]]),
                          ("102",[json.dumps(dict(second,phase="initial"))]),("102",[json.dumps(dict(second,pid=101))]),
                          ("102",[json.dumps(dict(second,launch=row["launch"]))]),("102",[fresh,'{"private":"canary"}'])):
            with self.subTest(pid=pid,rows=rows), self.assertRaises(ValueError) as error:
                check(rows,pid,seen,"reopened",rev,second["launch"])
            self.assertNotIn("canary",str(error.exception))
            if len(rows)==2:
                self.assertIn("got 2, shapes=['match',",str(error.exception))
        with self.assertRaises(ValueError):
            check([fresh],"102",seen,"reopened",rev,row["launch"])
        check([fresh],"102",seen,"reopened",rev,second["launch"])
        self.assertEqual(seen,{"101","102",row["launch"],second["launch"]})


if __name__ == "__main__":
    unittest.main()
