import copy
import unittest
from budget import audit

class Budget(unittest.TestCase):
    def setUp(self):
        from budget import BASE
        self.data=dict(version=2,memory={k:dict(beforeKiB=90,peakKiB=100,calls=250) for k in "AB"},revision="a"*40,base=BASE,abi="x86_64",warmup=50,samples=200,
                       peakKiB=100,series=[[["B" if i>=12 and (i//2+s+i)%2 else "A",[1000]*200]
                                          for i in range(36)] for s in range(3)])

    def test_decisions(self):
        def status():
            return audit(self.data,"a"*40,"x86_64")["status"]
        self.assertEqual(status(),"pass")
        for row in self.data["series"][0]:
            if row[0]=="B":
                row[1]=[1200]*200
        self.assertEqual(status(),"regression")
        self.data["series"][0][0][1]=[3000]*200
        self.assertEqual(status(),"inconclusive")

    def test_substitutions(self):
        for change in (lambda d:d["memory"].pop("B"),lambda d:d["memory"]["A"].update(calls=249),
                       lambda d:d["memory"]["A"].update(peakKiB=80),lambda d:d["memory"]["B"].update(beforeKiB=True),
                       lambda d:d.update(revision="b"*40),lambda d:d.update(abi="arm64-v8a"),
                       lambda d:d.update(peakKiB=0),lambda d:d["series"].pop(),
                       lambda d:d["series"][0][0][1].pop(),lambda d:d["series"][1][1][1].__setitem__(1,False),
                       lambda d:d["series"][2].__setitem__(12,["B",[1]*200])):
            data=copy.deepcopy(self.data)
            change(data)
            with self.assertRaises(ValueError):
                audit(data,"a"*40,"x86_64")

if __name__=="__main__":
    unittest.main()
