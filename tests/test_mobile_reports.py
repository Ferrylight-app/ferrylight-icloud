"""Fail closed when even a resealed synthetic report disagrees with the command."""
import copy
import unittest
import sys
sys.path.insert(0,"ci")
import gate
import mobile_reports as m
import base64

def synthetic():
    # A flat, single-colour scan for validator tests only. Never exported as run evidence.
    header=bytes.fromhex("ffd8ffe1007f45786966000049492a0008000000020032010200140000005c00000069870400010000002600000000000000040003900200140000005c00000004900200140000005c00000011900200070000007000000091920200040000003030300000000000323032363a31323a32322032323a30333a3032002b30353a303000ffdb00430001010101010101010101010101010101010101010101010101010101010101010101010101010101010101010101010101010101010101010101010101010101ffdb00430101010101010101010101010101010101010101010101010101010101010101010101010101010101010101010101010101010101010101010101010101010101ffc000110800f0014003012200021101031101ffc40016000003000000000000000000000000000000090affc40014100100000000000000000000000000000000ffda000c03010002000300003f00")
    bits="011000000000"+"000"*3+"011000000000"*2+"000"*6*299
    bits+="1"*(-len(bits)%8)
    scan=int(bits,2).to_bytes(len(bits)//8,"big").replace(b"\xff",b"\xff\x00")
    raw=header+scan+b"\xff\xd9"
    return dict(bytes=len(raw),epoch=1797958982,created=1797958982+86400,data=base64.b64encode(raw).decode())



class Reports(unittest.TestCase):
    def test_strict_reports(self):
        for key in m.REPORTS:
            expected=m.expected(key)
            m.verify(key,expected)
            for field in ("out","err","effects","code"):
                with self.subTest(key=key,field=field), self.assertRaises(ValueError):
                    m.verify(key,dict(expected,**{field:1-expected[field] if field=="code" else "0"*64}))
        for key in m.JSON:
            data=m.fields(key)
            for field in data:
                damaged=copy.deepcopy(data)
                damaged.pop(field)
                with self.assertRaises(ValueError):
                    m.verify(key,m.result(key,damaged))
            for bad in (dict(data,extra="synthetic-secret"),{},None):
                with self.assertRaises(ValueError):
                    m.verify(key,m.result(key,bad))

    def test_bad_image(self):
        proof=synthetic()
        m.image(proof)
        raw=base64.b64decode(proof["data"])
        for attr,value in [("bytes",len(raw)+1),("epoch",0),("created",proof["created"]+1),
                           ("data",base64.b64encode(raw[:21]+b"z"+raw[22:]).decode()),
                           ("data",base64.b64encode(raw[:348]+b"\xc0"+raw[349:]).decode())]:
            with self.assertRaises(ValueError):
                m.image(dict(proof,**{attr:value}))
        for bad in (None, {}, {"bytes":0}, {"bytes":True},{"bytes":2214,"data":"ABCD"}):
            with self.assertRaises(ValueError):
                m.image(bad)


if __name__=="__main__":
    unittest.main()
