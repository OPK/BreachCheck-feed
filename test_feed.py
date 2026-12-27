"""Run: python3 test_feed.py   (fixtures are invented, not real advisories)"""
import re, build_feed as b
def grams(texts):
    out=set()
    for t in texts:
        w=[x for x in re.split(r"[^a-z0-9]+",t.lower()) if x]
        for i in range(len(w)):
            for n in range(1,6):
                if i+n<=len(w): out.add("".join(w[i:i+n]))
    return out
def match(feed,*texts):   # same rules as the app
    g=grams(texts); hits=[]
    for e in feed["entries"]:
        found=[m for m in e["models"] if m["m"] in g and (m["solo"] or e["vendor"] in g)]
        if found:
            m=max(found,key=lambda m:len(m["m"])); hits.append((e["id"],m["m"],m["fixed"]))   # most specific model
    return hits
def kv(i,vendor,product): return dict(cveID=i,vendorProject=vendor,product=product,vulnerabilityName="t",requiredAction="a")
def cpe(p,v,n,**k): return dict(criteria=f"cpe:2.3:{p}:{v}:{n}:*:*:*:*:*:*:*:*",**k)
def rec(*c): return dict(configurations=[dict(nodes=[dict(cpeMatch=list(c))])])
kev=dict(catalogVersion="x",vulnerabilities=[kv("CVE-1","D-Link","Multiple Routers"),kv("CVE-2","Acme","R7"),
  kv("CVE-3","TP-Link","Archer ZZ9 Router"),kv("CVE-4","Microsoft","Windows 10x64")])
nvd={"CVE-1":rec(cpe("o","dlink","dir\\-999x_firmware",versionEndExcluding="1.2"),cpe("h","dlink","dir\\-999x")),
     "CVE-2":rec(cpe("h","acme","r7x")),
     "CVE-4":rec(cpe("o","microsoft","windows_10"))}
b.watchlist=lambda: [dict(id="W1",kind="preinfected",vendor="",models=[b.model(m,solo=True) for m in ("ZZ96Q","ZZ96Q_PRO")]),
                     dict(id="W2",kind="chipset",vendor="",models=[b.model("QH-XB999N",solo=True)])]
f=b.build(kev,nvd)
assert match(f,"D-Link DIR-999X")==[("CVE-1","dir999x","1.2")]
assert match(f,'Basic realm="DIR-999X"')            # brand missing, model distinctive
assert not match(f,"DIR-999")                        # near miss
assert not match(f,"R7X speaker") and match(f,"Acme R7X")  # short model needs brand
assert match(f,"TP-Link ZZ9") == [] and any(e["id"]=="CVE-3" for e in f["entries"]) is False  # 3-char token dropped
assert not any(e["id"]=="CVE-4" for e in f["entries"])     # not hardware
assert match(f,"ZZ96Q")[0][0]=="W1" and match(f,"ZZ96Q_PRO")[0][1]=="zz96qpro"
assert not match(f,"ZZ96Quantum") and not match(f,"Living Room TV","Smart TV")
assert match(f,"LE_QH-XB999N")[0][0]=="W2"
print("all feed tests passed")
