import json, sys, collections
from extract import extract
def norm(s): return " ".join(str(s or "").upper().split())
def score(results, truth):  # results: {file: [lines]}, timings: {file: sec}
    agg=collections.defaultdict(lambda: collections.Counter())
    for t in truth:
        e=extract(results[t["file"]], t["kind"]); k=(t["kind"],t["quality"]); a=agg[k]; a["n"]+=1
        allok=True
        for f in ["name","dob","gender","idnum"]:
            if t.get(f) is None: continue
            ok=norm(e.get(f))==norm(t[f]); a[f+"_ok"]+=ok; a[f+"_n"]+=1; allok&=ok
        if t["kind"]=="aadhaar": a["mask_ok"]+= (e.get("full_number_shown")==t["full_number_shown"]); a["mask_n"]+=1
        a["all_ok"]+=allok
    return agg
def report(agg, name, secs):
    print(f"\n== {name} ==  avg {secs:.2f} s/image")
    tot=collections.Counter()
    for q in ["good","typical","poor"]:
        row=[]
        for kind in ["aadhaar","pan","dl","voter","passport"]:
            a=agg[(kind,q)]; tot.update({k:v for k,v in a.items()})
            fields=" ".join(f"{f[0]}{a[f+'_ok']}/{a[f+'_n']}" for f in ["name","dob","gender","idnum"] if a[f+"_n"])
            row.append(f"{kind}: all {a['all_ok']}/{a['n']} ({fields})")
        print(q.ljust(8)," | ".join(row))
    print("TOTAL all-fields-right:",tot["all_ok"],"/",tot["n"]," | per field:",{f:f"{tot[f+'_ok']}/{tot[f+'_n']}" for f in ["name","dob","gender","idnum"]}," | aadhaar full-number detect:",f"{tot['mask_ok']}/{tot['mask_n']}")
