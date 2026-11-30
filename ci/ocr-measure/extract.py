# Engine-agnostic field extraction: input = list of text lines (top-to-bottom). Prototype of the product logic.
import re
D2L={'0':'O','1':'I','5':'S','8':'B','2':'Z','6':'G'}; L2D={'O':'0','D':'0','Q':'0','I':'1','L':'1','S':'5','B':'8','Z':'2','G':'6','T':'7'}
def fix(s, pat):  # pat: 'A'=letter, '9'=digit
    return "".join((L2D.get(c,c) if p=='9' else D2L.get(c,c)) for c,p in zip(s,pat))
def mrz(lines):
    L=[re.sub(r"\s","",l).upper().replace("«","<") for l in lines]
    l1=next((l for l in L if l.startswith("P<IND") or l.startswith("P<1ND")),None)
    l2=next((l for l in L if re.match(r"^[A-Z0-9<]{9}\d[A-Z<]{3}\d{6}",fix(l[:19],"A99999999" "9AAA999999") if len(l)>=19 else "")),None)
    if not (l1 and l2): return {}
    names="".join(D2L.get(c,c) for c in l1[5:]).split("<<",1); sur=names[0].replace("<"," ").strip(); giv=names[1].split("<<")[0].replace("<"," ").strip() if len(names)>1 else ""
    l2=fix(l2[:9],"A99999999")+fix(l2[9:10],"9")+l2[10:13]+fix(l2[13:20],"9999999")+fix(l2[20:21],"A")+l2[21:]
    def cd(s):
        v=lambda c:int(c) if c.isdigit() else (0 if c=='<' else ord(c)-55)
        return str(sum(v(c)*w for c,w in zip(s,[7,3,1]*20))%10)
    ok = cd(l2[0:9])==l2[9] and cd(l2[13:19])==l2[19]
    y,m,d=int(l2[13:15]),l2[15:17],l2[17:19]; y=y+1900 if y>30 else y+2000
    return dict(name=f"{giv} {sur}".strip(), idnum=l2[0:9].rstrip("<"), dob=f"{d}/{m}/{y}", gender={"M":"MALE","F":"FEMALE"}.get(l2[20]), mrz_ok=ok)
def extract(lines, kind_hint=None):
    lines=[l.strip() for l in lines if l.strip()]; up=[l.upper() for l in lines]; text="\n".join(up); out={}
    kind=("passport" if "PASSPORT" in text or any(u.replace(" ","").startswith("P<") for u in up) else "pan" if "INCOME TAX" in text or "PERMANENT ACCOUNT" in text
          else "dl" if "DRIVING" in text or "DL NO" in text else "voter" if "ELECTION" in text else "aadhaar")
    kind=kind_hint or kind; out["kind"]=kind
    if kind=="passport":
        m=mrz(lines)
        if m: out.update(m); return out
    m=re.search(r"\b(\d{2})\s?[/\-.]\s?(\d{2})\s?[/\-.]\s?(\d{4})\b",text)
    if m: out["dob"]=f"{m[1]}/{m[2]}/{m[3]}"
    g=re.search(r"\b(FEMALE|MALE)\b",text) or re.search(r"\bSEX\s*:?\s*([MF])\b",text)
    if g: out["gender"]={"M":"MALE","F":"FEMALE"}.get(g[1],g[1])
    T=text.replace(" ","")
    if kind=="aadhaar":
        m=re.search(r"([0-9X]{4})\s?([0-9X]{4})\s?(\d{4})(?!\d)",text.replace("×","X"))
        if m: out["idnum"]=m[3]; out["full_number_shown"]=bool(re.fullmatch(r"\d{4}",m[1]) and re.fullmatch(r"\d{4}",m[2]))
        i=next((k for k,u in enumerate(up) if re.search(r"\d{2}[/\-.]\d{2}[/\-.]\d{4}",u)),None)
        if i: out["name"]=next((lines[k] for k in range(i-1,-1,-1) if re.fullmatch(r"[A-Za-z .]{3,}",lines[k]) and "GOVERNMENT" not in up[k]),None)
    else:
        pats=dict(pan=(r"[A-Z0-9]{5}[0-9OILSBZGDT]{4}[A-Z0-9]","AAAAA9999A"),dl=(r"[A-Z0-9]{2}[0-9OILSBZGDT]{13}","AA9999999999999"),
                  voter=(r"[A-Z0-9]{3}[0-9OILSBZGDT]{7}","AAA9999999"),passport=(r"[A-Z0-9][0-9OILSBZGDT]{7}","A9999999"))
        p,shape=pats[kind]
        cands=[fix(c,shape) for c in re.findall(r"(?<![A-Z0-9])"+p+r"(?![A-Z0-9])",T)] if kind!="dl" else [fix(c,shape) for c in re.findall(r"DLNO:?("+p+")",T)]
        if kind=="dl" and not cands: cands=[fix(c,shape) for c in re.findall(p,T)]
        cands=[c for c in cands if re.fullmatch(shape.replace("A","[A-Z]").replace("9",r"\d"),c)]
        if cands: out["idnum"]=cands[0]
        for k,u in enumerate(up):
            if re.search(r"(FATHER|S/D/W|GIVEN|SURNAME)",u): continue
            mm=re.match(r"^NAME\s*[:.]?\s*(.*)$",u)
            if mm:
                v=lines[k][len(lines[k])-len(mm[1]):].strip() if mm[1] else (lines[k+1] if k+1<len(lines) else "")
                out["name"]=v.strip(" :"); break
        if kind=="passport":
            s=next((re.sub(r"(?i)^surname\s*:?\s*","",l) for l in lines if l.upper().startswith("SURNAME")),"")
            gv=next((re.sub(r"(?i)^given\s*names?\s*:?\s*","",l) for l in lines if l.upper().startswith("GIVEN")),"")
            out["name"]=f"{gv} {s}".strip()
    if not out.get("name") and out.get("idnum"):  # label lost: first plain-letters line after the ID line
        LABELS=("NAME","FATHER","DATE","BIRTH","GENDER","SEX","VALID","DEPARTMENT","INDIA","ACCOUNT","NUMBER")
        i=next((k for k,u in enumerate(up) if out["idnum"][:4] in fix(u.replace(" ",""),"A"*0+u.replace(" ","")) or out["idnum"][-4:] in u.replace(" ","")),None)
        if i is not None:
            out["name"]=next((lines[k] for k in range(i+1,len(lines)) if re.fullmatch(r"[A-Za-z .]{3,}",lines[k]) and not any(w in up[k] for w in LABELS)),None)
    return out
