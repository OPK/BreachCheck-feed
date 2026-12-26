#!/usr/bin/env python3
"""Build feed.json: CISA KEV (exploited flaws) + NVD (affected hardware models) + watchlist.json.
Standard library only.  Usage: python3 build_feed.py [--offline]"""
import json, os, re, sys, time, urllib.request
from datetime import datetime, timezone
from pathlib import Path

HERE = Path(__file__).parent
OUT = HERE / "feed.json"
KEV = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
KEV_MIRROR = "https://raw.githubusercontent.com/cisagov/kev-data/main/known_exploited_vulnerabilities.json"
NVD = "https://services.nvd.nist.gov/rest/json/cves/2.0?hasKev&resultsPerPage=2000&startIndex="
# Used only when NVD lists no hardware for an entry.
IOT_VENDORS = {"dlink","tplink","netgear","zyxel","tenda","totolink","asus","linksys","draytek","dasan",
  "hikvision","dahua","qnap","synology","ubiquiti","mikrotik","realtek","fourfaith","edimax","reolink",
  "tbk","avtech","axis","wavlink","ruckus","huawei","zte","sierrawireless","geovision","nuuo","belkin",
  "yealink","digiever","raisecom","arcadyan","sonos","wyze","tplinksystems"}

def norm(s): return re.sub(r"[^a-z0-9]", "", s.lower())

def distinctive(m):
    """Safe to match without also seeing the brand name?"""
    return (len(m) >= 5 and re.search(r"[a-z]", m) and re.search(r"\d", m) is not None) or len(m) >= 12

def model(name, fixed=None, solo=None):
    m = norm(name)
    return {"m": m, "fixed": fixed, "solo": bool(distinctive(m)) if solo is None else solo}

def get(url):
    headers = {"User-Agent": "BreachCheck-feed/1.0"}
    if "nvd.nist.gov" in url and os.environ.get("NVD_API_KEY"):
        headers["apiKey"] = os.environ["NVD_API_KEY"]
    for attempt in range(4):
        try:
            with urllib.request.urlopen(urllib.request.Request(url, headers=headers), timeout=90) as r:
                return json.load(r)
        except Exception as e:
            print(f"  attempt {attempt+1} failed: {e}", file=sys.stderr)
            time.sleep(8 * (attempt + 1))
    raise RuntimeError(f"could not fetch {url}")

def fetch_kev():
    try: return get(KEV)
    except RuntimeError: return get(KEV_MIRROR)

def fetch_nvd():
    out, start = {}, 0
    while True:
        page = get(NVD + str(start))
        for v in page["vulnerabilities"]: out[v["cve"]["id"]] = v["cve"]
        start += len(page["vulnerabilities"])
        if start >= page["totalResults"] or not page["vulnerabilities"]: return out
        time.sleep(7)  # stay under NVD's public rate limit

def hardware(cve):
    """{(vendor, model): fixed firmware version or None} from an NVD record."""
    hw, fixed = {}, {}
    for conf in cve.get("configurations", []):
        for node in conf.get("nodes", []):
            for c in node.get("cpeMatch", []):
                p = [re.sub(r"\\(.)", r"\1", x) for x in re.split(r"(?<!\\):", c["criteria"])]
                if len(p) < 5: continue
                part, vendor, product = p[2], p[3], p[4]
                if part == "h":
                    hw[(vendor, norm(product))] = product
                elif part == "o" and c.get("versionEndExcluding"):
                    k = (vendor, norm(re.sub(r"_firmware$", "", product)))
                    # Several branches can have different fixes; don't pick one and mislead.
                    v = c["versionEndExcluding"]
                    fixed[k] = v if fixed.get(k, v) == v else None
    return {k: (name, fixed.get(k)) for k, name in hw.items()}

def exploited(kev, nvd):
    for v in kev["vulnerabilities"]:
        cve = v["cveID"]
        base = {"kind": "exploited", "title": v["vulnerabilityName"], "detail": v["requiredAction"],
                "url": f"https://nvd.nist.gov/vuln/detail/{cve}"}
        by_vendor = {}
        for (vendor, _), (name, fix) in hardware(nvd.get(cve, {})).items():
            by_vendor.setdefault(vendor, []).append(model(name, fix))
        if not by_vendor and norm(v["vendorProject"]) in IOT_VENDORS:
            toks = [t for t in re.findall(r"[A-Za-z0-9][\w-]*", v["product"])
                    if re.search(r"\d", t) and re.search(r"[A-Za-z]", t) and len(norm(t)) >= 4]
            if toks: by_vendor[v["vendorProject"]] = [model(t) for t in toks]
        for vendor, models in by_vendor.items():
            yield {**base, "id": cve, "vendor": norm(vendor), "models": [m for m in models if len(m["m"]) >= 3]}

def watchlist():
    for e in json.loads((HERE / "watchlist.json").read_text())["entries"]:
        yield {**e, "vendor": norm(e["vendor"]), "models": [model(m, solo=True) for m in e["models"]]}

def build(kev, nvd):
    entries = list(watchlist())
    if kev: entries += [e for e in exploited(kev, nvd) if e["models"]]
    return {"generated": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "kevVersion": kev["catalogVersion"] if kev else None, "entries": entries}

def main():
    offline = "--offline" in sys.argv
    kev = None if offline else fetch_kev()
    nvd = {} if offline else fetch_nvd()
    feed = build(kev, nvd)
    if OUT.exists() and not offline:
        old = len(json.loads(OUT.read_text())["entries"])
        if len(feed["entries"]) < old * 0.7:
            sys.exit(f"Refusing to publish: {old} entries shrank to {len(feed['entries'])}. Source may be broken.")
    OUT.write_text(json.dumps(feed, separators=(",", ":")))
    print(f"{len(feed['entries'])} entries, {sum(len(e['models']) for e in feed['entries'])} models")

if __name__ == "__main__": main()
