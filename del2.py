import csv
from collections import defaultdict, Counter
from pathlib import Path

IN_FILE = "network_incidents.csv"

# Hjälpfunktioner
def parse_sek_sv(s):
    """Svensk valuta '1 234,50' -> 1234.50 (float). Tomt/None -> 0.0."""
    if s is None:
        return 0.0
    s = str(s).strip().replace("\u00A0", "").replace(" ", "")
    if s == "" or s.lower() == "nan":
        return 0.0
    s = s.replace(",", ".")
    try:
        return float(s)
    except ValueError:
        return 0.0

def safe_int(s, default=0):
    try:
        return int(s) if s not in (None, "", "NaN") else default
    except ValueError:
        return default

def safe_float(s, default=0.0):
    try:
        return float(s) if s not in (None, "", "NaN") else default
    except ValueError:
        return default

def sek_fmt_sv(x):
    """Format som '1 234 567,89 SEK'."""
    parts = f"{x:,.2f}".split(".")    
    thousands = parts[0].replace(",", " ")
    return f"{thousands},{parts[1]} SEK"

def int_fmt_sv(n):
    return f"{n:,}".replace(",", " ")

# Severity - numeriskt värde för snitt
SEV_SCORE = {"low": 0, "medium": 1, "high": 2, "critical": 3}

# Läs CSV (DictReader) 
rows = []
problems = []
bad_rows = 0
missing_fields = Counter()

required_cols = {
    "ticket_id","week_number","site","device_hostname","severity","category",
    "description","reported_by","resolution_minutes","affected_users","cost_sek",
    "impact_score","resolution_notes"
}

path = Path(IN_FILE)
if not path.exists():
    raise SystemExit(f"Saknar {IN_FILE}. Kontrollera filnamn och sökväg.")

with open(IN_FILE, newline="", encoding="utf-8") as f:
    reader = csv.DictReader(f)

    # Datakvalitet: kontrollera headers
    hdr = set(reader.fieldnames or [])
    missing = required_cols - hdr
    if missing:
        missing_fields.update({"MISSING_HEADERS": len(missing)})
        for m in sorted(missing):
            missing_fields.update({f"HEADER_MISSING_{m}": 1})
            # start=2 (raden efter header)
    for i, row in enumerate(reader, start=2):  
        try:
            # normalisera & parsa
            row["week_number"] = safe_int(row.get("week_number"))
            row["resolution_minutes"] = safe_int(row.get("resolution_minutes"))
            row["affected_users"] = safe_int(row.get("affected_users"))
            row["impact_score"] = safe_float(row.get("impact_score"))
            row["cost_sek_raw"] = row.get("cost_sek","")
            row["cost_sek"] = parse_sek_sv(row.get("cost_sek"))

            # kontroll av kritiska fält
            for key in ["ticket_id","site","device_hostname","severity","category"]:
                if not row.get(key):
                    missing_fields.update({f"missing_{key}": 1})

            rows.append(row)
        except Exception:
            bad_rows += 1

# Derive metadata från datan
sites = sorted({r.get("site","").strip() for r in rows if r.get("site")})
weeks_present = [safe_int(r.get("week_number")) for r in rows if safe_int(r.get("week_number")) > 0]
min_week = min(weeks_present) if weeks_present else None
max_week = max(weeks_present) if weeks_present else None

if min_week is not None and max_week is not None:
    if 36 <= min_week <= 39 and 36 <= max_week <= 39:
        period_label = f"Vecka {min_week}–{max_week} (september 2024)"
    else:
        period_label = f"Vecka {min_week}–{max_week}"
else:
    period_label = "Ej fastställbar från datan"

# Grundanalys
total_incidents = len(rows)
valid_sev = set(SEV_SCORE.keys())
sev_counts = Counter(
    s for s in (r.get("severity","").lower() for r in rows) if s in valid_sev
)
big_impact = [r for r in rows if r.get("affected_users", 0) > 100]
top5 = sorted(rows, key=lambda r: r.get("cost_sek", 0.0), reverse=True)[:5]

# Numerik & CSV 
total_cost = sum(r.get("cost_sek", 0.0) for r in rows)

# snitt per severity
sev_minutes = defaultdict(list)
sev_costs = defaultdict(list)
for r in rows:
    sev = r.get("severity","").lower()
    sev_minutes[sev].append(r.get("resolution_minutes", 0))
    sev_costs[sev].append(r.get("cost_sek", 0.0))

sev_avg = {}
for sev, mins in sev_minutes.items():
    avg_res = (sum(mins)/len(mins)) if mins else 0.0
    avg_cost = (sum(sev_costs[sev])/len(sev_costs[sev])) if sev_costs[sev] else 0.0
    sev_avg[sev] = (avg_res, avg_cost)

# per site
site_stats = {}
for r in rows:
    s = r.get("site","")
    site_stats.setdefault(s, {"count":0,"sum_res":0,"total_cost":0.0,"sev":Counter()})
    site_stats[s]["count"] += 1
    site_stats[s]["sum_res"] += r.get("resolution_minutes", 0)
    site_stats[s]["total_cost"] += r.get("cost_sek", 0.0)
    site_stats[s]["sev"][r.get("severity","").lower()] += 1

# incidents_by_site.csv (deterministisk ordning)
with open("incidents_by_site.csv", "w", newline="", encoding="utf-8") as out:
    w = csv.DictWriter(out, fieldnames=[
        "site","total_incidents","critical_incidents","high_incidents",
        "medium_incidents","low_incidents","avg_resolution_minutes","total_cost_sek"
    ])
    w.writeheader()
    for s in sorted(site_stats):
        stat = site_stats[s]
        cnt = stat["count"]
        avg_res = round(stat["sum_res"]/cnt, 2) if cnt else 0
        w.writerow({
            "site": s,
            "total_incidents": cnt,
            "critical_incidents": stat["sev"]["critical"],
            "high_incidents": stat["sev"]["high"],
            "medium_incidents": stat["sev"]["medium"],
            "low_incidents": stat["sev"]["low"],
            "avg_resolution_minutes": avg_res,
            "total_cost_sek": round(stat["total_cost"], 2)
        })

# kategori - genomsnittlig impact (för rapport)
cat_scores = defaultdict(list)
for r in rows:
    cat_scores[r.get("category","")].append(r.get("impact_score", 0.0))
cat_avg_impact = {k: (sum(v)/len(v) if v else 0.0) for k,v in cat_scores.items()}

# Problem devices från incidenter
dev = {}
for r in rows:
    d = r.get("device_hostname","")
    sev = r.get("severity","").lower()
    dev.setdefault(d, {"site": r.get("site",""), "incident_count":0, "total_cost":0.0,
                       "sev_score_sum":0.0, "affected_sum":0, "affected_cnt":0})
    dev[d]["incident_count"] += 1
    dev[d]["total_cost"] += r.get("cost_sek", 0.0)
    dev[d]["sev_score_sum"] += SEV_SCORE.get(sev, 0)
    if r.get("affected_users", 0) > 0:
        dev[d]["affected_sum"] += r.get("affected_users", 0)
        dev[d]["affected_cnt"] += 1

dev_rows = []
for d, st in dev.items():
    cnt = st["incident_count"]
    avg_sev_score = (st["sev_score_sum"] / cnt) if cnt else 0.0
    avg_affected = (st["affected_sum"] / st["affected_cnt"]) if st["affected_cnt"] else 0.0
    dev_rows.append({
        "device_hostname": d,
        "site": st["site"],
        "device_type": "",  
        "incident_count": cnt,
        "avg_severity_score": round(avg_sev_score, 2),
        "total_cost_sek": round(st["total_cost"], 2),
        "avg_affected_users": round(avg_affected, 2),
        "in_last_weeks_warnings": ""  
    })

dev_rows.sort(key=lambda x: (x["incident_count"], x["total_cost_sek"]), reverse=True)

# Recurrent devices (>=3) för rapporten
recurrent = [d for d in dev_rows if d["incident_count"] >= 3]

# problem_devices.csv
with open("problem_devices.csv", "w", newline="", encoding="utf-8") as out:
    headers = ["device_hostname","site","device_type","incident_count",
               "avg_severity_score","total_cost_sek","avg_affected_users",
               "in_last_weeks_warnings"]
    if dev_rows:
        headers = list(dev_rows[0].keys())
    w = csv.DictWriter(out, fieldnames=headers)
    w.writeheader()
    w.writerows(dev_rows)

# Veckotrend (kostnad & impact)
week_buckets = {}
for r in rows:
    wnum = r.get("week_number", 0)
    week_buckets.setdefault(wnum, {"count":0, "sum_cost":0.0, "sum_impact":0.0})
    week_buckets[wnum]["count"] += 1
    week_buckets[wnum]["sum_cost"] += r.get("cost_sek", 0.0)
    week_buckets[wnum]["sum_impact"] += r.get("impact_score", 0.0)

with open("cost_analysis.csv", "w", newline="", encoding="utf-8") as out:
    w = csv.DictWriter(out, fieldnames=["week_number","incidents","total_cost_sek","avg_impact_score"])
    w.writeheader()
    for wnum in sorted(week_buckets):
        b = week_buckets[wnum]
        avg_imp = b["sum_impact"]/b["count"] if b["count"] else 0.0
        w.writerow({
            "week_number": wnum,
            "incidents": b["count"],
            "total_cost_sek": round(b["sum_cost"], 2),
            "avg_impact_score": round(avg_imp, 2)
        })

# Txt-rapport
# Highlights
most_exp = top5[0] if top5 else None

# Exempel positiv notis
pos_notes = []
malmo_crit = sum(1 for r in rows if r.get("site") == "Kontor Malmö" and str(r.get("severity","")).lower() == "critical")
if malmo_crit == 0:
    pos_notes.append("Inga critical incidents på Kontor Malmö")

# Åtgärdsrekommendationer för återkommande enheter
def recommend_actions(category: str, severity: str) -> list:
    c = (category or "").lower()
    s = (severity or "").lower()
    recs = []
    if c in ("hardware",):
        recs += ["Planera för hårdvarubyte/RMA", "Verifiera redundant PSU/stack", "Lägg enhet i bevakningslista i NMS"]
    if c in ("wifi","connectivity"):
        recs += ["Firmware-uppgradera och lås version", "Granska RF/kanalplan, minska överlapp", "Stresstesta PoE/strömbudget"]
    if c in ("performance",):
        recs += ["Kapacitetsanalys (CPU/Minne/Buffer)", "QoS-tuning under peak", "Schemalägg proaktiv loggrensning"]
    if c in ("security",):
        recs += ["Regelgranskning + change-kontroll", "Tighta IDS/IPS-trösklar", "Automatiska rollbacks för riskfyllda ändringar"]
    if s in ("critical","high"):
        recs += ["Problem-ärende (RCA) + CAPA", "Öka övervakningsnivå (alarmering) i 30 dagar"]
    return recs or ["Skapa problem-ärende och genomför Root Cause Analysis (RCA)"]

# För “senaste kategori/severity” per device (för åtgärdsrad)
last_by_dev = {}
for r in rows:
    last_by_dev[r.get("device_hostname","")] = (r.get("category",""), r.get("severity",""))

sev_order = ["critical","high","medium","low"]

lines = []
title_period = period_label if period_label != "Ej fastställbar från datan" else ""
lines.append(f"                   INCIDENT ANALYSIS{(' – ' + title_period) if title_period else ''}")
lines.append("="*80)
lines.append(f"Analysperiod: {period_label}")
lines.append("Platser (sites): " + (", ".join(sites) if sites else "–"))
lines.append(f"Total incidents: {int_fmt_sv(total_incidents)} st")
lines.append(f"Total kostnad: {sek_fmt_sv(total_cost)}")
lines.append("")
lines.append("EXECUTIVE SUMMARY")
lines.append("-----------------")

if dev_rows:
    lines.append(f"⚠ KRITISKT: {dev_rows[0]['device_hostname']} har {dev_rows[0]['incident_count']} incidents")
if most_exp:
    lines.append(f"⚠ KOSTNAD: Dyraste incident: {sek_fmt_sv(most_exp['cost_sek'])} ({most_exp['device_hostname']} {most_exp['category']})")
if recurrent:
    lines.append(f"⚠ {int_fmt_sv(len(recurrent))} enheter har återkommande problem (>=3 incidents)")
for p in pos_notes:
    lines.append(f"✓ POSITIVT: {p}")

# Incidents per severity (med andelar)
lines.append("")
lines.append("INCIDENTS PER SEVERITY")
lines.append("----------------------")
for sev in sev_order:
    c = sev_counts.get(sev, 0)
    pct = (100.0 * c / total_incidents) if total_incidents else 0.0
    avg_res, avg_cost = sev_avg.get(sev, (0.0, 0.0))
    sev_label = sev.capitalize() + ":"
    lines.append(f"{sev_label:<11}{int_fmt_sv(c):>3} st ({pct:>4.0f}%) - Genomsnitt: {round(avg_res):>3} min resolution, {sek_fmt_sv(avg_cost)} /incident")

# Kategorier – genomsnittlig impact score
lines.append("")
lines.append("KATEGORIER – GENOMSNITTLIG IMPACT SCORE")
lines.append("----------------------------------------")
for cat, avg_imp in sorted(cat_avg_impact.items(), key=lambda kv: kv[1], reverse=True):
    cat_name = cat if cat else "(okänd)"
    lines.append(f"{cat_name:<20} {avg_imp:.2f}")

# Top 5 dyraste incidents
if top5:
    lines.append("")
    lines.append("TOPP 5 DYRASTE INCIDENTS")
    lines.append("------------------------")
    for idx, r in enumerate(top5, start=1):
        lines.append(f"{idx}. {r.get('ticket_id','')} | {r.get('site','')} | {r.get('device_hostname','')} | {r.get('category','')} | {sek_fmt_sv(r.get('cost_sek',0.0))}")

# Störst påverkan (>100 användare)
if big_impact:
    lines.append("")
    lines.append("STÖRST PÅVERKAN (FLER ÄN 100 ANVÄNDARE)")
    lines.append("---------------------------------------")
    for r in big_impact:
        lines.append(f"- {r.get('ticket_id','')} {r.get('site','')} {r.get('device_hostname','')} | {r.get('affected_users',0)} användare | {r.get('severity','')}")

# Återkommande enheter – föreslagna åtgärder (topp 10)
if recurrent:
    lines.append("")
    lines.append("ÅTERKOMMANDE ENHETER (FÖRESLAGNA ÅTGÄRDER)")
    lines.append("-----------------------------------------")
    for d in recurrent[:10]:
        cat, sev = last_by_dev.get(d["device_hostname"], ("",""))
        actions = recommend_actions(cat, sev)
        lines.append(f"- {d['device_hostname']} ({d['incident_count']} incidents, senaste: {cat}/{sev})")
        for a in actions[:3]:  
            lines.append(f"   • {a}")

# Datakvalitet
if bad_rows or sum(missing_fields.values()):
    lines.append("")
    lines.append("DATAKVALITET")
    lines.append("--------------------")
    if bad_rows:
        lines.append(f"- Rader ej läsbara: {bad_rows}")
    for k, v in missing_fields.items():
        lines.append(f"- {k}: {v}")

Path("incident_analysis.txt").write_text("\n".join(lines), encoding="utf-8")

print("Created files:")
print(" - incident_analysis.txt")
print(" - incidents_by_site.csv")
print(" - problem_devices.csv")
print(" - cost_analysis.csv")
