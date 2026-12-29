import csv, os

def safe(v):  # block spreadsheet formula injection through file names
    v = str(v or "")
    return "'" + v if v.startswith(("=", "+", "-", "@")) else v

def summary(engine):
    return engine.q("SELECT type,severity,COUNT(*) FROM events GROUP BY type,severity ORDER BY 1")

def export_csv(engine, target):
    rows = engine.q("SELECT ts,path,type,severity,old_path,old_hash,new_hash FROM events ORDER BY id")
    with open(target, "w", newline="", encoding="utf-8-sig", errors="replace") as f:
        w = csv.writer(f)
        w.writerow(["timestamp","filename","path","event_type","severity","old_path","previous_sha256","current_sha256"])
        for ts, path, kind, sev, old, a, b in rows:
            w.writerow(map(safe, [ts, os.path.basename(path), path, kind, sev, old, a, b]))
        w.writerow([])
        w.writerow(["SUMMARY: event_type", "severity", "count"])
        w.writerows(summary(engine))
    return len(rows)
