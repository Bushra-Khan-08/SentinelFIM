import tempfile
from html import escape
from pathlib import Path
import altair as alt
import streamlit as st
from core.engine import Engine
from reports.export import export_csv

st.set_page_config(page_title="SentinelFIM", page_icon="🛡️", layout="wide")
st.markdown("""<style>
.stApp{background:radial-gradient(circle at top right,#1d2b5c,#0a1022 60%);color:#e8eef7}
section[data-testid="stSidebar"]{background:#0d1530;border-right:2px solid #ff7a18}
h1,h2,h3,label,section[data-testid="stSidebar"] p{color:#e8eef7!important}
.stButton button{background:linear-gradient(90deg,#ff7a18,#ff3d81);color:#fff;border:0}
.stButton button p{color:#fff!important}.stButton button:disabled{opacity:.35}
.hero{padding:18px 24px;border-radius:16px;background:linear-gradient(100deg,#ff7a18,#ff3d81,#6a5cff,#00c2ff);color:#fff}
.hero b{font-size:2rem}
.cards{display:grid;grid-template-columns:repeat(auto-fit,minmax(150px,1fr));gap:12px;margin:14px 0}
.card{padding:14px;border-radius:14px;background:#131d3d;border-top:4px solid var(--c)}
.card b{display:block;font-size:2rem;color:var(--c)}
.wrap{overflow:auto;max-height:340px;border-radius:12px;background:#131d3d}
table.t{width:100%;border-collapse:collapse;font-size:.85rem}
.t th{background:#24306a;text-align:left;padding:8px}.t td{padding:7px 8px;border-top:1px solid #26325c}
</style>
<div class="hero"><b>🛡️ SentinelFIM</b><br>Live file integrity dashboard. SHA-256 checks in a private temporary
sandbox. It detects changes, it does not prevent attacks. Do not upload sensitive files.</div>""",
            unsafe_allow_html=True)
ss = st.session_state
if "engine" not in ss:
    ss.tmp = tempfile.TemporaryDirectory()
    base = Path(ss.tmp.name).resolve()
    ss.box = base / "sandbox"
    ss.box.mkdir()
    ss.engine, ss.ready = Engine(base / "data"), False
engine, box = ss.engine, ss.box
names = sorted(p.name for p in box.iterdir())

with st.sidebar:
    st.header("1. Add files")
    with st.form("up", clear_on_submit=True):
        files = st.file_uploader("Files (same name overwrites)", accept_multiple_files=True)
        if st.form_submit_button("Add to sandbox") and files:
            for f in files:
                name = Path(f.name).name
                if len(names) < 20 or name in names:
                    (box / name).write_bytes(f.getvalue())
                    names = sorted(set(names) | {name})
            st.rerun()
    if st.button("Add sample files"):
        for n in ("policy.txt", "accounts.csv", "backup.ps1"):
            (box / n).write_text("sample content of " + n)
        st.rerun()
    st.header("2. Create baseline")
    if st.button("Create baseline", disabled=ss.ready or not names, type="primary"):
        engine.add_dir(box)
        ss.ready = True
        st.rerun()
    st.header("3. Change a file")
    if names:
        target = st.selectbox("File", names)
        new_name = st.text_input("New name (for rename)")
        a, b, c = st.columns(3)
        if a.button("Modify"):
            with open(box / target, "a") as f:
                f.write("\nchanged")
            st.toast(f"Modified {target}")
        if b.button("Delete"):
            (box / target).unlink()
            st.rerun()
        if c.button("Rename"):
            clean = Path(new_name.strip()).name
            if clean and not (box / clean).exists():
                (box / target).rename(box / clean)
                st.rerun()
            st.warning("Enter an unused name.")
    st.header("4. Verify")
    if st.button("Run integrity scan", disabled=not ss.ready, type="primary"):
        engine.scan()
    if st.button("Reset demo"):
        ss.clear()
        st.rerun()

COLORS = {"INFO": "#22d3a6", "WARNING": "#ffc53d", "CRITICAL": "#ff4d6d", "ok": "#22d3a6",
          "modified": "#ffc53d", "deleted": "#ff4d6d", "new": "#3ea6ff", "unreadable": "#b794f6"}

def table(headers, rows):
    head = "".join(f"<th>{h}</th>" for h in headers)
    body = "".join("<tr>" + "".join(
        f'<td style="color:{COLORS.get(v, "#e8eef7")}">{escape(str(v or ""))}</td>' for v in r) + "</tr>" for r in rows)
    st.markdown(f'<div class="wrap"><table class="t"><tr>{head}</tr>{body}</table></div>', unsafe_allow_html=True)

def chart(data, donut=False):
    color = alt.Color("Name:N", scale=alt.Scale(domain=list(COLORS), range=list(COLORS.values())), legend=None
                      if not donut else alt.Legend(title=None))
    base = alt.Chart(alt.Data(values=[{"Name": n, "Count": c} for n, c in data]))
    if donut:
        c = base.mark_arc(innerRadius=60).encode(theta="Count:Q", color=color, tooltip=["Name:N", "Count:Q"])
    else:
        c = base.mark_bar(cornerRadius=6).encode(x="Count:Q", y=alt.Y("Name:N", title=None), color=color)
    st.altair_chart(c.properties(height=230, background="#131d3d").configure_axis(
        labelColor="#e8eef7", titleColor="#e8eef7").configure_legend(labelColor="#e8eef7"), theme=None)

counts = dict(engine.q("SELECT status,COUNT(*) FROM files GROUP BY status"))
total = sum(counts.values()) - counts.get("deleted", 0)
severity = engine.q("SELECT severity,COUNT(*) FROM events GROUP BY severity")
cards = [("Monitored files", total, "#3ea6ff"), ("Unchanged", counts.get("ok", 0), "#22d3a6"),
         ("Modified", counts.get("modified", 0), "#ffc53d"), ("Deleted", counts.get("deleted", 0), "#ff4d6d"),
         ("New", counts.get("new", 0), "#b794f6"), ("Security events", sum(n for _, n in severity), "#ff7a18")]
st.markdown('<div class="cards">' + "".join(
    f'<div class="card" style="--c:{c}"><b>{v}</b>{k}</div>' for k, v, c in cards) + "</div>", unsafe_allow_html=True)
if not ss.ready:
    st.info("Start in the sidebar: add files, then create the baseline. In the sandbox: "
            + (", ".join(names) or "nothing yet"))
left, right = st.columns(2)
with left:
    st.subheader("File health")
    chart(list(counts.items()), donut=True)
with right:
    st.subheader("Alerts by severity")
    chart(severity)

st.subheader("Files and hashes")
rows = engine.q("SELECT status,path,baseline,current FROM files ORDER BY path")
table(["Status", "File", "Baseline SHA-256", "Current SHA-256"],
      [(a, Path(p).name, (b or "")[:16], (c or "")[:16]) for a, p, b, c in rows])
st.subheader("Security events")
events = engine.q("SELECT ts,severity,type,path,old_path FROM events ORDER BY id DESC")
table(["Time", "Severity", "Event", "File", "Old name"],
      [(t, v, k, Path(p).name if p else "", Path(o).name if o else "") for t, v, k, p, o in events])
if events:
    out = Path(ss.tmp.name) / "report.csv"
    export_csv(engine, out)
    st.download_button("Download CSV report (full data)", out.read_bytes(), "sentinelfim_report.csv", "text/csv")
