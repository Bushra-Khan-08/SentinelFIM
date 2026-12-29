import threading, tkinter as tk
from tkinter import ttk, filedialog, messagebox
import config
from reports.export import export_csv, summary

BG, PANEL, TEXT, MUTED = "#111a2b", "#1b273d", "#e8eef7", "#91a0b8"
GREEN, YELLOW, RED = "#46c28e", "#f0bf4c", "#ef6461"
PAGES = ["Dashboard","File Monitoring","Monitored Directories","Security Alerts","Activity Logs","Reports","Settings"]
EVENT_COLS = ["Time","Severity","Event","Path","Old path","Previous SHA-256","Current SHA-256"]
EVENT_SQL = "SELECT ts,severity,type,path,old_path,old_hash,new_hash FROM events "

class App(tk.Tk):
    def __init__(self, engine, monitor):
        super().__init__()
        self.engine, self.monitor, self.busy, self.tables = engine, monitor, False, {}
        self.title("SentinelFIM")
        self.geometry("1150x700"); self.minsize(900, 560); self.configure(bg=BG)
        s = ttk.Style(self); s.theme_use("clam")
        s.configure(".", background=BG, foreground=TEXT, fieldbackground=PANEL, font=("Segoe UI", 10))
        s.configure("TButton", background=PANEL, padding=8)
        s.map("TButton", background=[("active", "#2a3b5c")])
        s.configure("Treeview", background=PANEL, fieldbackground=PANEL, rowheight=26)
        s.configure("Treeview.Heading", background="#24334f")
        side = tk.Frame(self, bg=PANEL, width=210); side.pack(side="left", fill="y")
        tk.Label(side, text="SentinelFIM", bg=PANEL, fg=TEXT, font=("Segoe UI", 18, "bold")).pack(padx=20, pady=18)
        for name in PAGES:
            ttk.Button(side, text=name, command=lambda n=name: self.show(n)).pack(fill="x", padx=10, pady=3)
        self.state_label = tk.Label(side, bg=PANEL); self.state_label.pack(side="bottom", pady=16)
        self.body = tk.Frame(self, bg=BG); self.body.pack(side="right", fill="both", expand=True, padx=18, pady=12)
        self.pages = {n: tk.Frame(self.body, bg=BG) for n in PAGES}
        self.build()
        self.show("Dashboard")
        self.protocol("WM_DELETE_WINDOW", self.close)
        self.tick()

    def bar(self, page, *buttons):
        row = ttk.Frame(self.pages[page]); row.pack(fill="x", pady=(0, 8))
        for text, cmd in buttons:
            ttk.Button(row, text=text, command=cmd).pack(side="left", padx=(0, 8))

    def table(self, parent, cols, height=8):
        box = ttk.Frame(parent); box.pack(fill="both", expand=True)
        t = ttk.Treeview(box, columns=cols, show="headings", height=height)
        for c in cols:
            t.heading(c, text=c); t.column(c, width=330 if "Path" in c else 140, stretch=False)
        for orient, view, side in (("vertical", t.yview, "right"), ("horizontal", t.xview, "bottom")):
            sb = ttk.Scrollbar(box, orient=orient, command=view); sb.pack(side=side, fill="x" if side == "bottom" else "y")
            t.configure(**{("y" if orient == "vertical" else "x") + "scrollcommand": sb.set})
        t.pack(fill="both", expand=True)
        for tag, color in (("CRITICAL", RED), ("WARNING", YELLOW), ("ok", GREEN), ("deleted", RED),
                           ("modified", YELLOW), ("new", YELLOW), ("unreadable", YELLOW)):
            t.tag_configure(tag, foreground=color)
        t.bind("<Double-1>", lambda e: t.selection() and messagebox.showinfo(
            "Details", "\n\n".join(f"{c}: {v}" for c, v in zip(cols, t.item(t.selection()[0], "values")))))
        return t

    def fill(self, t, rows, tag_col):
        if self.tables.get(t) == rows:
            return
        self.tables[t] = rows
        t.delete(*t.get_children())
        for r in rows:
            t.insert("", "end", values=[v or "" for v in r], tags=(r[tag_col],))

    def build(self):
        p = self.pages
        cards = tk.Frame(p["Dashboard"], bg=BG); cards.pack(fill="x")
        self.cards = []
        for i, name in enumerate(["Monitored files","Folders","Modified files","Deleted files","New files","Security events"]):
            f = tk.Frame(cards, bg=PANEL, padx=14, pady=8); f.grid(row=i // 3, column=i % 3, sticky="nsew", padx=4, pady=4)
            cards.columnconfigure(i % 3, weight=1)
            n = tk.Label(f, bg=PANEL, fg=TEXT, font=("Segoe UI", 22, "bold")); n.pack(anchor="w")
            tk.Label(f, text=name, bg=PANEL, fg=MUTED).pack(anchor="w")
            self.cards.append(n)
        self.chart = tk.Canvas(p["Dashboard"], height=150, bg=PANEL, highlightthickness=0); self.chart.pack(fill="x", pady=8)
        ttk.Label(p["Dashboard"], text="Recent activity. Detected changes need investigation; they are not proof of an attack.").pack(anchor="w")
        self.recent = self.table(p["Dashboard"], EVENT_COLS, 6)
        self.bar("File Monitoring", ("Start monitoring", lambda: self.run(self.monitor.start)),
                 ("Stop monitoring", lambda: self.run(self.monitor.stop)),
                 ("Verify integrity now", lambda: self.run(self.engine.scan)), ("Accept changes as baseline", self.accept))
        self.files = self.table(p["File Monitoring"], ["Status","Path","Baseline SHA-256","Current SHA-256","Bytes"])
        self.bar("Monitored Directories", ("Add folder", self.add), ("Remove selected", self.remove))
        self.dirs = self.table(p["Monitored Directories"], ["Path"])
        self.alerts = self.table(p["Security Alerts"], EVENT_COLS)
        self.logs = self.table(p["Activity Logs"], EVENT_COLS)
        self.bar("Reports", ("Export CSV", self.export))
        self.report = self.table(p["Reports"], ["Event","Severity","Count"])
        self.entries = {}
        for key, label, default in (("ex_dirs", "Excluded folder names (comma separated)", config.EXCLUDE_DIRS),
                                    ("ex_exts", "Excluded extensions (comma separated)", config.EXCLUDE_EXTS)):
            ttk.Label(p["Settings"], text=label).pack(anchor="w", pady=(8, 2))
            e = ttk.Entry(p["Settings"]); e.insert(0, self.engine.setting(key, default)); e.pack(fill="x")
            self.entries[key] = e
        ttk.Button(p["Settings"], text="Save exclusions", command=self.save).pack(anchor="w", pady=10)

    def show(self, name):
        for f in self.pages.values():
            f.pack_forget()
        self.pages[name].pack(fill="both", expand=True)

    def run(self, fn, *args):
        """Run slow work off the UI thread and report errors on it."""
        if self.busy:
            return messagebox.showinfo("SentinelFIM", "Please wait for the current task.")
        self.busy, result = True, []
        def work():
            try:
                fn(*args)
            except Exception as e:
                result.append(str(e))
        th = threading.Thread(target=work, daemon=True); th.start()
        def poll():
            if th.is_alive():
                return self.after(100, poll)
            self.busy = False
            if result:
                messagebox.showerror("SentinelFIM", result[0])
        poll()

    def restart_after(self, fn, *args):
        def job():
            was = self.monitor.running
            self.monitor.stop()
            try:
                fn(*args)
            finally:
                if was:
                    self.monitor.start()
        self.run(job)

    def add(self):
        if folder := filedialog.askdirectory():
            self.restart_after(self.engine.add_dir, folder)

    def remove(self):
        if sel := self.dirs.selection():
            root = self.tables[self.dirs][self.dirs.index(sel[0])][0]
            if messagebox.askyesno("Remove folder", f"Stop monitoring and discard the baseline for {root}?"):
                self.restart_after(self.engine.remove_dir, root)

    def accept(self):
        if messagebox.askyesno("Accept changes", "Trust the current files as the new baseline? Investigate alerts first."):
            self.run(self.engine.accept_changes)

    def save(self):
        for key, e in self.entries.items():
            self.engine.set_setting(key, e.get())
        self.engine.log("SETTINGS CHANGED", "INFO")
        messagebox.showinfo("SentinelFIM", "Exclusions saved.")

    def export(self):
        if target := filedialog.asksaveasfilename(defaultextension=".csv", initialfile="sentinelfim_report.csv"):
            try:
                messagebox.showinfo("SentinelFIM", f"Exported {export_csv(self.engine, target)} events.")
            except OSError as e:
                messagebox.showerror("Export failed", str(e))

    def tick(self):
        e = self.engine
        counts = dict(e.q("SELECT status,COUNT(*) FROM files GROUP BY status"))
        values = [sum(counts.values()) - counts.get("deleted", 0), len(e.roots()), counts.get("modified", 0),
                  counts.get("deleted", 0), counts.get("new", 0), e.q("SELECT COUNT(*) FROM events")[0][0]]
        for label, v in zip(self.cards, values):
            label.config(text=v)
        self.state_label.config(text="Monitoring active" if self.monitor.running else "Monitoring stopped",
                                fg=GREEN if self.monitor.running else YELLOW)
        sev = dict(e.q("SELECT severity,COUNT(*) FROM events GROUP BY severity"))
        c = self.chart; c.delete("all")
        width, top = max(c.winfo_width(), 400), max(sev.values(), default=1)
        c.create_text(12, 16, text="Events by severity", fill=MUTED, anchor="w")
        for i, (name, color) in enumerate((("INFO", GREEN), ("WARNING", YELLOW), ("CRITICAL", RED))):
            y, n = 45 + i * 34, sev.get(name, 0)
            c.create_text(12, y, text=name, fill=TEXT, anchor="w")
            end = 100 + (width - 170) * n / top
            c.create_rectangle(100, y - 9, end, y + 9, fill=color, width=0)
            c.create_text(end + 8, y, text=n, fill=TEXT, anchor="w")
        self.fill(self.recent, e.q(EVENT_SQL + "ORDER BY id DESC LIMIT 20"), 1)
        self.fill(self.alerts, e.q(EVENT_SQL + "WHERE type IN('CREATED','MODIFIED','DELETED','RENAMED','RESTORED',"
                  "'UNREADABLE','BASELINE TAMPERING','FOLDER UNAVAILABLE') ORDER BY id DESC LIMIT 500"), 1)
        self.fill(self.logs, e.q(EVENT_SQL + "ORDER BY id DESC LIMIT 1000"), 1)
        self.fill(self.files, e.q("SELECT status,path,baseline,current,size FROM files ORDER BY status='ok',path LIMIT 2000"), 0)
        self.fill(self.dirs, [(r,) for r in e.roots()], 0)
        self.fill(self.report, summary(e), 1)
        self.after(1500, self.tick)

    def close(self):
        self.monitor.stop()
        self.destroy()
