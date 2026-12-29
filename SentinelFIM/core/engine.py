import hashlib, hmac, logging, os, secrets, sqlite3, threading
from contextlib import closing
from datetime import datetime
from pathlib import Path
import config

SCHEMA = """
CREATE TABLE IF NOT EXISTS dirs(path TEXT PRIMARY KEY);
CREATE TABLE IF NOT EXISTS files(path TEXT PRIMARY KEY, root TEXT, baseline TEXT, current TEXT,
 size INTEGER, mtime REAL, status TEXT);
CREATE TABLE IF NOT EXISTS events(id INTEGER PRIMARY KEY, ts TEXT, type TEXT, severity TEXT,
 path TEXT, old_path TEXT, old_hash TEXT, new_hash TEXT);
CREATE TABLE IF NOT EXISTS meta(key TEXT PRIMARY KEY, value TEXT);
"""

def sha256(path):
    """Chunked hash; raises OSError. Refuses a file that changes while being read."""
    before = os.stat(path)
    h = hashlib.sha256()
    with open(path, "rb") as f:
        while chunk := f.read(1 << 20):
            h.update(chunk)
    after = os.stat(path)
    if (before.st_size, before.st_mtime_ns) != (after.st_size, after.st_mtime_ns):
        raise BlockingIOError("file is still changing")
    return h.hexdigest()

class Engine:
    def __init__(self, data_dir=config.DATA_DIR):
        self.data = Path(data_dir).resolve()
        self.data.mkdir(parents=True, exist_ok=True)
        self.db = self.data / "fim.db"
        self.lock = threading.RLock()
        keyfile = self.data / "seal.key"
        if not keyfile.exists():
            keyfile.write_bytes(secrets.token_bytes(32))
        self.key = keyfile.read_bytes()
        with closing(self._conn()) as c:
            c.execute("PRAGMA journal_mode=WAL")
            c.executescript(SCHEMA)
        old = self.setting("seal")
        if old and not hmac.compare_digest(old, self._digest()):
            self.log("BASELINE TAMPERING", "CRITICAL", str(self.db))
            self._seal()

    def _conn(self):
        return sqlite3.connect(self.db, timeout=15, isolation_level=None)

    def q(self, sql, args=()):
        with closing(self._conn()) as c:
            return c.execute(sql, args).fetchall()

    def setting(self, key, default=None):
        r = self.q("SELECT value FROM meta WHERE key=?", (key,))
        return r[0][0] if r else default

    def set_setting(self, key, value):
        self.q("INSERT OR REPLACE INTO meta VALUES(?,?)", (key, value))

    def _digest(self):
        rows = self.q("SELECT path, baseline FROM files ORDER BY path")
        return hmac.new(self.key, repr(rows).encode("utf-8", "replace"), "sha256").hexdigest()

    def _seal(self):
        self.set_setting("seal", self._digest())

    def log(self, etype, severity, path="", old_path="", old_hash="", new_hash=""):
        ts = datetime.now().astimezone().isoformat(timespec="seconds")
        self.q("INSERT INTO events(ts,type,severity,path,old_path,old_hash,new_hash) VALUES(?,?,?,?,?,?,?)",
               (ts, etype, severity, path, old_path, old_hash, new_hash))
        logging.info("%s %s %s", severity, etype, path)

    def roots(self):
        return [r[0] for r in self.q("SELECT path FROM dirs ORDER BY path")]

    def excluded(self, path, root):
        dirs = {x.strip().lower() for x in self.setting("ex_dirs", config.EXCLUDE_DIRS).split(",") if x.strip()}
        exts = {x.strip().lower() for x in self.setting("ex_exts", config.EXCLUDE_EXTS).split(",") if x.strip()}
        p = Path(path)
        if p.resolve().is_relative_to(self.data) or p.suffix.lower() in exts:
            return True
        return any(part.lower() in dirs for part in p.relative_to(root).parts[:-1])

    def walk(self, root):
        def failed(err):
            logging.warning("cannot list %s: %s", err.filename, err)
        for base, _, names in os.walk(root, onerror=failed):
            for n in names:
                yield os.path.join(base, n)

    def add_dir(self, folder):
        root = str(Path(folder).resolve())
        if not os.path.isdir(root):
            raise ValueError("Folder does not exist")
        with self.lock:
            for r in self.roots():
                if Path(root).is_relative_to(r) or Path(r).is_relative_to(root):
                    raise ValueError(f"Overlaps a monitored folder: {r}")
            self.q("INSERT INTO dirs VALUES(?)", (root,))
            self.reconcile(self.walk(root), baseline=True)
            self.log("FOLDER ADDED", "INFO", root)

    def remove_dir(self, root):
        with self.lock:
            self.q("DELETE FROM dirs WHERE path=?", (root,))
            self.q("DELETE FROM files WHERE root=?", (root,))
            self._seal()
            self.log("FOLDER REMOVED", "INFO", root)

    def scan(self):
        with self.lock:
            paths = {r[0] for r in self.q("SELECT path FROM files")}
            for root in self.roots():
                paths.update(self.walk(root))
            return self.reconcile(paths)

    def reconcile(self, paths, baseline=False):
        """Compare disk with stored state. State-based, so repeat notifications add no alerts.
        Returns paths that could not be read and should be retried."""
        with self.lock:
            roots, retry, missing, new = self.roots(), [], [], []
            for path in set(map(str, paths)):
                root = next((r for r in roots if Path(path).is_relative_to(r)), None)
                if not root or os.path.islink(path) or self.excluded(path, root):
                    continue
                row = self.q("SELECT baseline,current,status FROM files WHERE path=?", (path,))
                base, cur, status = row[0] if row else (None, None, None)
                try:
                    st = os.stat(path)
                    if os.path.isdir(path):
                        continue
                    if not os.path.isfile(path):
                        continue
                    digest = sha256(path)
                except (FileNotFoundError, NotADirectoryError):
                    if row and status != "deleted":
                        missing.append((path, root, base, cur, status))
                    continue
                except OSError as e:
                    retry.append(path)
                    if status != "unreadable":
                        self.log("UNREADABLE", "WARNING", path, old_hash=cur or "")
                        logging.warning("%s: %s", path, e)
                        self.q("INSERT INTO files(path,root,status) VALUES(?,?,'unreadable') "
                               "ON CONFLICT(path) DO UPDATE SET status='unreadable'", (path, root))
                    continue
                meta = (st.st_size, st.st_mtime)
                if baseline:
                    self._put(path, root, digest, digest, meta, "ok")
                elif not row or status == "deleted" or cur is None:
                    new.append((path, root, digest, meta))
                elif digest != cur:
                    same = digest == base
                    self._put(path, root, base, digest, meta, "ok" if same else "modified")
                    self.log("RESTORED" if same else "MODIFIED", "INFO" if same else self.severity(path),
                             path, old_hash=cur, new_hash=digest)
                elif status == "unreadable":
                    self._put(path, root, base, cur, meta, "ok" if cur == base else "modified")
            empty = hashlib.sha256().hexdigest()
            for path, root, digest, meta in new:
                match = next((m for m in missing if m[3] == digest and digest != empty), None)
                if match:
                    missing.remove(match)
                    old, _, base, cur, status = match
                    self.q("DELETE FROM files WHERE path IN(?,?)", (old, path))
                    self._put(path, root, base, digest, meta, "ok" if status == "ok" else status)
                    self.log("RENAMED", self.severity(path, old), path, old, cur, digest)
                else:
                    old = self.q("SELECT baseline FROM files WHERE path=?", (path,))
                    base = old[0][0] if old else None
                    state = "new" if not base else ("ok" if base == digest else "modified")
                    self._put(path, root, base or digest, digest, meta, state)
                    risky = Path(path).suffix.lower() in config.RISKY
                    self.log("CREATED", "WARNING" if risky else "INFO", path, new_hash=digest)
            for path, _, _, cur, _ in missing:
                self.q("UPDATE files SET status='deleted' WHERE path=?", (path,))
                self.log("DELETED", self.severity(path), path, old_hash=cur or "")
            self._seal()
            return retry

    def severity(self, *paths):
        return "CRITICAL" if any(Path(p).suffix.lower() in config.RISKY for p in paths) else "WARNING"

    def _put(self, path, root, base, cur, meta, status):
        self.q("INSERT OR REPLACE INTO files VALUES(?,?,?,?,?,?,?)", (path, root, base, cur, *meta, status))

    def accept_changes(self):
        with self.lock:
            self.scan()
            self.q("DELETE FROM files WHERE status='deleted'")
            self.q("UPDATE files SET baseline=current, status='ok' WHERE status!='unreadable'")
            self._seal()
            self.log("BASELINE ACCEPTED", "INFO")
