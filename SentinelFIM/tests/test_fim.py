import tempfile, time, unittest
from pathlib import Path
from core.engine import Engine
from monitoring.watcher import Monitor
from reports.export import export_csv

class FIMTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name).resolve() / "sample"
        self.root.mkdir()
        for n in ("a.txt", "b.txt", "c.txt"):
            (self.root / n).write_text("original " + n)
        self.e = Engine(Path(self.tmp.name) / "data")
        self.e.add_dir(self.root)
        self.m = Monitor(self.e, delay=0.5)
        self.m.start()
        time.sleep(0.5)

    def tearDown(self):
        self.m.stop()
        self.tmp.cleanup()

    def expect(self, *wanted):
        end = time.time() + 8
        while True:
            got = self.e.q("SELECT type,path FROM events WHERE type IN('CREATED','MODIFIED','DELETED','RENAMED')")
            got = sorted((t, Path(p).name) for t, p in got)
            if got == sorted(wanted) or time.time() > end:
                break
            time.sleep(0.2)
        time.sleep(1)  # late duplicates would show up here
        self.assertEqual(got, sorted(wanted))

    def test_create(self):
        (self.root / "n.txt").write_text("new")
        self.expect(("CREATED", "n.txt"))

    def test_modify_multiple(self):
        for n in ("a.txt", "b.txt"):
            (self.root / n).write_text("changed " + n)
        self.expect(("MODIFIED", "a.txt"), ("MODIFIED", "b.txt"))

    def test_delete(self):
        (self.root / "a.txt").unlink()
        self.expect(("DELETED", "a.txt"))

    def test_rename(self):
        (self.root / "a.txt").rename(self.root / "z.txt")
        self.expect(("RENAMED", "z.txt"))

    def test_changes_while_stopped(self):
        self.m.stop()
        (self.root / "c.txt").write_text("offline edit")
        self.m.start()
        self.expect(("MODIFIED", "c.txt"))

    def test_tamper_and_export(self):
        self.m.stop()
        self.e.q("UPDATE files SET baseline='forged'")
        e2 = Engine(self.e.data)
        self.assertTrue(e2.q("SELECT 1 FROM events WHERE type='BASELINE TAMPERING'"))
        out = Path(self.tmp.name) / "r.csv"
        self.assertGreater(export_csv(e2, out), 0)
        self.assertIn("BASELINE TAMPERING", out.read_text(encoding="utf-8-sig"))

if __name__ == "__main__":
    unittest.main()
