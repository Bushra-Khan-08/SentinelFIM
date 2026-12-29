import logging, threading, time
from watchdog.events import FileSystemEventHandler
from watchdog.observers import Observer

class Monitor(FileSystemEventHandler):
    def __init__(self, engine, delay=0.8):
        self.engine, self.delay = engine, delay
        self.pending, self.mutex = {}, threading.Lock()
        self.observer = None

    @property
    def running(self):
        return self.observer is not None

    def on_any_event(self, event):
        if event.event_type not in ("created", "modified", "deleted", "moved"):
            return
        if event.is_directory and event.event_type == "modified":
            return
        with self.mutex:
            for p in (event.src_path, getattr(event, "dest_path", "")):
                if p:   # None = full rescan (a whole folder moved, appeared or vanished)
                    self.pending[None if event.is_directory else p] = time.monotonic()

    def start(self):
        if self.running:
            return
        obs = Observer()
        for root in self.engine.roots():
            try:
                obs.schedule(self, root, recursive=True)
            except OSError as e:
                self.engine.log("FOLDER UNAVAILABLE", "CRITICAL", root)
                logging.error("%s", e)
        obs.start()
        self.observer, self.halt = obs, threading.Event()
        self.engine.log("MONITORING STARTED", "INFO")
        self.worker = threading.Thread(target=self._work, daemon=True)
        self.worker.start()

    def _work(self):
        self._safe(self.engine.scan)   # catches changes made while stopped
        while not self.halt.wait(0.2):
            with self.mutex:
                # wait for a quiet period so both halves of a rename are handled together
                if not self.pending or time.monotonic() - max(self.pending.values()) < self.delay:
                    continue
                batch, self.pending = list(self.pending), {}
            if None in batch:
                self._safe(self.engine.scan)
                continue
            for p in self._safe(self.engine.reconcile, batch) or []:
                with self.mutex:
                    self.pending[p] = time.monotonic() + 2

    def _safe(self, fn, *args):
        try:
            return fn(*args)
        except Exception:
            logging.exception("monitor error")
            self.engine.log("MONITOR ERROR", "WARNING")

    def stop(self):
        if not self.running:
            return
        self.observer.stop()
        self.observer.join()
        self.halt.set()
        self.worker.join()
        self.observer, self.pending = None, {}
        self.engine.log("MONITORING STOPPED", "INFO")
