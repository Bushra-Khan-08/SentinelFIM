import logging
from logging.handlers import RotatingFileHandler
import config
from core.engine import Engine
from monitoring.watcher import Monitor
from gui.app import App

if __name__ == "__main__":
    (config.DATA_DIR / "logs").mkdir(parents=True, exist_ok=True)
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s",
        handlers=[RotatingFileHandler(config.DATA_DIR / "logs" / "app.log", maxBytes=1_000_000,
                                      backupCount=3, encoding="utf-8")])
    engine = Engine()
    App(engine, Monitor(engine)).mainloop()
