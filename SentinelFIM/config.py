from pathlib import Path
DATA_DIR = Path.home() / ".sentinelfim"
EXCLUDE_DIRS = ".git,__pycache__,node_modules,.venv"
EXCLUDE_EXTS = ".tmp,.swp,.log,.part"
RISKY = {".exe",".dll",".sys",".bat",".cmd",".ps1",".vbs",".js",".sh",".py",".scr",".msi",".jar"}
