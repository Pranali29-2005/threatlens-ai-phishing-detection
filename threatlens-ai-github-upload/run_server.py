import sys
import traceback
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent
sys.stdout = (BASE_DIR / "server.out.log").open("a", encoding="utf-8", buffering=1)
sys.stderr = (BASE_DIR / "server.err.log").open("a", encoding="utf-8", buffering=1)

if __name__ == "__main__":
    try:
        from app import app
        from database import init_db

        init_db()
        app.run(host="127.0.0.1", port=5000, debug=False, use_reloader=False)
    except Exception:
        traceback.print_exc()
        raise
