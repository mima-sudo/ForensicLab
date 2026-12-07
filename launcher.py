import subprocess
import sys
import time
import urllib.request
from pathlib import Path
import webview

BASE_DIR = Path(__file__).resolve().parent
APP_FILE = BASE_DIR / "app.py"
PORT = 8501
URL = f"http://127.0.0.1:{PORT}"

server = subprocess.Popen(
    [
        sys.executable, "-m", "streamlit", "run", str(APP_FILE),
        "--server.address=127.0.0.1",
        f"--server.port={PORT}",
        "--server.headless=true",
        "--browser.gatherUsageStats=false",
    ],
    cwd=str(BASE_DIR),
)

try:
    ready = False
    for _ in range(60):
        if server.poll() is not None:
            break
        try:
            urllib.request.urlopen(URL + "/_stcore/health", timeout=2)
            ready = True
            break
        except Exception:
            time.sleep(1)

    if not ready:
        raise RuntimeError("Le serveur ForensicLab n'a pas démarré.")

    webview.create_window(
        "ForensicLab | Digital Forensics",
        URL,
        width=1350,
        height=850,
        min_size=(1000, 650),
    )
    webview.start()

finally:
    server.terminate()
    server.wait(timeout=10)
