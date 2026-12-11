"""
Sentinel launcher: one small window, no black console windows.

Double-click Sentinel.vbs (it runs this file as Administrator).
Starts the dashboard in the background, opens the browser when it is ready,
and shows a tiny control window. Closing it (or pressing Stop) shuts Sentinel down.
"""
import os
import socket
import subprocess
import sys
import threading
import time
import tkinter as tk
import webbrowser

HERE = os.path.dirname(os.path.abspath(__file__))
os.chdir(HERE)
PORT = 8080
URL = f"http://localhost:{PORT}"
NO_WINDOW = 0x08000000                      # Windows: run without a console window

# .pyw runs under pythonw.exe (no console). Children use python.exe, hidden.
PYTHON = sys.executable.lower().replace("pythonw.exe", "python.exe")
if not os.path.exists(PYTHON):
    PYTHON = "python"

app_proc = None


def start_dashboard():
    global app_proc
    for old in ("live_results.csv", "login_logs.csv"):
        if os.path.exists(old):
            try:
                os.remove(old)
            except OSError:
                pass
    app_proc = subprocess.Popen([PYTHON, "app.py"], cwd=HERE, creationflags=NO_WINDOW,
                                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


def wait_for_port(timeout=30):
    end = time.time() + timeout
    while time.time() < end:
        try:
            with socket.create_connection(("127.0.0.1", PORT), timeout=1):
                return True
        except OSError:
            time.sleep(0.5)
    return False


def stop_everything():
    """Kill the dashboard AND the capture / login monitor it started (whole process tree)."""
    if app_proc and app_proc.poll() is None:
        subprocess.run(["taskkill", "/PID", str(app_proc.pid), "/T", "/F"],
                       creationflags=NO_WINDOW, capture_output=True)


def main():
    start_dashboard()

    root = tk.Tk()
    root.title("Sentinel")
    root.geometry("330x150")
    root.resizable(False, False)
    status = tk.StringVar(value="Starting dashboard...")
    tk.Label(root, text="Sentinel", font=("Segoe UI", 16, "bold")).pack(pady=(12, 0))
    tk.Label(root, textvariable=status, font=("Segoe UI", 10)).pack(pady=4)
    row = tk.Frame(root)
    row.pack(pady=8)
    tk.Button(row, text="Open dashboard", width=14,
              command=lambda: webbrowser.open(URL)).pack(side="left", padx=5)

    def on_stop():
        stop_everything()
        root.destroy()

    tk.Button(row, text="Stop Sentinel", width=14, command=on_stop).pack(side="left", padx=5)
    root.protocol("WM_DELETE_WINDOW", on_stop)

    def when_ready():
        if wait_for_port():
            status.set(f"Running at {URL}")
            webbrowser.open(URL)
        else:
            status.set("Dashboard did not start. Run app.py to see the error.")

    threading.Thread(target=when_ready, daemon=True).start()
    root.mainloop()


if __name__ == "__main__":
    main()
