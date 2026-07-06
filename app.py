from flask import Flask, render_template, request, redirect, url_for, session, flash, jsonify
from functools import wraps
import pandas as pd
import os
import subprocess
import sys
import json
import psutil
import config
import time

app = Flask(__name__)
app.secret_key = config.Config.SECRET_KEY

# ─── Clear Old Data on Restart ───────────────────────────────
if os.path.exists("live_results.csv"):
    os.remove("live_results.csv")
if os.path.exists("login_logs.csv"):
    os.remove("login_logs.csv")

capture_process = None
login_process = None

# ─── Login System ────────────────────────────────────────────
USERS = config.Config.USERS

def login_required(f):
    @wraps(f)
    def decorated_function(*args, **kwargs):
        if 'logged_in' not in session:
            flash("Please login first", "danger")
            return redirect(url_for('login'))
        return f(*args, **kwargs)
    return decorated_function

@app.route('/login', methods=['GET', 'POST'])
def login():
    if request.method == 'POST':
        username = request.form.get('username')
        password = request.form.get('password')
        if username in USERS and USERS[username] == password:
            session['logged_in'] = True
            flash("Login successful!", "success")
            return redirect(url_for('dashboard'))
        flash("Invalid credentials", "danger")
    return render_template('login.html')

@app.route('/logout')
def logout():
    session.clear()
    return redirect(url_for('login'))

# ─── Kill Process ────────────────────────────────────────────
def kill_process(proc):
    if proc is None:
        return
    try:
        parent = psutil.Process(proc.pid)
        children = parent.children(recursive=True)
        for child in children:
            child.kill()
        parent.kill()
    except Exception as e:
        print(f"Kill error: {e}")
        try:
            proc.kill()
        except:
            pass

def kill_all_capture_processes():
    for proc in psutil.process_iter(['pid', 'name', 'cmdline']):
        try:
            cmdline = proc.info['cmdline']
            if cmdline and any('live_capture.py' in c or 'login_monitor.py' in c for c in cmdline):
                proc.kill()
        except:
            pass

# ─── Dashboard ───────────────────────────────────────────────
@app.route('/')
@login_required
def dashboard():
    if os.path.exists("live_results.csv"):
        df = pd.read_csv("live_results.csv")
        if "src_ip" in df.columns:
            df["employee_id"] = df["src_ip"]
        if "severity" not in df.columns:
            df["severity"] = "LOW"
        df["source"] = "Live WiFi"
    else:
        df = pd.DataFrame(columns=["status", "severity", "employee_id",
                                   "dst_ip", "protocol", "network_traffic_mb",
                                   "data_transfer_gb", "hour_of_day"])

    total = len(df)
    anomalies = len(df[df["status"] == "ANOMALY"])
    normal = len(df[df["status"] == "NORMAL"])

    anomaly_df = df[df["status"] == "ANOMALY"]
    low_count = len(anomaly_df[anomaly_df["severity"] == "LOW"])
    medium_count = len(anomaly_df[anomaly_df["severity"] == "MEDIUM"])
    high_count = len(anomaly_df[anomaly_df["severity"] == "HIGH"])

    anomaly_records = anomaly_df.to_dict("records")

    anomalies_only = df[df["status"] == "ANOMALY"]
    normal_only = df[df["status"] == "NORMAL"].tail(100)
    all_records = pd.concat([anomalies_only, normal_only]).sort_index().to_dict("records")

    for record in all_records:
        if "data_transfer_gb" in record:
            record["data_transfer_gb"] = round(float(record["data_transfer_gb"]), 4)
        if "network_traffic_mb" in record:
            record["network_traffic_mb"] = round(float(record["network_traffic_mb"]), 4)
        if "severity" not in record or not record["severity"]:
            record["severity"] = "LOW"

    if os.path.exists("login_logs.csv"):
        login_df = pd.read_csv("login_logs.csv")
        login_records = login_df.tail(20).to_dict("records")
    else:
        login_records = []

    capture_running = capture_process is not None and capture_process.poll() is None

    if os.path.exists("model_results.json"):
        with open("model_results.json") as f:
            model_data = json.load(f)
        model_results = model_data["results"]
        best_model = model_data["best_model"]
        best_accuracy = model_data["best_accuracy"]
    else:
        model_results = {}
        best_model = "Isolation Forest"
        best_accuracy = 80.74

    return render_template(
        "dashboard.html",
        total=total,
        anomalies=anomalies,
        normal=normal,
        anomaly_records=anomaly_records,
        all_records=all_records,
        low_count=low_count,
        medium_count=medium_count,
        high_count=high_count,
        login_records=login_records,
        capture_running=capture_running,
        model_results=model_results,
        best_model=best_model,
        best_accuracy=best_accuracy,
    )

# ─── Start Capture ───────────────────────────────────────────
@app.route("/start_capture")
@login_required
def start_capture():
    global capture_process, login_process

    if capture_process is None or capture_process.poll() is not None:
        capture_process = subprocess.Popen([sys.executable, "live_capture.py"])

    if login_process is None or login_process.poll() is not None:
        if os.path.exists("login_monitor.py"):
            login_process = subprocess.Popen([sys.executable, "login_monitor.py"])

    return jsonify({"status": "started"})

# ─── Stop Capture ────────────────────────────────────────────
@app.route("/stop_capture")
@login_required
def stop_capture():
    global capture_process, login_process

    kill_process(capture_process)
    capture_process = None
    kill_process(login_process)
    login_process = None
    kill_all_capture_processes()

    return jsonify({"status": "stopped"})

# ─── Restart Capture ─────────────────────────────────────────
@app.route("/restart_capture")
@login_required
def restart_capture():
    global capture_process, login_process

    # Step 1: Stop everything
    kill_process(capture_process)
    capture_process = None
    kill_process(login_process)
    login_process = None
    kill_all_capture_processes()

    # Step 2: Wait for processes to die
    time.sleep(2)

    # Step 3: Clear old data
    if os.path.exists("live_results.csv"):
        os.remove("live_results.csv")
    if os.path.exists("login_logs.csv"):
        os.remove("login_logs.csv")

    # Step 4: Wait a moment
    time.sleep(1)

    # Step 5: Start fresh
    capture_process = subprocess.Popen([sys.executable, "live_capture.py"])
    if os.path.exists("login_monitor.py"):
        login_process = subprocess.Popen([sys.executable, "login_monitor.py"])

    return jsonify({"status": "restarted"})

# ─── Status ──────────────────────────────────────────────────
@app.route("/status")
@login_required
def status():
    capture_running = capture_process is not None and capture_process.poll() is None
    return jsonify({"capture_running": capture_running})

if __name__ == "__main__":
    app.run(debug=config.Config.DEBUG, port=config.Config.PORT)
