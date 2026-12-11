"""Sentinel v2 dashboard (Flask). Same login + capture controls, new pages and live data."""
from flask import (Flask, render_template, request, redirect, url_for, session,
                   flash, jsonify, Response)
from functools import wraps
import pandas as pd
import datetime
import ipaddress
import json
import os
import subprocess
import sys
import time

import psutil

import config

app = Flask(__name__)
app.secret_key = config.Config.SECRET_KEY

RESULTS_FILE = "live_results.csv"
LOGIN_FILE = "login_logs.csv"

# ─── Clear old data on restart ───────────────────────────────
for _f in (RESULTS_FILE, LOGIN_FILE):
    try:
        if os.path.exists(_f):
            os.remove(_f)
    except OSError:
        pass

capture_process = None
login_process = None
USERS = config.Config.USERS


# ─── Login system ────────────────────────────────────────────
def login_required(f):
    @wraps(f)
    def decorated(*args, **kwargs):
        if "logged_in" not in session:
            flash("Please login first", "danger")
            return redirect(url_for("login"))
        return f(*args, **kwargs)
    return decorated


@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        username = request.form.get("username")
        password = request.form.get("password")
        if username in USERS and USERS[username] == password:
            session["logged_in"] = True
            flash("Login successful!", "success")
            return redirect(url_for("dashboard"))
        flash("Invalid credentials", "danger")
    return render_template("login.html")


@app.route("/logout")
def logout():
    session.clear()
    return redirect(url_for("login"))


# ─── Process helpers ─────────────────────────────────────────
def kill_process(proc):
    if proc is None:
        return
    try:
        parent = psutil.Process(proc.pid)
        for child in parent.children(recursive=True):
            child.kill()
        parent.kill()
    except Exception as e:
        print(f"Kill error: {e}")
        try:
            proc.kill()
        except Exception:
            pass


def kill_all_capture_processes():
    for proc in psutil.process_iter(["pid", "name", "cmdline"]):
        try:
            cmdline = proc.info["cmdline"]
            if cmdline and any("live_capture.py" in c or "login_monitor.py" in c for c in cmdline):
                proc.kill()
        except Exception:
            pass


# ─── Data helpers ────────────────────────────────────────────
TEXT_DEFAULTS = {"status": "NORMAL", "severity": "LOW", "protocol": "-", "src_ip": "",
                 "dst_ip": "", "country": "Unknown", "city": "", "flag": "🌐",
                 "detection": "", "mitre": "", "attack_type": "", "timestamp": ""}
NUM_COLS = ("attack_prob", "flow_packets", "network_traffic_mb")


def load_results():
    """Read live_results.csv safely (it may be mid-write) and fill missing columns."""
    cols = list(TEXT_DEFAULTS) + list(NUM_COLS)
    if not os.path.exists(RESULTS_FILE):
        return pd.DataFrame(columns=cols)
    try:
        df = pd.read_csv(RESULTS_FILE)
    except Exception:
        return pd.DataFrame(columns=cols)
    if "src_ip" not in df.columns and "employee_id" in df.columns:
        df["src_ip"] = df["employee_id"]
    for c, default in TEXT_DEFAULTS.items():
        if c not in df.columns:
            df[c] = default
        df[c] = df[c].fillna("").astype(str)
    for c in NUM_COLS:
        df[c] = pd.to_numeric(df[c], errors="coerce") if c in df.columns else float("nan")
    return df


def is_device(ip):
    """A real device on the local network (not multicast / broadcast / external)."""
    try:
        a = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return a.is_private and not (a.is_multicast or a.is_reserved or a.is_loopback
                                 or a.is_link_local or a.is_unspecified)


def kind_of(ip):
    try:
        a = ipaddress.ip_address(ip)
    except ValueError:
        return "Other"
    if a.is_multicast or ip == "255.255.255.255" or ip.endswith(".255"):
        return "Multicast"
    return "Local" if is_device(ip) else "External"


def alert_records(anom, limit):
    """Newest first. A port scan makes hundreds of near-identical flows, so those are
    collapsed into ONE row per (source, destination, minute) with a flow count."""
    out, seen = [], {}
    for _, r in anom.iloc[::-1].iterrows():
        is_scan = r["detection"].startswith("Rule: port scan")
        key = (r["src_ip"], r["dst_ip"], r["timestamp"][:5]) if is_scan else None
        if key is not None and key in seen:
            seen[key]["count"] += 1
            continue
        if len(out) >= limit:
            if key is None:
                break
            continue
        p = r["attack_prob"]
        rec = {
            "time": r["timestamp"], "src": r["src_ip"], "dst": r["dst_ip"],
            "proto": r["protocol"], "attack": r["attack_type"] or "Anomaly",
            "detection": r["detection"] or "ML", "mitre": r["mitre"],
            "prob": None if pd.isna(p) else round(float(p), 2),
            "severity": r["severity"] or "LOW", "flag": r["flag"], "country": r["country"],
            "count": 1,
        }
        out.append(rec)
        if key is not None:
            seen[key] = rec
    return out


def capture_running():
    return capture_process is not None and capture_process.poll() is None


def build_summary():
    df = load_results()
    n = len(df)
    anom = df[df["status"] == "ANOMALY"]
    scans = anom[anom["detection"].str.startswith("Rule: port scan")][["src_ip", "dst_ip"]]
    ips = set(df["src_ip"]) | set(df["dst_ip"])

    timeline = {"labels": [], "flows": [], "anomalies": []}
    if n:
        g = (df.assign(minute=df["timestamp"].str[:5],
                       is_a=(df["status"] == "ANOMALY").astype(int))
               .groupby("minute", sort=False)
               .agg(flows=("status", "size"), anomalies=("is_a", "sum")).tail(30))
        timeline = {"labels": list(g.index), "flows": [int(x) for x in g["flows"]],
                    "anomalies": [int(x) for x in g["anomalies"]]}

    types = []
    if len(anom):
        vc = anom["attack_type"].replace("", "Anomaly").value_counts()
        types = [{"name": k, "count": int(v)} for k, v in vc.head(4).items()]
        rest = int(vc.iloc[4:].sum())
        if rest:
            types.append({"name": "Others", "count": rest})

    login = []
    if os.path.exists(LOGIN_FILE):
        try:
            login = pd.read_csv(LOGIN_FILE).tail(8).fillna("").to_dict("records")
        except Exception:
            login = []

    return {
        "kpis": {"flows": n, "anomalies": int(len(anom)),
                 "port_scans": int(scans.drop_duplicates().shape[0]),
                 "high": int((anom["severity"] == "HIGH").sum()),
                 "devices": sum(1 for i in ips if is_device(i))},
        "timeline": timeline, "types": types,
        "alerts": alert_records(anom, 15), "login": login,
        "capture_running": capture_running(),
        "updated": datetime.datetime.now().strftime("%H:%M:%S"),
    }


def load_json(path):
    try:
        with open(path) as f:
            return json.load(f)
    except Exception:
        return None


# ─── Pages ───────────────────────────────────────────────────
@app.route("/")
@login_required
def dashboard():
    return render_template("dashboard.html")


@app.route("/alerts")
@login_required
def alerts_page():
    return render_template("alerts.html")


@app.route("/devices")
@login_required
def devices_page():
    df = load_results()
    devices = []
    if len(df):
        out = df.groupby("src_ip").agg(
            sent=("status", "size"),
            anomalies=("status", lambda s: int((s == "ANOMALY").sum())),
            mb=("network_traffic_mb", "sum"),
            last=("timestamp", "last"), country=("country", "last"), flag=("flag", "last"))
        recv = df.groupby("dst_ip").size().rename("received")
        dev = out.join(recv, how="outer")
        dev.index.name = "ip"
        dev = dev.fillna({"sent": 0, "anomalies": 0, "mb": 0, "received": 0,
                          "last": "-", "country": "-", "flag": "🌐"})
        dev = dev.sort_values(["anomalies", "sent"], ascending=False).head(200)
        for ip, r in dev.iterrows():
            if not ip:
                continue
            devices.append({"ip": ip, "kind": kind_of(ip),
                            "sent": int(r["sent"]), "received": int(r["received"]),
                            "anomalies": int(r["anomalies"]), "mb": round(float(r["mb"]), 3),
                            "last": r["last"], "country": r["country"], "flag": r["flag"]})
    devices.sort(key=lambda d: d["kind"] == "Multicast")  # multicast last (stable)
    return render_template("devices.html", devices=devices)


@app.route("/model")
@login_required
def model_page():
    res = load_json("eval_results.json")
    rep = load_json("eval_multiclass.json")
    classes = []
    if rep:
        for k, v in rep.items():
            if isinstance(v, dict) and k not in ("macro avg", "weighted avg"):
                classes.append({"name": k, "precision": v.get("precision", 0),
                                "recall": v.get("recall", 0), "f1": v.get("f1-score", 0),
                                "support": int(v.get("support", 0))})
    return render_template("model.html", res=res, classes=classes,
                           macro=(rep or {}).get("macro avg"),
                           accuracy=(rep or {}).get("accuracy"))


# ─── JSON API (used by the pages, refreshed every few seconds) ─
@app.route("/api/summary")
@login_required
def api_summary():
    return jsonify(build_summary())


@app.route("/api/alerts")
@login_required
def api_alerts():
    df = load_results()
    return jsonify(alert_records(df[df["status"] == "ANOMALY"], 1000))


@app.route("/export.csv")
@login_required
def export_csv():
    df = load_results()
    if request.args.get("only") == "alerts":
        df = df[df["status"] == "ANOMALY"]
    if df.empty:
        flash("Nothing to export yet. Start a capture first.", "danger")
        return redirect(url_for("dashboard"))
    name = f"sentinel_{request.args.get('only', 'all')}_{datetime.datetime.now():%Y%m%d_%H%M}.csv"
    return Response(df.to_csv(index=False), mimetype="text/csv",
                    headers={"Content-Disposition": f"attachment; filename={name}"})


# ─── Capture controls (unchanged behaviour) ──────────────────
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


@app.route("/restart_capture")
@login_required
def restart_capture():
    global capture_process, login_process
    kill_process(capture_process)
    capture_process = None
    kill_process(login_process)
    login_process = None
    kill_all_capture_processes()
    time.sleep(2)
    for f in (RESULTS_FILE, LOGIN_FILE):
        if os.path.exists(f):
            os.remove(f)
    time.sleep(1)
    capture_process = subprocess.Popen([sys.executable, "live_capture.py"])
    if os.path.exists("login_monitor.py"):
        login_process = subprocess.Popen([sys.executable, "login_monitor.py"])
    return jsonify({"status": "restarted"})


@app.route("/status")
@login_required
def status():
    return jsonify({"capture_running": capture_running()})


if __name__ == "__main__":
    app.run(debug=config.Config.DEBUG, port=config.Config.PORT)
