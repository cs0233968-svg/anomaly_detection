"""
Sentinel live capture, v2: FLOW-based detection (Step 4).

Old version: judged every single packet using fake features built from its size.
This version: groups packets into flows (same 5-tuple), and every WINDOW_SECONDS
turns each flow into the SAME 12 features the Random Forest was trained on
(CIC-IDS2017 style), then classifies the whole flow.

Needs (created by train_eval.py): model_rf.pkl, scaler_cicids.pkl, cicids_features.pkl
Writes live_results.csv with the same columns the dashboard already reads
(plus attack_prob, flow_packets, flow_duration_s).
Run via the dashboard Start button, or:  python live_capture.py
"""
import datetime
import ipaddress
import os
import pickle
import queue
import smtplib
import threading
import time
from email.mime.multipart import MIMEMultipart
from email.mime.text import MIMEText

import numpy as np
import pandas as pd
import requests

import config

cfg = config.Config

# ─── Settings ───────────────────────────────────────────────
MODEL_FILE = "model_rf.pkl"
SCALER_FILE = "scaler_cicids.pkl"
FEATURES_FILE = "cicids_features.pkl"
WINDOW_SECONDS = 8        # flows are scored every 8 s (plan: 5-10 s)
MIN_PACKETS = 2           # flows with 1 packet have no duration/rates -> not scored
ALERT_THRESHOLD = 0.5     # RF attack probability needed to call a flow ANOMALY
SCAN_MIN_PORTS = 15       # one source hitting >= this many ports on one host in a window = port scan
MAX_KEPT = 5000           # keep the last N flow records in the CSV
HIGH_RISK_COUNTRIES = ["CN", "RU", "KP", "IR"]
RESULTS_FILE = "live_results.csv"

model = scaler = features = None


MULTI_MODEL_FILE = "model_rf_multi.pkl"
MULTI_SCALER_FILE = "scaler_multi.pkl"
multiclass = False
classes = []

# MITRE ATT&CK technique for each CIC-IDS2017 attack class
MITRE = {
    "DDoS": "T1498", "DoS Hulk": "T1499", "DoS GoldenEye": "T1499",
    "DoS slowloris": "T1499", "DoS Slowhttptest": "T1499",
    "FTP-Patator": "T1110", "SSH-Patator": "T1110",
    "PortScan": "T1046", "Port scan": "T1046", "Other attack": "T1190",
}


def load_model():
    """Use the multiclass model (names the attack) if present, else the binary one."""
    global model, scaler, features, multiclass, classes
    with open(FEATURES_FILE, "rb") as f:
        features = pickle.load(f)
    if os.path.exists(MULTI_MODEL_FILE) and os.path.exists(MULTI_SCALER_FILE):
        with open(MULTI_MODEL_FILE, "rb") as f:
            model = pickle.load(f)
        with open(MULTI_SCALER_FILE, "rb") as f:
            scaler = pickle.load(f)
        multiclass, classes = True, list(model.classes_)
        print(f"Model loaded: multiclass Random Forest ({len(classes)} classes, {len(features)} features)")
    else:
        with open(MODEL_FILE, "rb") as f:
            model = pickle.load(f)
        with open(SCALER_FILE, "rb") as f:
            scaler = pickle.load(f)
        print(f"Model loaded: binary Random Forest ({len(features)} features)")


# ─── GeoIP (background thread: never blocks capture) ─────────
FLAGS = {"IN": "🇮🇳", "US": "🇺🇸", "CN": "🇨🇳", "RU": "🇷🇺", "DE": "🇩🇪", "GB": "🇬🇧",
         "FR": "🇫🇷", "JP": "🇯🇵", "KR": "🇰🇷", "BR": "🇧🇷", "AU": "🇦🇺", "CA": "🇨🇦",
         "NL": "🇳🇱", "SG": "🇸🇬", "HK": "🇭🇰", "IT": "🇮🇹", "IR": "🇮🇷", "UA": "🇺🇦",
         "TR": "🇹🇷", "KP": "🇰🇵", "LN": "🏠"}
LOCAL_GEO = {"country": "Local Network", "country_code": "LN", "city": "Private", "flag": "🏠"}
UNKNOWN_GEO = {"country": "Unknown", "country_code": "??", "city": "Unknown", "flag": "🌐"}
geo_cache = {}
geo_queue = queue.Queue()


def is_private(ip):
    try:
        a = ipaddress.ip_address(ip)
        return a.is_private or a.is_multicast or a.is_loopback or a.is_link_local \
            or ip == "255.255.255.255"
    except ValueError:
        return True


def get_geo(ip):
    """Instant: returns cached info, or 'Unknown' and queues a lookup for next time."""
    if is_private(ip):
        return LOCAL_GEO
    if ip in geo_cache:
        return geo_cache[ip]
    geo_queue.put(ip)
    return UNKNOWN_GEO


def geo_worker():
    while True:
        ip = geo_queue.get()
        if ip in geo_cache:
            continue
        try:
            d = requests.get(f"http://ip-api.com/json/{ip}", timeout=4).json()
            if d.get("status") == "success":
                cc = d.get("countryCode", "??")
                geo_cache[ip] = {"country": d.get("country", "Unknown"), "country_code": cc,
                                 "city": d.get("city", "Unknown"), "flag": FLAGS.get(cc, "🌐")}
            else:
                geo_cache[ip] = UNKNOWN_GEO
        except Exception:
            pass                      # try again next time it is seen
        time.sleep(1.5)               # free ip-api limit is 45 requests/min


# ─── Email alert (own thread so SMTP never stalls capture) ───
last_email_time = 0


def send_alert_email(rec):
    global last_email_time
    now = time.time()
    if now - last_email_time < cfg.EMAIL_COOLDOWN:
        return
    last_email_time = now

    def _send():
        body = f"""
ANOMALOUS FLOW DETECTED by Sentinel

Source IP      : {rec['src_ip']}
Location       : {rec['city']}, {rec['country']}
Destination IP : {rec['dst_ip']}
Protocol       : {rec['protocol']}
Packets in flow: {rec['flow_packets']}
Attack type    : {rec['attack_type']} ({rec['mitre']})
Detection      : {rec['detection']}
Attack prob.   : {rec['attack_prob']}
Severity       : {rec['severity']}
Time           : {datetime.datetime.now():%Y-%m-%d %H:%M:%S}
"""
        msg = MIMEMultipart()
        msg["From"], msg["To"] = cfg.SENDER_EMAIL, cfg.RECEIVER_EMAIL
        msg["Subject"] = f"ANOMALY DETECTED - Sentinel Alert [{rec['country']}]"
        msg.attach(MIMEText(body, "plain"))
        try:
            s = smtplib.SMTP("smtp.gmail.com", 587, timeout=15)
            s.starttls()
            s.login(cfg.SENDER_EMAIL, cfg.APP_PASSWORD)
            s.sendmail(cfg.SENDER_EMAIL, cfg.RECEIVER_EMAIL, msg.as_string())
            s.quit()
            print(f"Alert email sent for {rec['src_ip']}")
        except Exception as e:
            print(f"Email error: {e}")

    threading.Thread(target=_send, daemon=True).start()


# ─── Flow tracking ──────────────────────────────────────────
class Flow:
    __slots__ = ("src", "dst", "proto", "sport", "dport", "fwd_len", "bwd_len",
                 "ts_all", "ts_fwd", "ts_bwd")

    def __init__(self, src, dst, proto, sport=0, dport=0):
        self.src, self.dst, self.proto = src, dst, proto   # src = whoever sent 1st packet
        self.sport, self.dport = sport, dport
        self.fwd_len, self.bwd_len = [], []
        self.ts_all, self.ts_fwd, self.ts_bwd = [], [], []

    def add(self, is_fwd, ts, payload):
        self.ts_all.append(ts)
        if is_fwd:
            self.fwd_len.append(payload)
            self.ts_fwd.append(ts)
        else:
            self.bwd_len.append(payload)
            self.ts_bwd.append(ts)

    def basic(self):
        """Packets, duration (s) and payload bytes: works even for 1-packet flows."""
        return (len(self.ts_all), max(self.ts_all) - min(self.ts_all),
                float(sum(self.fwd_len) + sum(self.bwd_len)))

    def features(self):
        """Same 12 features (and units: microseconds) as the training data.
        Returns None if the flow cannot be scored (too short / zero duration)."""
        n = len(self.ts_all)
        if n < MIN_PACKETS:
            return None
        ts = sorted(self.ts_all)
        dur_s = ts[-1] - ts[0]
        if dur_s <= 0:
            return None
        lens = np.array(self.fwd_len + self.bwd_len, dtype=float)

        def iat_mean(t):
            return float(np.diff(sorted(t)).mean() * 1e6) if len(t) > 1 else 0.0

        return {
            "Flow Duration": dur_s * 1e6,
            "Total Fwd Packets": len(self.fwd_len),
            "Total Bwd Packets": len(self.bwd_len),
            "Fwd Packet Length Max": max(self.fwd_len, default=0),
            "Bwd Packet Length Max": max(self.bwd_len, default=0),
            "Flow Bytes/s": lens.sum() / dur_s,
            "Flow Packets/s": n / dur_s,
            "Flow IAT Mean": iat_mean(ts),
            "Fwd IAT Mean": iat_mean(self.ts_fwd),
            "Bwd IAT Mean": iat_mean(self.ts_bwd),
            "Packet Length Mean": float(lens.mean()),
            "Packet Length Std": float(lens.std(ddof=1)) if n > 1 else 0.0,
        }


flows = {}
flows_lock = threading.Lock()
captured = []
stop_event = threading.Event()


def process_packet(pkt):
    """Called for every packet. Keep it FAST: only update the flow table."""
    from scapy.all import IP, TCP, UDP, ICMP
    if IP not in pkt:
        return
    ip = pkt[IP]
    if TCP in pkt:
        proto, l4 = "TCP", pkt[TCP]
        sp, dp = l4.sport, l4.dport
        payload = len(l4.payload)
    elif UDP in pkt:
        proto, l4 = "UDP", pkt[UDP]
        sp, dp = l4.sport, l4.dport
        payload = len(l4.payload)
    elif ICMP in pkt:
        proto, sp, dp = "ICMP", 0, 0
        payload = len(pkt[ICMP].payload)
    else:
        proto, sp, dp = "OTHER", 0, 0
        payload = len(ip.payload)

    a, b = (ip.src, sp), (ip.dst, dp)
    key = (proto,) + tuple(sorted((a, b)))
    ts = float(pkt.time)
    with flows_lock:
        flow = flows.get(key)
        if flow is None:
            flow = flows[key] = Flow(ip.src, ip.dst, proto, sp, dp)
        flow.add(ip.src == flow.src, ts, payload)


def severity_from_prob(p, country_code):
    sev = 2 if p >= 0.95 else 1 if p >= 0.80 else 0       # HIGH / MEDIUM / LOW
    if country_code in HIGH_RISK_COUNTRIES:
        sev = min(sev + 1, 2)                              # bump, never create an alert
    return ("LOW", "MEDIUM", "HIGH")[sev]


def detect_port_scans(batch):
    """Vertical port scan: ONE source touching many different ports on ONE host.
    Counts every flow, even 1-packet ones (probes that got no reply still count)."""
    seen = {}
    for f in batch:
        if f.proto in ("TCP", "UDP"):
            seen.setdefault((f.src, f.dst), set()).add(f.dport)
    return {k: len(v) for k, v in seen.items() if len(v) >= SCAN_MIN_PORTS}


def flush_flows():
    """Score every flow collected in this window (ML + scan rule), then start fresh."""
    with flows_lock:
        batch = list(flows.values())
        flows.clear()
    if not batch:
        return

    scans = detect_port_scans(batch)
    feats = [(f, f.features()) for f in batch]
    ml = [(f, x) for f, x in feats if x is not None]
    probs, types = {}, {}
    if ml:
        X = pd.DataFrame([x for _, x in ml])[features]
        proba = model.predict_proba(scaler.transform(X))
        if multiclass:
            b = classes.index("BENIGN")
            attack_cols = [i for i in range(len(classes)) if i != b]
            for (f, _), row in zip(ml, proba):
                probs[id(f)] = float(1.0 - row[b])                       # P(attack)
                types[id(f)] = classes[max(attack_cols, key=lambda i: row[i])]
        else:
            for (f, _), row in zip(ml, proba):
                probs[id(f)] = float(row[1])
                types[id(f)] = "Anomaly"

    new, n_ml, announced = [], 0, set()
    for f, x in feats:
        scan_ports = scans.get((f.src, f.dst)) if f.proto in ("TCP", "UDP") else None
        p = probs.get(id(f))
        if scan_ports:
            status, atype = "ANOMALY", "Port scan"
            detection, mitre = f"Rule: port scan ({scan_ports} ports)", "T1046"
        elif p is not None:
            status = "ANOMALY" if p >= ALERT_THRESHOLD else "NORMAL"
            atype = types.get(id(f), "Anomaly") if status == "ANOMALY" else ""
            detection = "ML: Random Forest" + (" (multiclass)" if multiclass else "")
            mitre = MITRE.get(atype, "")
        else:
            continue                                   # 1-packet flow, not part of a scan

        remote = f.src if not is_private(f.src) else (f.dst if not is_private(f.dst) else f.src)
        geo = get_geo(remote)
        if scan_ports:
            severity = "HIGH" if scan_ports >= 100 else "MEDIUM"
        elif status == "ANOMALY":
            severity = severity_from_prob(p, geo["country_code"])
        else:
            severity = "LOW"
        pkts, dur, nbytes = f.basic()
        rec = {
            "src_ip": f.src, "employee_id": f.src, "dst_ip": f.dst, "protocol": f.proto,
            "network_traffic_mb": round(nbytes / (1024 * 1024), 4),
            "data_transfer_gb": round(nbytes / (1024 ** 3), 6),
            "hour_of_day": datetime.datetime.now().hour,
            "status": status, "severity": severity,
            "country": geo["country"], "country_code": geo["country_code"],
            "city": geo["city"], "flag": geo["flag"],
            "timestamp": datetime.datetime.now().strftime("%H:%M:%S"),
            "attack_prob": round(p, 3) if p is not None else "",
            "flow_packets": pkts, "flow_duration_s": round(dur, 3),
            "detection": detection, "mitre": mitre, "attack_type": atype,
        }
        new.append(rec)
        if scan_ports:
            if (f.src, f.dst) not in announced:
                announced.add((f.src, f.dst))
                print(f"[PORT SCAN] {f.src} -> {f.dst} | {scan_ports} ports in one window | "
                      f"MITRE T1046 | {severity}")
                send_alert_email(rec)
        elif status == "ANOMALY":
            n_ml += 1
            print(f"[ANOMALY] {atype} {rec['flag']} {f.src} -> {f.dst} | {f.proto} | {pkts} pkts in "
                  f"{rec['flow_duration_s']}s | p={rec['attack_prob']} | {severity}")
            send_alert_email(rec)

    if not new:
        print(f"Window: {len(batch)} flows, none long enough to score")
        return
    captured.extend(new)
    del captured[:-MAX_KEPT]
    pd.DataFrame(captured).to_csv(RESULTS_FILE, index=False)
    print(f"Window done: {len(new)} flows recorded, {n_ml} ML anomalies, "
          f"{len(scans)} port scan(s)")


def flush_loop():
    while not stop_event.wait(WINDOW_SECONDS):
        try:
            flush_flows()
        except Exception as e:
            print(f"Flush error: {e}")


def get_interfaces():
    """All interfaces that have a normal IPv4 address (WiFi, Ethernet, VirtualBox host-only...).
    Listening on all of them means the lab demo is seen whichever adapter carries it."""
    from scapy.all import get_if_list, get_if_addr
    found = []
    for iface in get_if_list():
        try:
            addr = get_if_addr(iface)
        except Exception:
            continue
        if addr and not addr.startswith(("0.", "127.", "169.254.")):
            found.append(iface)
    return found or get_if_list()[:1]


if __name__ == "__main__":
    from scapy.all import sniff
    try:
        load_model()
    except Exception as e:
        print(f"Model loading failed: {e}\nRun train_eval.py first.")
        raise SystemExit(1)

    iface = get_interfaces()
    print(f"Listening on {len(iface)} interface(s): {iface}")
    if os.path.exists(RESULTS_FILE):
        os.remove(RESULTS_FILE)

    threading.Thread(target=geo_worker, daemon=True).start()
    threading.Thread(target=flush_loop, daemon=True).start()
    print(f"\nSentinel flow capture started (scoring every {WINDOW_SECONDS}s). Ctrl+C to stop\n")

    try:
        sniff(iface=iface, prn=process_packet, store=0, filter="ip")
    except KeyboardInterrupt:
        pass
    finally:
        stop_event.set()
        flush_flows()
        print(f"\nSaved {len(captured)} flows. Goodbye!")
