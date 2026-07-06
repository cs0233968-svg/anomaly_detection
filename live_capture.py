from scapy.all import sniff, IP, TCP, UDP, ICMP, get_if_list, get_if_addr
import pandas as pd
import pickle
import datetime
import os
import time
import requests
import smtplib
from email.mime.text import MIMEText
from email.mime.multipart import MIMEMultipart
import config

cfg = config.Config

# ─── Load Model ─────────────────────────────────────────────
try:
    with open(cfg.MODEL_PATH, "rb") as f:
        model = pickle.load(f)
    with open(cfg.SCALER_PATH, "rb") as f:
        scaler = pickle.load(f)
    with open(cfg.FEATURES_PATH, "rb") as f:
        features = pickle.load(f)
    print("Model loaded: CICIDS2017 Isolation Forest")
except Exception as e:
    print(f"Model loading failed: {e}")
    exit(1)

# ─── Email Cooldown ─────────────────────────────────────────
last_email_time = 0
HIGH_RISK_COUNTRIES = ["CN", "RU", "KP", "IR"]

# ─── Flag Emoji ─────────────────────────────────────────────
def get_flag(country_code):
    flags = {
        "IN": "🇮🇳", "US": "🇺🇸", "CN": "🇨🇳", "RU": "🇷🇺",
        "DE": "🇩🇪", "GB": "🇬🇧", "FR": "🇫🇷", "JP": "🇯🇵",
        "KR": "🇰🇷", "BR": "🇧🇷", "AU": "🇦🇺", "CA": "🇨🇦",
        "NL": "🇳🇱", "SG": "🇸🇬", "HK": "🇭🇰", "IT": "🇮🇹",
        "IR": "🇮🇷", "UA": "🇺🇦", "TR": "🇹🇷", "LN": "🏠"
    }
    return flags.get(country_code, "🌐")

# ─── Geo IP Cache ───────────────────────────────────────────
geo_cache = {}

def get_geo_ip(ip):
    if ip.startswith(("192.168.", "10.", "172.", "127.", "224.", "255.")):
        geo_cache[ip] = {"country": "Local Network", "country_code": "LN", "city": "Private", "flag": "🏠"}
        return geo_cache[ip]

    if ip in geo_cache:
        return geo_cache[ip]

    try:
        resp = requests.get(f"http://ip-api.com/json/{ip}", timeout=4)
        data = resp.json()
        if data.get("status") == "success":
            cc = data.get("countryCode", "??")
            result = {
                "country": data.get("country", "Unknown"),
                "country_code": cc,
                "city": data.get("city", "Unknown"),
                "flag": get_flag(cc)
            }
        else:
            result = {"country": "Unknown", "country_code": "??", "city": "Unknown", "flag": "🌐"}
        geo_cache[ip] = result
        return result
    except:
        return {"country": "Unknown", "country_code": "??", "city": "Unknown", "flag": "🌐"}

# ─── Email Alert ─────────────────────────────────────────────
def send_alert_email(src_ip, dst_ip, protocol, severity, country, city):
    global last_email_time
    current_time = time.time()

    if current_time - last_email_time < cfg.EMAIL_COOLDOWN:
        return

    last_email_time = current_time

    subject = f"ANOMALY DETECTED - Sentinel Alert [{country}]"
    body = f"""
ANOMALY DETECTED on your network!

Source IP      : {src_ip}
Location       : {city}, {country}
Destination IP : {dst_ip}
Protocol       : {protocol}
Severity       : {severity}
Time           : {datetime.datetime.now().strftime('%Y-%m-%d %H:%M:%S')}

-- Sentinel Anomaly Detection System
    """

    msg = MIMEMultipart()
    msg["From"] = cfg.SENDER_EMAIL
    msg["To"] = cfg.RECEIVER_EMAIL
    msg["Subject"] = subject
    msg.attach(MIMEText(body, "plain"))

    try:
        server = smtplib.SMTP("smtp.gmail.com", 587)
        server.starttls()
        server.login(cfg.SENDER_EMAIL, cfg.APP_PASSWORD)
        server.sendmail(cfg.SENDER_EMAIL, cfg.RECEIVER_EMAIL, msg.as_string())
        server.quit()
        print(f"Alert sent! [{country}] {src_ip}")
    except Exception as e:
        print(f"Email error: {e}")

# ─── Packet Storage ──────────────────────────────────────────
captured = []

# ─── Analyze Each Packet ─────────────────────────────────────
def analyze_packet(packet):
    if IP not in packet:
        return

    src_ip = packet[IP].src
    dst_ip = packet[IP].dst
    size = len(packet)
    hour = datetime.datetime.now().hour

    if TCP in packet:
        protocol = "TCP"
    elif UDP in packet:
        protocol = "UDP"
    elif ICMP in packet:
        protocol = "ICMP"
    else:
        protocol = "OTHER"

    geo = get_geo_ip(src_ip)
    country = geo["country"]
    country_code = geo["country_code"]
    city = geo["city"]
    flag = geo["flag"]

    # ML Prediction
    record = {
        "Flow Duration": size * 10,
        "Total Fwd Packets": 1,
        "Total Bwd Packets": 1,
        "Fwd Packet Length Max": size,
        "Bwd Packet Length Max": size // 2,
        "Flow Bytes/s": size * 80.0,
        "Flow Packets/s": 15.0,
        "Flow IAT Mean": 60.0,
        "Packet Length Mean": size / 2.0,
        "Packet Length Std": size / 4.0,
    }

    try:
        df = pd.DataFrame([record])[features]
        df_scaled = scaler.transform(df)
        prediction = model.predict(df_scaled)[0]
        status = "ANOMALY" if prediction == -1 else "NORMAL"
    except:
        status = "NORMAL"

    # ─── Severity + Force ANOMALY for large packets ───────────
    if country_code in HIGH_RISK_COUNTRIES:
        severity = "HIGH"
        status = "ANOMALY"
    elif size > 5000:
        severity = "HIGH"
        status = "ANOMALY"
    elif size > 2000:
        severity = "MEDIUM"
        status = "ANOMALY"
    else:
        severity = "LOW"

    print(f"[{status}] {flag} {src_ip} ({city}, {country}) -> {dst_ip} | {protocol} | {size}b | {severity}")

    if status == "ANOMALY":
        send_alert_email(src_ip, dst_ip, protocol, severity, country, city)

    full_record = {
        "src_ip": src_ip,
        "employee_id": src_ip,
        "dst_ip": dst_ip,
        "protocol": protocol,
        "network_traffic_mb": round(size / 1024, 4),
        "data_transfer_gb": round(size / (1024 * 1024), 6),
        "hour_of_day": hour,
        "status": status,
        "severity": severity,
        "country": country,
        "country_code": country_code,
        "city": city,
        "flag": flag,
        "timestamp": datetime.datetime.now().strftime('%H:%M:%S')
    }
    captured.append(full_record)

    if len(captured) % 10 == 0:
        pd.DataFrame(captured).to_csv("live_results.csv", index=False)
        print(f"--- Saved {len(captured)} packets ---")

# ─── Auto Detect WiFi Interface ─────────────────────────────
def get_wifi_interface():
    interfaces = get_if_list()
    for iface in interfaces:
        try:
            if get_if_addr(iface).startswith("192.168."):
                return iface
        except:
            continue
    return interfaces[0] if interfaces else None

# ─── Start Capture ───────────────────────────────────────────
if __name__ == "__main__":
    INTERFACE = get_wifi_interface()
    print(f"Using interface: {INTERFACE}")

    if os.path.exists("live_results.csv"):
        os.remove("live_results.csv")
        print("Old data cleared!")

    print("\nStarting Sentinel Live Capture...")
    print("Press Ctrl+C to stop\n")

    try:
        sniff(iface=INTERFACE, prn=analyze_packet, store=0)
    except KeyboardInterrupt:
        if captured:
            pd.DataFrame(captured).to_csv("live_results.csv", index=False)
        print(f"\nSaved {len(captured)} packets. Goodbye!")
