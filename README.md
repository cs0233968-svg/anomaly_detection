# Sentinel: Flow-Based Network Anomaly Detection

Sentinel watches live network traffic, groups packets into **flows**, and flags suspicious ones with a **Random Forest trained on the real CIC-IDS2017 dataset**, plus a **rule that detects port scans** (MITRE ATT&CK T1046). Alerts appear on a Flask dashboard (live timeline, attack types, alerts, devices, model metrics) and can be emailed. Each alert is tagged with a **MITRE ATT&CK** technique.

Built as a student SOC project (BSc Cyber Security) to learn how detection actually works: real data, honest evaluation, and where machine learning is not enough.

---

## Results (held-out test set)

Data: CIC-IDS2017 Tuesday, Wednesday and Friday files, cleaned to **1,294,639 flows** (25.1% attacks).
Split: 70% train / 30% test (388,392 flows), stratified. The test set was never used for training.

| Model | Precision | Recall | F1 | False-alarm rate |
|---|---|---|---|---|
| **Random Forest** (supervised) | 0.9910 | 0.9962 | **0.9936** | 0.31% |
| Isolation Forest (unsupervised, trained on benign only) | 0.6795 | 0.1262 | 0.2129 | 2.00% |

**Random Forest confusion matrix:** 289,923 benign correct, 887 false alarms, 374 missed attacks, 97,208 attacks caught.

### Recall per attack type

| Attack | Random Forest | Isolation Forest | Test flows |
|---|---|---|---|
| DDoS | 99.92% | 2.14% | 38,288 |
| DoS Hulk | 99.61% | 22.32% | 50,082 |
| DoS slowloris | 99.38% | 18.39% | 1,463 |
| DoS Slowhttptest | 99.16% | 0.26% | 1,554 |
| DoS GoldenEye | 98.90% | 0.00% | 3,084 |
| FTP-Patator | 99.77% | 0.00% | 1,279 |
| SSH-Patator | 97.88% | 0.00% | 945 |
| PortScan | 98.14% | 5.38% | 483 |
| Bot | 85.79% | 3.74% | 401 |
| Heartbleed | 66.67% (3 flows, not meaningful) | 100% (3 flows) | 3 |

**Why Isolation Forest does badly here:** it assumes attacks are rare, unusual points. In this dataset DoS and DDoS make up a large share of the data and form dense, repeated clusters, so they do not look like outliers. Isolation Forest is better suited to unknown (zero-day) behaviour than to known attack types.

### Multiclass model (which attack is it?)

A second Random Forest predicts the attack **type**, so alerts show names like DDoS or Port scan instead of just "anomaly". Heartbleed (only 11 flows) is merged into "Other attack".

* Accuracy 0.9961, macro F1 0.9399.
* Treated as benign vs attack it gives precision 0.9880, recall 0.9970, F1 0.9925.
* Weakest classes: **Bot** (F1 0.74, precision 0.59) and **PortScan** (F1 0.92, precision 0.88).

| Detected as | MITRE ATT&CK |
|---|---|
| Port scan | T1046 Network Service Discovery |
| FTP-Patator, SSH-Patator | T1110 Brute Force |
| DDoS | T1498 Network Denial of Service |
| DoS Hulk, GoldenEye, slowloris, Slowhttptest | T1499 Endpoint Denial of Service |
| Other attack | T1190 Exploit Public-Facing Application |

---

## Live demo: nmap port scan

I ran a SYN scan of 1,000 ports (`nmap -sS -T4 -p 1-1000`) from my Windows PC against my own home router.

* **ML alone** flagged only 3 of roughly 1,000 probe flows. Each probe is a tiny two-packet flow that looks like one failed connection. A port scan is a **pattern across many flows**, which per-flow ML cannot see.
* **Fix:** an aggregation rule. If one source touches 15 or more ports on one host within an 8-second window, all those flows are flagged as a port scan (**MITRE T1046**). Probes with no reply count too.
* **After the fix** Sentinel raised 731 anomalies, almost all HIGH severity, during the scan.

![Sentinel detecting an nmap scan](docs/nmap-detection.png)

Lesson: ML and rules complement each other.

---

## How it works

```
Network adapters  ->  Scapy sniffer  ->  Flow table (5-tuple)
                                            |  every 8 seconds
                                            v
                      12 CIC-IDS2017 flow features  ->  Random Forest  ->  attack probability
                      Port-scan rule (>=15 ports on one host)           ->  MITRE T1046
                                            |
                                            v
                      live_results.csv  ->  Flask dashboard + email alert
```

**Flow features (same as training):** flow duration, forward/backward packet counts, max forward/backward packet length, bytes/s, packets/s, flow / forward / backward inter-arrival time means, packet length mean and standard deviation.

**Severity** comes from the model's attack probability (>=0.95 HIGH, >=0.80 MEDIUM). Traffic from high-risk countries raises the severity of an alert but never creates one.

**Dashboard:** Dashboard, Alerts (filter by severity, attack type, detector, IP), Devices and Model & Metrics pages, Start / Stop / Restart capture buttons, CSV export. Port-scan flows are collapsed into one alert row with a flow count. Charts are plain SVG, so nothing loads from the internet.

Other features: GeoIP lookup (background thread), email alerts with cooldown, Windows login monitor (event IDs 4624 and 4625), login-protected dashboard.

---

## Project files

| File | Purpose |
|---|---|
| `prepare_cicids.py` | Cleans the real CIC-IDS2017 CSVs into one training file |
| `train_eval.py` | Train/test split, trains both models, prints metrics and confusion matrices |
| `train_multiclass.py` | Attack-type Random Forest used for alert names and MITRE tags |
| `train_dayswise.py` | Leave-one-day-out evaluation (train on two days, test on the third) |
| `live_capture.py` | Flow-based live capture, Random Forest scoring, port-scan rule |
| `app.py` | Flask dashboard |
| `login_monitor.py` | Windows login event monitor |
| `Sentinel.vbs`, `sentinel_launcher.pyw` | One-click launcher (asks for Administrator once) |

## Run it

1. Install [Npcap](https://npcap.com) (Windows) and Python 3, then:
   `pip install flask pandas numpy scikit-learn scapy psutil requests`
2. Download `MachineLearningCSV.zip` from the [CIC-IDS2017 page](https://www.unb.ca/cic/datasets/ids-2017.html) and extract it.
3. `python prepare_cicids.py "path\to\MachineLearningCVE"`
4. `python train_eval.py` (creates `model_rf.pkl`, `scaler_cicids.pkl`, `cicids_features.pkl`)
5. `python train_multiclass.py` (creates `model_rf_multi.pkl`, `scaler_multi.pkl`)
6. Double-click `Sentinel.vbs`, log in, press **Start Capture**.

Only scan networks and devices you own.

---

## Limitations (honest list)

* The random train/test split can place near-identical flows from the same attack run in both sets, so the 99% is **optimistic**. Real performance on another network will be lower.
* Live flows are cut every 8 seconds, while the training flows were longer. Slow attacks may look different live.
* Flows with only one packet cannot be scored by the model (the scan rule still counts them).
* Features approximate CICFlowMeter, the tool that built the dataset, so small differences are possible.
* The dataset was recorded in a lab network, not on a home network, so expect extra false alarms live.
* Bot and PortScan precision is weak in the multiclass model, and Heartbleed has only 3 test flows, so its numbers mean nothing.
* Dashboard data is for the current session only (it resets on start).
* Only Tuesday, Wednesday and Friday files were used. Monday (benign only) and Thursday are not included.
* Credentials are currently kept in `config.py` for local use. Moving them into environment variables is planned.

## Roadmap

* Forward alerts to Splunk (HTTP Event Collector) with MITRE tags, so Sentinel acts as a network sensor feeding a SIEM.
* Run the day-wise evaluation (`train_dayswise.py`) and report those numbers next to the random-split ones. Expect lower scores, because the test day contains attack types not seen in training.
* PCAP upload page, keep alert history between sessions, longer flow timeout to match training.
* Unit tests and a Dockerfile.

## Dataset citation

Sharafaldin, I., Lashkari, A. H., Ghorbani, A. A. *Toward Generating a New Intrusion Detection Dataset and Intrusion Traffic Characterization.* ICISSP 2018.
