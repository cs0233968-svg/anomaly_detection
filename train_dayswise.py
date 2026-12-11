"""
Honest evaluation: leave-one-DAY-out on CIC-IDS2017.

Run from the project folder:
    python train_dayswise.py "C:/path/to/MachineLearningCVE"

Why: a random 70/30 split puts near-identical flows of the same attack in both
train and test, so scores look inflated. Here the model is trained on two days
and tested on the THIRD day, which it has never seen:
    Tuesday   = FTP-Patator, SSH-Patator
    Wednesday = DoS (Hulk, GoldenEye, slowloris, Slowhttptest), Heartbleed
    Friday    = Bot, PortScan, DDoS
So the test day mostly contains attack TYPES the model never saw in training.
Low recall on those is normal and expected - that is the real-world difficulty.

Does NOT touch your running models. Saves only eval_dayswise.json.
"""
import sys, glob, os, json
import numpy as np
import pandas as pd
from sklearn.ensemble import RandomForestClassifier, IsolationForest
from sklearn.metrics import precision_score, recall_score, f1_score, confusion_matrix
from sklearn.preprocessing import StandardScaler

FEATURES = {
    "Flow Duration": "Flow Duration", "Total Fwd Packets": "Total Fwd Packets",
    "Total Backward Packets": "Total Bwd Packets",
    "Fwd Packet Length Max": "Fwd Packet Length Max",
    "Bwd Packet Length Max": "Bwd Packet Length Max",
    "Flow Bytes/s": "Flow Bytes/s", "Flow Packets/s": "Flow Packets/s",
    "Flow IAT Mean": "Flow IAT Mean", "Fwd IAT Mean": "Fwd IAT Mean",
    "Bwd IAT Mean": "Bwd IAT Mean", "Packet Length Mean": "Packet Length Mean",
    "Packet Length Std": "Packet Length Std",
}
DAYS = ("tuesday", "wednesday", "friday")
SEED = 42
IF_MAX_TRAIN = 300_000


def load(folder):
    frames = []
    for f in sorted(glob.glob(os.path.join(folder, "*.csv"))):
        name = os.path.basename(f).lower()
        day = next((d for d in DAYS if d in name), None)
        if not day:
            continue
        df = pd.read_csv(f, low_memory=False)
        df.columns = df.columns.str.strip()
        df = df[list(FEATURES) + ["Label"]].rename(columns=FEATURES)
        df["Label"] = df["Label"].astype(str).str.strip()
        df["day"] = day
        frames.append(df)
        print(f"{os.path.basename(f)}: {len(df):,} rows -> {day}")
    if not frames:
        sys.exit(f"No Tuesday/Wednesday/Friday CSVs found in {folder}")
    df = pd.concat(frames, ignore_index=True)
    before = len(df)
    df = df.replace([np.inf, -np.inf], np.nan).dropna()
    df = df.drop_duplicates(subset=[c for c in df.columns if c != "day"])
    print(f"Cleaned: {before:,} -> {len(df):,} rows")
    df["is_attack"] = (df["Label"] != "BENIGN").astype(int)
    return df


def metrics(y, pred):
    cm = confusion_matrix(y, pred, labels=[0, 1])
    tn, fp, fn, tp = cm.ravel()
    return dict(precision=float(precision_score(y, pred, zero_division=0)),
                recall=float(recall_score(y, pred, zero_division=0)),
                f1=float(f1_score(y, pred, zero_division=0)),
                false_alarm_rate=float(fp / (fp + tn)) if (fp + tn) else 0.0,
                tn=int(tn), fp=int(fp), fn=int(fn), tp=int(tp))


def per_attack(labels, pred):
    out = {}
    for lab in sorted(labels.unique()):
        if lab == "BENIGN":
            continue
        m = (labels == lab).values
        out[lab] = dict(recall=float(pred[m].mean()), n=int(m.sum()))
    return out


def show(name, m, pa):
    print(f"  {name}: precision {m['precision']:.4f} | recall {m['recall']:.4f} | "
          f"F1 {m['f1']:.4f} | false-alarm {m['false_alarm_rate']:.4f}")
    for lab, v in pa.items():
        print(f"      {lab:<18} caught {v['recall']:7.2%}   ({v['n']:,} flows)")


def main(folder):
    df = load(folder)
    feats = list(FEATURES.values())
    days = [d for d in DAYS if d in set(df["day"])]
    results = {}
    for test_day in days:
        tr, te = df[df["day"] != test_day], df[df["day"] == test_day]
        if te["is_attack"].sum() == 0 or tr["is_attack"].sum() == 0:
            print(f"\nSkipping test={test_day} (no attacks on one side)")
            continue
        print(f"\n=== TEST on {test_day.upper()} | train on "
              f"{', '.join(d for d in days if d != test_day)} ===")
        print(f"  train {len(tr):,} flows | test {len(te):,} flows "
              f"({te['is_attack'].mean():.1%} attacks)")
        print(f"  attack types in TRAIN: {sorted(set(tr.Label) - {'BENIGN'})}")
        print(f"  attack types in TEST : {sorted(set(te.Label) - {'BENIGN'})}")
        sc = StandardScaler().fit(tr[feats])
        Xtr, Xte = sc.transform(tr[feats]), sc.transform(te[feats])

        rf = RandomForestClassifier(n_estimators=100, min_samples_leaf=2,
                                    class_weight="balanced", n_jobs=-1,
                                    random_state=SEED).fit(Xtr, tr["is_attack"])
        p = rf.predict(Xte)
        rf_m, rf_pa = metrics(te["is_attack"], p), per_attack(te["Label"], p)
        show("Random Forest", rf_m, rf_pa)

        ben = Xtr[(tr["is_attack"] == 0).values]
        if len(ben) > IF_MAX_TRAIN:
            ben = ben[np.random.RandomState(SEED).choice(len(ben), IF_MAX_TRAIN, replace=False)]
        iso = IsolationForest(n_estimators=200, contamination=0.02, random_state=SEED,
                              n_jobs=-1).fit(ben)
        q = (iso.predict(Xte) == -1).astype(int)
        if_m, if_pa = metrics(te["is_attack"], q), per_attack(te["Label"], q)
        show("Isolation Forest", if_m, if_pa)

        results[test_day] = dict(train_days=[d for d in days if d != test_day],
                                 n_train=len(tr), n_test=len(te),
                                 random_forest=dict(**rf_m, per_attack=rf_pa),
                                 isolation_forest=dict(**if_m, per_attack=if_pa))
    with open("eval_dayswise.json", "w") as fh:
        json.dump(results, fh, indent=2)
    print("\nSaved eval_dayswise.json")


if __name__ == "__main__":
    if len(sys.argv) != 2:
        sys.exit(__doc__)
    main(sys.argv[1])
