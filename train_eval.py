"""
Step 3: honest train/test evaluation of Sentinel on real CIC-IDS2017 data.

Run from the project folder (after prepare_cicids.py):
    python train_eval.py

What it does
  - 70/30 stratified split. Test data is NEVER seen during training.
  - Random Forest (supervised): learns benign vs attack from labels.
  - Isolation Forest (unsupervised): trained on BENIGN traffic only,
    so anything unusual is flagged. This is the real anomaly-detection setup.
  - Prints precision / recall / F1 / confusion matrix and recall per attack type.
Saves models under new names, so your running dashboard is NOT touched:
    model_rf.pkl, model_if.pkl, scaler_cicids.pkl, eval_results.json
"""
import json
import pickle
import numpy as np
import pandas as pd
from sklearn.ensemble import RandomForestClassifier, IsolationForest
from sklearn.metrics import (precision_score, recall_score, f1_score,
                             confusion_matrix)
from sklearn.model_selection import train_test_split
from sklearn.preprocessing import StandardScaler

DATA = "data/cicids_clean.csv"
SEED = 42
IF_CONTAMINATION = 0.02   # we expect ~2% of benign-like data to look odd; tune later
IF_MAX_TRAIN = 300_000    # cap so Isolation Forest trains fast

df = pd.read_csv(DATA)
features = [c for c in df.columns if c not in ("Label", "is_attack")]
X, y, labels = df[features], df["is_attack"], df["Label"]
print(f"Loaded {len(df):,} flows, {len(features)} features, "
      f"{y.mean():.2%} attacks")

X_tr, X_te, y_tr, y_te, l_tr, l_te = train_test_split(
    X, y, labels, test_size=0.30, stratify=labels, random_state=SEED)
print(f"Train: {len(X_tr):,}   Test: {len(X_te):,}  (test never used for training)")

scaler = StandardScaler().fit(X_tr)          # fit on TRAIN only
Xs_tr, Xs_te = scaler.transform(X_tr), scaler.transform(X_te)


def report(name, y_true, y_pred, l_test):
    p = precision_score(y_true, y_pred, zero_division=0)
    r = recall_score(y_true, y_pred, zero_division=0)
    f = f1_score(y_true, y_pred, zero_division=0)
    tn, fp, fn, tp = confusion_matrix(y_true, y_pred).ravel()
    fpr = fp / (fp + tn)
    print(f"\n===== {name} =====")
    print(f"Precision {p:.4f} | Recall {r:.4f} | F1 {f:.4f} | False-alarm rate {fpr:.4f}")
    print("Confusion matrix (rows=real, cols=predicted)")
    print(f"              pred BENIGN   pred ATTACK")
    print(f"real BENIGN   {tn:>11,}   {fp:>11,}")
    print(f"real ATTACK   {fn:>11,}   {tp:>11,}")
    per = {}
    print("Recall per attack type (how many of each attack we caught):")
    for lab in sorted(l_test.unique()):
        if lab == "BENIGN":
            continue
        m = (l_test == lab).values
        per[lab] = float(y_pred[m].mean())
        print(f"  {lab:<18} {per[lab]:7.2%}   ({m.sum():,} in test)")
    return dict(precision=p, recall=r, f1=f, false_alarm_rate=fpr,
                tn=int(tn), fp=int(fp), fn=int(fn), tp=int(tp), per_attack_recall=per)


print("\nTraining Random Forest...")
rf = RandomForestClassifier(n_estimators=100, min_samples_leaf=2,
                            class_weight="balanced", n_jobs=-1, random_state=SEED)
rf.fit(Xs_tr, y_tr)
rf_res = report("Random Forest (supervised)", y_te.values, rf.predict(Xs_te), l_te)

print("\nTraining Isolation Forest on BENIGN-only training data...")
benign = Xs_tr[(y_tr == 0).values]
if len(benign) > IF_MAX_TRAIN:
    idx = np.random.RandomState(SEED).choice(len(benign), IF_MAX_TRAIN, replace=False)
    benign = benign[idx]
iso = IsolationForest(n_estimators=200, contamination=IF_CONTAMINATION,
                      random_state=SEED, n_jobs=-1).fit(benign)
iso_pred = (iso.predict(Xs_te) == -1).astype(int)   # -1 = anomaly
if_res = report("Isolation Forest (unsupervised, benign-only)", y_te.values, iso_pred, l_te)

for fname, obj in (("model_rf.pkl", rf), ("model_if.pkl", iso),
                   ("scaler_cicids.pkl", scaler), ("cicids_features.pkl", features)):
    with open(fname, "wb") as fh:
        pickle.dump(obj, fh)
with open("eval_results.json", "w") as fh:
    json.dump({"random_forest": rf_res, "isolation_forest": if_res,
               "n_train": len(X_tr), "n_test": len(X_te)}, fh, indent=2)
print("\nSaved model_rf.pkl, model_if.pkl, scaler_cicids.pkl, eval_results.json")
