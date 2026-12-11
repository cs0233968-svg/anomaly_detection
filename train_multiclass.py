"""
Step A for Sentinel v2: multiclass Random Forest (tells WHICH attack, not just attack/normal).

Run from the project folder (after prepare_cicids.py):
    python train_multiclass.py

Saves: model_rf_multi.pkl, scaler_multi.pkl, eval_multiclass.json
Rare classes (fewer than MIN_SAMPLES flows, e.g. Heartbleed with 11) are merged
into "Other attack", because a model cannot learn a class it has almost no examples of.
"""
import json
import pickle
import pandas as pd
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import classification_report, f1_score, confusion_matrix
from sklearn.model_selection import train_test_split
from sklearn.preprocessing import StandardScaler

DATA = "data/cicids_clean.csv"
SEED = 42
MIN_SAMPLES = 1000

df = pd.read_csv(DATA)
features = [c for c in df.columns if c not in ("Label", "is_attack")]
counts = df["Label"].value_counts()
rare = counts[(counts < MIN_SAMPLES) & (counts.index != "BENIGN")].index.tolist()
df["Class"] = df["Label"].where(~df["Label"].isin(rare), "Other attack")
print("Classes:\n", df["Class"].value_counts(), f"\n(merged into 'Other attack': {rare})\n")

X_tr, X_te, y_tr, y_te = train_test_split(df[features], df["Class"], test_size=0.30,
                                          stratify=df["Class"], random_state=SEED)
scaler = StandardScaler().fit(X_tr)
rf = RandomForestClassifier(n_estimators=100, min_samples_leaf=2, class_weight="balanced",
                            n_jobs=-1, random_state=SEED)
print("Training multiclass Random Forest...")
rf.fit(scaler.transform(X_tr), y_tr)
pred = rf.predict(scaler.transform(X_te))

print("\n===== Per-class results (held-out 30%) =====")
print(classification_report(y_te, pred, digits=4, zero_division=0))

# Same attack-vs-normal question as before, derived from the multiclass answer
yb, pb = (y_te != "BENIGN"), (pred != "BENIGN")
tp, fp, fn = (yb & pb).sum(), (~yb & pb).sum(), (yb & ~pb).sum()
prec, rec = tp / (tp + fp), tp / (tp + fn)
print(f"Binary view (attack vs normal): precision {prec:.4f} | recall {rec:.4f} | "
      f"F1 {2*prec*rec/(prec+rec):.4f} | false alarms {fp:,}")
print(f"Macro F1 over all classes: {f1_score(y_te, pred, average='macro'):.4f}")

for name, obj in (("model_rf_multi.pkl", rf), ("scaler_multi.pkl", scaler)):
    with open(name, "wb") as fh:
        pickle.dump(obj, fh)
with open("eval_multiclass.json", "w") as fh:
    json.dump(classification_report(y_te, pred, output_dict=True, zero_division=0), fh, indent=2)
print("\nSaved model_rf_multi.pkl, scaler_multi.pkl, eval_multiclass.json")
