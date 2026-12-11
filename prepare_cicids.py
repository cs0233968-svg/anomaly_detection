"""
Step 2: build a clean real-data file from the CIC-IDS2017 MachineLearningCSV files.

Usage (from the project folder):
    python prepare_cicids.py "C:/path/to/MachineLearningCVE"

The folder is whatever you get after unzipping MachineLearningCSV.zip.
Uses the Tuesday, Wednesday and Friday files first (as planned).
Output: data/cicids_clean.csv  (same feature names the project already uses)
"""
import sys
import glob
import os
import numpy as np
import pandas as pd

# CIC name  ->  name used in this project
FEATURES = {
    "Flow Duration": "Flow Duration",
    "Total Fwd Packets": "Total Fwd Packets",
    "Total Backward Packets": "Total Bwd Packets",
    "Fwd Packet Length Max": "Fwd Packet Length Max",
    "Bwd Packet Length Max": "Bwd Packet Length Max",
    "Flow Bytes/s": "Flow Bytes/s",
    "Flow Packets/s": "Flow Packets/s",
    "Flow IAT Mean": "Flow IAT Mean",
    "Fwd IAT Mean": "Fwd IAT Mean",
    "Bwd IAT Mean": "Bwd IAT Mean",
    "Packet Length Mean": "Packet Length Mean",
    "Packet Length Std": "Packet Length Std",
}
DAYS = ("tuesday", "wednesday", "friday")


def main(folder):
    files = [f for f in glob.glob(os.path.join(folder, "*.csv"))
             if any(d in os.path.basename(f).lower() for d in DAYS)]
    if not files:
        sys.exit(f"No Tuesday/Wednesday/Friday CSVs found in {folder}")

    frames = []
    for f in sorted(files):
        df = pd.read_csv(f, low_memory=False)
        df.columns = df.columns.str.strip()          # CIC headers have leading spaces
        print(f"{os.path.basename(f)}: {len(df):,} rows")
        frames.append(df)
    df = pd.concat(frames, ignore_index=True)

    df = df[list(FEATURES) + ["Label"]].rename(columns=FEATURES)
    df["Label"] = df["Label"].astype(str).str.strip()

    before = len(df)
    df = df.replace([np.inf, -np.inf], np.nan).dropna().drop_duplicates()
    print(f"Cleaned inf/NaN/duplicates: {before:,} -> {len(df):,} rows")

    df["is_attack"] = (df["Label"] != "BENIGN").astype(int)
    print("\nLabels:\n", df["Label"].value_counts())
    print(f"\nAttack ratio: {df['is_attack'].mean():.2%}  "
          f"(use this, not 0.2 or 0.05, as contamination)")

    os.makedirs("data", exist_ok=True)
    df.to_csv("data/cicids_clean.csv", index=False)
    print("\nSaved data/cicids_clean.csv")


if __name__ == "__main__":
    if len(sys.argv) != 2:
        sys.exit(__doc__)
    main(sys.argv[1])
