import pandas as pd
import numpy as np
from sklearn.model_selection import train_test_split
from models.ml.pipeline import FLOW_FEATURES
from models.ml.stage1_binary import Stage1BinaryClassifier
from models.ml.stage2_category import Stage2CategoryClassifiers, ATTACK_CATEGORIES
from models.ml.stage2_multiclass import Stage2MulticlassFallback
from models.ml.stage3_specific import Stage3SpecificClassifiers
from models.ml.ips_binary import IPSBinaryClassifier
import os

print("[+] Loading CIC-IDS2018 Dataset...")
csv_path = 'data/cic_ids_2018_full_multiclass_local.csv'
if not os.path.exists(csv_path):
    print(f"Dataset not found: {csv_path}")
    exit(1)

# Read the big dataset, but to avoid running out of RAM, we sample 1 million rows if it's too big,
# or we just load it if the machine has enough RAM. The file is 324MB, which fits perfectly in RAM.
df = pd.read_csv(csv_path, low_memory=False, on_bad_lines='skip')
df.columns = df.columns.str.strip().str.replace(' ', '_', regex=False)
if 'Label' not in df.columns and 'Label' in df.columns:
    pass

print(f"[+] Loaded {len(df):,} flows.")

# Fill missing feature columns with 0
missing = [f for f in FLOW_FEATURES if f not in df.columns]
for f in missing:
    df[f] = 0

print("[+] Preprocessing features...")
X = df[FLOW_FEATURES].copy()
X = X.apply(lambda col: pd.to_numeric(col, errors='coerce')).fillna(0)

print("[+] Preparing Labels for Stage 1 & IPS...")
y_binary = (df['Label'] != 'Benign').astype(int)
X_train, X_test, y_train, y_test = train_test_split(X, y_binary, test_size=0.2, random_state=42)

print("[+] Training Stage 1 Binary Classifier...")
s1 = Stage1BinaryClassifier()
s1.train(X_train, y_train)

print("[+] Training IPS Binary Fast-Path Drop...")
ips = IPSBinaryClassifier()
ips.train(X_train, y_train)

# For Stage 2 Category
print("[+] Preparing Labels for Stage 2 Category...")
s2_cat = Stage2CategoryClassifiers()
from models.ml.stage3_specific import LABEL_TO_SPECIFIC, CATEGORY_SPECIFIC_ATTACKS

specific_to_category = {}
for cat, attacks in CATEGORY_SPECIFIC_ATTACKS.items():
    for atk in attacks:
        specific_to_category[atk] = cat

def get_cat(raw_label):
    if raw_label == 'Benign': return 'Normal'
    spec = LABEL_TO_SPECIFIC.get(raw_label, "Unknown")
    return specific_to_category.get(spec, "Unknown")

df['Category'] = df['Label'].apply(get_cat)
anomaly_mask = df['Label'] != 'Benign'
X_anom = X[anomaly_mask]
df_anom = df[anomaly_mask]

for cat in ATTACK_CATEGORIES:
    print(f"[+] Training Stage 2.1 Category: {cat}...")
    y_cat = (df_anom['Category'] == cat).astype(int)
    if y_cat.sum() < 5:
        print(f"    Skipping {cat} due to low samples.")
        continue
    Xc_train, Xc_test, yc_train, yc_test = train_test_split(X_anom, y_cat, test_size=0.2)
    s2_cat.train(cat, Xc_train, yc_train)

print("[+] Training Stage 2.2 Multiclass Fallback...")
# We must pass the original columns for the `train` method
# because it extracts X and y from df.
df_train_stages = df.copy()
# Revert column names to match the CSV so train() can find them if it looks for spaces
# Actually, the train methods use FLOW_FEATURES now.
df_train_stages.columns = df.columns
s2_mc = Stage2MulticlassFallback()
s2_mc.train(csv_path)

print("[+] Training Stage 3 Specific Classifiers...")
s3 = Stage3SpecificClassifiers()
s3.train(csv_path)

print(f"\n[SUCCESS] All 3-Stage + IPS models perfectly trained on {len(df):,} flows from CIC-IDS2018.")
