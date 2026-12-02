import os
import re
import math
import pickle
import pandas as pd
import numpy as np
from xgboost import XGBClassifier
from sklearn.model_selection import train_test_split

# =====================================================================
# DYNAMIC ABSOLUTE WORKSPACE PATH ALIGNMENT (FIXES TERMINAL FOLDER MISMATCH)
# =====================================================================
# This gets the absolute folder path of this script file itself
BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DATA_DIR = BASE_DIR

print(f"🏠 Dynamic Workspace Anchor: {BASE_DIR}")
print(f"📂 Looking for Data Folder inside: {DATA_DIR}\n")

# =====================================================================
# PHASE 1: AUTOMATED DATASET COLUMN AUDITING UTILITY
# =====================================================================
def run_dataset_column_audit():
    print("🔍 --- PHASE 1: RUNNING AUTOMATED COLS DISCOVERY INSPECTION ---")
    
    if not os.path.exists(DATA_DIR):
        print(f"❌ Error: '{DATA_DIR}' folder not found! Check your file placement.\n")
        return

    csv_count = 0
    for root, dirs, files in os.walk(DATA_DIR):
        for file in files:
            if file.endswith('.csv'):
                csv_count += 1
                full_path = os.path.join(root, file)
                print(f"📄 Found Database File: {file}")
                try:
                    df_preview = pd.read_csv(full_path, nrows=0)
                    print(f"   ├─ Detected Column Schema: {list(df_preview.columns)}")
                except Exception as e:
                    print(f"   ├─ ❌ Unable to inspect headers: {e}")
                print("-" * 60)
                
    if csv_count == 0:
        print(f"⚠️ No .csv dataset files found inside {DATA_DIR}")
    print("✅ Schema inspection finalized. Transitioning directly to feature mining...\n")


# =====================================================================
# PHASE 2: INLINE STR-ONLY FEATURE EXTRACTION BLUEPRINT
# =====================================================================
def calculate_entropy(text: str) -> float:
    if not text or len(text) == 0: return 0.0
    entropy = 0.0
    for x in set(text):
        p_x = float(text.count(x)) / len(text)
        entropy -= p_x * math.log(p_x, 2)
    return entropy

def extract_polymorphic_features(url: str) -> dict:
    features = {}
    if not url.startswith(('http://', 'https://')):
        url = 'https://' + url
        
    try:
        from urllib.parse import urlparse
        parsed_url = urlparse(url)
        domain = parsed_url.netloc
        path = parsed_url.path
        query = parsed_url.query
    except Exception:
        clean_url = url.replace('https://', '').replace('http://', '')
        domain = clean_url.split('/') if '/' in clean_url else clean_url
        path = ""
        query = ""

    features['url_length'] = len(url)
    features['url_entropy'] = calculate_entropy(url)
    features['digit_ratio'] = sum(c.isdigit() for c in url) / len(url) if len(url) > 0 else 0
    
    features['qty_dots'] = url.count('.')
    features['qty_percent'] = url.count('%')
    features['qty_question'] = url.count('?')
    features['qty_equal'] = url.count('=')
    features['qty_slash'] = url.count('/')
    features['qty_at'] = url.count('@')
    
    features['domain_length'] = len(domain)
    features['domain_entropy'] = calculate_entropy(domain)
    features['domain_hyphens'] = domain.count('-')  
    features['path_hyphens'] = path.count('-')      
    
    domain_parts = domain.split('.')
    features['qty_subdomains'] = max(0, len(domain_parts) - 2)
    features['has_ip'] = 1 if re.search(r'\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}', domain) else 0
    
    keywords = ['login', 'verify', 'secure', 'update', 'banking', 'account', 'signin', 'cgi-bin', 'webscr', 'auth', 'paypal', 'apple', 'netflix', 'amazon']
    subdomain_string = ".".join(domain_parts[:-2]).lower() if len(domain_parts) > 2 else domain.lower()
    
    features['kw_in_subdomain'] = 1 if any(kw in subdomain_string for kw in keywords) else 0
    features['kw_in_path'] = 1 if any(kw in path.lower() or kw in query.lower() for kw in keywords) else 0
    features['has_any_keyword'] = 1 if any(kw in url.lower() for kw in keywords) else 0
    
    return features


# =====================================================================
# PHASE 3: MULTI-CSV INGESTION & TRAINING ENGINE
# =====================================================================
def load_all_dataset_strings():
    dataset_paths = {
        "Dataset": os.path.join(DATA_DIR, "Dataset.csv"),
        "PhiUSIIL": os.path.join(DATA_DIR, "PhiUSIIL_Phishing_URL_Dataset.csv"),
        "MUD_2026": os.path.join(DATA_DIR, "MUD_malicious_urls_2026_V2.csv")
    }
    column_mappings = {"Dataset": ("url", "label"), "PhiUSIIL": ("URL", "label"), "MUD_2026": ("url", "label")}
    X_list, y_list = [], []

    for name, path in dataset_paths.items():
        safe_path = os.path.normpath(path)
        if not os.path.exists(safe_path):
            print(f"⚠️ Missing file path, skipping segment: {safe_path}")
            continue
            
        print(f"📖 Mining layout features from data node: {name}...")
        url_col, label_col = column_mappings[name]
        try:
            for chunk in pd.read_csv(safe_path, usecols=[url_col, label_col], chunksize=100000, low_memory=False):
                chunk = chunk.dropna()
                for _, row in chunk.iterrows():
                    url_str = str(row[url_col])
                    label_val = row[label_col]
                    
                    label_text = str(label_val).strip().lower()

                    if name == "MUD_2026":
                        # MUD: 0=benign, 1=defacement,
                        #      2=phishing, 3=malware
                        if label_text in ("0", "0.0", "benign"):
                            binary_label = 0
                        elif label_text in (
                            "2", "2.0", "phishing",
                            "3", "3.0", "malware"
                        ):
                            binary_label = 1
                        else:
                            continue

                    elif label_text in (
                        "1", "1.0", "phishing", "bad", "malicious"
                    ):
                        binary_label = 1

                    elif label_text in (
                        "0", "0.0", "benign", "good", "safe"
                    ):
                        binary_label = 0

                    else:
                        continue
                    
                    X_list.append(extract_polymorphic_features(url_str))
                    y_list.append(binary_label)
        except Exception as e:
            print(f"⚠️ Error compiling data block {name}: {e}")
            
    return pd.DataFrame(X_list), np.array(y_list)

def run_unified_training_pipeline():
    # Step 1: Run the column header audit automatically using the mapped location
    run_dataset_column_audit()
    
    # Step 2: Stream strings out of data frames
    print("🚀 --- PHASE 2: PROCESSING INFERENCE MINING CHUNKS ---")
    X, y = load_all_dataset_strings()
    
    if X.empty:
        print("❌ Termination Alert: Data matrix generation returned empty rows.")
        return
        
    num_safe, num_phish = np.sum(y == 0), np.sum(y == 1)
    scale_weight = float(num_safe) / float(num_phish) if num_phish > 0 else 1.0
    print(f"\n📊 Consolidated Corpus Sample Distribution -> Safe: {num_safe} | Phishing: {num_phish}")
    print(f"⚖️ Calculated Class Balance Scale Weight: {scale_weight:.4f}")

    X_train, X_test, y_train, y_test = train_test_split(X, y, test_size=0.2, random_state=42, stratify=y)
    
    print("\n🚀 --- PHASE 3: TRAINING GRADIENT-BOOSTED ENSEMBLE ENGINE ---")
    model = XGBClassifier(
        n_estimators=500, 
        max_depth=8, 
        learning_rate=0.04,
        scale_pos_weight=scale_weight, 
        subsample=0.85, 
        colsample_bytree=0.85,
        eval_metric="logloss", 
        random_state=42, 
        n_jobs=-1
    )
    model.fit(X_train, y_train)

    from sklearn.metrics import classification_report, confusion_matrix

    y_pred = model.predict(X_test)

    print("\n=== HELD-OUT MODEL EVALUATION ===")
    print(classification_report(
        y_test,
        y_pred,
        labels=[0, 1],
        target_names=["Legitimate", "Phishing"],
        zero_division=0
    ))
    print("Confusion matrix:")
    print(confusion_matrix(y_test, y_pred, labels=[0, 1]))

    model.get_booster().feature_names = list(X.columns)
    
    # Output the frozen binary artifact file using the safe anchor folder path
    model_output_path = os.path.join(BASE_DIR, "xgb_polymorphic_model.pkl")
    with open(model_output_path, "wb") as f:
        pickle.dump(model, f)
    print("\n📦 Success! Multi-stage optimization finalized.")
    print(f"📦 Production deployment asset compiled successfully at: {model_output_path}")

if __name__ == "__main__":
    run_unified_training_pipeline()
