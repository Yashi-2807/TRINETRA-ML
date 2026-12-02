import os
import pickle
import re
import math
from urllib.parse import urlparse, parse_qs, unquote                              # Note
import pandas as pd

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
MODEL_PATH = os.path.join(BASE_DIR, "xgb_polymorphic_model.pkl")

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
    
    keywords = ['login', 'verify', 'secure', 'update', 'banking', 'account', 'signin', 'cgi-bin', 'webscr', 'auth', 'paypal', 'apple', 'netflix', 'amazon', 'checkout']
    subdomain_string = ".".join(domain_parts[:-2]).lower() if len(domain_parts) > 2 else domain.lower()
    
    features['kw_in_subdomain'] = 1 if any(kw in subdomain_string for kw in keywords) else 0
    features['kw_in_path'] = 1 if any(kw in path.lower() or kw in query.lower() for kw in keywords) else 0
    features['has_any_keyword'] = 1 if any(kw in url.lower() for kw in keywords) else 0
    
    return features

def run_unbypasable_test():
    try:
        with open(MODEL_PATH, "rb") as f:
            model = pickle.load(f)
        feature_names = model.get_booster().feature_names
        print(f"✅ Secure Brain Synced Successfully.")
    except FileNotFoundError:
        print(f"❌ Error: Model file missing at: {MODEL_PATH}")
        return

    print("\n⚡ --- RUNNING FIXED TRIPLE-GATED ENGINE --- ⚡")
    user_input = input("🔗 Paste URL here: ").strip()
    if not user_input: return
        
    feats = extract_polymorphic_features(user_input)
    
    formatted_url = user_input if user_input.startswith(('http://', 'https://')) else 'https://' + user_input
    try:
        parsed_url = urlparse(formatted_url)
        domain_host = parsed_url.netloc.lower()
        path_query_string = (parsed_url.path + "?" + parsed_url.query).lower()
    except Exception:
        domain_host = user_input.lower()
        path_query_string = ""

    is_heuristic_phish = False
    is_whitelisted = False
    verdict = "✅ SAFE"
    risk_score = 0.0
    engine_source = "XGBoost ML Classifier Model"

    # 🚨 STEP 1: DEEP RAW-STRING PARAMETRIC SCANNER (CRITICAL GLOBAL OVERRIDE)
    decoded_raw_string = unquote(user_input).lower()
    redirect_keywords = ['url=', 'redirect=', 'next=', 'target=', 'link=', 'location=', 'destination=']
    
    if any(rk in decoded_raw_string for rk in redirect_keywords):
        has_embedded_ip = re.search(r'=(https?://)?\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}', decoded_raw_string)
        has_embedded_brand = any(brand in decoded_raw_string.split('=', 1)[-1] for brand in ['amazon', 'paypal', 'apple', 'netflix', 'signin', 'login', 'verify', 'microsoft', 'wikipedia'])
        
        if has_embedded_ip or has_embedded_brand:
            is_heuristic_phish = True
            verdict = "🚨 PHISHING (CRITICAL BLOCK: MALICIOUS REDIRECTION EXPLOIT INTERCEPTED)"
            risk_score = 100.0
            engine_source = "Heuristic Layer: Raw Parametric Scan"

    # 🚨 STEP 2: GLOBAL BRAND SQUATTING SCANNER (Catches the nested Wikipedia/Microsoft subdomain tricks)
    if not is_heuristic_phish:
        monitored_brands = ['wikipedia', 'microsoft', 'paypal', 'apple', 'amazon', 'netflix']
        production_whitelist = ['microsoft.com', 'apple.com', 'amazon.com', 'google.com', 'github.com', 'netflix.com', 'paypal.com', 'xyz.com', 'wikipedia.org', 'wikipedia.com', 'microsoftonline.com']
        
        # Check if a monitored brand is hidden inside the domain name string
        contains_brand = any(brand in domain_host for brand in monitored_brands)
        # Verify if the host is an official, authorized domain endpoint
        is_authorized_root = any(domain_host == trusted or domain_host.endswith('.' + trusted) for trusted in production_whitelist)
        
        if contains_brand and not is_authorized_root:
            is_heuristic_phish = True
            verdict = "🚨 PHISHING (CRITICAL BLOCK: UNAUTHORIZED BRAND SQUATTING DETECTED)"
            risk_score = 100.0
            engine_source = "Heuristic Layer: Brand Squatting Protection Filter"

    # Check 3: Infrastructure Abuse Monitor
    if not is_heuristic_phish:
        trusted_infrastructure = ['amazonaws.com', 'microsoftonline.com', 'cloudflare.com', 'githubusercontent.com', 'fastly.net', '://cloudflare.com', 'pages.dev', 'vercel.app', 'firebaseapp.com']
        is_cloud_infrastructure = any(infra in domain_host for infra in trusted_infrastructure)
        
        domain_parts = domain_host.split('.')
        subdomain_only = ".".join(domain_parts[:-2]) if len(domain_parts) > 2 else domain_host
        eval_string = (subdomain_only + "/" + path_query_string).lower()
        
        target_brands = ['netflix', 'paypal', 'apple', 'amazon', 'banking', 'secure-login', 'billing', 'signin', 'verify']
        has_hijacked_brand = any(brand in eval_string for brand in target_brands)
        
        if is_cloud_infrastructure and has_hijacked_brand:
            is_heuristic_phish = True
            verdict = "🚨 PHISHING (CRITICAL BLOCK: INFRASTRUCTURE BRAND HIJACK)"
            risk_score = 100.0
            engine_source = "Heuristic Layer: Infrastructure Abuse Filter"

    # Check 4: Raw Parameter Content Inspection
    if not is_heuristic_phish:
        target_phish_parameters = ['login', 'verify', 'secure', 'update', 'signin', 'auth', 'checkpoint']
        query_dict = parse_qs(parsed_url.query)
        has_phish_param = any(any(tp in str(v).lower() or tp in str(k).lower() for tp in target_phish_parameters) for k, v in query_dict.items())
        has_path_phish = sum(1 for tp in target_phish_parameters if tp in parsed_url.path.lower()) >= 2
        
        is_primary_root = any(domain_host == trusted or domain_host.endswith('.' + trusted) for trusted in production_whitelist)
        if (has_phish_param or has_path_phish) and not is_primary_root:
            is_heuristic_phish = True
            verdict = "🚨 PHISHING (CRITICAL BLOCK: EXPLICIT CREDENTIAL HARVESTING PARAMETER)"
            risk_score = 100.0
            engine_source = "Heuristic Layer: Parametric Content Inspection"

    # 🏢 STEP 3: GLOBAL AUTHORITY WHITELIST GATEWAY RUNS ONLY IF HEURISTICS ARE CLEAN
    if not is_heuristic_phish:
        production_whitelist = ['microsoft.com', 'apple.com', 'amazon.com', 'google.com', 'github.com', 'netflix.com', 'paypal.com', 'xyz.com', 'wikipedia.org', 'wikipedia.com', 'microsoftonline.com']
        if any(domain_host == trusted or domain_host.endswith('.' + trusted) for trusted in production_whitelist):
            is_whitelisted = True
            verdict = "Base Domain Approved: ✅ SAFE"
            risk_score = 0.0
            engine_source = "Gateway Policy: Authority Domain Safeguard"

    # 🤖 STEP 4: XGBOOST MACHINE LEARNING EVALUATION FALLBACK
    if not is_heuristic_phish and not is_whitelisted:
        df_input = pd.DataFrame([feats], columns=feature_names)
        prob_matrix = model.predict_proba(df_input)
        prob = float(prob_matrix)
        
        risk_score = prob * 100
        verdict = "🚨 PHISHING (ML MODEL CLASSIFICATION)" if prob >= 0.45 else "✅ SAFE"

    print(f"\n🖥️ PRODUCTION ENGINE EVALUATION:")
    print(f"   ├─ Threat Vector Intercepted : {'YES' if is_heuristic_phish else 'NO'}")
    print(f"   ├─ Triggered Engine Source   : {engine_source}")
    print(f"   ├─ Engine Risk Probability    : {risk_score:.4f}%")
    print(f"   └─ FINAL ENGINE VERDICT       : {verdict}\n")

if __name__ == "__main__":
    run_unbypasable_test()
