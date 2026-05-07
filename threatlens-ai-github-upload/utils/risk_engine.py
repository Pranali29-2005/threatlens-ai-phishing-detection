from utils.feature_extractor import extract_features


def heuristic_risk(url, osint_data=None):
    features = extract_features(url)
    score = 0

    score += min(features["url_length"] // 12, 12)
    score += min(features["num_dots"] * 3, 12)
    score += min(features["num_subdomains"] * 5, 15)
    score += 18 if features["has_at_symbol"] else 0
    score += 20 if features["has_ip_address"] else 0
    score += min(features["suspicious_keyword_count"] * 8, 24)
    score += 12 if not features["uses_https"] else -8
    score += 8 if features["has_hyphen"] else 0
    score += min(features["digit_count"], 12)
    score += min(features["special_char_count"] // 3, 10)

    if osint_data:
        domain_age = osint_data.get("domain_age_days")
        if isinstance(domain_age, int):
            if domain_age < 7:
                score += 18
            elif domain_age < 30:
                score += 12
            elif domain_age > 365:
                score -= 10
        if osint_data.get("ssl_status") == "Invalid":
            score += 10

    return max(0, min(100, int(score)))


def final_classification(ml_label, ml_confidence, heuristic_score):
    ml_risk = 85 if ml_label == "Phishing" else 20
    blended = round((ml_risk * 0.55) + (heuristic_score * 0.45))

    if blended >= 70:
        label = "Phishing"
    elif blended >= 40:
        label = "Suspicious"
    else:
        label = "Safe"

    confidence = round(max(float(ml_confidence), abs(blended - 50) / 50) * 100, 2)
    return label, blended, min(confidence, 99.5)

