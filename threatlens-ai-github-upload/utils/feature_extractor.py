import ipaddress
import re
from urllib.parse import urlparse


SUSPICIOUS_KEYWORDS = [
    "login",
    "verify",
    "account",
    "update",
    "secure",
    "bank",
    "wallet",
    "password",
    "confirm",
    "billing",
    "gift",
    "prize",
    "urgent",
    "support",
]


def normalize_url(url):
    url = (url or "").strip()
    if not url:
        return ""
    if not re.match(r"^https?://", url, re.IGNORECASE):
        url = "http://" + url
    return url


def get_domain(url):
    parsed = urlparse(normalize_url(url))
    return parsed.netloc.split("@")[-1].split(":")[0].lower()


def has_ip_address(domain):
    try:
        ipaddress.ip_address(domain)
        return 1
    except ValueError:
        return 0


def count_special_chars(url):
    return len(re.findall(r"[^A-Za-z0-9]", url))


def extract_features(url):
    normalized = normalize_url(url)
    parsed = urlparse(normalized)
    domain = get_domain(normalized)
    dots = normalized.count(".")
    subdomains = max(domain.count(".") - 1, 0)
    keyword_hits = [keyword for keyword in SUSPICIOUS_KEYWORDS if keyword in normalized.lower()]

    return {
        "url_length": len(normalized),
        "num_dots": dots,
        "num_subdomains": subdomains,
        "has_at_symbol": int("@" in normalized),
        "has_ip_address": has_ip_address(domain),
        "suspicious_keyword_count": len(keyword_hits),
        "uses_https": int(parsed.scheme == "https"),
        "has_hyphen": int("-" in domain),
        "digit_count": sum(char.isdigit() for char in normalized),
        "special_char_count": count_special_chars(normalized),
    }


def feature_vector(url):
    features = extract_features(url)
    return list(features.values())


def feature_names():
    return list(extract_features("https://example.com").keys())


def explain_feature_reasons(url, osint_data=None):
    features = extract_features(url)
    normalized = normalize_url(url)
    reasons = []

    if features["suspicious_keyword_count"] > 0:
        found = [keyword for keyword in SUSPICIOUS_KEYWORDS if keyword in normalized.lower()]
        reasons.append(f"Contains suspicious keyword(s): {', '.join(found[:5])}")
    if features["has_ip_address"]:
        reasons.append("Uses a raw IP address instead of a recognizable domain")
    if features["has_at_symbol"]:
        reasons.append("Contains @ symbol, which can hide the real destination")
    if not features["uses_https"]:
        reasons.append("No HTTPS encryption detected")
    if features["num_subdomains"] >= 3:
        reasons.append("Uses an unusually deep subdomain structure")
    if features["url_length"] > 80:
        reasons.append("URL length is unusually long")
    if features["has_hyphen"]:
        reasons.append("Domain contains hyphen, often used in brand impersonation")
    if features["digit_count"] > 6:
        reasons.append("Contains many digits, which can indicate generated infrastructure")

    if osint_data:
        domain_age = osint_data.get("domain_age_days")
        if isinstance(domain_age, int) and domain_age < 30:
            reasons.append("Domain age is very low")
        if osint_data.get("ssl_status") == "Invalid":
            reasons.append("SSL certificate could not be validated")

    return reasons or ["No high-risk URL patterns were detected"]

