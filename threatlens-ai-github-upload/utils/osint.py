import socket
import ssl
import warnings
from datetime import datetime

warnings.filterwarnings("ignore", message="urllib3 .* doesn't match a supported version.*")
import requests

try:
    import whois
except ImportError:
    whois = None

from utils.feature_extractor import get_domain, normalize_url


def _safe_value(value):
    if isinstance(value, list):
        return value[0] if value else None
    return value


def whois_lookup(domain):
    if whois is None:
        return {
            "registrar": "python-whois not installed",
            "creation_date": "Unavailable",
            "domain_age_days": None,
        }

    try:
        data = whois.whois(domain)
        creation_date = _safe_value(data.creation_date)
        registrar = _safe_value(data.registrar)
        age_days = None
        if isinstance(creation_date, datetime):
            age_days = max((datetime.utcnow() - creation_date.replace(tzinfo=None)).days, 0)

        return {
            "registrar": registrar or "Unavailable",
            "creation_date": creation_date.isoformat() if isinstance(creation_date, datetime) else "Unavailable",
            "domain_age_days": age_days,
        }
    except Exception:
        return {
            "registrar": "Unavailable",
            "creation_date": "Unavailable",
            "domain_age_days": None,
        }


def ip_lookup(domain):
    try:
        ip_address = socket.gethostbyname(domain)
    except Exception:
        return {
            "ip_address": "Unavailable",
            "country": "Unavailable",
            "hosting_provider": "Unavailable",
        }

    try:
        response = requests.get(f"https://ipapi.co/{ip_address}/json/", timeout=4)
        response.raise_for_status()
        payload = response.json()
        country = payload.get("country_name") or "Unavailable"
        hosting = payload.get("org") or payload.get("asn") or "Unavailable"
    except Exception:
        country = "Unavailable"
        hosting = "Unavailable"

    return {
        "ip_address": ip_address,
        "country": country,
        "hosting_provider": hosting,
    }


def ssl_status(domain):
    try:
        context = ssl.create_default_context()
        with socket.create_connection((domain, 443), timeout=4) as sock:
            with context.wrap_socket(sock, server_hostname=domain) as secure_sock:
                certificate = secure_sock.getpeercert()
                issuer = certificate.get("issuer", [])
                return {
                    "ssl_status": "Valid",
                    "ssl_issuer": " ".join("=".join(part) for group in issuer for part in group) or "Available",
                }
    except Exception:
        return {
            "ssl_status": "Invalid",
            "ssl_issuer": "Unavailable",
        }


def collect_osint(url):
    normalized = normalize_url(url)
    domain = get_domain(normalized)
    result = {
        "domain": domain or "Unavailable",
        "normalized_url": normalized,
    }

    if not domain:
        result.update(
            {
                "registrar": "Unavailable",
                "creation_date": "Unavailable",
                "domain_age_days": None,
                "ip_address": "Unavailable",
                "country": "Unavailable",
                "hosting_provider": "Unavailable",
                "ssl_status": "Invalid",
                "ssl_issuer": "Unavailable",
            }
        )
        return result

    result.update(whois_lookup(domain))
    result.update(ip_lookup(domain))
    result.update(ssl_status(domain))
    return result
