# utils/whois_lookup.py
import whois

def lookup_whois(domain):
    """
    Returns a small summary dict for the domain or {'error': '...'}
    """
    try:
        w = whois.whois(domain)
        return {
            "domain_name": w.domain_name,
            "registrar": w.registrar,
            "whois_server": getattr(w, "whois_server", None),
            "creation_date": str(w.creation_date),
            "expiration_date": str(w.expiration_date),
            "name_servers": w.name_servers,
            "emails": w.emails
        }
    except Exception as e:
        return {"error": f"Whois lookup failed: {e}"}
