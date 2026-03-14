# utils/dns_lookup.py
import dns.resolver
import socket

def resolve_a(domain):
    try:
        return socket.gethostbyname(domain)
    except Exception:
        return None

def get_dns_records(domain):
    """
    Returns a dict with common DNS record types (A, AAAA, MX, NS, TXT, CNAME).
    Each key maps to a list (possibly empty).
    """
    records = {}
    rtypes = ['A', 'AAAA', 'MX', 'NS', 'TXT', 'CNAME']
    for rtype in rtypes:
        try:
            answers = dns.resolver.resolve(domain, rtype, raise_on_no_answer=False)
            if answers:
                records[rtype] = [r.to_text() for r in answers]
            else:
                records[rtype] = []
        except Exception:
            records[rtype] = []
    # Add simple resolved IP for convenience
    records['resolved_ip'] = resolve_a(domain)
    return records
