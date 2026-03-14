# utils/ip_reputation.py
import requests

def get_ip_reputation(ip_or_domain):
    """
    Uses ip-api.com to fetch IP reputation / info.
    Returns: dict with IP, country, city, ISP, org, proxy/VPN status (if available).
    """
    try:
        url = f"http://ip-api.com/json/{ip_or_domain}?fields=status,message,continent,country,regionName,city,isp,org,as,mobile,proxy,hosting,query"
        res = requests.get(url, timeout=5)
        data = res.json()

        if data.get("status") != "success":
            return {"error": data.get("message", "Could not fetch IP reputation.")}
        
        return {
            "ip": data.get("query"),
            "continent": data.get("continent"),
            "country": data.get("country"),
            "region": data.get("regionName"),
            "city": data.get("city"),
            "isp": data.get("isp"),
            "organization": data.get("org"),
            "asn": data.get("as"),
            "mobile": data.get("mobile"),
            "proxy": data.get("proxy"),
            "hosting": data.get("hosting")
        }

    except Exception as e:
        return {"error": str(e)}
