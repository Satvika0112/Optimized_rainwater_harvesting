import requests

def get_geoip_data(ip):
    """
    Get GeoIP information (location, region, ISP, etc.) for a given IP using ip-api.
    """
    try:
        url = f"http://ip-api.com/json/{ip}"
        response = requests.get(url)
        data = response.json()

        if data["status"] == "fail":
            return {"error": f"GeoIP lookup failed: {data.get('message', 'Unknown error')}"}

        return {
            "ip": data.get("query"),
            "country": data.get("country"),
            "region": data.get("regionName"),
            "city": data.get("city"),
            "lat": data.get("lat"),
            "lon": data.get("lon"),
            "isp": data.get("isp"),
            "org": data.get("org"),
        }

    except Exception as e:
        return {"error": str(e)}
