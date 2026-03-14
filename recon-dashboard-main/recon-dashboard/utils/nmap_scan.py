import nmap

def run_nmap_scan(target):
    """
    Runs an Nmap scan and parses open ports correctly.
    Works on Windows with Nmap 7.98 and python-nmap.
    Returns: list of dicts with host, hostname, state, protocols, ports.
    """
    try:
        nm = nmap.PortScanner()
        # Use a fast scan on top 100 TCP ports
        nm.scan(target, arguments="-sS -T4 --top-ports 100")

        results = []
        for host in nm.all_hosts():
            host_info = {
                "host": host,
                "hostname": nm[host].hostname(),
                "state": nm[host].state(),
                "protocols": []
            }

            for proto in nm[host].all_protocols():
                open_ports = []
                for port in nm[host][proto]:
                    port_data = nm[host][proto][port]
                    if port_data["state"] == "open":
                        open_ports.append({
                            "port": port,
                            "state": port_data["state"],
                            "name": port_data.get("name", ""),
                            "product": port_data.get("product", ""),
                            "version": port_data.get("version", "")
                        })

                if open_ports:
                    host_info["protocols"].append({
                        "protocol": proto,
                        "ports": open_ports
                    })

            results.append(host_info)

        return results if results else []

    except Exception as e:
        return [{"error": str(e)}]
