import streamlit as st
from utils.nmap_scan import run_nmap_scan
import pandas as pd
from utils.whois_lookup import lookup_whois
from utils.dns_lookup import get_dns_records
from utils.visualize import ports_bar_chart_df, create_pyvis_graph
import streamlit.components.v1 as components
import os
from utils.ip_reputation import get_ip_reputation

# ==============================
# ⚙️ Page Config
# ==============================
st.set_page_config(page_title="Recon Dashboard", layout="wide")
st.title("🕵️‍♂️ Recon Dashboard")

# ==============================
# 🧭 Sidebar
# ==============================
st.sidebar.header("Scan Options")
target = st.sidebar.text_input("Enter Target (e.g., example.com or IP):")
scan_btn = st.sidebar.button("Run Nmap Scan")

# ==============================
# 🚀 Main Logic
# ==============================
if scan_btn:
    if target:
        with st.spinner("Scanning in progress..."):
            results = run_nmap_scan(target)

        # ---------- Improved handling when Nmap returns nothing ----------
        if isinstance(results, list) and len(results) > 0 and "error" in results[0]:
            st.error(results[0]["error"])
            run_scan_display = False
        elif not results:
            st.warning("No hosts found or scan returned no data. Try another target (e.g., scanme.nmap.org).")
            run_scan_display = False
        else:
            run_scan_display = True

        # ---------- Display Nmap results ----------
        if run_scan_display:
            for r in results:
                host = r.get("host", "unknown")
                st.subheader(f"Results for {host}")
                st.write(f"Hostname: {r.get('hostname', '')}")
                st.write(f"State: {r.get('state', '')}")

                protocols = r.get("protocols", [])
                if not protocols:
                    st.info("No protocols/ports reported for this host.")
                for proto in protocols:
                    proto_name = proto.get("protocol", "unknown")
                    ports = proto.get("ports", [])
                    st.write(f"**Protocol:** {proto_name}")
                    if ports:
                        df = pd.DataFrame(ports, columns=["Open Ports"])
                        st.table(df)
                    else:
                        st.write("No open ports reported for this protocol.")

            # ==============================
            # 📊 Open Ports Chart
            # ==============================
            all_ports = []
            for r in results:
                for proto in r.get("protocols", []):
                    for p in proto.get("ports", []):
                        all_ports.append(p)

            fig = ports_bar_chart_df(all_ports)
            if fig:
                st.subheader("Open Ports Chart")
                st.plotly_chart(fig, use_container_width=True)
            else:
                st.info("No port data available for chart.")

            # ==============================
            # 🌐 Network Graph (PyVis)
            # ==============================
            st.subheader("Network Graph (host → ports)")
            try:
                estimated_nodes = sum(
                    1 + len(proto.get("ports", []))
                    for r in results
                    for proto in r.get("protocols", [])
                )

                MAX_NODES = 200
                if estimated_nodes > MAX_NODES:
                    st.warning(f"Graph too large to render ({estimated_nodes} nodes). Skipping network graph.")
                else:
                    html_path = create_pyvis_graph(results)
                    if html_path and os.path.exists(html_path):
                        with open(html_path, 'r', encoding='utf-8') as f:
                            html_content = f.read()
                        components.html(html_content, height=600, scrolling=True)
                    else:
                        st.info("Unable to generate network graph (check utils/visualize_error.log).")
            except Exception as e:
                st.error(f"Network graph generation failed: {e}")

        else:
            # ---------- Diagnostics section ----------
            st.subheader("Diagnostics")
            try:
                import socket
                resolved = socket.gethostbyname(target)
                st.write(f"DNS resolved: {target} → {resolved}")
            except Exception as e:
                st.write(f"DNS resolution failed: {e}")

            st.info("Nmap returned no hosts. This often happens when the target blocks scans or is unreachable.")

        # ---------- WHOIS / DNS / IP Reputation (always run) ----------
        st.subheader("Whois / Footprinting")
        whois_res = lookup_whois(target)
        if isinstance(whois_res, dict) and "error" in whois_res:
            st.warning(whois_res["error"])
        else:
            st.json(whois_res)

        st.subheader("DNS Records")
        dns_res = get_dns_records(target)
        st.json(dns_res)

        st.subheader("🧠 IP Reputation / Threat Intelligence")
        try:
            ip_rep = get_ip_reputation(target)
            if isinstance(ip_rep, dict) and "error" in ip_rep:
                st.warning(ip_rep["error"])
            else:
                st.json(ip_rep)
                verdict = []
                if ip_rep.get("proxy"):
                    verdict.append("🚨 Proxy/VPN Detected")
                if ip_rep.get("hosting"):
                    verdict.append("⚠️ Hosting Provider (May be a server)")
                if ip_rep.get("mobile"):
                    verdict.append("📱 Mobile Network")
                if not verdict:
                    verdict = ["✅ Normal Residential IP"]
                st.success(" | ".join(verdict))
        except Exception as e:
            st.warning(f"IP reputation check failed: {e}")

    else:
        st.warning("Please enter a valid target.")
