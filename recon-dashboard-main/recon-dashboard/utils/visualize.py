# utils/visualize.py
import plotly.express as px
from pyvis.network import Network
import pandas as pd
import os
import traceback
import tempfile  # ✅ to store graph safely outside project folder


def ports_bar_chart_df(ports_list):
    """
    ports_list: a list of port dicts OR simple list e.g. [22,25,80]
    or [{'port':22,'state':'open',...},...]
    Returns Plotly fig.
    """
    ports = []
    for p in ports_list:
        if isinstance(p, dict):
            try:
                ports.append(int(p.get("port")))
            except Exception:
                continue
        else:
            try:
                ports.append(int(p))
            except Exception:
                continue

    if not ports:
        return None

    df = pd.DataFrame(ports, columns=["port"])
    counts = df['port'].value_counts().reset_index()
    counts.columns = ['port', 'count']
    counts = counts.sort_values('port')
    fig = px.bar(
        counts,
        x='port',
        y='count',
        title='Open Ports (count)',
        labels={'port': 'Port', 'count': 'Count'}
    )
    return fig


def create_pyvis_graph(results, out_html_path=None, max_nodes=200):
    """
    Create an interactive PyVis graph.
    Saves HTML to a temporary directory (to prevent Streamlit reloads).
    Returns absolute path to the saved HTML file.
    """
    try:
        net = Network(
            height="600px",
            width="100%",
            bgcolor="#0E1117",
            font_color="white",
            notebook=False,
            directed=True
        )

        for r in results:
            host = r.get("host", "unknown")
            net.add_node(host, label=host, color="#00c0ff", shape="dot", size=25)

            for proto in r.get("protocols", []):
                for p in proto.get("ports", []):
                    port_label = f"{proto.get('protocol', '')}:{p}"
                    net.add_node(port_label, label=port_label, color="#ff6600", shape="dot", size=15)
                    net.add_edge(host, port_label, color="#ffffff")

        # ✅ Save safely in temporary system directory
        tmp_dir = tempfile.gettempdir()
        out_html_path = os.path.join(tmp_dir, "network_graph.html")

        net.write_html(out_html_path, open_browser=False)
        return os.path.abspath(out_html_path)

    except Exception:
        with open("utils/visualize_error.log", "a", encoding="utf-8") as fh:
            fh.write("PyVis error:\n")
            fh.write(traceback.format_exc())
            fh.write("\n\n")
        return None
