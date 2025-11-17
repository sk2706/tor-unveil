import streamlit as st
import json

from tor_collector import fetch_tor_relays
from correlator import correlate
from forensic_parser import process_log_file
from case_manager import load_cases, add_event, aggregate_scores
from visualizer import draw_path, bar_chart_scores, world_map
from report_generator import generate_report
from fusion_engine import fuse_case

import plotly.express as px
import pandas as pd


st.set_page_config(page_title="TOR Unveil", layout="wide")
st.title("🧅 TOR Unveil – Peel the Onion")
st.caption("TN Police Hackathon 2025 – Advanced TOR Origin Tracing Tool")

menu = st.sidebar.radio(
    "⚙️ Menu",
    [
        "Update TOR Relays",
        "Manual Correlation",
        "Upload Log File",
        "Manage Cases",
        "Generate Report (Fusion)"
    ]
)

# -------------------------------------------------------------------------
# 1) UPDATE TOR RELAYS
# -------------------------------------------------------------------------
if menu == "Update TOR Relays":
    st.header("🔄 Update TOR Relay Metadata")
    st.write("Fetch latest TOR relay descriptors from Onionoo.")

    if st.button("Fetch Latest TOR Data"):
        fetch_tor_relays()
        st.success("Relay list updated and saved to data/tor_relays.json")


# -------------------------------------------------------------------------
# 2) MANUAL CORRELATION
# -------------------------------------------------------------------------
elif menu == "Manual Correlation":
    st.header("🔍 Single Event TOR Correlation")

    col1, col2 = st.columns(2)
    with col1:
        exit_ip = st.text_input("Exit IP (from logs)")
    with col2:
        ts = st.text_input("Timestamp (YYYY-MM-DD HH:MM:SS)")

    if st.button("Run Correlation"):
        if not exit_ip or not ts:
            st.error("Please provide both Exit IP and Timestamp.")
        else:
            result = correlate(exit_ip, ts)

            if result.get("is_tor_exit") is False:
                st.error("The given IP is not recognized as a current TOR exit node.")
                st.json(result)
            else:
                st.success("TOR exit node recognized. Showing correlation details.")
                # Pretty view, rather than raw JSON dump
                st.subheader("Raw JSON (for forensic export)")
                st.json(result)

                # Exit relays
                st.subheader("🧾 Matched Exit Relays")
                for idx, r in enumerate(result.get("matched_exit_relays", []), 1):
                    st.markdown(f"**Exit Relay #{idx} – {r.get('nickname', 'Unknown')}**")
                    st.write(f"- Fingerprint: `{r.get('fingerprint')}`")
                    st.write(f"- Country: `{r.get('country')}`")
                    st.write(f"- Flags: {', '.join(r.get('flags', []))}")
                    st.write(f"- OR Addresses: {', '.join(r.get('or_addresses', []))}")
                    st.write(f"- Exit Addresses: {', '.join(r.get('exit_addresses', []))}")
                    st.write("---")

                # Best guards listing
                st.subheader("🛡 Top Candidate Entry (Guard) Nodes")
                guards = result.get("best_entry_nodes", [])
                for i, g in enumerate(guards, 1):
                    st.markdown(f"**#{i} – {g['ip']} ({g.get('nickname','Unknown')})**")
                    st.write(f"- Score: **{g['score']}**")
                    st.write(f"- Country: `{g.get('country')}`")
                    st.write(f"- City: `{g.get('city')}`")
                    st.write(f"- ASN: `{g.get('asn')}`")
                    st.write(f"- ASN Org / ISP: `{g.get('asn_org')}`")
                    st.write(f"- Flags: {', '.join(g.get('flags', []))}")
                    st.write(f"- Coordinates: ({g.get('lat')}, {g.get('lon')})")
                    st.write("---")

                # Circuit reconstruction
                if guards:
                    st.subheader("📡 TOR Circuit Reconstruction (Simulated)")
                    st.plotly_chart(draw_path(exit_ip, guards[:5]), use_container_width=True)

                # Simple world map (country-level, using existing visualizer)
                st.subheader("🌍 Guard Node Country Distribution")
                st.plotly_chart(world_map(guards), use_container_width=True)


# -------------------------------------------------------------------------
# 3) UPLOAD LOG FILE
# -------------------------------------------------------------------------
elif menu == "Upload Log File":
    st.header("📁 Upload Log File for Multi-Event Correlation")
    st.write("Upload a simple log file that contains exit IPs and timestamps.")

    uploaded = st.file_uploader("Upload .txt log file", type=["txt"])
    if uploaded:
        lines = uploaded.readlines()
        events = process_log_file(lines)
        st.write("Detected Events:")
        st.json(events)

        if st.button("Run Correlation for All Events"):
            for ts, ip in events:
                st.markdown(f"### Event: `{ip}` at `{ts}`")
                res = correlate(ip, ts)
                st.json(res)
                st.write("---")


# -------------------------------------------------------------------------
# 4) MANAGE CASES
# -------------------------------------------------------------------------
elif menu == "Manage Cases":
    st.header("📂 Case Manager – Multi-event Grouping")

    cases = load_cases()
    st.subheader("Existing Cases")
    st.json(cases)

    st.subheader("➕ Add New Event to Case")
    case_name = st.text_input("Case Name (e.g., 'Madhu Case')")

    col1, col2 = st.columns(2)
    with col1:
        exit_ip = st.text_input("Event Exit IP")
    with col2:
        ts = st.text_input("Event Timestamp (YYYY-MM-DD HH:MM:SS)")

    if st.button("Add Event"):
        if not case_name or not exit_ip or not ts:
            st.error("Please fill all fields.")
        else:
            add_event(case_name, {"exit_ip": exit_ip, "timestamp": ts})
            st.success(f"Event added to case: {case_name}")


# -------------------------------------------------------------------------
# 5) GENERATE REPORT (with FUSION ENGINE)
# -------------------------------------------------------------------------
elif menu == "Generate Report (Fusion)":
    st.header("📊 Generate Forensic Report + Attack-Origin Fusion")

    cases = load_cases()
    if not cases:
        st.warning("No cases found. Please add events in 'Manage Cases'.")
    else:
        case = st.selectbox("Select Case", list(cases.keys()))
        events = cases[case]

        st.write("📌 Events in this Case")
        st.json(events)

        if st.button("Run Full Analysis + Generate Report"):
            # -----------------------------------------------------------------
            # 1) Classical guard score aggregation (IP-level)
            # -----------------------------------------------------------------
            combined_scores = aggregate_scores(events, correlate)

            st.subheader("🏆 Combined Guard Node Scores (IP-level)")
            st.json(combined_scores)

            if combined_scores:
                # Bar chart of guard scores
                st.subheader("📈 Guard Node Score Distribution")
                st.plotly_chart(bar_chart_scores(combined_scores), use_container_width=True)

            # -----------------------------------------------------------------
            # 2) Fusion Engine: ASN / CITY-level origin clustering
            # -----------------------------------------------------------------
            st.subheader("🧠 Attack-Origin Fusion Engine (ASN + GEO Clustering)")

            fusion_result = fuse_case(events, correlate)
            clusters = fusion_result["clusters"]

            if not clusters:
                st.warning("Fusion engine could not derive any clusters (no valid TOR exits).")
            else:
                # Show top cluster as final origin
                top = clusters[0]
                st.markdown(
                    f"""
**Most Probable Origin Region (Fusion Result):**

- 🌍 **Country:** `{top.get('country')}`
- 🏙 **City / Region:** `{top.get('city')}`
- 🛰 **ASN:** `{top.get('asn')}`
- 🏢 **Network / ISP:** `{top.get('asn_org')}`
- 🎯 **Confidence:** `{top.get('confidence')}` (0 to 1)
- 📡 **Events supporting this origin:** `{top.get('events_count')}`
- 🛡 **Distinct guards in this origin cluster:** `{top.get('guards_count')}`
"""
                )

                # Show all clusters as a table
                st.write("📚 All Origin Clusters (Ranked)")
                df_clusters = pd.DataFrame(clusters)
                st.dataframe(df_clusters)

                # Plot cluster confidence as bar chart
                st.subheader("📊 Origin Cluster Confidence Comparison")
                fig_clusters = px.bar(
                    df_clusters,
                    x="city",
                    y="confidence",
                    hover_data=["asn", "asn_org", "country", "events_count", "guards_count"],
                    labels={"city": "Origin City / Region", "confidence": "Confidence"},
                    title="Fusion-Origin Confidence per ASN/City Cluster",
                )
                st.plotly_chart(fig_clusters, use_container_width=True)

                # Optional text explanation
                st.subheader("🤖 Fusion Engine Summary (Explainable)")
                explanation = f"""
Across all events in case **'{case}'**, the fusion engine groups candidate
entry guards by ASN (network), city, and country. The cluster with the highest
confidence is **{top.get('city')} ({top.get('country')})**, served by ASN
**{top.get('asn')} – {top.get('asn_org')}**.

This means that multiple high-scoring guard relays from this same network and
location appear repeatedly across the case events, making it the most probable
region where the attacker initially entered the TOR network.
"""
                st.write(explanation)

            # -----------------------------------------------------------------
            # 3) Generate PDF/HTML report (still using combined guard scores)
            # -----------------------------------------------------------------
            st.subheader("🧾 Forensic Report Export")
            html_path, pdf_path = generate_report(case, combined_scores)
            st.success("Report generated successfully.")
            st.write(f"HTML report: `{html_path}`")
            st.write(f"PDF report: `{pdf_path}`")
            st.info("You can open these files from the 'reports/' folder on your Kali VM.")
