import streamlit as st
import plotly.graph_objects as go
import plotly.express as px
import pandas as pd
import json
from database import get_all_reports, get_report_detail
from main import main as run_scan

st.set_page_config(page_title="Cyber Forensic Analyzer", layout="wide", page_icon="🔍")

st.title("🔍 Cyber Forensic Artifact Extractor")
st.caption("Digital forensics tool — cross-platform artifact collection with ML anomaly detection")

tab1, tab2, tab3 = st.tabs(["🚀 Run Scan", "📊 Reports & History", "🤖 ML Anomalies"])

with tab1:
    st.subheader("Start a new forensic scan")
    start = st.button("▶ Run Scan", type="primary")

    if "scan_result" not in st.session_state:
        st.session_state.scan_result = None
    if "show_detail" not in st.session_state:
        st.session_state.show_detail = None

    if start:
        progress_bar = st.progress(0)
        status_text = st.empty()
        log_box = st.empty()
        log_lines = []

        def update_progress(msg, pct):
            progress_bar.progress(pct)
            status_text.text(f"⏳ {msg}")
            log_lines.append(f"[{pct}%] {msg}")
            log_box.code("\n".join(log_lines[-8:]))

        result = run_scan(progress_callback=update_progress)
        st.session_state.scan_result = result
        st.session_state.show_detail = None
        st.success("✅ Scan complete!")

    if st.session_state.scan_result:
        result = st.session_state.scan_result
        score = result["score"]
        risk = result["risk_level"]
        color = {"Low": "green", "Medium": "orange", "High": "red"}.get(risk, "gray")

        fig_gauge = go.Figure(go.Indicator(
            mode="gauge+number",
            value=score,
            domain={'x': [0, 1], 'y': [0, 1]},
            title={'text': f"Risk Score — {risk}"},
            gauge={
                'axis': {'range': [0, 100]},
                'bar': {'color': color},
                'steps': [
                    {'range': [0, 40],  'color': "#d4edda"},
                    {'range': [40, 70], 'color': "#fff3cd"},
                    {'range': [70, 100],'color': "#f8d7da"},
                ]
            }
        ))
        fig_gauge.update_layout(height=280)
        st.plotly_chart(fig_gauge, width='stretch')

        # ── Clickable metric cards ──────────────────────────────
        s = result["summary"]
        c1, c2, c3, c4 = st.columns(4)

        with c1:
            st.metric("Browser entries", s.get("browser_entries", 0))
            if st.button("🔍 View", key="btn_browser"):
                st.session_state.show_detail = "browser"

        with c2:
            st.metric("Suspicious files", s.get("suspicious_files", 0))
            if st.button("🔍 View", key="btn_suspicious"):
                st.session_state.show_detail = "suspicious"

        with c3:
            st.metric("Suspicious domains", s.get("suspicious_domains", 0))
            if st.button("🔍 View", key="btn_domains"):
                st.session_state.show_detail = "domains"

        with c4:
            st.metric("ML anomalies (High)", s.get("anomalies_detected", 0))
            if st.button("🔍 View", key="btn_anomalies"):
                st.session_state.show_detail = "anomalies"

        # ── Detail panels ───────────────────────────────────────
        detail = st.session_state.show_detail

        if detail == "browser":
            st.divider()
            st.subheader("🌐 Browser History")
            history = result.get("history", [])
            if history:
                df_h = pd.DataFrame(history if isinstance(history[0], dict)
                                    else [{"URL": h} for h in history])
                st.dataframe(df_h, width='stretch')
            else:
                st.info("No browser history found.")

        elif detail == "suspicious":
            st.divider()
            st.subheader("⚠️ Suspicious Files")
            suspicious = result.get("suspicious", [])
            if suspicious:
                df_s = pd.DataFrame(
                    suspicious if isinstance(suspicious[0], dict)
                    else [{"File Path": f} for f in suspicious]
                )
                st.dataframe(df_s, width='stretch')

                # Extra: show file extensions breakdown
                if isinstance(suspicious[0], str):
                    import os
                    exts = [os.path.splitext(f)[1].lower() or "no ext" for f in suspicious]
                    ext_counts = pd.Series(exts).value_counts().reset_index()
                    ext_counts.columns = ["Extension", "Count"]
                    fig_ext = px.bar(
                        ext_counts, x="Extension", y="Count",
                        title="Suspicious files by extension",
                        color="Count",
                        color_continuous_scale="Reds"
                    )
                    st.plotly_chart(fig_ext, width='stretch')
            else:
                st.info("No suspicious files found.")

        elif detail == "domains":
            st.divider()
            st.subheader("🌍 Suspicious Domains")
            domains = result.get("domains", [])
            if domains:
                df_d = pd.DataFrame({"Suspicious Domain": domains})
                st.dataframe(df_d, width='stretch')
            else:
                st.info("No suspicious domains found.")

        elif detail == "anomalies":
            st.divider()
            st.subheader("🤖 ML Anomalies — High Risk Files")
            anomalies = result.get("anomalies", [])
            high = [a for a in anomalies if a.get("risk") == "High"]
            if high:
                df_a = pd.DataFrame(high)
                df_a["file"] = df_a["file"].apply(
                    lambda x: x.replace("\\", "/").split("/")[-1]
                )
                st.dataframe(df_a, width='stretch')
            else:
                st.info("No high risk ML anomalies detected.")

        # ── Anomaly bar chart ───────────────────────────────────
        st.divider()
        anomalies = result.get("anomalies", [])
        if anomalies:
            df_an = pd.DataFrame(anomalies)
            risk_counts = df_an["risk"].value_counts().reset_index()
            risk_counts.columns = ["Risk Level", "Count"]
            color_map = {"High": "#dc3545", "Medium": "#ffc107", "Low": "#28a745"}
            fig_bar = px.bar(
                risk_counts, x="Risk Level", y="Count",
                color="Risk Level", color_discrete_map=color_map,
                title="Anomaly risk distribution"
            )
            st.plotly_chart(fig_bar, width='stretch')

with tab2:
    st.subheader("Past scan reports")
    reports = get_all_reports()

    if not reports:
        st.info("No reports yet. Run a scan first.")
    else:
        df = pd.DataFrame(reports, columns=["ID", "Timestamp", "Hostname", "OS", "Risk Score", "Risk Level"])
        df["Risk Level"] = df["Risk Level"].apply(
            lambda r: f"🔴 {r}" if r == "High" else (f"🟡 {r}" if r == "Medium" else f"🟢 {r}")
        )
        st.dataframe(df, width='stretch')

        df_scores = pd.DataFrame(
            [(r[0], r[4], r[1]) for r in reports],
            columns=["ID", "Score", "Time"]
        ).sort_values("ID")

        fig_trend = px.line(
            df_scores, x="Time", y="Score",
            markers=True,
            title="Risk score trend across scans",
            color_discrete_sequence=["#6f42c1"]
        )
        fig_trend.add_hrect(y0=70, y1=100, fillcolor="red",    opacity=0.08, line_width=0)
        fig_trend.add_hrect(y0=40, y1=70,  fillcolor="orange", opacity=0.08, line_width=0)
        st.plotly_chart(fig_trend, width='stretch')

        st.subheader("View report detail")
        selected_id = st.selectbox("Select report ID", [r[0] for r in reports])
        if selected_id:
            report, artifacts = get_report_detail(selected_id)
            if report:
                st.json(json.loads(report[6]))
            if artifacts:
                df_art = pd.DataFrame(artifacts, columns=["Category", "Item", "Risk", "Anomaly Score"])
                st.dataframe(df_art, width='stretch')

with tab3:
    st.subheader("ML anomaly heatmap — latest scan")
    reports = get_all_reports()

    if not reports:
        st.info("Run a scan first to see anomaly data.")
    else:
        latest_id = reports[0][0]
        _, artifacts = get_report_detail(latest_id)
        file_arts = [a for a in artifacts if a[0] == "file"]

        if file_arts:
            df_ml = pd.DataFrame(file_arts, columns=["Category", "Item", "Risk", "Anomaly Score"])
            df_ml["Filename"]     = df_ml["Item"].apply(lambda x: x.replace("\\", "/").split("/")[-1][:40])
            df_ml["Numeric Risk"] = df_ml["Risk"].map({"High": 3, "Medium": 2, "Low": 1})

            color_map = {"High": "#dc3545", "Medium": "#ffc107", "Low": "#28a745"}
            fig_scatter = px.scatter(
                df_ml.head(60),
                x="Anomaly Score", y="Numeric Risk",
                color="Risk",
                hover_data=["Filename"],
                color_discrete_map=color_map,
                title="Anomaly score vs risk level",
                labels={"Numeric Risk": "Risk (1=Low 2=Med 3=High)"}
            )
            st.plotly_chart(fig_scatter, width='stretch')

            fig_heat = px.density_heatmap(
                df_ml, x="Risk", y="Category",
                title="Risk distribution heatmap",
                color_continuous_scale="Reds"
            )
            st.plotly_chart(fig_heat, width='stretch')
        else:
            st.info("No file anomaly data found in this scan.")