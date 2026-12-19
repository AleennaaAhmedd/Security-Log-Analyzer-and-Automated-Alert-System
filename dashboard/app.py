# app.py  (Week 5, optional dashboard)
# Shows the saved results of main.py. It only READS output/results.db, so every number
# on this page can also be reproduced with: python src/main.py --input data/sample_logs.csv
# Run from the project root folder:  streamlit run dashboard/app.py

import os
import sqlite3

import pandas as pd
import streamlit as st

DB_PATH = "output/results.db"

st.set_page_config(page_title="Security Log Analyzer", layout="wide")
st.title("Security Log Analyzer and Automated Alert System")

if not os.path.isfile(DB_PATH):
    st.error("No database found. Run first:  python src/main.py --input data/sample_logs.csv")
    st.stop()

conn = sqlite3.connect(DB_PATH)
alerts = pd.read_sql_query("SELECT * FROM alerts ORDER BY alert_id", conn)
n_events = conn.execute("SELECT COUNT(*) FROM events").fetchone()[0]
n_rejected = conn.execute("SELECT COUNT(*) FROM rejected").fetchone()[0]

# ---- numbers at the top ----
col1, col2, col3 = st.columns(3)
col1.metric("Events processed", n_events)
col2.metric("Rows rejected", n_rejected)
col3.metric("Alerts generated", len(alerts))

# ---- charts ----
left, right = st.columns(2)
left.subheader("Alerts by rule")
left.bar_chart(alerts["rule_id"].value_counts().sort_index())
right.subheader("Alerts by severity")
right.bar_chart(alerts["severity"].value_counts().reindex(["High", "Medium", "Low"]).fillna(0))

# ---- table with a filter ----
st.subheader("Alerts")
chosen = st.multiselect("Show severity", ["High", "Medium", "Low"], default=["High", "Medium", "Low"])
shown = alerts[alerts["severity"].isin(chosen)]
st.dataframe(shown[["alert_id", "severity", "rule_id", "affected_entity", "timestamp", "reason"]])

# ---- evidence of one alert ----
st.subheader("Evidence of one alert")
if len(shown) > 0:
    alert_id = st.selectbox("Choose an alert", list(shown["alert_id"]))
    ids = [int(i) for i in alerts[alerts["alert_id"] == alert_id]["evidence_event_ids"].iloc[0].split(",")]
    placeholders = ",".join("?" * len(ids))
    evidence = pd.read_sql_query(
        "SELECT event_id, line_no, timestamp, event_type, username, source_ip FROM events "
        "WHERE event_id IN (" + placeholders + ") ORDER BY event_id", conn, params=ids)
    st.dataframe(evidence)

conn.close()