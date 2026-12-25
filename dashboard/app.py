# app.py  (Week 7: SOC-style dashboard, inspired by tools such as Wazuh)
# It reads output/results.db (made by main.py or watch.py). Pages are chosen in the sidebar.
# Run from the project root:  .\venv\Scripts\python.exe -m streamlit run dashboard/app.py

import json
import os
import sqlite3
import sys
import time

import altair as alt
import pandas as pd
import streamlit as st

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
from storage import STATUSES, get_statuses, set_status     # noqa: E402

DEFAULT_DB = "output/results.db"
RESULT_FOLDER = "docs/results"
SEVERITY_ORDER = ["High", "Medium", "Low"]
SEVERITY_COLOR = {"High": "#E8651A", "Medium": "#F2A900", "Low": "#2F5FD0"}
STATUS_COLOR = {"New": "#E8651A", "Investigating": "#F2A900",
                "Resolved": "#2E9E5B", "False Positive": "#7E3FC4"}

st.set_page_config(page_title="Security Log Analyzer", page_icon="🛡️", layout="wide")

st.markdown("""
<style>
.block-container {padding-top: 1.4rem;}
.kpi {background:#FFFFFF; border:1px solid #E0D5E4; border-left:5px solid var(--c);
      border-radius:6px; padding:12px 16px;}
.kpi .label {color:#6D5F76; font-size:0.78rem; text-transform:uppercase; letter-spacing:.05em;}
.kpi .value {font-size:2rem; font-weight:700; color:#2A1F30; line-height:1.2;}
.kpi .sub {color:#6D5F76; font-size:0.78rem;}
.badge {padding:2px 10px; border-radius:10px; font-size:0.8rem; font-weight:600; color:#FFFFFF;}
.panel-title {font-weight:600; margin:0.2rem 0 0.4rem 0; color:#7B1E3A;}
</style>
""", unsafe_allow_html=True)


# ------------------------------------------------------------------ data
def read_table(db_path, query, params=()):
    conn = sqlite3.connect(db_path)
    try:
        return pd.read_sql_query(query, conn, params=params)
    finally:
        conn.close()


def load_data(db_path):
    alerts = read_table(db_path, "SELECT * FROM alerts ORDER BY alert_id")
    events = read_table(db_path, "SELECT * FROM events ORDER BY event_id")
    rejected = read_table(db_path, "SELECT * FROM rejected ORDER BY line_no")
    statuses = get_statuses(db_path)
    for column in ["alert_key", "mitre_id", "mitre_name", "tactic"]:     # old Week 4/5 databases
        if column not in alerts.columns:
            alerts[column] = ""
    alerts["timestamp"] = pd.to_datetime(alerts["timestamp"])
    events["timestamp"] = pd.to_datetime(events["timestamp"])
    alerts["status"] = alerts["alert_key"].map(lambda k: statuses.get(k, ("New", "", ""))[0])
    alerts["note"] = alerts["alert_key"].map(lambda k: statuses.get(k, ("", "", ""))[1])
    return alerts, events, rejected


def evidence_for(alert_row, events):
    ids = [int(i) for i in str(alert_row["evidence_event_ids"]).split(",") if i]
    return events[events["event_id"].isin(ids)]


def kpi(column, label, value, color, sub=""):
    column.markdown('<div class="kpi" style="--c:%s"><div class="label">%s</div>'
                    '<div class="value">%s</div><div class="sub">%s</div></div>'
                    % (color, label, value, sub), unsafe_allow_html=True)


def severity_scale():
    return alt.Scale(domain=SEVERITY_ORDER, range=[SEVERITY_COLOR[s] for s in SEVERITY_ORDER])


def bar_chart(data, category, value, title, color="#7B1E3A", height=240):
    chart = (alt.Chart(data).mark_bar(color=color, cornerRadiusEnd=3, size=16)
             .encode(y=alt.Y(category + ":N", sort="-x", title=None, axis=alt.Axis(labelOverlap=False, labelLimit=220)),
                     x=alt.X(value + ":Q", title=None, axis=alt.Axis(tickMinStep=1)),
                     tooltip=[category, value])
             .properties(height=max(height, 26 * len(data) + 20), title=title))
    return chart


# ------------------------------------------------------------------ sidebar
st.sidebar.markdown("## 🛡️ Security Log Analyzer")
st.sidebar.caption("Rule-based log analysis and alerting")
page = st.sidebar.radio("Navigation", ["Overview", "Security Alerts", "Events",
                                       "MITRE ATT&CK", "Evaluation", "Rules"])
db_path = st.sidebar.text_input("Database", DEFAULT_DB)
auto = st.sidebar.checkbox("Auto-refresh every 10 seconds", value=False)
st.sidebar.button("Refresh now")

if not os.path.isfile(db_path):
    st.error("No database found. Run first:  .\\venv\\Scripts\\python.exe src/main.py --input data/sample_logs.csv")
    st.stop()

alerts, events, rejected = load_data(db_path)

# ------------------------------------------------------------------ pages
if page == "Overview":
    st.title("Overview")
    st.caption("Database: %s | latest event: %s" % (
        db_path, events["timestamp"].max() if len(events) else "no events"))

    counts = alerts["severity"].value_counts()
    open_count = int((alerts["status"].isin(["New", "Investigating"])).sum())
    c = st.columns(6)
    kpi(c[0], "Events", len(events), "#7E3FC4", "%d rejected rows" % len(rejected))
    kpi(c[1], "Alerts", len(alerts), "#2F5FD0", "%d open" % open_count)
    kpi(c[2], "High", int(counts.get("High", 0)), SEVERITY_COLOR["High"], "needs attention")
    kpi(c[3], "Medium", int(counts.get("Medium", 0)), SEVERITY_COLOR["Medium"], "review")
    kpi(c[4], "Low", int(counts.get("Low", 0)), SEVERITY_COLOR["Low"], "informational")
    kpi(c[5], "Rules fired", alerts["rule_id"].nunique(), "#7E3FC4", "of the loaded rules")
    st.write("")

    left, right = st.columns([2, 1])
    with left:
        st.markdown('<div class="panel-title">Alerts over time</div>', unsafe_allow_html=True)
        if len(alerts):
            span = alerts["timestamp"].max() - alerts["timestamp"].min()
            unit = "yearmonthdate" if span.days >= 3 else "yearmonthdatehours"
            timeline = (alt.Chart(alerts).mark_bar(cornerRadiusEnd=2)
                        .encode(x=alt.X("timestamp:T", timeUnit=unit, title=None),
                                y=alt.Y("count():Q", title=None, axis=alt.Axis(tickMinStep=1)),
                                color=alt.Color("severity:N", scale=severity_scale(),
                                                legend=alt.Legend(orient="top", title=None)),
                                order=alt.Order("severity:N"),
                                tooltip=["severity:N", "count():Q"])
                        .properties(height=260))
            st.altair_chart(timeline)
        else:
            st.info("No alerts.")
    with right:
        st.markdown('<div class="panel-title">Alerts by severity</div>', unsafe_allow_html=True)
        if len(alerts):
            donut = (alt.Chart(alerts).mark_arc(innerRadius=60, stroke="#FFFFFF", strokeWidth=2)
                     .encode(theta="count():Q",
                             color=alt.Color("severity:N", scale=severity_scale(),
                                             legend=alt.Legend(orient="bottom", title=None)),
                             tooltip=["severity:N", "count():Q"])
                     .properties(height=260))
            st.altair_chart(donut)

    a, b, d = st.columns(3)
    if len(alerts):
        with a:
            by_rule = alerts.groupby("rule_id").size().reset_index(name="alerts")
            st.altair_chart(bar_chart(by_rule, "rule_id", "alerts", "Alerts by rule"))
        with b:
            top_entity = (alerts.groupby("affected_entity").size().reset_index(name="alerts")
                          .sort_values("alerts", ascending=False).head(8))
            st.altair_chart(bar_chart(top_entity, "affected_entity", "alerts", "Top affected users / IPs"))
        with d:
            rows = []
            for _, row in alerts.iterrows():
                for ip in evidence_for(row, events)["source_ip"].dropna().unique():
                    rows.append({"source_ip": ip, "alert_id": row["alert_id"]})
            if rows:
                top_ip = (pd.DataFrame(rows).groupby("source_ip").size()
                          .reset_index(name="alerts").sort_values("alerts", ascending=False).head(8))
                st.altair_chart(bar_chart(top_ip, "source_ip", "alerts", "Top source IPs in alert evidence"))

    st.markdown('<div class="panel-title">Latest alerts</div>', unsafe_allow_html=True)
    latest = alerts.sort_values("timestamp", ascending=False).head(8)
    st.dataframe(latest[["alert_id", "timestamp", "severity", "rule_id", "affected_entity", "status", "reason"]],
                 hide_index=True)

elif page == "Security Alerts":
    st.title("Security Alerts")
    f1, f2, f3, f4 = st.columns([1, 1, 1, 2])
    severity = f1.multiselect("Severity", SEVERITY_ORDER, default=SEVERITY_ORDER)
    rules = f2.multiselect("Rule", sorted(alerts["rule_id"].unique()),
                           default=sorted(alerts["rule_id"].unique()))
    status = f3.multiselect("Status", STATUSES, default=STATUSES)
    search = f4.text_input("Search (user, IP, reason)")

    shown = alerts[alerts["severity"].isin(severity) & alerts["rule_id"].isin(rules)
                   & alerts["status"].isin(status)]
    if search:
        needle = search.lower()
        shown = shown[shown.apply(lambda r: needle in (str(r["affected_entity"]) + " " + str(r["reason"])).lower(), axis=1)]
    st.caption("%d of %d alerts" % (len(shown), len(alerts)))

    def color_severity(value):
        return "background-color:%s; color:#FFFFFF; font-weight:600" % SEVERITY_COLOR.get(value, "#7E3FC4")

    table = shown[["alert_id", "timestamp", "severity", "rule_id", "rule_name", "affected_entity",
                   "mitre_id", "status", "reason"]]
    st.dataframe(table.style.map(color_severity, subset=["severity"]), hide_index=True)

    st.subheader("Alert details")
    if len(shown) == 0:
        st.info("No alert matches the filters.")
    else:
        chosen = st.selectbox("Open an alert", list(shown["alert_id"]))
        row = alerts[alerts["alert_id"] == chosen].iloc[0]
        left, right = st.columns([2, 1])
        with left:
            st.markdown('<span class="badge" style="background:%s">%s</span> &nbsp; **%s - %s**'
                        % (SEVERITY_COLOR[row["severity"]], row["severity"], row["rule_id"], row["rule_name"]),
                        unsafe_allow_html=True)
            st.write(row["reason"])
            st.write("**Entity:**", row["affected_entity"], "  |  **Time:**", str(row["timestamp"]))
            if row["mitre_id"]:
                st.write("**MITRE ATT&CK:** %s %s (%s)" % (row["mitre_id"], row["mitre_name"], row["tactic"]))
            else:
                st.write("**MITRE ATT&CK:** no label for this rule")
            st.markdown("**Evidence events** (the log lines that caused this alert)")
            st.dataframe(evidence_for(row, events)[["event_id", "line_no", "timestamp", "event_type",
                                                    "username", "source_ip", "message"]], hide_index=True)
        with right:
            st.markdown("**Analyst decision**")
            st.markdown('Current status: <span class="badge" style="background:%s">%s</span>'
                        % (STATUS_COLOR[row["status"]], row["status"]), unsafe_allow_html=True)
            new_status = st.selectbox("New status", STATUSES, index=STATUSES.index(row["status"]))
            note = st.text_area("Note", value=row["note"] or "")
            if st.button("Save status"):
                set_status(db_path, row["alert_key"], new_status, note)
                st.success("Saved. It stays saved after new analysis runs.")
                time.sleep(0.5)
                st.rerun()

elif page == "Events":
    st.title("Events (threat hunting)")
    f1, f2, f3, f4 = st.columns(4)
    types = f1.multiselect("Event type", sorted(events["event_type"].unique()))
    users = f2.multiselect("User", sorted(events["username"].dropna().unique()))
    ips = f3.multiselect("Source IP", sorted(events["source_ip"].dropna().unique()))
    text = f4.text_input("Search in message")
    shown = events
    if types:
        shown = shown[shown["event_type"].isin(types)]
    if users:
        shown = shown[shown["username"].isin(users)]
    if ips:
        shown = shown[shown["source_ip"].isin(ips)]
    if text:
        shown = shown[shown["message"].fillna("").str.contains(text, case=False, regex=False)]
    st.caption("%d of %d events" % (len(shown), len(events)))
    if len(shown):
        by_type = shown.groupby("event_type").size().reset_index(name="events")
        st.altair_chart(bar_chart(by_type, "event_type", "events", "Events by type", height=200))
    st.dataframe(shown.head(2000), hide_index=True)
    if len(rejected):
        st.subheader("Rejected rows")
        st.dataframe(rejected, hide_index=True)

elif page == "MITRE ATT&CK":
    st.title("MITRE ATT&CK view")
    st.caption("Context labels: they show which technique an alert resembles. "
               "They are not proof that the attacker used that technique.")
    labelled = alerts[alerts["mitre_id"] != ""]
    if len(labelled) == 0:
        st.info("No labelled alerts. Run main.py again with the Week 7 code.")
    else:
        table = (labelled.groupby(["tactic", "mitre_id", "mitre_name"]).size()
                 .reset_index(name="alerts").sort_values("alerts", ascending=False))
        left, right = st.columns([1, 1])
        left.dataframe(table, hide_index=True)
        table["technique"] = table["mitre_id"] + " " + table["mitre_name"]
        right.altair_chart(bar_chart(table, "technique", "alerts", "Alerts by technique"))
    st.write("Alerts without a label: %d (rules R4 and R5 have no single technique)"
             % (len(alerts) - len(labelled)))

elif page == "Evaluation":
    st.title("Evaluation (labelled test dataset)")
    st.caption("From docs/results/*.csv, made by src/evaluate.py and src/sensitivity.py. "
               "This measures the rules on the project's own synthetic data, not on real traffic.")
    overall_path = os.path.join(RESULT_FOLDER, "evaluation_overall.csv")
    if not os.path.isfile(overall_path):
        st.warning("Run src/evaluate.py first.")
    else:
        overall = pd.read_csv(overall_path)
        st.dataframe(overall, hide_index=True)
        per_rule_path = os.path.join(RESULT_FOLDER, "evaluation_per_rule.csv")
        if os.path.isfile(per_rule_path):
            st.subheader("Per rule")
            st.dataframe(pd.read_csv(per_rule_path), hide_index=True)
        sens_path = os.path.join(RESULT_FOLDER, "sensitivity_threshold.csv")
        if os.path.isfile(sens_path):
            st.subheader("R1 threshold sensitivity")
            st.dataframe(pd.read_csv(sens_path), hide_index=True)

elif page == "Rules":
    st.title("Detection rules")
    descriptions = {
        "R1": "Repeated failed logins for one user in a time window",
        "R2": "Successful login after repeated failures (possible success of brute force)",
        "R3": "Privileged account change (new user, admin group, privilege change)",
        "R4": "Unusual activity volume from one IP in a time window",
        "R5": "Repeated access denied for one user in a time window",
        "R6": "Successful login outside normal hours",
        "R7": "Password spraying: one IP fails against many different users",
    }
    config_path = "config/rules_config.json"
    if os.path.isfile(config_path):
        config = json.load(open(config_path, encoding="utf-8"))
        rows = [{"rule": r, "description": descriptions.get(r, ""), "settings": json.dumps(v)}
                for r, v in config.items() if r in descriptions]
        st.dataframe(pd.DataFrame(rows), hide_index=True)
        st.caption("Settings are read from %s. Change the file, run main.py again, refresh this page." % config_path)
    else:
        st.warning("config/rules_config.json not found.")

if auto:
    time.sleep(10)
    st.rerun()
