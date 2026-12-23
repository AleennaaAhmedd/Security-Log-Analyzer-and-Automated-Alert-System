# Detection Rules Specification

## Common definitions
- Event fields: timestamp, event_type, username, source_ip (see data dictionary).
- Time window (T seconds): events are sorted by time. A window is a group of consecutive events
  whose first and last events are at most T seconds apart (a difference of exactly T is inside).
- Threshold (N): an alert is created when the count is greater than or equal to N.
- For R1, R4 and R5 the tool finds, for each key, the window with the most events. If that
  count is at least N, ONE alert is created for that key, and the evidence is the events of that
  window. This prevents a flood of repeated alerts.
- Every alert contains: alert_id, rule_id, rule_name, severity, timestamp, affected_entity,
  reason, evidence event ids.
- All thresholds are read from config/rules_config.json.
- MITRE ATT&CK mappings give context only. An alert is an indicator for investigation,
  not proof of a technique or of intent.

## R1 Repeated failed logins
- Purpose: detect password guessing against one account.
- Events used: LOGIN_FAILED. Key: username.
- Condition: at least N=5 failures in a window of T=300 seconds.
- Severity: Medium; High if the largest window has at least 2 x N (10) failures.
- Reason text: "<count> failed logins for user '<user>' within <T> seconds (threshold <N>)".
- ATT&CK context: T1110 Brute Force.
- Known weakness: a slow attack spread over a longer time (case C041) is missed.

## R2 Successful login after failures
- Purpose: detect a possible successful guess.
- Events used: LOGIN_FAILED and LOGIN_SUCCESS. Key: username.
- Condition: a LOGIN_SUCCESS preceded by at least N=5 failures of the same user in the
  previous K=300 seconds.
- Severity: High.
- Reason text: "Successful login for '<user>' after <count> failed logins within <K> seconds".
- ATT&CK context: T1110 Brute Force.
- Known weakness: a legitimate user who forgets a password and then remembers it can match.

## R3 Privileged account change
- Purpose: detect account creation or privilege changes.
- Events used: USER_CREATED, ADDED_TO_ADMIN_GROUP, PRIVILEGE_CHANGE. No threshold.
- Condition: each such event creates one alert.
- Severity: High.
- Reason text: "Privileged change <event_type> performed by '<user>' from <ip>".
- ATT&CK context: T1136 Create Account, T1098 Account Manipulation.
- Known weakness: legitimate administration also matches (case C046).

## R4 Unusual activity volume
- Purpose: detect scanning or flooding from one address.
- Events used: all events. Key: source_ip.
- Condition: at least N=50 events in a window of T=60 seconds.
- Severity: Medium.
- Reason text: "<count> events from <ip> within <T> seconds (threshold <N>)".
- ATT&CK context: no single technique; it may relate to discovery or denial of service.
- Known weakness: a legitimate batch job may exceed the threshold.

## R5 Repeated access denied
- Purpose: detect repeated attempts to open resources without permission.
- Events used: ACCESS_DENIED. Key: username.
- Condition: at least N=5 events in a window of T=120 seconds.
- Severity: Low; Medium if the largest window has at least 2 x N (10) events.
- Reason text: "<count> access denied events for '<user>' within <T> seconds (threshold <N>)".
- ATT&CK context: no direct mapping; indicator of probing.

## R6 Off-hours login
- Purpose: detect logins outside normal hours.
- Events used: LOGIN_SUCCESS.
- Condition: login time with hour >= start_hour and < end_hour (default 0 to 5, so 00:00 to 04:59).
- Severity: Low.
- Reason text: "Successful login for '<user>' at <time>, outside normal hours".
- ATT&CK context: T1078 Valid Accounts (context only).
- Known weakness: night-shift staff trigger it (case C047).

## Boundary semantics (used in tests)
For N = 5: 4 events -> no alert, 5 events -> alert, 6 events -> alert.
For the window: events exactly T seconds apart are inside the same window.

## R7
Purpose: detect password spraying. 
Input: LOGIN_FAILED events with user and IP.
Logic: per source IP, count different users failing inside window_seconds; alert when count >= distinct_users (default 4, 300 s).
Severity: Medium, High at 2x. Entity: IP address. MITRE: T1110.003. Known 
limits: a slow spray over hours is missed; shared NAT addresses can cause false positives.