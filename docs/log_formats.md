# Log Formats Inspected (Week 1)

## 1. CSV (selected for this project)
Columns: timestamp, source, event_type, username, source_ip, message
Example:
2026-03-02 10:00:01,auth_server,LOGIN_FAILED,ali,203.0.113.50,Wrong password

Why CSV: simple to read and write, easy to generate synthetic data, easy to label,
and reproducible on any computer.

## 2. Linux authentication log (auth.log)
Example lines:
- Failed password for invalid user admin from 192.168.1.50 port 52144 ssh2
- Accepted password for ali from 192.168.1.50 port 52150 ssh2
Fields available: timestamp, host, service, username, source IP.
Not selected for the first version because the text format needs regular expressions
and varies between systems. Possible future extension.

## 3. Windows Security event log
Common Event IDs:
- 4624: successful logon
- 4625: failed logon
- 4720: user account created
- 4732: member added to a security-enabled local group
Not selected because collecting real Windows logs needs authorization and may contain
personal data. The event types in the CSV are modelled on these events.

## Decision
CSV with synthetic data is used. Event types used: LOGIN_SUCCESS, LOGIN_FAILED, LOGOUT,
ACCESS_DENIED, USER_CREATED, ADDED_TO_ADMIN_GROUP.