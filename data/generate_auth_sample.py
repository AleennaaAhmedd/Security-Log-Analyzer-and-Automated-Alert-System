# generate_auth_sample.py  (Week 7)
# Makes data/sample_auth.log: a small Linux auth.log with known attacks inside.
# Run from the project root:  python data/generate_auth_sample.py
# Planned alerts: R1+R2 (root brute force from 203.0.113.9), R7 (spraying from 198.51.100.7),
# R3 (new user "backup2" added to sudo), R6 (login at 02:10), R5 (sudo not allowed x5).

from datetime import datetime, timedelta

HOST = "web01"
lines = []


def add(when, program, text, pid=1000):
    stamp = when.strftime("%b ") + ("%2d" % when.day) + when.strftime(" %H:%M:%S")
    lines.append("%s %s %s[%d]: %s" % (stamp, HOST, program, pid, text))


base = datetime(2026, 3, 2, 8, 0, 0)

# normal day
for i, user in enumerate(["sara", "bilal", "hira", "noor"]):
    t = base + timedelta(minutes=10 * i)
    add(t, "sshd", "Accepted password for %s from 192.168.1.%d port 50%d ssh2" % (user, 20 + i, i))
    add(t + timedelta(hours=4), "sshd", "pam_unix(sshd:session): session closed for user " + user)
add(base + timedelta(minutes=3), "CRON", "pam_unix(cron:session): session opened for user root by (uid=0)")
add(base + timedelta(minutes=30), "sshd", "Failed password for sara from 192.168.1.20 port 5100 ssh2")

# brute force on root, then success
t = datetime(2026, 3, 2, 9, 0, 0)
for i in range(12):
    add(t + timedelta(seconds=8 * i), "sshd", "Invalid user root from 203.0.113.9 port %d" % (4000 + i))
    add(t + timedelta(seconds=8 * i), "sshd", "Failed password for root from 203.0.113.9 port %d ssh2" % (4000 + i))
add(t + timedelta(seconds=110), "sshd", "Accepted password for root from 203.0.113.9 port 4100 ssh2")

# password spraying: one IP, six users
t = datetime(2026, 3, 2, 10, 0, 0)
for i, user in enumerate(["admin", "test", "oracle", "ubuntu", "git", "ftp"]):
    add(t + timedelta(seconds=20 * i), "sshd",
        "Failed password for invalid user %s from 198.51.100.7 port %d ssh2" % (user, 6000 + i))

# new user, added to sudo
t = datetime(2026, 3, 2, 11, 0, 0)
add(t, "useradd", "new user: name=backup2, UID=1005, GID=1005, home=/home/backup2, shell=/bin/bash", 2001)
add(t + timedelta(seconds=30), "usermod", "add 'backup2' to group 'sudo'", 2002)

# night login
add(datetime(2026, 3, 2, 2, 10, 0), "sshd", "Accepted publickey for deploy from 203.0.113.77 port 7000 ssh2")

# sudo not allowed x5
t = datetime(2026, 3, 2, 14, 0, 0)
for i in range(5):
    add(t + timedelta(seconds=15 * i), "sudo", "intern : command not allowed ; TTY=pts/0 ; PWD=/home/intern ; COMMAND=/bin/cat /etc/shadow", 3000)

lines.append("this line is damaged and is not syslog")
with open("data/sample_auth.log", "w", encoding="utf-8") as f:
    f.write("\n".join(lines) + "\n")
print("data/sample_auth.log written:", len(lines), "lines")
