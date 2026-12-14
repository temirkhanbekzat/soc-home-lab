import re
from collections import Counter
from datetime import datetime

LOG_PATH = "/home/bekzat/sshd_auth.log"
REPORT_PATH = "/home/bekzat/ssh_report.txt"
THRESHOLD = 5

ip_counts = Counter()
user_counts = Counter()

pattern = re.compile(r"Failed password for (?:invalid user )?(\S+) from (\S+)")

with open(LOG_PATH, "r", encoding="utf-8", errors="ignore") as f:
    for line in f:
        match = pattern.search(line)
        if match:
            user, ip = match.group(1), match.group(2)
            user_counts[user] += 1
            ip_counts[ip] += 1

lines = []
lines.append(f"SSH Failed Login Report ({datetime.now().strftime('%Y-%m-%d %H:%M:%S')})")
lines.append(f"Suspicious threshold: >= {THRESHOLD} failed attempts\n")

lines.append("=== By IP ===")
for ip, count in ip_counts.most_common():
    status = "SUSPICIOUS" if count >= THRESHOLD else "OK"
    lines.append(f"{ip} | attempts: {count} | status: {status}")

lines.append("\n=== By User ===")
for user, count in user_counts.most_common():
    lines.append(f"{user} | attempts: {count}")

report_text = "\n".join(lines)
print(report_text)

with open(REPORT_PATH, "w", encoding="utf-8") as out:
    out.write(report_text + "\n")

print(f"\nReport saved to {REPORT_PATH}")
