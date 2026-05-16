import time
import csv
from colorama import Fore, init

init(autoreset=True)

print(Fore.CYAN + "=== Network Threat Detector V6 ===")
print(Fore.CYAN + "Monitoring logs/sample_logs.txt ...")
print(Fore.CYAN + "Press Ctrl + C to stop.\n")

SUSPICIOUS_KEYWORDS = [".ru", ".xyz", ".biz", ".top", ".tk"]
HIGH_REQUEST_THRESHOLD = 500
MEDIUM_REQUEST_THRESHOLD = 200

LOG_FILE = "logs/sample_logs.txt"
REPORT_FILE = "report.txt"
CSV_FILE = "alerts.csv"


def analyze_log(log):
    log = log.strip()

    if not log:
        return

    try:
        parts = log.split("|")

        ip = parts[0].replace("IP:", "").strip()
        domain = parts[1].replace("Domain:", "").strip()
        requests = int(parts[2].replace("Requests:", "").strip())

        reasons = []
        severity = "LOW"

        for keyword in SUSPICIOUS_KEYWORDS:
            if keyword in domain:
                reasons.append(f"Suspicious domain extension detected: {keyword}")
                severity = "MEDIUM"

        if requests > MEDIUM_REQUEST_THRESHOLD:
            reasons.append("High number of requests detected")
            severity = "MEDIUM"

        if requests > HIGH_REQUEST_THRESHOLD:
            severity = "HIGH"

        status = "ALERT" if reasons else "Normal"

        color = Fore.GREEN
        if severity == "MEDIUM":
            color = Fore.YELLOW
        elif severity == "HIGH":
            color = Fore.RED

        print(color + "\n--------------------------------")
        print(color + f"IP: {ip}")
        print(color + f"Domain: {domain}")
        print(color + f"Requests: {requests}")
        print(color + f"Severity: {severity}")
        print(color + f"Status: {status}")

        for reason in reasons:
            print(Fore.RED + f"Reason: {reason}")

        with open(REPORT_FILE, "a", encoding="utf-8") as report:
            report.write("--------------------------------\n")
            report.write(f"IP: {ip}\n")
            report.write(f"Domain: {domain}\n")
            report.write(f"Requests: {requests}\n")
            report.write(f"Severity: {severity}\n")
            report.write(f"Status: {status}\n")
            for reason in reasons:
                report.write(f"Reason: {reason}\n")
            report.write("\n")

        with open(CSV_FILE, "a", newline="", encoding="utf-8") as csvfile:
            writer = csv.writer(csvfile)
            writer.writerow([ip, domain, requests, severity, status])

    except Exception as error:
        print(Fore.RED + f"[ERROR] Could not analyze log: {log}")
        print(Fore.RED + f"Reason: {error}")


with open(REPORT_FILE, "w", encoding="utf-8") as report:
    report.write("=== Network Threat Detector Report V6 ===\n\n")

with open(CSV_FILE, "w", newline="", encoding="utf-8") as csvfile:
    writer = csv.writer(csvfile)
    writer.writerow(["IP", "Domain", "Requests", "Severity", "Status"])

with open(LOG_FILE, "r", encoding="utf-8") as file:
    logs = file.readlines()

for log in logs:
    analyze_log(log)

with open(LOG_FILE, "r", encoding="utf-8") as file:
    file.seek(0, 2)

    while True:
        line = file.readline()

        if line:
            analyze_log(line)
        else:
            time.sleep(2)