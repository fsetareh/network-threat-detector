# Network Threat Detector

A Python-based cybersecurity project that simulates a mini SOC detection tool.  
It monitors network log entries, detects suspicious domains, classifies severity levels, generates alerts, and exports findings to text and CSV reports.

## Features

- Real-time log monitoring
- Suspicious domain detection
- Request volume analysis
- Severity classification: LOW, MEDIUM, HIGH
- Colorized terminal alerts
- Security report generation
- CSV export for analyst review
- Mini SIEM-style workflow simulation

## Project Structure

```text
network-threat-detector/
├── detector.py
├── requirements.txt
├── README.md
├── report.txt
├── alerts.csv
└── logs/
    └── sample_logs.txt