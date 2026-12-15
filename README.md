# Wi-Fi Forensic Monitoring System

**Domain:** Wireless & Network Forensics  
**Hardware:** ESP32-S3  
**Language:** Python

## Project Overview
A Wi-Fi forensic monitoring system developed using ESP32-S3 and Python to monitor nearby Wi-Fi access points, record network observations, identify availability-related incidents, analyze signal strength, and maintain digital evidence integrity.

## Key Features
- Live Wi-Fi access point monitoring (SSID, BSSID, RSSI, channel and security).
- Network incident logging (AP appeared, AP not visible and RSSI changes).
- Real-time RSSI analysis using 2D line graphs.
- CSV-based digital evidence storage.
- Evidence management and report generation.
- SHA-256 hashing for evidence integrity verification.

## Technologies Used
ESP32-S3 | Python | Tkinter | Matplotlib | PySerial | CSV | JSON | SHA-256

## Project Structure
```text
WiFi-Forensic-Monitoring-System/
├── firmware/
├── application/
├── evidence/
├── reports/
├── requirements.txt
└── README.md
```

## Installation & Execution

**1. Clone the repository**
```bash
git clone https://github.com/YOUR-USERNAME/WiFi-Forensic-Monitoring-System.git
```

**2. Install dependencies**
```bash
python -m pip install -r requirements.txt
```

**3. Connect the ESP32-S3** and upload the required firmware.

**4. Run the application**
```bash
python application/wifi_forensic_dashboard.py
```

**5. Connect the ESP32** through the correct COM port and start monitoring.

## Evidence Outputs
- `wifi_observations.csv` – Wi-Fi observations.
- `incident_logs.csv` – Network incident records.
- `integrity_manifest.json` – SHA-256 hash records.
- `integrity_report.txt` – Integrity verification details.
- `analysis_report.txt` – Network analysis results.

## Forensic Significance
Demonstrates wireless network monitoring, incident documentation, digital evidence management, and cryptographic integrity verification.

**Note:** AP_NOT_VISIBLE indicates that an access point was not detected during a scan; it does not prove that the router was switched off.

---

**Academic Project | MSc Digital Forensics and Information Security**
