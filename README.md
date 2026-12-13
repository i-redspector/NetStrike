# NetStrike

## A Network Penetration Testing Toolkit

> **Authorized use only.** NetStrike is a learning and lab tool for networks you own or have written permission to test. Running its spoofing or traffic-flood features against anyone else's network is illegal in most countries.

A GUI-based toolkit for practising network penetration testing in a lab: scanning, ARP spoofing, and DoS and DDoS attack simulations, with a PDF report at the end.

## Features

- Network scanning (host discovery, port scanning)
- Vulnerability assessment
- ARP spoofing
- DoS attack simulation
- DDoS attack simulation
- PDF report generation

## Installation

### Prerequisites

- Python 3.7 or higher
- **Npcap**: Required for packet capture and network operations
- Windows users: Download and install from [Npcap's official website](https://npcap.com/#download)

### Setup

1. Install the required dependencies:
```bash
pip install -r requirements.txt
```

2. Run the application:
```bash
python Project.py
```

### Important Notes for Windows Users

- The application requires administrator privileges to perform network operations
- Ensure Windows Defender or other antivirus software doesn't block the application
- If you encounter issues with Scapy, try reinstalling Npcap with all options enabled


## Responsible use

This tool is intended for educational purposes and authorized penetration testing only. Use it on your own lab machines or on systems where you have written permission from the owner. The author is not responsible for misuse.
