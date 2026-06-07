# CodeAlpha Cyber Security Internship - Task 1: Basic Network Sniffer
This repository contains a professional command-line Network Sniffer built using Python and the Scapy library. This project was developed as part of the CodeAlpha Virtual Internship program to demonstrate an understanding of network protocols, data flows, and packet structures.
## Features
- **Real-Time Packet Capturing:** Intercepts live network traffic across active network interfaces.
- **Protocol Analysis:** Automatically detects and categorizes core networking protocols such as TCP, UDP, and ICMP.
- **Data Inspection:** Extracts and displays crucial layer details including Source IP, Destination IP, Protocol type, and raw payload data.
- **Session Summary:** Tracks and generates a detailed traffic report with packet counts upon termination.
## Prerequisites
Before running the application, ensure your system meets the following requirements:
- **Operating System:** Windows 11 (or compatible Linux/macOS environment)
- **Python:** Python 3.x installed
- **Packet Capture Driver:** Npcap (installed with "WinPcap API-compatible Mode" enabled)
## Installation & Setup
1. **Clone or Download this repository** into a local folder.
2. Open your terminal or Command Prompt **as an Administrator** (Required for accessing network interfaces).
3. Install the required Python dependencies using pip:
```bash
   pip install scapy