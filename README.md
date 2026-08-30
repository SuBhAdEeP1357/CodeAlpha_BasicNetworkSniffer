# CodeAlpha Basic Network Sniffer

<p align="center">
  <img src="screenshots/00_project_banner.png" alt="CodeAlpha Basic Network Sniffer - Task 1" width="100%">
</p>

<p align="center">
  <strong>CodeAlpha Cyber Security Internship · Task 1</strong><br>
  Python-based network traffic capture, packet inspection, filtering, offline PCAP analysis, and data export.
</p>

<p align="center">
  <img src="https://img.shields.io/badge/Python-3.x-3776AB?style=for-the-badge&logo=python&logoColor=white" alt="Python 3">
  <img src="https://img.shields.io/badge/Scapy-Packet%20Capture-111827?style=for-the-badge" alt="Scapy">
  <img src="https://img.shields.io/badge/GUI-Tkinter%20%2F%20ttk-111827?style=for-the-badge" alt="Tkinter">
  <img src="https://img.shields.io/badge/Tests-21%20passed-16a34a?style=for-the-badge" alt="21 tests passed">
</p>

<p align="center">
  <a href="#overview">Overview</a> •
  <a href="#architecture">Architecture</a> •
  <a href="#features">Features</a> •
  <a href="#quick-start">Quick Start</a> •
  <a href="#evidence">Evidence</a> •
  <a href="#security--ethical-use">Security & Ethical Use</a>
</p>

> **Authorized-use notice:** Capture or inspect network traffic only on systems, devices, and networks for which you have explicit permission. Do not use this project to monitor or intercept unauthorized traffic.

---

## Overview

The **CodeAlpha Basic Network Sniffer** is an educational Python application developed for the **CodeAlpha Cyber Security Internship, Task 1: Basic Network Sniffer**.

The application uses **Scapy** for packet capture and analysis and provides a desktop GUI built with **Tkinter / ttk**. It supports both live and offline workflows, with protocol filtering, packet inspection, statistics, PCAP handling, and CSV/JSON export.

The project also includes a command-line sniffer and an automated pytest suite for validating the packet-analysis backend.

---

## Architecture

### Detection and Analysis Flow

```text
┌──────────────────────────────┐
│      Authorized Network      │
│          Traffic             │
└──────────────┬───────────────┘
               │
               ▼
┌──────────────────────────────┐
│            Scapy             │
│      Packet Capture          │
└──────────────┬───────────────┘
               │
               ▼
┌──────────────────────────────┐
│       Packet Analysis        │
│ Protocol / IP / Ports / TTL  │
│ Length / Payload Preview     │
└──────────────┬───────────────┘
               │
               ▼
┌──────────────────────────────┐
│        Tkinter / ttk GUI     │
│ Capture / Filter / Inspect   │
│ Statistics / Import / Export │
└──────────────┬───────────────┘
               │
        ┌──────┴───────────────┐
        ▼                      ▼
   PCAP Storage            CSV / JSON
        │
        ▼
 Offline PCAP Analysis
```

### Live Capture Workflow

```text
Live Network Traffic
        ↓
   Packet Capture
        ↓
   Packet Analysis
        ↓
  GUI Visualization
        ↓
Filtering / Inspection / Statistics
```

### Offline Analysis Workflow

```text
PCAP / PCAPNG / CAP
        ↓
     File Import
        ↓
   Offline Analysis
        ↓
  Packet Inspection
        ↓
    CSV / JSON Export
```

---

## Objectives

The project is designed to:

1. Demonstrate practical network packet capture using Scapy.
2. Analyze packet metadata and common protocol information.
3. Display source and destination addresses and ports.
4. Inspect packet length, TTL / Hop Limit, and limited payload data.
5. Filter packets by protocol.
6. Support offline analysis of previously captured traffic.
7. Save captures in PCAP format.
8. Export analyzed packet data to CSV and JSON.
9. Provide automated tests for the packet-analysis backend.

---

## Features

### Network Packet Capture

- Live packet capture using Scapy
- IPv4 and IPv6 packet support
- TCP, UDP, DNS, ICMP, and ARP identification
- Source and destination IP extraction
- Source and destination port extraction
- Packet length detection
- TTL / Hop Limit detection

### Packet Analysis

- Structured packet summaries
- Packet-level detail inspection
- Protocol identification
- Protocol statistics and percentages
- Limited payload preview
- Payload displayed in hexadecimal form
- Printable payload preview

### Protocol Filters

Supported filters:

```text
ALL
TCP
UDP
DNS
ICMP
ARP
```

### Offline Analysis

Supported capture formats:

```text
.pcap
.pcapng
.cap
```

Capabilities include:

- PCAP import
- PCAPNG import
- CAP import
- offline packet analysis
- packet timestamp preservation
- offline protocol filtering
- offline packet inspection

### Data Management

- Save live captures as PCAP
- Export analyzed packet data to CSV
- Export analyzed packet data to JSON

### Reliability

- Background packet capture and analysis
- Responsive GUI during long-running operations
- Error handling for capture and file operations
- Automated pytest test suite

---

## Technology Stack

| Component | Technology |
|---|---|
| Programming Language | Python 3 |
| Packet Processing | Scapy |
| Desktop GUI | Tkinter / ttk |
| Automated Testing | pytest |
| Capture Formats | PCAP / PCAPNG / CAP |
| Export Formats | CSV / JSON |

---

## Project Structure

```text
CodeAlpha_BasicNetworkSniffer/
│
├── docs/
│   └── TEST_RESULTS.md
│
├── sample_data/
│   └── README.md
│
├── screenshots/
│   ├── 00_project_banner.png
│   ├── 01_live_capture.jpeg
│   ├── 02_packet_details.jpeg
│   ├── 03_protocol_filter.jpeg
│   ├── 04_pcap_analysis.jpeg
│   ├── 05_tests_and_export.jpeg
│   └── README.md
│
├── src/
│   ├── __init__.py
│   ├── gui.py
│   └── sniffer.py
│
├── tests/
│   └── test_sniffer.py
│
├── .gitignore
├── LICENSE
├── README.md
└── requirements.txt
```

### Directory Responsibilities

| Directory | Responsibility |
|---|---|
| `src/` | Core sniffer and desktop GUI implementation |
| `tests/` | Automated packet-analysis tests |
| `docs/` | Test and project documentation |
| `sample_data/` | Guidance for sample capture data |
| `screenshots/` | Visual execution evidence |

Generated local files and environment-specific artifacts are excluded through
`.gitignore`.

---

## Requirements

- Python 3.10 or newer
- Windows, Linux, or macOS
- Scapy
- pytest
- Compatible packet-capture driver for live capture where required

### Windows

On Windows, live packet capture may require a compatible packet-capture driver
such as **Npcap**.

Depending on the operating system and capture-driver configuration, administrator
or root privileges may also be required.

---

## Quick Start

### 1. Open the Project

From the project root:

```powershell
cd CodeAlpha_BasicNetworkSniffer
```

### 2. Install Dependencies

```powershell
python -m pip install -r requirements.txt
```

### 3. Verify the Installation

```powershell
python -c "import scapy, pytest; print('Scapy:', scapy.__version__); print('Pytest:', pytest.__version__)"
```

---

## Running the Application

### Desktop GUI

Start the main application:

```powershell
python src\gui.py
```

The GUI provides controls for:

```text
Live packet capture
Protocol filtering
Packet inspection
Protocol statistics
PCAP import
PCAP saving
CSV export
JSON export
```

### Command-Line Sniffer

Run the terminal sniffer:

```powershell
python src\sniffer.py
```

For a limited capture:

```powershell
python src\sniffer.py --count 10
```

To analyze an existing authorized capture:

```powershell
python src\sniffer.py --read "path\to\capture.pcap"
```

Press:

```text
Ctrl+C
```

to stop an unlimited live capture.

---

## GUI Workflow

### Live Capture

1. Launch the application.
2. Select a protocol filter.
3. Click **Start Capture**.
4. Observe packets in the packet table.
5. Select a packet to inspect its details.
6. Click **Stop** when the capture is complete.

### Packet Inspection

Selecting a captured packet can display:

```text
Timestamp
Source IP
Destination IP
Protocol
Source Port
Destination Port
Packet Length
TTL / Hop Limit
Payload (HEX)
Payload (TEXT)
```

### Open a PCAP

1. Click **Open PCAP**.
2. Select a `.pcap`, `.pcapng`, or `.cap` file.
3. Wait for offline analysis to finish.
4. Review the packet table and protocol statistics.
5. Select packets to inspect their details.

---

## Packet Information

The main packet table can display:

```text
Timestamp
Source IP
Destination IP
Protocol
Source Port
Destination Port
Packet Length
TTL / Hop Limit
```

The packet inspector additionally provides:

```text
Payload (HEX)
Payload (TEXT)
```

The payload preview is intentionally limited to the first **64 bytes** to keep
the interface readable and avoid unnecessarily displaying large packet contents.

---

## Protocol Filters

The application supports:

```text
ALL
TCP
UDP
DNS
ICMP
ARP
```

Selecting a filter limits the packets displayed and updates the protocol
statistics accordingly.

---

## Offline PCAP Analysis

The command-line sniffer supports:

```text
.pcap
.pcapng
.cap
```

Example:

```powershell
python src\sniffer.py --read "path\to\capture.pcap"
```

The offline workflow is useful for:

- testing
- demonstrations
- analysis of saved traffic
- repeatable packet inspection without starting a new live capture

Use only captures that you are authorized to access and analyze.

---

## Save and Export

### Save PCAP

Live captures can be stored as PCAP files.

Example filename:

```text
network_capture_YYYYMMDD_HHMMSS.pcap
```

### CSV Export

CSV output contains structured packet information such as:

```text
timestamp
source
destination
protocol
source_port
destination_port
length
ttl
payload_hex
payload_text
```

### JSON Export

JSON output stores analyzed packet information in structured JSON form.

CSV and JSON export are available for analyzed packets from both live-capture
sessions and imported PCAP data.

---

## Testing

The project includes an automated pytest-based backend test suite.

Run:

```powershell
python -m pytest -q
```

### Verified Result

```text
21 passed
```

The test suite covers:

```text
Protocol detection
Payload extraction
Payload preview handling
Packet summary generation
Protocol filtering
Invalid filter handling
PCAP creation and analysis
Filtered PCAP analysis
Missing PCAP error handling
CSV export
JSON export
Multiple-record export
PCAP -> analysis -> export integration
```

Detailed test information is available in:

```text
docs/TEST_RESULTS.md
```

---

## Evidence

The repository contains five visual evidence screenshots documenting the main
functionality of the application.

### 01 · Live Packet Capture

![Live Packet Capture](screenshots/01_live_capture.jpeg)

Demonstrates real-time packets being captured and displayed through the desktop
GUI.

### 02 · Packet Details and Inspector

![Packet Details and Inspector](screenshots/02_packet_details.jpeg)

Demonstrates inspection of a selected packet, including source and destination,
protocol, ports, packet length, TTL, and the limited payload preview.

### 03 · Protocol Filtering and Statistics

![Protocol Filtering and Statistics](screenshots/03_protocol_filter.jpeg)

Demonstrates protocol filtering and packet statistics through the GUI.

### 04 · Offline PCAP Analysis

![Offline PCAP Analysis](screenshots/04_pcap_analysis.jpeg)

Demonstrates importing and analyzing a saved capture through the offline
workflow.

### 05 · Testing and Export

![Testing and Export](screenshots/05_tests_and_export.jpeg)

Demonstrates export functionality and automated test verification.

See [`screenshots/README.md`](screenshots/README.md) for the screenshot evidence
index.

---

## Security & Ethical Use

This project is intended strictly for **educational, authorized, and defensive
network analysis**.

### Authorized Use

Only capture or inspect traffic on:

```text
Owned systems
Authorized laboratory environments
Explicitly authorized networks
```

### Do Not Use for Unauthorized Monitoring

Do not use this application to intercept, monitor, or inspect traffic belonging
to other users or networks without authorization.

The project provides only a limited payload preview and is not intended to
bypass encryption or gain unauthorized access to protected communications.

You are responsible for complying with applicable laws, regulations,
organizational policies, and network-usage requirements.

### Data Handling

Treat packet captures and exported results as potentially sensitive data.

Do not publish:

```text
Credentials
Authentication tokens
Private payload data
Production traffic
Unauthorized packet captures
Personally identifiable information
Confidential network telemetry
```

Use sanitized test data and evidence for public repositories.

---

## CodeAlpha Task 1 Mapping

The implementation is aligned with the **CodeAlpha Cyber Security Internship,
Task 1: Basic Network Sniffer** workflow.

| CodeAlpha Requirement | Implementation |
|---|---|
| Capture network traffic packets | Scapy-based live packet capture |
| Analyze captured packets | Structured packet analysis and summaries |
| Understand packet structure/content | Packet inspector and limited payload preview |
| Use Scapy or Socket | Scapy |
| Display source/destination IPs | Packet table and packet inspector |
| Display protocols | Protocol detection and statistics |
| Display source/destination ports | Packet table and packet inspector |
| Display packet length | Packet table and packet inspector |
| Display TTL / Hop Limit | Packet table and packet inspector |
| Display payload information | Limited HEX and printable-text preview |
| Provide filtering | ALL, TCP, UDP, DNS, ICMP, and ARP filters |
| Support saved captures | PCAP / PCAPNG / CAP offline analysis |
| Export analyzed results | CSV and JSON |

---

## Project Status

### CodeAlpha Task 1 · Basic Network Sniffer

```text
Core implementation        ✅ Complete
Live packet capture        ✅
Packet analysis            ✅
Protocol identification    ✅
Protocol filtering         ✅
Desktop GUI                ✅
Packet inspector           ✅
PCAP import                ✅
Offline analysis           ✅
PCAP saving                ✅
CSV export                 ✅
JSON export                ✅
Automated tests            ✅ 21 passed
Documentation              ✅
Evidence screenshots       ✅
GitHub repository          ✅ Published
```

### Completion Summary

The technical Task 1 implementation, testing, documentation, evidence
collection, and GitHub publication are complete.

---

## Internship Submission

Repository:

```text
CodeAlpha_BasicNetworkSniffer
```

GitHub:

[CodeAlpha_BasicNetworkSniffer](https://github.com/SuBhAdEeP1357/CodeAlpha_BasicNetworkSniffer/tree/main)

The project is prepared for the CodeAlpha internship submission workflow with
the published repository, demonstration material, testing evidence, and
supporting documentation.

---

## Author

**Subhadeep Adhikary**

CodeAlpha Cyber Security Intern

---

## License

This project is licensed under the **MIT License**.

See [`LICENSE`](LICENSE) for the complete license text.
