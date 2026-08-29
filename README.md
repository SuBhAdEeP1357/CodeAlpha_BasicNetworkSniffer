# CodeAlpha Basic Network Sniffer

<p align="center">
  <img src="screenshots/00_project_banner.png" alt="CodeAlpha Basic Network Sniffer" width="100%">
</p>

A Python-based **educational network traffic analysis application** developed for the **CodeAlpha Cyber Security Internship, Task 1: Basic Network Sniffer**.

The project provides **live network packet capture**, **packet inspection**, **protocol filtering**, **offline PCAP analysis**, and **CSV/JSON export** through a desktop GUI built with Python, Tkinter, and Scapy. A command-line interface and automated pytest test suite are also included.

> **Educational and authorized use only:** Capture or inspect network traffic only on systems, devices, and networks for which you have explicit permission. Do not use this project to monitor or intercept unauthorized traffic.

---

## Table of Contents

- [Project Overview](#project-overview)
- [Objectives](#objectives)
- [Key Features](#key-features)
- [Technology Stack](#technology-stack)
- [Project Structure](#project-structure)
- [Requirements](#requirements)
- [Installation](#installation)
- [Running the Application](#running-the-application)
- [GUI Workflow](#gui-workflow)
- [Packet Information](#packet-information)
- [Protocol Filters](#protocol-filters)
- [Offline PCAP Analysis](#offline-pcap-analysis)
- [Save and Export](#save-and-export)
- [Testing](#testing)
- [Evidence Screenshots](#evidence-screenshots)
- [Security and Ethical Use](#security-and-ethical-use)
- [CodeAlpha Task 1 Mapping](#codealpha-task-1-mapping)
- [Project Status](#project-status)
- [Internship Submission](#internship-submission)
- [Author](#author)
- [License](#license)

---

## Project Overview

The **CodeAlpha Basic Network Sniffer** captures and analyzes network packets using **Python and Scapy**.

The implementation is designed around the CodeAlpha Task 1 workflow:

```text
Network Traffic
      ↓
Scapy Packet Capture
      ↓
Packet Analysis
      ↓
GUI Visualization
      ↓
Filtering / Inspection / Statistics
      ↓
PCAP / CSV / JSON Export
```

The application supports both live and offline workflows.

### Live Capture

```text
Live Network Traffic
        ↓
   Packet Capture
        ↓
   Packet Analysis
        ↓
  GUI Visualization
        ↓
  Packet Inspection
```

### Offline Analysis

```text
Saved PCAP / PCAPNG / CAP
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

The main objectives of the project are to:

1. Demonstrate practical network packet capture using Scapy.
2. Analyze packet metadata and common protocol information.
3. Display source and destination addresses and ports.
4. Inspect packet length, TTL/Hop Limit, and limited payload data.
5. Filter packets by protocol.
6. Support offline analysis of previously captured traffic.
7. Save captures in PCAP format.
8. Export analyzed packet records to CSV and JSON.
9. Provide automated testing for the packet-analysis backend.

---

## Key Features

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
- Payload shown in hexadecimal form
- Printable payload preview

### Protocol Filtering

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

- PCAP import
- PCAPNG import
- CAP import
- Offline packet analysis
- Packet timestamp preservation
- Offline protocol filtering
- Offline packet inspection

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

Generated local files and environment-specific artifacts are excluded through `.gitignore`.

---

## Requirements

- Python 3.10 or newer
- Windows, Linux, or macOS
- Scapy
- pytest

For live packet capture, administrator/root privileges may be required depending on the operating system and packet-capture driver configuration.

### Windows

On Windows, Scapy packet capture may require a compatible packet-capture driver such as **Npcap**.

---

## Installation

From the project root:

```powershell
python -m pip install -r requirements.txt
```

Verify the installation:

```powershell
python -c "import scapy, pytest; print('Scapy:', scapy.__version__); print('Pytest:', pytest.__version__)"
```

---

## Running the Application

### GUI Application

Start the desktop GUI from the project root:

```powershell
python src\gui.py
```

The GUI provides controls for:

- live packet capture
- protocol filtering
- packet inspection
- protocol statistics
- PCAP import
- PCAP saving
- CSV export
- JSON export

### Terminal Sniffer

Run the command-line sniffer:

```powershell
python src\sniffer.py
```

For a limited live capture:

```powershell
python src\sniffer.py --count 10
```

To analyze an existing capture:

```powershell
python src\sniffer.py --read "path\to\capture.pcap"
```

Press `Ctrl+C` to stop an unlimited live capture.

---

## GUI Workflow

### Live Capture

1. Launch the application.
2. Select a protocol filter from the filter menu.
3. Click **Start Capture**.
4. Observe packets appearing in the packet table.
5. Select a packet to inspect its details.
6. Click **Stop** when the capture is complete.

### Packet Inspection

Selecting a captured packet displays information such as:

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

The payload preview is intentionally limited to the first **64 bytes** to keep the interface readable and avoid unnecessarily displaying large packet contents.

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

Selecting a filter limits the packets displayed and updates the protocol statistics accordingly.

---

## Offline PCAP Analysis

The sniffer can analyze previously captured traffic from supported capture formats:

```text
.pcap
.pcapng
.cap
```

Example:

```powershell
python src\sniffer.py --read "path\to\capture.pcap"
```

The offline workflow is useful for testing, demonstrations, and analyzing saved traffic without starting a new live capture.

---

## Save and Export

### Save PCAP

For live captures, **Save PCAP** stores the raw captured packets in PCAP format.

Example filename:

```text
network_capture_YYYYMMDD_HHMMSS.pcap
```

### CSV Export

The CSV export contains structured packet information including:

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

The JSON export stores the analyzed packet information in structured JSON format.

CSV and JSON export are available for analyzed packets from both live-capture sessions and imported PCAP data.

---

## Testing

The project includes an automated pytest-based backend test suite.

Run the tests from the project root:

```powershell
python -m pytest -q
```

### Latest Recorded Result

```text
21 passed
```

The test suite covers:

- Protocol detection
- Payload extraction
- Payload preview handling
- Packet summary generation
- Protocol filtering
- Invalid filter handling
- PCAP creation and analysis
- Filtered PCAP analysis
- Missing PCAP error handling
- CSV export
- JSON export
- Multiple-record export
- PCAP → analysis → export integration

Detailed test information is documented in:

```text
docs/TEST_RESULTS.md
```

---

## Evidence Screenshots

The repository also includes a project banner used at the top of this README:

![CodeAlpha Basic Network Sniffer Banner](screenshots/00_project_banner.png)


The repository includes five screenshots demonstrating the application's primary functionality.

### 1. Live Packet Capture

Real-time packets captured and displayed through the desktop GUI.

![Live Packet Capture](screenshots/01_live_capture.jpeg)

### 2. Packet Details and Inspector

A selected packet is inspected, showing source and destination information, protocol, ports, packet length, TTL, and payload preview.

![Packet Details](screenshots/02_packet_details.jpeg)

### 3. Protocol Filtering and Statistics

Protocol filtering and packet statistics are demonstrated through the GUI.

![Protocol Filtering](screenshots/03_protocol_filter.jpeg)

### 4. Offline PCAP Analysis

A saved network capture is imported and analyzed through the offline workflow.

![PCAP Analysis](screenshots/04_pcap_analysis.jpeg)

### 5. Testing and Export

Application export functionality and automated test verification are demonstrated.

![Testing and Export](screenshots/05_tests_and_export.jpeg)

See [`screenshots/README.md`](screenshots/README.md) for the screenshot evidence index.

---

## Security and Ethical Use

This project is intended strictly for **educational, authorized, and defensive network analysis**.

Only capture or inspect traffic on networks, devices, or interfaces for which you have explicit permission.

Do not use this application to intercept, monitor, or inspect traffic belonging to other users or networks without authorization.

The application provides only a limited payload preview and is not intended to bypass encryption or gain unauthorized access to protected communications.

By using this project, you are responsible for complying with applicable laws, regulations, organizational policies, and network-usage requirements.

---

## CodeAlpha Task 1 Mapping

The implementation is aligned with the **CodeAlpha Cyber Security Internship, Task 1: Basic Network Sniffer** workflow.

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

### CodeAlpha Task 1: Basic Network Sniffer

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

The technical Task 1 implementation, testing, documentation, evidence collection, and GitHub publication are complete.

---

## Internship Submission

Repository name:

```text
CodeAlpha_BasicNetworkSniffer
```

GitHub repository:

[CodeAlpha_BasicNetworkSniffer](https://github.com/SuBhAdEeP1357/CodeAlpha_BasicNetworkSniffer/tree/main)

The project is prepared for the CodeAlpha internship submission workflow, including the published GitHub repository, project demonstration material, and submission through the designated CodeAlpha process.

---

## Author

**Subhadeep Adhikary**

Cyber Security Intern - CodeAlpha

---

## License

This project is licensed under the **MIT License**.

See [`LICENSE`](LICENSE) for the complete license text.
