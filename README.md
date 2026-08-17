# CodeAlpha Basic Network Sniffer

A Python-based educational network traffic analysis application developed as part of the **CodeAlpha Cyber Security Internship, Task 1: Basic Network Sniffer**.

The project provides **live network packet capture** and **offline analysis of saved PCAP files** through a desktop GUI built with Python, Tkinter, and Scapy.

## Table of Contents

- [Project Overview](#project-overview)
- [Objectives](#objectives)
- [Key Features](#key-features)
- [Screenshots](#screenshots)
- [Technology Stack](#technology-stack)
- [Project Structure](#project-structure)
- [Requirements](#requirements)
- [Installation](#installation)
- [Running the Application](#running-the-application)
- [GUI Workflow](#gui-workflow)
- [Packet Information](#packet-information)
- [Protocol Filters](#protocol-filters)
- [Save and Export](#save-and-export)
- [Testing](#testing)
- [Security and Ethical Use](#security-and-ethical-use)
- [CodeAlpha Task Mapping](#codealpha-task-mapping)
- [Project Status](#project-status)
- [Internship Submission](#internship-submission)
- [Author](#author)
- [License](#license)

---

## Project Overview

The **CodeAlpha Basic Network Sniffer** captures and analyzes network packets using **Python and Scapy**.

The application is designed around the CodeAlpha Task 1 requirements to:

- Capture network traffic packets
- Analyze captured packets and their structure
- Identify common network protocols
- Display source and destination information
- Display protocol and port information
- Provide a limited payload preview

The application supports both live and offline workflows:

```text
Live Network Capture
        ↓
Packet Analysis
        ↓
GUI Visualization
```

and:

```text
Saved PCAP File
        ↓
Offline Analysis
        ↓
Packet Inspection
```

---

## Objectives

The main objectives of this project are to:

1. Demonstrate practical network packet capture using Scapy.
2. Analyze packet metadata and protocol information.
3. Provide an easy-to-use graphical interface for packet inspection.
4. Support offline analysis of previously captured traffic.
5. Provide structured CSV and JSON exports for analyzed packets.
6. Demonstrate automated testing and basic software reliability practices.

---

## Key Features

### Network Capture

- Live packet capture using Scapy
- IPv4 and IPv6 support
- TCP, UDP, DNS, ICMP, and ARP identification
- Source and destination IP extraction
- Source and destination port extraction
- Packet length detection
- TTL / Hop Limit detection

### Packet Analysis

- Structured packet summaries
- Packet-level detail inspection
- Limited payload preview
- Payload displayed in hexadecimal format
- Printable payload preview
- Protocol statistics and percentages

### Filtering

Supported protocol filters:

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
- Original packet timestamp preservation
- Offline protocol filtering
- Offline packet inspection

### Data Management

- Save live captures as PCAP
- Export analyzed packets to CSV
- Export analyzed packets to JSON

### Reliability

- Background packet capture and analysis
- Responsive GUI during long-running operations
- Error handling for capture and file operations
- Automated pytest test suite

---

## Screenshots

The following screenshots demonstrate the main functionality of the application.

### 1. Live Packet Capture

Real-time network packets captured and displayed through the desktop GUI.

![Live Packet Capture](screenshots/01_live_capture.jpeg)

### 2. Packet Details and Inspector

Detailed inspection of a selected packet, including source and destination information, protocol, ports, packet length, TTL, and payload preview.

![Packet Details](screenshots/02_packet_details.jpeg)

### 3. Protocol Filtering and Statistics

Protocol-based filtering with packet statistics and percentage distribution.

![Protocol Filtering](screenshots/03_protocol_filter.jpeg)

### 4. Offline PCAP Analysis

A saved network capture imported and analyzed through the application's offline PCAP workflow.

![PCAP Analysis](screenshots/04_pcap_analysis.jpeg)

### 5. Testing and Export

Application export controls and automated test verification.

![Testing and Export](screenshots/05_tests_and_export.jpeg)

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

---

## Requirements

- Python 3.10 or newer
- Windows, Linux, or macOS
- Scapy
- pytest for the automated test suite

For live packet capture, administrator/root privileges may be required depending on the operating system and packet-capture driver configuration.

### Windows

Scapy packet capture may require a compatible packet-capture driver such as **Npcap**.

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

From the project root:

```powershell
python src\gui.py
```

The desktop application provides controls for live capture, offline PCAP analysis, packet inspection, protocol statistics, and data export.

### Terminal Sniffer

Run the command-line sniffer:

```powershell
python src\sniffer.py
```

For a limited live capture:

```powershell
python src\sniffer.py --count 10
```

To analyze an existing capture file:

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

Select any displayed packet to inspect:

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
3. Wait for the offline analysis to finish.
4. Review the packet table and protocol statistics.
5. Select packets to inspect their details.

---

## Packet Information

The packet table provides:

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

The application currently supports:

```text
ALL
TCP
UDP
DNS
ICMP
ARP
```

Selecting a protocol filter limits the packets displayed and updates the protocol statistics accordingly.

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

The JSON export contains the same analyzed packet information in structured JSON format.

CSV and JSON export are available for analyzed packets from both live capture sessions and imported PCAP files.

---

## Testing

The project includes an automated pytest-based test suite.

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

## Security and Ethical Use

This project is intended strictly for **educational, authorized, and defensive network analysis**.

Only capture or inspect traffic on networks, devices, or interfaces for which you have explicit permission.

Do not use this application to intercept, monitor, or inspect traffic belonging to other users or networks without authorization.

The application provides only a limited payload preview and is not intended to bypass encryption or gain unauthorized access to protected communications.

By using this project, you are responsible for complying with applicable laws, regulations, organizational policies, and network-usage requirements.

---

## CodeAlpha Task Mapping

The implementation is aligned with the CodeAlpha **Cyber Security Task 1: Basic Network Sniffer** requirements.

| CodeAlpha Requirement | Implementation |
|---|---|
| Capture network traffic packets | Scapy-based live packet capture |
| Analyze captured packets | Structured packet analysis and summaries |
| Understand packet structure/content | Packet inspector and payload preview |
| Use Scapy or Socket | Scapy |
| Display source/destination IPs | Packet table and packet inspector |
| Display protocols | Protocol detection and statistics |
| Display payload information | Limited HEX and printable-text preview |

---

## Project Status

### CodeAlpha Task 1: Basic Network Sniffer

```text
Implementation        ✅ Complete
Live Capture          ✅
Packet Analysis       ✅
Protocol Filtering    ✅
GUI                   ✅
Packet Inspector      ✅
PCAP Import           ✅
PCAP Saving           ✅
CSV Export            ✅
JSON Export           ✅
Automated Tests       ✅ 21 passed
Documentation         ✅
Screenshots           ✅
```

---

## Internship Submission

For the CodeAlpha Cyber Security Internship, the project repository follows the required naming pattern:

```text
CodeAlpha_ProjectName
```

Repository name:

```text
CodeAlpha_BasicNetworkSniffer
```

The project is prepared for the internship submission workflow, including GitHub source-code publication, project demonstration on LinkedIn, and submission through the designated CodeAlpha form.

---

## Author

**Subhadeep Adhikary**

Cyber Security Intern  
CodeAlpha Internship

GitHub Repository:

```text
CodeAlpha_BasicNetworkSniffer
```

---

## License

This project is licensed under the **MIT License**.

See the [LICENSE](LICENSE) file for the complete license text.
