from __future__ import annotations

import argparse
import csv
import json
from collections import Counter
from datetime import datetime
from pathlib import Path
from typing import Any, Callable, Optional

from scapy.all import (
    ARP,
    DNS,
    ICMP,
    IP,
    IPv6,
    TCP,
    UDP,
    Raw,
    PcapReader,
    sniff,
)


# ============================================================================
# CONSTANTS
# ============================================================================

SUPPORTED_FILTERS = {
    "ALL",
    "TCP",
    "UDP",
    "DNS",
    "ICMP",
    "ARP",
}

PAYLOAD_PREVIEW_BYTES = 64

EXPORT_FIELDS = [
    "timestamp",
    "source",
    "destination",
    "protocol",
    "source_port",
    "destination_port",
    "length",
    "ttl",
    "payload_hex",
    "payload_text",
]


# ============================================================================
# PROTOCOL DETECTION
# ============================================================================

def protocol_name(packet: Any) -> str:
    """
    Return the most useful protocol/application-layer name.

    DNS is checked before UDP/TCP because DNS packets also contain
    a UDP or TCP transport layer.
    """

    if DNS in packet:
        return "DNS"

    if ARP in packet:
        return "ARP"

    if ICMP in packet:
        return "ICMP"

    if TCP in packet:
        return "TCP"

    if UDP in packet:
        return "UDP"

    if IPv6 in packet:
        return "IPv6"

    if IP in packet:
        return "IPv4"

    try:
        last_layer = packet.lastlayer()
        if last_layer is not None:
            return getattr(last_layer, "name", "Unknown")
    except Exception:
        pass

    return "Unknown"


# ============================================================================
# PAYLOAD ANALYSIS
# ============================================================================

def get_payload_info(packet: Any) -> tuple[str, str]:
    """
    Return a limited hexadecimal and printable-text payload preview.

    Only the first PAYLOAD_PREVIEW_BYTES bytes are exposed.
    """

    if Raw not in packet:
        return "No payload", "No payload"

    try:
        payload = bytes(packet[Raw].load)
    except (TypeError, ValueError):
        return "Unavailable", "Unavailable"

    if not payload:
        return "No payload", "No payload"

    preview = payload[:PAYLOAD_PREVIEW_BYTES]

    hex_preview = preview.hex(" ")

    text_preview = "".join(
        chr(byte) if 32 <= byte <= 126 else "."
        for byte in preview
    )

    return hex_preview, text_preview


# ============================================================================
# TIMESTAMP HANDLING
# ============================================================================

def _format_packet_timestamp(packet: Any) -> str:
    """
    Return the packet capture timestamp when available.

    Falls back to the current local time for manually constructed packets
    that do not contain a usable Scapy timestamp.
    """

    try:
        packet_time = float(packet.time)
        return datetime.fromtimestamp(packet_time).strftime(
            "%Y-%m-%d %H:%M:%S"
        )
    except (
        AttributeError,
        TypeError,
        ValueError,
        OverflowError,
        OSError,
    ):
        return datetime.now().strftime("%Y-%m-%d %H:%M:%S")


# ============================================================================
# PACKET ANALYSIS
# ============================================================================

def packet_summary(packet: Any) -> dict[str, Any]:
    """
    Convert a Scapy packet into a structured dictionary.

    Returned fields are used by the terminal UI, desktop GUI, tests,
    CSV export, and JSON export.
    """

    source = "N/A"
    destination = "N/A"
    ttl: int | str = "N/A"

    if IP in packet:
        source = str(packet[IP].src)
        destination = str(packet[IP].dst)
        ttl = int(packet[IP].ttl)

    elif IPv6 in packet:
        source = str(packet[IPv6].src)
        destination = str(packet[IPv6].dst)
        ttl = int(packet[IPv6].hlim)

    source_port: Optional[int] = None
    destination_port: Optional[int] = None

    if TCP in packet:
        source_port = int(packet[TCP].sport)
        destination_port = int(packet[TCP].dport)

    elif UDP in packet:
        source_port = int(packet[UDP].sport)
        destination_port = int(packet[UDP].dport)

    payload_hex, payload_text = get_payload_info(packet)

    return {
        "timestamp": _format_packet_timestamp(packet),
        "source": source,
        "destination": destination,
        "protocol": protocol_name(packet),
        "source_port": source_port,
        "destination_port": destination_port,
        "length": len(packet),
        "ttl": ttl,
        "payload_hex": payload_hex,
        "payload_text": payload_text,
    }


# ============================================================================
# FILTERING
# ============================================================================

def normalize_protocol_filter(protocol_filter: str) -> str:
    """
    Normalize and validate a protocol filter.
    """

    normalized = str(protocol_filter).strip().upper()

    if normalized not in SUPPORTED_FILTERS:
        supported = ", ".join(sorted(SUPPORTED_FILTERS))
        raise ValueError(
            f"Unsupported protocol filter: {normalized}. "
            f"Choose from: {supported}"
        )

    return normalized


def packet_matches_filter(
    packet: Any,
    protocol_filter: str = "ALL",
) -> bool:
    """
    Return True when a packet matches the selected protocol filter.
    """

    normalized_filter = normalize_protocol_filter(
        protocol_filter
    )

    if normalized_filter == "ALL":
        return True

    return protocol_name(packet) == normalized_filter


# ============================================================================
# STATISTICS
# ============================================================================

class PacketStatistics:
    """
    Maintain packet-count and protocol-distribution statistics.
    """

    def __init__(self) -> None:
        self.total_packets = 0
        self.protocols: Counter[str] = Counter()

    def update(self, packet: Any) -> None:
        protocol = protocol_name(packet)

        self.total_packets += 1
        self.protocols[protocol] += 1

    def reset(self) -> None:
        self.total_packets = 0
        self.protocols.clear()

    def as_dict(self) -> dict[str, int]:
        return dict(self.protocols)

    def display(self) -> None:
        print("\n" + "=" * 65)
        print("CAPTURE STATISTICS")
        print("=" * 65)
        print(
            f"Total packets displayed: {self.total_packets}"
        )

        if self.protocols:
            print("\nProtocol distribution:")

            for protocol, count in self.protocols.most_common():
                percentage = (
                    count / self.total_packets * 100
                    if self.total_packets
                    else 0.0
                )

                print(
                    f"  {protocol:<10}"
                    f"{count:>5} packets "
                    f"({percentage:>5.1f}%)"
                )

        print("=" * 65)


# ============================================================================
# TERMINAL LIVE CAPTURE
# ============================================================================

def start_capture(
    interface: Optional[str] = None,
    packet_count: int = 0,
    protocol_filter: str = "ALL",
) -> None:
    """
    Start a terminal-based live packet capture.

    Parameters
    ----------
    interface:
        Network interface to capture from. None uses Scapy's default.
    packet_count:
        Number of packets to capture. 0 means unlimited.
    protocol_filter:
        One of ALL, TCP, UDP, DNS, ICMP, or ARP.
    """

    if packet_count < 0:
        raise ValueError(
            "packet_count cannot be negative."
        )

    normalized_filter = normalize_protocol_filter(
        protocol_filter
    )

    print("=" * 65)
    print("CODEALPHA BASIC NETWORK SNIFFER")
    print("=" * 65)
    print(
        "Educational use only. Capture traffic only on "
        "networks you own or are authorized to monitor."
    )
    print(f"\nProtocol filter : {normalized_filter}")
    print(
        "Packet limit    : "
        f"{packet_count if packet_count > 0 else 'Unlimited'}"
    )
    print("\nStarting packet capture...")
    print("Press Ctrl+C to stop.\n")

    statistics = PacketStatistics()

    def process_packet(packet: Any) -> None:
        if not packet_matches_filter(
            packet,
            normalized_filter,
        ):
            return

        statistics.update(packet)

        info = packet_summary(packet)

        ports = ""
        if (
            info["source_port"] is not None
            and info["destination_port"] is not None
        ):
            ports = (
                f" {info['source_port']}"
                f" -> {info['destination_port']}"
            )

        print(
            f"[{info['timestamp']}] "
            f"{info['source']} -> "
            f"{info['destination']} | "
            f"{info['protocol']}{ports} | "
            f"Length={info['length']} | "
            f"TTL={info['ttl']} | "
            f"Payload={info['payload_hex']}"
        )

    try:
        sniff(
            iface=interface,
            prn=process_packet,
            count=packet_count,
            store=False,
        )

    except KeyboardInterrupt:
        print("\nCapture stopped by user.")

    except PermissionError:
        print(
            "\nPermission denied. "
            "Run the terminal with administrator privileges "
            "if required."
        )

    except OSError as exc:
        print(f"\nCapture error: {exc}")

    except Exception as exc:
        print(f"\nUnexpected error: {exc}")

    finally:
        statistics.display()


# ============================================================================
# OFFLINE PCAP ANALYSIS
# ============================================================================

def analyze_pcap(
    file_path: str,
    protocol_filter: str = "ALL",
    packet_callback: Optional[
        Callable[[dict[str, Any]], None]
    ] = None,
    stop_event: Any = None,
) -> dict[str, Any]:
    """
    Analyze an existing PCAP, PCAPNG, or CAP file.

    packet_callback, when supplied, receives one structured packet
    summary for each packet matching the selected filter.

    stop_event, when supplied, may be a threading.Event-like object
    with an is_set() method.
    """

    if not file_path or not str(file_path).strip():
        raise ValueError(
            "file_path must not be empty."
        )

    normalized_filter = normalize_protocol_filter(
        protocol_filter
    )

    source_path = Path(file_path)

    if not source_path.is_file():
        raise FileNotFoundError(
            f"PCAP file not found:\n{source_path}"
        )

    statistics = Counter()
    total_packets = 0
    displayed_packets = 0
    cancelled = False

    try:
        with PcapReader(str(source_path)) as reader:

            for packet in reader:

                if (
                    stop_event is not None
                    and stop_event.is_set()
                ):
                    cancelled = True
                    break

                total_packets += 1

                if not packet_matches_filter(
                    packet,
                    normalized_filter,
                ):
                    continue

                info = packet_summary(packet)

                displayed_packets += 1
                statistics[info["protocol"]] += 1

                if packet_callback is not None:
                    packet_callback(info)

    except FileNotFoundError:
        raise FileNotFoundError(
            f"PCAP file not found:\n{source_path}"
        )

    except PermissionError:
        raise PermissionError(
            f"Permission denied while opening:\n{source_path}"
        )

    except OSError as exc:
        raise OSError(
            f"Unable to read capture file:\n{source_path}\n{exc}"
        ) from exc

    except Exception as exc:
        raise RuntimeError(
            f"Unable to analyze capture file:\n"
            f"{source_path}\n{exc}"
        ) from exc

    return {
        "file_path": str(source_path),
        "total_packets": total_packets,
        "displayed_packets": displayed_packets,
        "protocols": dict(statistics),
        "cancelled": cancelled,
    }


# ============================================================================
# CSV EXPORT
# ============================================================================

def export_csv(
    records: list[dict[str, Any]],
    file_path: str | Path,
) -> Path:
    """
    Export analyzed packet records to CSV.
    """

    if not records:
        raise ValueError(
            "Cannot export CSV because no packet records were supplied."
        )

    output_path = Path(file_path)

    if output_path.suffix.lower() != ".csv":
        output_path = output_path.with_suffix(".csv")

    output_path.parent.mkdir(
        parents=True,
        exist_ok=True,
    )

    try:
        with output_path.open(
            "w",
            newline="",
            encoding="utf-8-sig",
        ) as file:

            writer = csv.DictWriter(
                file,
                fieldnames=EXPORT_FIELDS,
                extrasaction="ignore",
            )

            writer.writeheader()

            for record in records:
                writer.writerow(record)

    except OSError as exc:
        raise OSError(
            f"Unable to export CSV to:\n{output_path}\n{exc}"
        ) from exc

    return output_path


# ============================================================================
# JSON EXPORT
# ============================================================================

def export_json(
    records: list[dict[str, Any]],
    file_path: str | Path,
) -> Path:
    """
    Export analyzed packet records to JSON.
    """

    if not records:
        raise ValueError(
            "Cannot export JSON because no packet records were supplied."
        )

    output_path = Path(file_path)

    if output_path.suffix.lower() != ".json":
        output_path = output_path.with_suffix(".json")

    output_path.parent.mkdir(
        parents=True,
        exist_ok=True,
    )

    try:
        with output_path.open(
            "w",
            encoding="utf-8",
        ) as file:

            json.dump(
                records,
                file,
                indent=4,
                ensure_ascii=False,
            )

    except OSError as exc:
        raise OSError(
            f"Unable to export JSON to:\n{output_path}\n{exc}"
        ) from exc

    return output_path


# ============================================================================
# COMMAND-LINE INTERFACE
# ============================================================================

def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="CodeAlpha Basic Network Sniffer"
    )

    parser.add_argument(
        "-i",
        "--interface",
        default=None,
        help="Network interface to capture from.",
    )

    parser.add_argument(
        "-c",
        "--count",
        type=int,
        default=0,
        help=(
            "Number of live packets to capture. "
            "0 = unlimited."
        ),
    )

    parser.add_argument(
        "-f",
        "--filter",
        default="ALL",
        choices=sorted(SUPPORTED_FILTERS),
        help="Protocol filter.",
    )

    parser.add_argument(
        "-r",
        "--read",
        dest="pcap_file",
        default=None,
        help=(
            "Analyze an existing "
            "PCAP/PCAPNG/CAP file."
        ),
    )

    return parser


# ============================================================================
# MAIN
# ============================================================================

def main() -> None:
    parser = build_parser()
    args = parser.parse_args()

    if args.count < 0:
        parser.error(
            "--count cannot be negative."
        )

    try:
        if args.pcap_file:
            print(
                f"Analyzing capture file: "
                f"{args.pcap_file}"
            )

            result = analyze_pcap(
                args.pcap_file,
                protocol_filter=args.filter,
            )

            print(
                f"Total packets in file: "
                f"{result['total_packets']}"
            )

            print(
                f"Packets matching filter: "
                f"{result['displayed_packets']}"
            )

            print("\nProtocol distribution:")

            for protocol, count in sorted(
                result["protocols"].items()
            ):
                print(
                    f"  {protocol:<10} {count}"
                )

            if result["cancelled"]:
                print("\nAnalysis cancelled.")

            return

        start_capture(
            interface=args.interface,
            packet_count=args.count,
            protocol_filter=args.filter,
        )

    except ValueError as exc:
        parser.error(str(exc))

    except KeyboardInterrupt:
        print("\nOperation cancelled by user.")

    except Exception as exc:
        print(f"\nApplication error: {exc}")


if __name__ == "__main__":
    main()