from __future__ import annotations

import csv
import json
from pathlib import Path

import pytest
from scapy.all import ARP, DNS, Ether, IP, Raw, TCP, UDP, wrpcap

from src.sniffer import (
    SUPPORTED_FILTERS,
    analyze_pcap,
    export_csv,
    export_json,
    get_payload_info,
    packet_matches_filter,
    packet_summary,
    protocol_name,
)


# ============================================================================
# TEST PACKET FIXTURES
# ============================================================================

@pytest.fixture
def tcp_packet():
    """Build a deterministic Ethernet/IPv4/TCP packet with payload."""
    return (
        Ether()
        / IP(
            src="192.168.1.10",
            dst="93.184.216.34",
            ttl=64,
        )
        / TCP(
            sport=50000,
            dport=443,
        )
        / Raw(
            load=b"Hello CodeAlpha",
        )
    )


@pytest.fixture
def udp_packet():
    """Build a deterministic Ethernet/IPv4/UDP packet with payload."""
    return (
        Ether()
        / IP(
            src="192.168.1.10",
            dst="8.8.8.8",
            ttl=64,
        )
        / UDP(
            sport=53000,
            dport=53,
        )
        / Raw(
            load=b"DNS test",
        )
    )


@pytest.fixture
def dns_packet():
    """Build a deterministic Ethernet/IPv4/DNS packet."""
    return (
        Ether()
        / IP(
            src="192.168.1.10",
            dst="8.8.8.8",
        )
        / UDP(
            sport=53000,
            dport=53,
        )
        / DNS(
            rd=1,
        )
    )


@pytest.fixture
def arp_packet():
    """Build a deterministic Ethernet/ARP packet."""
    return (
        Ether()
        / ARP(
            psrc="192.168.1.10",
            pdst="192.168.1.1",
        )
    )


def write_test_pcap(
    file_path: Path,
    *packets,
) -> Path:
    """
    Write deterministic test packets to a PCAP file.

    All fixtures use Ethernet as the link layer so Scapy writes a
    consistent PCAP link type.
    """
    wrpcap(
        str(file_path),
        list(packets),
    )
    return file_path


# ============================================================================
# PROTOCOL DETECTION TESTS
# ============================================================================

def test_protocol_name_tcp(tcp_packet):
    assert protocol_name(tcp_packet) == "TCP"


def test_protocol_name_udp(udp_packet):
    assert protocol_name(udp_packet) == "UDP"


def test_protocol_name_dns(dns_packet):
    assert protocol_name(dns_packet) == "DNS"


def test_protocol_name_arp(arp_packet):
    assert protocol_name(arp_packet) == "ARP"


def test_supported_filters():
    expected_filters = {
        "ALL",
        "TCP",
        "UDP",
        "DNS",
        "ICMP",
        "ARP",
    }

    assert SUPPORTED_FILTERS == expected_filters


# ============================================================================
# PAYLOAD TESTS
# ============================================================================

def test_payload_info(tcp_packet):
    payload_hex, payload_text = get_payload_info(
        tcp_packet,
    )

    assert payload_hex != "No payload"
    assert "48 65 6c 6c 6f" in payload_hex
    assert "Hello" in payload_text


def test_payload_info_without_payload():
    packet = (
        Ether()
        / IP(
            src="10.0.0.1",
            dst="10.0.0.2",
        )
        / TCP(
            sport=12345,
            dport=443,
        )
    )

    payload_hex, payload_text = get_payload_info(
        packet,
    )

    assert payload_hex == "No payload"
    assert payload_text == "No payload"


# ============================================================================
# PACKET SUMMARY TESTS
# ============================================================================

def test_packet_summary(tcp_packet):
    info = packet_summary(
        tcp_packet,
    )

    assert info["source"] == "192.168.1.10"
    assert info["destination"] == "93.184.216.34"
    assert info["protocol"] == "TCP"

    assert info["source_port"] == 50000
    assert info["destination_port"] == 443

    assert info["length"] == len(tcp_packet)
    assert info["ttl"] == 64
    assert info["payload_text"] == "Hello CodeAlpha"


# ============================================================================
# FILTER TESTS
# ============================================================================

def test_filter_all(tcp_packet):
    assert packet_matches_filter(
        tcp_packet,
        "ALL",
    )


def test_filter_tcp(tcp_packet):
    assert packet_matches_filter(
        tcp_packet,
        "TCP",
    )


def test_filter_rejects_wrong_protocol(tcp_packet):
    assert not packet_matches_filter(
        tcp_packet,
        "UDP",
    )


def test_filter_dns(dns_packet):
    assert packet_matches_filter(
        dns_packet,
        "DNS",
    )


def test_filter_arp(arp_packet):
    assert packet_matches_filter(
        arp_packet,
        "ARP",
    )


def test_invalid_filter(tcp_packet):
    with pytest.raises(ValueError):
        packet_matches_filter(
            tcp_packet,
            "INVALID",
        )


# ============================================================================
# PCAP ANALYSIS TESTS
# ============================================================================

def test_analyze_pcap(
    tmp_path,
    tcp_packet,
    udp_packet,
    dns_packet,
    arp_packet,
):
    pcap_path = write_test_pcap(
        tmp_path / "test_capture.pcap",
        tcp_packet,
        udp_packet,
        dns_packet,
        arp_packet,
    )

    analyzed_records = []

    result = analyze_pcap(
        str(pcap_path),
        protocol_filter="ALL",
        packet_callback=analyzed_records.append,
    )

    assert result["total_packets"] == 4
    assert result["displayed_packets"] == 4
    assert len(analyzed_records) == 4
    assert result["cancelled"] is False

    assert result["protocols"]["TCP"] == 1
    assert result["protocols"]["UDP"] == 1
    assert result["protocols"]["DNS"] == 1
    assert result["protocols"]["ARP"] == 1


def test_analyze_pcap_with_filter(
    tmp_path,
    tcp_packet,
    udp_packet,
    dns_packet,
    arp_packet,
):
    pcap_path = write_test_pcap(
        tmp_path / "filtered_capture.pcap",
        tcp_packet,
        udp_packet,
        dns_packet,
        arp_packet,
    )

    records = []

    result = analyze_pcap(
        str(pcap_path),
        protocol_filter="TCP",
        packet_callback=records.append,
    )

    assert result["total_packets"] == 4
    assert result["displayed_packets"] == 1

    assert len(records) == 1
    assert records[0]["protocol"] == "TCP"


def test_analyze_missing_pcap(tmp_path):
    missing_path = tmp_path / "missing.pcap"

    with pytest.raises(FileNotFoundError):
        analyze_pcap(
            str(missing_path),
        )


# ============================================================================
# CSV EXPORT TEST
# ============================================================================

def test_export_csv(
    tmp_path,
    tcp_packet,
):
    records = [
        packet_summary(
            tcp_packet,
        )
    ]

    output_path = tmp_path / "packets.csv"

    exported_path = export_csv(
        records,
        output_path,
    )

    assert exported_path == output_path
    assert exported_path.exists()

    with exported_path.open(
        "r",
        encoding="utf-8-sig",
        newline="",
    ) as file:
        rows = list(
            csv.DictReader(file)
        )

    assert len(rows) == 1
    assert rows[0]["source"] == "192.168.1.10"
    assert rows[0]["destination"] == "93.184.216.34"
    assert rows[0]["protocol"] == "TCP"
    assert rows[0]["source_port"] == "50000"
    assert rows[0]["destination_port"] == "443"


# ============================================================================
# JSON EXPORT TEST
# ============================================================================

def test_export_json(
    tmp_path,
    tcp_packet,
):
    records = [
        packet_summary(
            tcp_packet,
        )
    ]

    output_path = tmp_path / "packets.json"

    exported_path = export_json(
        records,
        output_path,
    )

    assert exported_path == output_path
    assert exported_path.exists()

    with exported_path.open(
        "r",
        encoding="utf-8",
    ) as file:
        data = json.load(file)

    assert isinstance(data, list)
    assert len(data) == 1
    assert data[0]["protocol"] == "TCP"
    assert data[0]["source"] == "192.168.1.10"


# ============================================================================
# MULTIPLE-RECORD EXPORT TEST
# ============================================================================

def test_export_multiple_records(
    tmp_path,
    tcp_packet,
    udp_packet,
):
    records = [
        packet_summary(tcp_packet),
        packet_summary(udp_packet),
    ]

    csv_path = tmp_path / "multiple.csv"
    json_path = tmp_path / "multiple.json"

    export_csv(
        records,
        csv_path,
    )

    export_json(
        records,
        json_path,
    )

    assert csv_path.exists()
    assert json_path.exists()

    with json_path.open(
        "r",
        encoding="utf-8",
    ) as file:
        data = json.load(file)

    assert isinstance(data, list)
    assert len(data) == 2


# ============================================================================
# PCAP + EXPORT INTEGRATION
# ============================================================================

def test_pcap_to_export_workflow(
    tmp_path,
    tcp_packet,
    dns_packet,
):
    pcap_path = write_test_pcap(
        tmp_path / "integration.pcap",
        tcp_packet,
        dns_packet,
    )

    csv_path = tmp_path / "integration.csv"
    json_path = tmp_path / "integration.json"

    records = []

    result = analyze_pcap(
        str(pcap_path),
        packet_callback=records.append,
    )

    assert result["total_packets"] == 2
    assert result["displayed_packets"] == 2
    assert len(records) == 2

    export_csv(
        records,
        csv_path,
    )

    export_json(
        records,
        json_path,
    )

    assert csv_path.exists()
    assert json_path.exists()