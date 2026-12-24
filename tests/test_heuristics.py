import pytest
from helpers import CLIENT, SERVER, T0, kinds, query, tcp, wire
from scapy.layers.inet import IP, TCP
from scapy.layers.inet6 import IPv6
from scapy.layers.l2 import Ether

from pcap_triage.analyzer import analyze_packets
from pcap_triage.heuristics import (
    Thresholds,
    find_dns_volume,
    find_long_dns_names,
    find_plaintext,
    find_port_scans,
    find_resets,
    find_unanswered_syns,
    split_name,
)

LIMITS = Thresholds()


def run(detector, packets, limits=LIMITS):
    return detector(analyze_packets(packets), limits)


@pytest.mark.parametrize(
    "port, protocol", [(21, "FTP"), (23, "Telnet"), (80, "HTTP"), (1883, "MQTT")])
def test_plaintext_groups_both_directions_under_the_client(port, protocol):
    findings = run(find_plaintext, [
        tcp(CLIENT, SERVER, 50000, port, "PA", b"hello"),
        tcp(SERVER, CLIENT, port, 50000, "PA", b"hi"),
    ])
    assert len(findings) == 1
    assert findings[0].host == CLIENT
    assert findings[0].detail.startswith(f"{protocol} data exchanged with {SERVER}")
    assert "2 segments, 7 payload bytes" in findings[0].detail


def test_plaintext_over_ipv6():
    packet = wire(IPv6(src="2001:db8::1", dst="2001:db8::2")
                  / TCP(sport=50000, dport=1883, flags="PA") / b"data")
    assert "4 payload bytes" in run(find_plaintext, [packet])[0].detail


def test_handshake_and_ethernet_padding_are_not_plaintext_data():
    raw = bytes(Ether() / IP(src=CLIENT, dst=SERVER) / TCP(sport=50000, dport=80, flags="A"))
    padded = Ether(raw + b"\x00" * 6)
    padded.time = T0
    assert run(find_plaintext, [tcp(CLIENT, SERVER, 50000, 23, "S"), padded]) == []


def test_encrypted_port_is_not_plaintext():
    assert run(find_plaintext, [tcp(CLIENT, SERVER, 50000, 8883, "PA", b"x")]) == []


def test_dns_volume_threshold():
    packets = [query("example.com", T0 + i * 0.5) for i in range(100)]
    assert run(find_dns_volume, packets[:99]) == []
    findings = run(find_dns_volume, packets)
    assert findings[0].host == CLIENT
    assert findings[0].detail == "100 queries in one clock minute"


def test_dns_volume_is_per_minute_not_per_capture():
    assert run(find_dns_volume, [query("example.com", T0 + i * 6) for i in range(300)]) == []


def test_single_long_name_is_not_called_a_tunnel():
    name = "a" * 40 + ".example.com"
    assert [f.kind for f in run(find_long_dns_names, [query(name)])] == ["Long DNS name"]
    assert run(find_long_dns_names, [query("a" * 39 + ".example.com")]) == []


def test_many_long_names_under_one_domain_suggest_a_tunnel():
    packets = [query(f"{i:02d}{'a' * 40}.example.org") for i in range(10)]
    assert [f.kind for f in run(find_long_dns_names, packets)] == ["Possible DNS tunnelling"]
    assert [f.kind for f in run(find_long_dns_names, packets[:9])] == ["Long DNS name"]
    # Repeating one name is not a tunnel, however often it is asked.
    assert [f.kind for f in run(find_long_dns_names, packets[:1] * 50)] == ["Long DNS name"]


def test_long_subdomain_split_across_labels_is_found():
    name = ".".join(["abcdefghij"] * 4) + ".example.com"
    assert "longest 40 characters" in run(find_long_dns_names, [query(name)])[0].detail


def test_ipv6_reverse_lookup_is_not_a_long_name():
    assert run(find_long_dns_names, [query(".".join("0" * 32) + ".ip6.arpa", qtype="PTR")]) == []


def test_split_name():
    assert split_name("a.b.example.com") == ("a.b", "example.com")
    assert split_name("localhost") == ("", "localhost")


def test_port_scan_threshold():
    packets = [tcp(CLIENT, SERVER, 40000 + p, p, "S") for p in range(1, 21)]
    assert run(find_port_scans, packets[:19]) == []
    findings = run(find_port_scans, packets)
    assert findings[0].host == CLIENT
    assert "20 distinct destination ports" in findings[0].detail
    assert run(find_port_scans, packets[:5], Thresholds(scan_ports=5))


def test_many_connections_to_one_port_are_not_a_port_scan():
    assert run(find_port_scans, [tcp(CLIENT, SERVER, 40000 + i, 443, "S") for i in range(50)]) == []


def test_syn_ack_replies_do_not_make_the_server_a_scanner():
    packets = [tcp(SERVER, CLIENT, 443, 40000 + i, "SA") for i in range(50)]
    assert run(find_port_scans, packets) == []


def test_unanswered_syn_ratio():
    syns = [tcp(CLIENT, SERVER, 40000 + i, 443, "S") for i in range(20)]
    replies = [tcp(SERVER, CLIENT, 443, 40000 + i, "SA") for i in range(20)]
    assert "10 of 20" in run(find_unanswered_syns, syns + replies[:10])[0].detail
    assert run(find_unanswered_syns, syns + replies[:11]) == []
    assert run(find_unanswered_syns, syns[:19]) == []


def test_resets_need_both_a_count_and_a_share():
    resets = [tcp(SERVER, CLIENT, 443, 40000 + i, "RA") for i in range(20)]
    data = [tcp(SERVER, CLIENT, 443, 50000, "A") for _ in range(181)]
    assert "sent 20 RSTs, 100%" in run(find_resets, resets)[0].detail
    assert run(find_resets, resets[:19]) == []
    assert run(find_resets, resets + data) == []


def test_ordinary_traffic_has_no_findings():
    assert kinds([
        query("www.example.com"),
        tcp(CLIENT, SERVER, 50000, 443, "S"),
        tcp(SERVER, CLIENT, 443, 50000, "SA"),
        tcp(CLIENT, SERVER, 50000, 443, "PA", b"\x16\x03\x01"),
    ]) == []
