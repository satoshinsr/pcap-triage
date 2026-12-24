import pytest
from helpers import CLIENT, RESOLVER, SERVER, T0, query, tcp, wire
from scapy.layers.dns import DNS, DNSQR
from scapy.layers.inet import ICMP, IP, TCP, UDP
from scapy.layers.inet6 import ICMPv6EchoRequest, IPv6, IPv6ExtHdrHopByHop
from scapy.layers.l2 import ARP, Dot1Q, Ether
from scapy.packet import Raw
from scapy.utils import PcapWriter, wrpcap, wrpcapng

from pcap_triage.analyzer import CaptureError, analyze_file, analyze_packets


def test_talkers_are_directional_and_count_bytes():
    packets = [
        tcp(CLIENT, SERVER, 50000, 443, "PA", b"x" * 100),
        tcp(CLIENT, SERVER, 50000, 443, "PA", b"x" * 50),
        tcp(SERVER, CLIENT, 443, 50000, "A"),
    ]
    stats = analyze_packets(packets)
    sent = stats.talkers[(CLIENT, SERVER)]
    assert (sent.packets, sent.bytes) == (2, len(packets[0]) + len(packets[1]))
    assert stats.talkers[(SERVER, CLIENT)].packets == 1


def test_protocol_distribution():
    stats = analyze_packets([
        tcp(CLIENT, SERVER, 50000, 22, "S"),
        query("example.com"),
        wire(IP(src=CLIENT, dst=SERVER) / ICMP()),
        wire(ARP(psrc=CLIENT, pdst=RESOLVER)),
        wire(IPv6(src="2001:db8::1", dst="2001:db8::2") / ICMPv6EchoRequest()),
        wire(IPv6(src="2001:db8::1", dst="2001:db8::2")
             / IPv6ExtHdrHopByHop() / ICMPv6EchoRequest()),
        wire(IP(src=CLIENT, dst=SERVER, proto=47) / Raw(b"\x00" * 8)),
    ])
    counts = {name: traffic.packets for name, traffic in stats.protocols.items()}
    assert counts == {"TCP": 1, "UDP": 1, "ICMP": 1, "ARP": 1, "ICMPv6": 2, "Other IP": 1}
    assert {name: t.packets for name, t in stats.services.items()} == {"SSH": 1, "DNS": 1}


def test_vlan_tagged_ip_is_decoded():
    stats = analyze_packets(
        [wire(Dot1Q(vlan=10) / IP(src=CLIENT, dst=SERVER) / TCP(dport=443))])
    assert stats.talkers[(CLIENT, SERVER)].packets == 1


def test_header_quoted_in_icmp_error_is_not_counted_as_traffic():
    quoted = IP(src=CLIENT, dst=SERVER) / TCP(sport=50000, dport=23, flags="S")
    stats = analyze_packets([wire(IP(src=SERVER, dst=CLIENT) / ICMP(type=3, code=3) / quoted)])
    assert stats.tcp_packets == 0
    assert stats.protocols["ICMP"].packets == 1
    assert not stats.syn_attempts


def test_frame_without_ip_is_reported_as_undecoded():
    frame = Ether(bytes(Ether(type=0x88B5) / Raw(b"\x00" * 46)))
    frame.time = T0
    stats = analyze_packets([frame])
    assert stats.undecoded_packets == 1
    assert stats.protocols["Other"].packets == 1


def test_retransmitted_syn_counts_once_and_syn_ack_answers_it():
    stats = analyze_packets([
        tcp(CLIENT, SERVER, 50000, 443, "S"),
        tcp(CLIENT, SERVER, 50000, 443, "S"),
        tcp(SERVER, CLIENT, 443, 50000, "SA"),
        tcp(CLIENT, SERVER, 50001, 443, "S"),
    ])
    assert len(stats.syn_attempts) == 2
    assert stats.unanswered_syns == 1


def test_dns_counts_queries_and_ignores_case():
    reply = wire(IP(src=RESOLVER, dst=CLIENT) / UDP(sport=53, dport=50000)
                 / DNS(qr=1, qd=DNSQR(qname="example.com")))
    stats = analyze_packets([query("Example.COM"), query("example.com", qtype="TXT"), reply])
    assert (stats.dns_queries, stats.dns_responses) == (2, 1)
    assert stats.dns_by_name == {"example.com": 2}
    assert stats.dns_by_type == {"A": 1, "TXT": 1}
    assert stats.dns_by_host == {CLIENT: 2}


@pytest.mark.parametrize("writer", [wrpcap, wrpcapng])
def test_reads_both_capture_formats(tmp_path, writer):
    path = tmp_path / "capture"
    writer(str(path), [query("example.com"), tcp(CLIENT, SERVER, 50000, 80, "PA", b"GET")])
    stats = analyze_file(path)
    assert stats.packets == 2
    assert stats.dns_queries == 1
    assert ("HTTP", CLIENT, SERVER) in stats.plaintext


def test_short_snap_length_keeps_wire_sizes(tmp_path):
    path = tmp_path / "clipped.pcap"
    packet = tcp(CLIENT, SERVER, 50000, 23, "PA", b"x" * 500)
    with PcapWriter(str(path), linktype=1) as writer:
        writer.write_header(packet)
        writer.write_packet(bytes(packet)[:54], sec=int(T0), usec=0, wirelen=len(packet))
    stats = analyze_file(path)
    assert stats.clipped_packets == 1
    assert stats.bytes == len(packet)
    assert stats.plaintext[("Telnet", CLIENT, SERVER)].bytes == 500


def test_missing_and_invalid_files_raise_capture_error(tmp_path):
    with pytest.raises(CaptureError, match="no such file"):
        analyze_file(tmp_path / "missing.pcap")
    bad = tmp_path / "bad.pcap"
    bad.write_text("this is not a capture file at all")
    with pytest.raises(CaptureError, match="cannot read"):
        analyze_file(bad)
    bad.write_bytes(b"")
    with pytest.raises(CaptureError, match="cannot read"):
        analyze_file(bad)
