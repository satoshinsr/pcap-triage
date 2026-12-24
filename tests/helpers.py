from scapy.layers.dns import DNS, DNSQR
from scapy.layers.inet import IP, TCP, UDP
from scapy.layers.l2 import Ether

from pcap_triage.analyzer import analyze_packets
from pcap_triage.heuristics import run_all

CLIENT, SERVER, RESOLVER = "10.0.10.11", "192.0.2.10", "10.0.10.1"
# A whole minute, so tests control which clock minute a packet falls in.
T0 = 1767261600.0


def wire(packet, ts=T0):
    """Build the packet to bytes and parse it again, as a capture file would."""
    parsed = Ether(bytes(Ether(src="02:00:00:00:00:01", dst="02:00:00:00:00:02") / packet))
    parsed.time = ts
    return parsed


def tcp(src, dst, sport, dport, flags, data=b"", ts=T0):
    layer = IP(src=src, dst=dst) / TCP(sport=sport, dport=dport, flags=flags)
    return wire(layer / data if data else layer, ts)


def query(name, ts=T0, src=CLIENT, qtype="A"):
    return wire(
        IP(src=src, dst=RESOLVER)
        / UDP(sport=50000, dport=53)
        / DNS(rd=1, qd=DNSQR(qname=name, qtype=qtype)),
        ts,
    )


def kinds(packets, limits=None):
    return [finding.kind for finding in run_all(analyze_packets(packets), limits)]
