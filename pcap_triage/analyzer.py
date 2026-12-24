"""Read a capture one packet at a time and accumulate counters.

Nothing in this module decides whether traffic is suspicious. It only counts.
The rules live in heuristics.py, so they can be tested without a capture.
"""

from __future__ import annotations

from collections import Counter, defaultdict
from collections.abc import Iterable
from dataclasses import dataclass, field
from pathlib import Path

# Importing the layers registers their link types with scapy. scapy.all is
# avoided because it is slow to load and looks for a live capture driver.
from scapy.error import Scapy_Exception
from scapy.layers.dns import DNS, DNSQR, dnsqtypes
from scapy.layers.inet import ICMP, IP, TCP, UDP
from scapy.layers.inet6 import IPv6
from scapy.layers.l2 import ARP
from scapy.packet import Packet, Padding
from scapy.utils import PcapReader

PLAINTEXT_PORTS = {21: "FTP", 23: "Telnet", 80: "HTTP", 1883: "MQTT"}

TCP_SERVICES = {
    **PLAINTEXT_PORTS,
    22: "SSH",
    25: "SMTP",
    53: "DNS",
    110: "POP3",
    143: "IMAP",
    443: "HTTPS",
    445: "SMB",
    3389: "RDP",
    8883: "MQTT over TLS",
}
UDP_SERVICES = {
    53: "DNS",
    67: "DHCP",
    68: "DHCP",
    123: "NTP",
    161: "SNMP",
    443: "QUIC",
    514: "Syslog",
    1900: "SSDP",
    5353: "mDNS",
}

SYN, RST, ACK = 0x02, 0x04, 0x10


class CaptureError(Exception):
    """The capture could not be opened or read."""


@dataclass
class Traffic:
    packets: int = 0
    bytes: int = 0

    def add(self, size: int) -> None:
        self.packets += 1
        self.bytes += size


@dataclass
class CaptureStats:
    packets: int = 0
    bytes: int = 0
    first_ts: float | None = None
    last_ts: float | None = None
    # Frames cut short by the capture's snap length.
    clipped_packets: int = 0
    # Frames with no IP or ARP layer that scapy could find.
    undecoded_packets: int = 0

    talkers: dict[tuple[str, str], Traffic] = field(
        default_factory=lambda: defaultdict(Traffic)
    )
    protocols: dict[str, Traffic] = field(default_factory=lambda: defaultdict(Traffic))
    services: dict[str, Traffic] = field(default_factory=lambda: defaultdict(Traffic))

    # (protocol, client, server) -> segments that carried application data.
    # Traffic.bytes here is TCP payload, not frame size.
    plaintext: dict[tuple[str, str, str], Traffic] = field(
        default_factory=lambda: defaultdict(Traffic)
    )

    dns_queries: int = 0
    dns_responses: int = 0
    dns_by_host: Counter[str] = field(default_factory=Counter)
    dns_by_name: Counter[str] = field(default_factory=Counter)
    dns_by_type: Counter[str] = field(default_factory=Counter)
    # (host, Unix minute) -> queries
    dns_by_minute: Counter[tuple[str, int]] = field(default_factory=Counter)
    # host -> distinct names it asked for
    dns_names_by_host: dict[str, set[str]] = field(
        default_factory=lambda: defaultdict(set)
    )

    tcp_packets: int = 0
    tcp_by_sender: Counter[str] = field(default_factory=Counter)
    resets_by_sender: Counter[str] = field(default_factory=Counter)
    # Both sets hold (client, client port, server, server port), so a
    # retransmitted SYN counts once.
    syn_attempts: set[tuple[str, int, str, int]] = field(default_factory=set)
    syn_acks: set[tuple[str, int, str, int]] = field(default_factory=set)

    @property
    def duration(self) -> float:
        if self.first_ts is None or self.last_ts is None:
            return 0.0
        return self.last_ts - self.first_ts

    @property
    def resets(self) -> int:
        return sum(self.resets_by_sender.values())

    @property
    def unanswered_syns(self) -> int:
        return len(self.syn_attempts - self.syn_acks)

    def add(self, packet: Packet) -> None:
        """Count one packet."""
        captured = len(packet)
        size = getattr(packet, "wirelen", None) or captured
        self.packets += 1
        self.bytes += size
        if size > captured:
            self.clipped_packets += 1

        ts = float(packet.time)
        self.first_ts = ts if self.first_ts is None else min(self.first_ts, ts)
        self.last_ts = ts if self.last_ts is None else max(self.last_ts, ts)

        ip = packet.getlayer(IP) or packet.getlayer(IPv6)
        if ip is None:
            if packet.haslayer(ARP):
                self.protocols["ARP"].add(size)
            else:
                self.protocols["Other"].add(size)
                self.undecoded_packets += 1
            return

        self.talkers[(ip.src, ip.dst)].add(size)

        # haslayer matches the exact class, so the copy of a TCP or UDP header
        # quoted inside an ICMP error (TCPerror, UDPerror) is not counted.
        if ip.haslayer(TCP):
            self.protocols["TCP"].add(size)
            self._add_tcp(ip, ip[TCP], size)
        elif ip.haslayer(UDP):
            self.protocols["UDP"].add(size)
            self._add_udp(ip, ip[UDP], size, ts)
        elif ip.haslayer(ICMP):
            self.protocols["ICMP"].add(size)
        elif isinstance(ip, IPv6) and _is_icmpv6(ip):
            self.protocols["ICMPv6"].add(size)
        else:
            # Includes later IP fragments, which carry no port numbers.
            self.protocols["Other IP"].add(size)

    def _add_tcp(self, ip: Packet, tcp: Packet, size: int) -> None:
        src, dst, sport, dport = ip.src, ip.dst, tcp.sport, tcp.dport
        flags = int(tcp.flags)

        service = TCP_SERVICES.get(dport) or TCP_SERVICES.get(sport)
        self.services[service or "Other TCP"].add(size)

        self.tcp_packets += 1
        self.tcp_by_sender[src] += 1
        if flags & RST:
            self.resets_by_sender[src] += 1
        elif flags & SYN:
            if flags & ACK:
                self.syn_acks.add((dst, dport, src, sport))
            else:
                self.syn_attempts.add((src, sport, dst, dport))

        payload = _tcp_payload_length(ip, tcp)
        if payload > 0:
            if dport in PLAINTEXT_PORTS:
                key = (PLAINTEXT_PORTS[dport], src, dst)
            elif sport in PLAINTEXT_PORTS:
                key = (PLAINTEXT_PORTS[sport], dst, src)
            else:
                return
            self.plaintext[key].add(payload)

    def _add_udp(self, ip: Packet, udp: Packet, size: int, ts: float) -> None:
        service = UDP_SERVICES.get(udp.dport) or UDP_SERVICES.get(udp.sport)
        self.services[service or "Other UDP"].add(size)

        if 53 not in (udp.sport, udp.dport) or not udp.haslayer(DNS):
            return
        dns = udp[DNS]
        if dns.qr:
            self.dns_responses += 1
            return

        self.dns_queries += 1
        self.dns_by_host[ip.src] += 1
        self.dns_by_minute[(ip.src, int(ts // 60))] += 1
        question = dns.getlayer(DNSQR)
        if question is None:
            return
        name = _dns_name(question.qname)
        self.dns_by_name[name] += 1
        self.dns_names_by_host[ip.src].add(name)
        self.dns_by_type[dnsqtypes.get(question.qtype, str(question.qtype))] += 1


def _is_icmpv6(ip: Packet) -> bool:
    layer = ip.payload
    while layer:
        if layer.name.startswith("ICMPv6"):
            return True
        layer = layer.payload
    return False


def _tcp_payload_length(ip: Packet, tcp: Packet) -> int:
    """Return the TCP payload size as sent, even if the frame was clipped.

    The header lengths are used first. They exclude Ethernet padding and still
    hold when the snap length removed the payload itself.
    """
    header = (tcp.dataofs or 5) * 4
    if isinstance(ip, IP) and ip.len:
        return max(0, ip.len - (ip.ihl or 5) * 4 - header)
    if isinstance(ip, IPv6) and ip.plen and ip.nh == 6:
        return max(0, ip.plen - header)
    # Zero length fields appear when the network card does the segmentation.
    padding = tcp.getlayer(Padding)
    return len(tcp.payload) - (len(padding) if padding else 0)


def _dns_name(raw: bytes | str) -> str:
    # Lower case, because some resolvers randomise the case of each query.
    text = raw.decode("ascii", "backslashreplace") if isinstance(raw, bytes) else raw
    return text.rstrip(".").lower() or "."


def analyze_packets(packets: Iterable[Packet]) -> CaptureStats:
    stats = CaptureStats()
    for packet in packets:
        stats.add(packet)
    return stats


def analyze_file(path: str | Path) -> CaptureStats:
    """Stream a .pcap or .pcapng file through CaptureStats."""
    path = Path(path)
    if not path.is_file():
        raise CaptureError(f"no such file: {path}")
    try:
        with PcapReader(str(path)) as reader:
            return analyze_packets(reader)
    except (Scapy_Exception, OSError, EOFError) as exc:
        raise CaptureError(f"cannot read {path} as a capture: {exc}") from exc
