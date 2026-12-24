#!/usr/bin/env python3
"""Build examples/sample_lab.pcap. Every packet is synthetic.

Nothing is sent on the network. Addresses come from the lab range 10.0.10.0/24
and the RFC 5737 range 192.0.2.0/24, and names from the RFC 2606 example domains.
The random seed and clock are fixed, so each run writes the same bytes.
"""

from __future__ import annotations

import argparse
import base64
import random
from pathlib import Path

from scapy.layers.dns import DNS, DNSQR, DNSRR
from scapy.layers.inet import ICMP, IP, TCP, UDP
from scapy.layers.l2 import ARP, Ether
from scapy.packet import Packet, Raw
from scapy.utils import wrpcap

DEFAULT_OUT = Path(__file__).resolve().parent.parent / "examples" / "sample_lab.pcap"
START = 1767261600.0  # 2026-01-01 10:00:00 UTC

RESOLVER = "10.0.10.1"
LAPTOP = "10.0.10.11"
BROKER = "10.0.10.20"
SENSOR = "10.0.10.31"
TUNNEL_CLIENT = "10.0.10.45"
SCANNER = "10.0.10.66"
WEB_TLS = "192.0.2.10"
WEB_PLAIN = "192.0.2.80"
TIME_SERVER = "192.0.2.123"
ROUTER_MAC = "02:00:0a:00:0a:01"


def mac(ip: str) -> str:
    """Return a locally administered MAC. Off-subnet hosts sit behind the router."""
    if not ip.startswith("10.0.10."):
        return ROUTER_MAC
    return f"02:00:0a:00:0a:{int(ip.rsplit('.', 1)[1]):02x}"


class Lab:
    def __init__(self, seed: int = 10) -> None:
        self.random = random.Random(seed)
        self.packets: list[Packet] = []

    def send(self, ts: float, src: str, dst: str, layers: Packet) -> None:
        packet = Ether(src=mac(src), dst=mac(dst)) / IP(src=src, dst=dst) / layers
        packet.time = ts
        self.packets.append(packet)

    def tcp_session(
        self, ts: float, client: str, server: str, port: int,
        exchange: list[tuple[str, bytes]],
    ) -> None:
        """Handshake, the given ("client" or "server", data) turns, then FIN."""
        sport = self.random.randint(49152, 65535)
        seq = {"client": self.random.getrandbits(31), "server": self.random.getrandbits(31)}

        def segment(sender: str, flags: str, data: bytes = b"") -> None:
            nonlocal ts
            other = "server" if sender == "client" else "client"
            src, dst, sp, dp = (
                (client, server, sport, port) if sender == "client"
                else (server, client, port, sport)
            )
            tcp = TCP(sport=sp, dport=dp, flags=flags, seq=seq[sender],
                      ack=seq[other] if "A" in flags else 0)
            self.send(ts, src, dst, tcp / Raw(data) if data else tcp)
            seq[sender] += len(data) + (1 if "S" in flags or "F" in flags else 0)
            ts += 0.012

        segment("client", "S")
        segment("server", "SA")
        segment("client", "A")
        for sender, data in exchange:
            for start in range(0, len(data), 1400):
                segment(sender, "PA", data[start:start + 1400])
            segment("server" if sender == "client" else "client", "A")
        segment("client", "FA")
        segment("server", "FA")
        segment("client", "A")

    def dns(self, ts: float, client: str, name: str, answer: str | None, qtype: str = "A") -> None:
        query_id = self.random.getrandbits(16)
        sport = self.random.randint(49152, 65535)
        question = DNSQR(qname=name, qtype=qtype)
        self.send(ts, client, RESOLVER,
                  UDP(sport=sport, dport=53) / DNS(id=query_id, rd=1, qd=question))
        reply = DNS(id=query_id, qr=1, rd=1, ra=1, qd=question,
                    rcode=0 if answer else 3,
                    an=DNSRR(rrname=name, rdata=answer, ttl=300) if answer else None)
        self.send(ts + 0.008, RESOLVER, client, UDP(sport=53, dport=sport) / reply)


def mqtt_string(text: str) -> bytes:
    data = text.encode()
    return len(data).to_bytes(2, "big") + data


def mqtt_packet(first_byte: int, body: bytes) -> bytes:
    if len(body) > 127:
        raise ValueError("this helper only writes one-byte MQTT lengths")
    return bytes([first_byte, len(body)]) + body


def add_normal_traffic(lab: Lab) -> None:
    arp = Ether(src=mac(LAPTOP), dst="ff:ff:ff:ff:ff:ff") / ARP(
        op=1, hwsrc=mac(LAPTOP), psrc=LAPTOP, pdst=RESOLVER)
    arp.time = START
    reply = Ether(src=ROUTER_MAC, dst=mac(LAPTOP)) / ARP(
        op=2, hwsrc=ROUTER_MAC, psrc=RESOLVER, hwdst=mac(LAPTOP), pdst=LAPTOP)
    reply.time = START + 0.001
    lab.packets += [arp, reply]

    for i in range(4):
        ts = START + 1 + i
        lab.send(ts, LAPTOP, RESOLVER, ICMP(type=8, id=7, seq=i) / Raw(b"ping" * 8))
        lab.send(ts + 0.002, RESOLVER, LAPTOP, ICMP(type=0, id=7, seq=i) / Raw(b"ping" * 8))

    ntp = b"\x23" + b"\x00" * 47
    lab.send(START + 6, LAPTOP, TIME_SERVER, UDP(sport=50123, dport=123) / Raw(ntp))
    lab.send(START + 6.03, TIME_SERVER, LAPTOP, UDP(sport=123, dport=50123) / Raw(b"\x24" + ntp[1:]))

    # Port 443 carries random bytes, not a real TLS handshake.
    for i in range(8):
        ts = START + 10 + i * 12
        lab.dns(ts, LAPTOP, "www.example.com", WEB_TLS)
        lab.tcp_session(ts + 0.05, LAPTOP, WEB_TLS, 443, [
            ("client", lab.random.randbytes(320)),
            ("server", lab.random.randbytes(lab.random.randint(3000, 9000))),
        ])

    lab.dns(START + 15, LAPTOP, "intranet.example.net", WEB_PLAIN)
    page = b"<html><body>Lab status page</body></html>"
    lab.tcp_session(START + 15.1, LAPTOP, WEB_PLAIN, 80, [
        ("client", b"GET /status HTTP/1.1\r\nHost: intranet.example.net\r\n\r\n"),
        ("server", b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: "
                   + str(len(page)).encode() + b"\r\n\r\n" + page),
    ])


def add_mqtt(lab: Lab) -> None:
    """MQTT 3.1.1: CONNECT, CONNACK, then QoS 0 PUBLISH messages."""
    connect = mqtt_packet(
        0x10, mqtt_string("MQTT") + b"\x04\x02\x00\x3c" + mqtt_string("lab-sensor-01"))
    turns = [("client", connect), ("server", b"\x20\x02\x00\x00")]
    for i in range(12):
        reading = f'{{"temp_c": {20 + i / 10:.1f}}}'.encode()
        turns.append(("client", mqtt_packet(0x30, mqtt_string("lab/room1/temp") + reading)))
    turns.append(("client", b"\xe0\x00"))
    lab.tcp_session(START + 20, SENSOR, BROKER, 1883, turns)


def add_port_scan(lab: Lab) -> None:
    """SYN scan of ports 1 to 120: some open, most closed, a few filtered."""
    open_ports, filtered = {22, 80}, set(range(100, 111))
    for i, port in enumerate(range(1, 121)):
        ts = START + 60 + i * 0.02
        seq = lab.random.getrandbits(31)
        sport = 40000 + i
        lab.send(ts, SCANNER, BROKER, TCP(sport=sport, dport=port, flags="S", seq=seq))
        if port in open_ports:
            lab.send(ts + 0.001, BROKER, SCANNER,
                     TCP(sport=port, dport=sport, flags="SA", seq=1000, ack=seq + 1))
            lab.send(ts + 0.002, SCANNER, BROKER,
                     TCP(sport=sport, dport=port, flags="R", seq=seq + 1))
        elif port not in filtered:
            lab.send(ts + 0.001, BROKER, SCANNER,
                     TCP(sport=port, dport=sport, flags="RA", seq=0, ack=seq + 1))


def add_dns_anomalies(lab: Lab) -> None:
    """140 TXT queries with random base32 labels, all inside one clock minute."""
    for i in range(140):
        chunk = base64.b32encode(lab.random.randbytes(30)).decode().lower()
        lab.dns(START + 121 + i * 0.4, TUNNEL_CLIENT, f"{chunk}.t.example.org", None, "TXT")


def build_packets() -> list[Packet]:
    lab = Lab()
    add_normal_traffic(lab)
    add_mqtt(lab)
    add_port_scan(lab)
    add_dns_anomalies(lab)
    return sorted(lab.packets, key=lambda packet: packet.time)


def main() -> None:
    parser = argparse.ArgumentParser(description="Build the synthetic sample capture.")
    parser.add_argument("--out", type=Path, default=DEFAULT_OUT, help="default: %(default)s")
    args = parser.parse_args()
    args.out.parent.mkdir(parents=True, exist_ok=True)
    packets = build_packets()
    wrpcap(str(args.out), packets)
    print(f"Wrote {len(packets)} packets to {args.out}")


if __name__ == "__main__":
    main()
