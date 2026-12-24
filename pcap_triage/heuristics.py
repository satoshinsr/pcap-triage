"""Turn counters into findings.

Each detector takes CaptureStats and Thresholds and returns a list of Finding.
A finding means "look at this", not "this is an attack".
"""

from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass

from .analyzer import CaptureStats


@dataclass(frozen=True)
class Thresholds:
    scan_ports: int = 20
    dns_per_minute: int = 100
    dns_long_name: int = 40
    dns_tunnel_names: int = 10
    syn_min: int = 20
    syn_ratio: float = 0.5
    rst_min: int = 20
    rst_ratio: float = 0.1


@dataclass(frozen=True)
class Finding:
    kind: str
    host: str
    detail: str


def split_name(name: str) -> tuple[str, str]:
    """Split a DNS name into (subdomain, base domain).

    The base is the last two labels. There is no public suffix list, so
    a.example.co.uk gives a base of co.uk.
    """
    labels = name.split(".")
    return ".".join(labels[:-2]), ".".join(labels[-2:])


def find_plaintext(stats: CaptureStats, limits: Thresholds) -> list[Finding]:
    return [
        Finding(
            "Plaintext protocol",
            client,
            f"{protocol} data exchanged with {server} "
            f"({traffic.packets} segments, {traffic.bytes} payload bytes)",
        )
        for (protocol, client, server), traffic in sorted(stats.plaintext.items())
    ]


def find_dns_volume(stats: CaptureStats, limits: Thresholds) -> list[Finding]:
    peaks: dict[str, int] = defaultdict(int)
    for (host, _minute), count in stats.dns_by_minute.items():
        peaks[host] = max(peaks[host], count)
    return [
        Finding("High DNS volume", host, f"{peak} queries in one clock minute")
        for host, peak in sorted(peaks.items())
        if peak >= limits.dns_per_minute
    ]


def find_long_dns_names(stats: CaptureStats, limits: Thresholds) -> list[Finding]:
    findings = []
    for host, names in sorted(stats.dns_names_by_host.items()):
        lengths: dict[str, list[int]] = defaultdict(list)
        for name in names:
            subdomain, base = split_name(name)
            length = len(subdomain.replace(".", ""))
            # Reverse lookups for IPv6 always have 32 labels before ip6.arpa.
            if length >= limits.dns_long_name and not base.endswith(".arpa"):
                lengths[base].append(length)
        for base, found in sorted(lengths.items()):
            tunnel = len(found) >= limits.dns_tunnel_names
            findings.append(
                Finding(
                    "Possible DNS tunnelling" if tunnel else "Long DNS name",
                    host,
                    f"distinct long subdomains under {base}: {len(found)}, "
                    f"longest {max(found)} characters",
                )
            )
    return findings


def find_port_scans(stats: CaptureStats, limits: Thresholds) -> list[Finding]:
    ports: dict[str, set[int]] = defaultdict(set)
    targets: dict[str, set[str]] = defaultdict(set)
    for src, _sport, dst, dport in stats.syn_attempts:
        ports[src].add(dport)
        targets[src].add(dst)
    return [
        Finding(
            "Possible port scan",
            src,
            f"SYNs to {len(found)} distinct destination ports "
            f"(lowest {min(found)}, highest {max(found)}); "
            f"distinct target hosts: {len(targets[src])}",
        )
        for src, found in sorted(ports.items())
        if len(found) >= limits.scan_ports
    ]


def find_unanswered_syns(stats: CaptureStats, limits: Thresholds) -> list[Finding]:
    attempts: dict[str, int] = defaultdict(int)
    unanswered: dict[str, int] = defaultdict(int)
    for key in stats.syn_attempts:
        attempts[key[0]] += 1
        if key not in stats.syn_acks:
            unanswered[key[0]] += 1
    return [
        Finding(
            "Unanswered SYNs",
            src,
            f"{unanswered[src]} of {total} connection attempts got no SYN-ACK "
            f"({unanswered[src] / total:.0%})",
        )
        for src, total in sorted(attempts.items())
        if total >= limits.syn_min and unanswered[src] / total >= limits.syn_ratio
    ]


def find_resets(stats: CaptureStats, limits: Thresholds) -> list[Finding]:
    findings = []
    for src, resets in sorted(stats.resets_by_sender.items()):
        share = resets / stats.tcp_by_sender[src]
        if resets >= limits.rst_min and share >= limits.rst_ratio:
            findings.append(
                Finding(
                    "Many TCP resets",
                    src,
                    f"sent {resets} RSTs, {share:.0%} of its TCP packets",
                )
            )
    return findings


DETECTORS = (
    find_port_scans,
    find_unanswered_syns,
    find_resets,
    find_long_dns_names,
    find_dns_volume,
    find_plaintext,
)


def run_all(stats: CaptureStats, limits: Thresholds | None = None) -> list[Finding]:
    limits = limits or Thresholds()
    return [finding for detect in DETECTORS for finding in detect(stats, limits)]
