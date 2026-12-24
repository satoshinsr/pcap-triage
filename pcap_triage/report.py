"""Render results as a dictionary (for JSON) or as Markdown."""

from __future__ import annotations

from collections.abc import Callable, Iterable
from dataclasses import asdict
from datetime import datetime, timezone

from . import __version__
from .analyzer import CaptureStats, Traffic
from .heuristics import Finding, Thresholds


def build_result(
    stats: CaptureStats,
    findings: list[Finding],
    limits: Thresholds,
    *,
    filename: str,
    sha256: str,
    top: int = 10,
) -> dict:
    """Collect everything both output formats need. Lists are cut to `top`."""
    attempts = len(stats.syn_attempts)

    def talkers(sort_by: Callable[[Traffic], int]) -> list[dict]:
        ranked = sorted(stats.talkers.items(), key=lambda kv: (-sort_by(kv[1]), kv[0]))
        return [
            {"source": src, "destination": dst, **asdict(traffic)}
            for (src, dst), traffic in ranked[:top]
        ]

    return {
        "tool": {"name": "pcap-triage", "version": __version__},
        "capture": {
            "file": filename,
            "sha256": sha256,
            "packets": stats.packets,
            "bytes": stats.bytes,
            "start_utc": _utc(stats.first_ts),
            "end_utc": _utc(stats.last_ts),
            "duration_seconds": round(stats.duration, 3),
            "clipped_packets": stats.clipped_packets,
            "undecoded_packets": stats.undecoded_packets,
        },
        "thresholds": asdict(limits),
        "findings": [asdict(finding) for finding in findings],
        "top_talkers": {
            "by_bytes": talkers(lambda t: t.bytes),
            "by_packets": talkers(lambda t: t.packets),
        },
        "protocols": _traffic_rows(stats.protocols),
        "services": _traffic_rows(stats.services),
        "plaintext": [
            {
                "protocol": protocol,
                "client": client,
                "server": server,
                "segments": traffic.packets,
                "payload_bytes": traffic.bytes,
            }
            for (protocol, client, server), traffic in sorted(stats.plaintext.items())
        ],
        "dns": {
            "queries": stats.dns_queries,
            "responses": stats.dns_responses,
            "distinct_names": len(stats.dns_by_name),
            "top_hosts": _top(stats.dns_by_host, top, "host"),
            "top_names": _top(stats.dns_by_name, top, "name"),
            "query_types": _top(stats.dns_by_type, top, "type"),
        },
        "tcp": {
            "packets": stats.tcp_packets,
            "syn_attempts": attempts,
            "unanswered_syns": stats.unanswered_syns,
            "unanswered_ratio": (
                round(stats.unanswered_syns / attempts, 4) if attempts else None
            ),
            "resets": stats.resets,
            "top_reset_senders": _top(stats.resets_by_sender, top, "host"),
        },
    }


def render_markdown(result: dict) -> str:
    capture, dns, tcp = result["capture"], result["dns"], result["tcp"]
    out = ["# Packet capture triage", ""]

    out += _table(
        ("Capture", ""),
        [
            ("File", _code(capture["file"])),
            ("SHA-256", _code(capture["sha256"])),
            ("Packets", capture["packets"]),
            ("Bytes on the wire", capture["bytes"]),
            ("First packet (UTC)", capture["start_utc"] or "none"),
            ("Last packet (UTC)", capture["end_utc"] or "none"),
            ("Duration", f"{capture['duration_seconds']} s"),
        ],
    )
    if not capture["packets"]:
        out += ["The capture contains no packets.", ""]
        return "\n".join(out)

    if capture["clipped_packets"]:
        out += [
            f"Frames cut short by the capture's snap length: "
            f"{capture['clipped_packets']}. DNS counts may be low.",
            "",
        ]
    if capture["undecoded_packets"]:
        out += [
            f"Frames with no IP or ARP layer that could be decoded: "
            f"{capture['undecoded_packets']}. Only their size is counted.",
            "",
        ]

    out += ["## Findings", ""]
    if result["findings"]:
        out += [
            "These are prompts to look closer. None of them proves an attack.",
            "",
        ]
        out += _table(
            ("Finding", "Host", "Detail"),
            [(f["kind"], _code(f["host"]), _text(f["detail"])) for f in result["findings"]],
        )
    else:
        out += [
            "No threshold was reached. That does not show the traffic is clean.",
            "",
        ]

    out += ["## Top talkers", ""]
    for title, key in (("By bytes", "by_bytes"), ("By packets", "by_packets")):
        out += [f"### {title}", ""]
        out += _table(
            ("Source", "Destination", "Packets", "Bytes"),
            [
                (_code(t["source"]), _code(t["destination"]), t["packets"], t["bytes"])
                for t in result["top_talkers"][key]
            ],
        )

    out += ["## Protocols", ""]
    out += _share_table("Protocol", result["protocols"], capture["packets"])
    out += ["### Services, by port number", ""]
    out += _share_table("Service", result["services"], capture["packets"])

    out += ["## Plaintext protocols", ""]
    out += _table(
        ("Protocol", "Client", "Server", "Segments with data", "Payload bytes"),
        [
            (
                p["protocol"],
                _code(p["client"]),
                _code(p["server"]),
                p["segments"],
                p["payload_bytes"],
            )
            for p in result["plaintext"]
        ],
        empty="No data seen on TCP ports 21, 23, 80 or 1883.",
    )

    out += ["## DNS", ""]
    out += [
        f"Queries: {dns['queries']}. Responses: {dns['responses']}. "
        f"Distinct names: {dns['distinct_names']}.",
        "",
    ]
    if dns["queries"]:
        out += _count_table("Host", "host", dns["top_hosts"], code=True)
        out += _count_table("Name", "name", dns["top_names"], code=True)
        out += _count_table("Query type", "type", dns["query_types"])

    out += ["## TCP connections", ""]
    ratio = tcp["unanswered_ratio"]
    out += _table(
        ("Measure", "Value"),
        [
            ("TCP packets", tcp["packets"]),
            ("Connection attempts (distinct SYNs)", tcp["syn_attempts"]),
            ("Attempts with no SYN-ACK", tcp["unanswered_syns"]),
            ("Share with no SYN-ACK", "n/a" if ratio is None else f"{ratio:.1%}"),
            ("Resets", tcp["resets"]),
        ],
    )
    if tcp["top_reset_senders"]:
        out += _count_table(
            "Reset sender", "host", tcp["top_reset_senders"], code=True, count="Resets"
        )

    out += ["## Thresholds used", ""]
    out += _table(
        ("Setting", "Value"),
        [(_code(name), value) for name, value in result["thresholds"].items()],
    )
    return "\n".join(out)


def _utc(ts: float | None) -> str | None:
    if ts is None:
        return None
    return datetime.fromtimestamp(ts, timezone.utc).strftime("%Y-%m-%d %H:%M:%S")


def _traffic_rows(traffic: dict[str, Traffic]) -> list[dict]:
    ranked = sorted(traffic.items(), key=lambda kv: (-kv[1].packets, kv[0]))
    return [{"name": name, **asdict(value)} for name, value in ranked]


def _top(counter: dict[str, int], top: int, label: str) -> list[dict]:
    ranked = sorted(counter.items(), key=lambda kv: (-kv[1], kv[0]))
    return [{label: key, "count": count} for key, count in ranked[:top]]


def _text(value: object) -> str:
    """Make untrusted text safe inside a Markdown table cell.

    DNS names come from whoever sent the packet. They can contain newlines,
    pipes, HTML or link syntax, any of which could forge part of the report.
    """
    unsafe = set("|`<>[]\\*&")
    return "".join(
        c if c.isprintable() and c not in unsafe else f"%{ord(c):02X}"
        for c in str(value)
    )


def _code(value: object) -> str:
    return f"`{_text(value)}`"


def _table(headers: tuple, rows: Iterable[tuple], empty: str = "None.") -> list[str]:
    rows = list(rows)
    if not rows:
        return [empty, ""]
    lines = [headers, ("---",) * len(headers), *rows]
    return ["| " + " | ".join(str(cell) for cell in line) + " |" for line in lines] + [""]


def _share_table(label: str, rows: list[dict], total: int) -> list[str]:
    return _table(
        (label, "Packets", "Share of packets", "Bytes"),
        [
            (r["name"], r["packets"], f"{r['packets'] / total:.1%}", r["bytes"])
            for r in rows
        ],
    )


def _count_table(
    title: str, key: str, rows: list[dict], code: bool = False, count: str = "Queries"
) -> list[str]:
    return _table(
        (title, count),
        [(_code(r[key]) if code else _text(r[key]), r["count"]) for r in rows],
    )
