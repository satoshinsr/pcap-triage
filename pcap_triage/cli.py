"""Command line entry point."""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
from pathlib import Path

from . import __version__
from .analyzer import CaptureError, analyze_file
from .heuristics import Thresholds, run_all
from .report import build_result, render_markdown


def _positive_int(text: str) -> int:
    value = int(text)
    if value < 1:
        raise argparse.ArgumentTypeError("must be 1 or more")
    return value


def _ratio(text: str) -> float:
    value = float(text)
    if not 0 <= value <= 1:
        raise argparse.ArgumentTypeError("must be between 0 and 1")
    return value


def build_parser() -> argparse.ArgumentParser:
    default = Thresholds()
    parser = argparse.ArgumentParser(
        prog="pcap-triage",
        description="Summarise a .pcap or .pcapng file as a Markdown triage report.",
    )
    parser.add_argument("capture", type=Path, help="capture file to read")
    parser.add_argument(
        "--out", type=Path, metavar="FILE", help="write Markdown here instead of stdout"
    )
    parser.add_argument(
        "--json", type=Path, metavar="FILE", help="also write the results as JSON"
    )
    parser.add_argument(
        "--top", type=_positive_int, default=10, metavar="N",
        help="rows in each ranked table (default: %(default)s)",
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")

    group = parser.add_argument_group("thresholds")
    for option, kind, text in (
        ("scan_ports", _positive_int, "distinct destination ports from one source"),
        ("dns_per_minute", _positive_int, "DNS queries from one host in a clock minute"),
        ("dns_long_name", _positive_int, "subdomain characters that count as long"),
        ("dns_tunnel_names", _positive_int, "long names under one domain to suggest a tunnel"),
        ("syn_min", _positive_int, "connection attempts before the SYN ratio is checked"),
        ("syn_ratio", _ratio, "share of attempts with no SYN-ACK, 0 to 1"),
        ("rst_min", _positive_int, "resets sent before the reset ratio is checked"),
        ("rst_ratio", _ratio, "resets as a share of a host's TCP packets, 0 to 1"),
    ):
        group.add_argument(
            "--" + option.replace("_", "-"), type=kind,
            default=getattr(default, option), metavar="N",
            help=f"{text} (default: %(default)s)",
        )
    return parser


def _sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        while chunk := handle.read(1024 * 1024):
            digest.update(chunk)
    return digest.hexdigest()


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    outputs = [path.resolve() for path in (args.out, args.json) if path]
    if args.capture.resolve() in outputs:
        parser.error("an output file cannot be the capture itself")
    if len(outputs) != len(set(outputs)):
        parser.error("--out and --json need different files")

    limits = Thresholds(
        **{name: getattr(args, name) for name in Thresholds.__dataclass_fields__}
    )
    try:
        stats = analyze_file(args.capture)
        result = build_result(
            stats,
            run_all(stats, limits),
            limits,
            filename=args.capture.name,
            sha256=_sha256(args.capture),
            top=args.top,
        )
        markdown = render_markdown(result)
        if args.json:
            args.json.write_text(
                json.dumps(result, indent=2) + "\n", encoding="utf-8", newline="\n"
            )
        if args.out:
            args.out.write_text(markdown, encoding="utf-8", newline="\n")
        else:
            # A Windows console may not be able to print every file name.
            sys.stdout.reconfigure(errors="backslashreplace")
            sys.stdout.write(markdown)
    except (CaptureError, OSError) as exc:
        print(f"pcap-triage: error: {exc}", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
