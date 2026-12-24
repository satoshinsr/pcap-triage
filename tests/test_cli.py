import json
import subprocess
import sys
from pathlib import Path

import pytest
from helpers import CLIENT, SERVER, query, tcp
from scapy.utils import PcapWriter, wrpcap

from pcap_triage.analyzer import analyze_packets
from pcap_triage.cli import main
from pcap_triage.heuristics import Thresholds, run_all
from pcap_triage.report import build_result, render_markdown

ROOT = Path(__file__).resolve().parent.parent
SAMPLE = ROOT / "examples" / "sample_lab.pcap"


def test_markdown_goes_to_stdout(capsys):
    assert main([str(SAMPLE)]) == 0
    out = capsys.readouterr().out
    assert out.startswith("# Packet capture triage")
    assert str(ROOT) not in out


def test_committed_sample_report_is_current(tmp_path):
    out = tmp_path / "report.md"
    assert main([str(SAMPLE), "--out", str(out)]) == 0
    assert out.read_bytes() == (ROOT / "examples" / "sample_report.md").read_bytes()


def test_sample_triggers_the_planted_findings(tmp_path):
    path = tmp_path / "r.json"
    assert main([str(SAMPLE), "--out", str(tmp_path / "r.md"), "--json", str(path)]) == 0
    found = {(f["kind"], f["host"]) for f in json.loads(path.read_text())["findings"]}
    assert found == {
        ("Possible port scan", "10.0.10.66"),
        ("Unanswered SYNs", "10.0.10.66"),
        ("Many TCP resets", "10.0.10.20"),
        ("Possible DNS tunnelling", "10.0.10.45"),
        ("High DNS volume", "10.0.10.45"),
        ("Plaintext protocol", "10.0.10.11"),
        ("Plaintext protocol", "10.0.10.31"),
    }


def test_generator_is_repeatable(tmp_path):
    out = tmp_path / "again.pcap"
    subprocess.run(
        [sys.executable, str(ROOT / "scripts" / "generate_sample_pcap.py"), "--out", str(out)],
        check=True, capture_output=True)
    assert out.read_bytes() == SAMPLE.read_bytes()


def test_thresholds_and_top_are_applied(tmp_path):
    path = tmp_path / "r.json"
    main([str(SAMPLE), "--out", str(tmp_path / "r.md"), "--json", str(path),
          "--scan-ports", "121", "--top", "2"])
    result = json.loads(path.read_text())
    assert "Possible port scan" not in {f["kind"] for f in result["findings"]}
    assert result["thresholds"]["scan_ports"] == 121
    assert len(result["top_talkers"]["by_bytes"]) == 2


def test_top_talkers_rank_by_bytes_and_by_packets():
    stats = analyze_packets(
        [tcp(CLIENT, SERVER, 50000, 443, "PA", b"x" * 900)]
        + [tcp(SERVER, CLIENT, 443, 50000, "A")] * 3)
    talkers = build_result(stats, [], Thresholds(), filename="x", sha256="0")["top_talkers"]
    assert talkers["by_bytes"][0]["source"] == CLIENT
    assert talkers["by_packets"][0]["source"] == SERVER


def test_empty_capture(tmp_path, capsys):
    path = tmp_path / "empty.pcap"
    with PcapWriter(str(path), linktype=1) as writer:
        writer.write_header(None)
    assert main([str(path)]) == 0
    assert "contains no packets" in capsys.readouterr().out


def test_hostile_dns_name_cannot_break_the_table():
    stats = analyze_packets([query(b"a|b`<img>\n# Fake\n.example.com")])
    limits = Thresholds(dns_long_name=1)
    markdown = render_markdown(
        build_result(stats, run_all(stats, limits), limits, filename="x|y.pcap", sha256="0"))
    assert "<img>" not in markdown
    assert "\n# Fake" not in markdown
    assert "a%7Cb%60%3Cimg%3E%0A# fake%0A.example.com" in markdown


def test_bad_input_returns_2_without_a_traceback(tmp_path, capsys):
    assert main([str(tmp_path / "missing.pcap")]) == 2
    assert "no such file" in capsys.readouterr().err


@pytest.mark.parametrize("extra", [
    ["--out", "cap.pcap"],
    ["--json", "cap.pcap"],
    ["--out", "same", "--json", "same"],
    ["--top", "0"],
    ["--syn-ratio", "2"],
])
def test_unsafe_or_invalid_options_are_refused(tmp_path, monkeypatch, extra):
    monkeypatch.chdir(tmp_path)
    wrpcap("cap.pcap", [query("example.com")])
    before = Path("cap.pcap").read_bytes()
    with pytest.raises(SystemExit) as error:
        main(["cap.pcap", *extra])
    assert error.value.code == 2
    assert Path("cap.pcap").read_bytes() == before
