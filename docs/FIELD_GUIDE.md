# Field guide

This is the long version: what pcap-triage is for, how the code is put together, what happens when you run it, and how to change it without breaking it. The [README](../README.md) is enough if you only want to run the tool. [HOW_IT_WORKS.md](HOW_IT_WORKS.md) has the exact counting rules.

## 1. What it does

Someone hands you a capture and asks what happened. Before you can answer, you need the basics: which hosts are in it, who sent the most, what protocols were used, and whether anything looks odd. Wireshark can tell you all of that, but one statistics window at a time.

pcap-triage reads the file once and writes those basics into a single Markdown page, with a JSON copy if you want one. It also applies six simple rules and lists the hosts that trip them:

| Finding | What it means in plain English |
| --- | --- |
| Possible port scan | One host tried to open connections to many different ports |
| Unanswered SYNs | Most of a host's connection attempts got no acceptance |
| Many TCP resets | A host refused or cut off a lot of connections |
| Long DNS name, or possible DNS tunnelling | Lookups with very long names, which can be data hidden in DNS |
| High DNS volume | A host made a lot of lookups inside one minute |
| Plaintext protocol | HTTP, Telnet, FTP or MQTT data that anyone on the path could read |

A finding is a reason to open the capture and look at that host. It isn't a verdict.

## 2. How it was built

### The pieces

```text
capture file
    |
    v
analyzer.py     analyze_file() -> CaptureStats      counts, no opinions
    |
    v
heuristics.py   run_all()      -> list[Finding]     rules and thresholds
    |
    v
report.py       build_result() -> dict              one structure for both outputs
    |                |
    |                +-> json.dumps() in cli.py     --json FILE
    v
report.py       render_markdown() -> str            stdout or --out FILE
```

`pcap_triage/cli.py` runs those steps in order. `pcap_triage/__main__.py` only exists so that `python -m pcap_triage` works.

**`pcap_triage/analyzer.py`** has the `CaptureStats` dataclass, which holds every counter. `CaptureStats.add()` takes one packet, updates the totals, and passes TCP and UDP packets on to `_add_tcp()` and `_add_udp()`. The port tables `PLAINTEXT_PORTS`, `TCP_SERVICES` and `UDP_SERVICES` are at the top of the file.

**`pcap_triage/heuristics.py`** has one function per rule, a `Thresholds` dataclass with the defaults, and the `DETECTORS` tuple that sets the order findings appear in. Every detector takes the same two arguments and returns a list of `Finding`.

**`pcap_triage/report.py`** has `build_result()` and `render_markdown()`. It also has `_text()`, which makes captured names safe to print.

**`scripts/generate_sample_pcap.py`** builds the sample capture. Its `Lab` class writes TCP sessions and DNS lookups with fixed addresses, a fixed clock and a fixed random seed.

### Choices, and what was turned down

**scapy, not tshark.** tshark decodes far more protocols and is much faster. It is also a separate program to install and find on each machine, and its output needs parsing. scapy arrives with `pip` and gives Python objects directly. You pay for that in speed.

**Streaming, not `rdpcap()`.** scapy's `rdpcap()` loads the whole capture into a list. `analyze_file()` uses `PcapReader` instead, so each packet can be dropped once it has been counted.

**Counting kept apart from judging.** Detectors never see a packet. They only read `CaptureStats`, so changing a threshold can't change a count.

**Data before "plaintext".** Matching on the port alone would have been simpler. It would also have reported a scan of port 23 as Telnet use, so `_tcp_payload_length()` has to find at least one byte of data first.

**DNS per minute, not per capture.** A total for the whole file would flag any host if you recorded for long enough. `find_dns_volume()` takes the busiest clock minute.

**No severity.** Port 80 on a lab printer and port 80 on a payment server look identical in a capture. You know which is which and the tool doesn't.

**Specific scapy imports, not `scapy.all`.** The full import is slower and goes looking for a live capture driver, which this tool never needs.

## 3. What happens at runtime

Take this command:

```bash
python -m pcap_triage examples/sample_lab.pcap --out report.md --json report.json
```

1. **Arguments.** `main()` in `cli.py` calls `build_parser()`. It stops if an output path is the capture itself, or if `--out` and `--json` name the same file. The threshold options are collected into a `Thresholds` object.
2. **Reading.** `analyze_file()` checks that the file exists, opens it with `PcapReader` and passes the reader to `analyze_packets()`, which calls `CaptureStats.add()` for each packet.
3. **Counting.** `add()` records the size and time, then looks for IPv4, IPv6 or ARP. IP packets go into the talkers table. TCP adds to the SYN, SYN-ACK, reset and plaintext counters. UDP on port 53 adds to the DNS ones.
4. **Judging.** `run_all()` calls each function in `DETECTORS` and joins the results.
5. **Hashing.** `_sha256()` reads the file a second time, so the report can name the exact capture it describes.
6. **Building.** `build_result()` sorts the tables, cuts the ranked ones to `--top` rows and returns a dictionary.
7. **Writing.** `render_markdown()` turns the dictionary into text. The JSON file is written first, then the Markdown. Without `--out`, the Markdown goes to the terminal.

For the sample, that gives seven findings from 695 packets. You can compare your output with `examples/sample_report.md`.

### When it goes wrong

| Situation | What you see |
| --- | --- |
| File missing, empty or not a capture | One line on stderr and exit code 2. `analyze_file()` raises `CaptureError` and `main()` prints it |
| Output folder doesn't exist | The same, from the `OSError` handler in `main()`. If `--out` is the bad path, the JSON has already been written |
| Bad option value | An argparse usage message and exit code 2 |
| Capture with a header but no packets | A short report saying so, and exit code 0 |
| Capture cut off mid-write | A normal report on the packets before the break. scapy 2.8.0 prints a warning and 2.7.0 says nothing |
| Link type scapy can't decode | A report where most frames are under "Other", with a line giving the number that couldn't be decoded |
| Frames clipped by a short snap length | Sizes stay right, because the original length is stored. The report warns that DNS counts may be low |
| Very large capture | No progress output until it finishes. Memory grows with the number of distinct addresses, connections and names |

Finding something doesn't change the exit code. If a script needs to act on findings, have it read the `findings` list in the JSON.

## 4. Running, testing and extending it

### Run

```bash
python -m venv .venv
source .venv/bin/activate        # PowerShell: .venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt
python -m pcap_triage examples/sample_lab.pcap
```

The tool only reads files. It never opens a network interface, so it doesn't need administrator rights.

### Test

```bash
python -m pip install pytest
python -m pytest
```

| File | What it checks |
| --- | --- |
| `tests/test_analyzer.py` | Counting: both file formats, clipped frames, VLAN tags, ICMP errors, DNS |
| `tests/test_heuristics.py` | Each rule, just below and at its threshold |
| `tests/test_cli.py` | The command itself, the sample report, a hostile DNS name, refused options |

`tests/helpers.py` builds the packets. Its `wire()` function turns each one into bytes and parses it again, so the tests see what a capture file would contain.

### Add a plaintext port

Add the port to `PLAINTEXT_PORTS` in `analyzer.py`. The detector and the services table pick it up from there. Then change the "No data seen on TCP ports..." sentence in `render_markdown()`, which lists the ports by hand, and add a case to `test_plaintext_groups_both_directions_under_the_client`.

### Add a detector

Say you want to catch a sweep: one source trying the same port on many hosts. The counters already hold what you need, so this goes in `heuristics.py`:

```python
def find_sweeps(stats: CaptureStats, limits: Thresholds) -> list[Finding]:
    hosts: dict[tuple[str, int], set[str]] = defaultdict(set)
    for src, _sport, dst, dport in stats.syn_attempts:
        hosts[(src, dport)].add(dst)
    return [
        Finding("Possible sweep", src, f"SYNs to port {port} on {len(found)} hosts")
        for (src, port), found in sorted(hosts.items())
        if len(found) >= limits.sweep_hosts
    ]
```

1. Add `sweep_hosts: int = 20` to `Thresholds` and `find_sweeps` to `DETECTORS`.
2. Add a `("sweep_hosts", _positive_int, "...")` row to the options in `build_parser()`. `main()` reads every threshold from the arguments, so skipping this step makes the command fail.
3. Write two tests in `tests/test_heuristics.py`, one just under the threshold and one on it.
4. Regenerate the sample report, because it lists the thresholds:

   ```bash
   python -m pcap_triage examples/sample_lab.pcap --out examples/sample_report.md
   ```

Until you do step 4, `test_committed_sample_report_is_current` fails. That is deliberate. Read the diff before you commit it, since it shows what your change did to a known capture.

### Keep it safe

- Don't commit real captures. `.gitignore` blocks `.pcap`, `.pcapng` and `.cap` files other than the sample, but it can't stop `git add -f` or a renamed file.
- Need new traffic in the sample? Add it to `scripts/generate_sample_pcap.py`, using `10.0.10.0/24`, `192.0.2.0/24` and the `example` domains. Then regenerate the capture and the report.
- Pass anything taken from a packet through `_text()` or `_code()` before it goes into Markdown.
- Keep payload contents out of the report. They are where passwords and personal data turn up.
- A new counter that stores one entry per packet will undo the streaming. Store distinct values or totals.

## 5. Limitations

### In the design

- Services are guessed from port numbers. The payload is never inspected.
- The scan rule only sees TCP SYNs to many ports. UDP, FIN and one-port-many-hosts scans are missed.
- Only DNS over UDP port 53 is read.
- The base domain is the last two labels, so `co.uk` names are grouped badly.
- There is no stream reassembly, no signatures and no idea of what is normal on your network.
- The thresholds are starting points. They haven't been measured against labelled traffic, so there is no false positive rate to quote.

### Not tested yet

- **Windows and macOS.** The tests have only run in an Ubuntu 24.04 container. The PowerShell line above is the standard one for activating a virtual environment, but nobody has followed these steps on Windows.
- **Real captures.** Every packet so far was generated, either by the tests or by `scripts/generate_sample_pcap.py`. Nothing recorded from a switch, a wireless adapter or an IoT board has been through it.
- **Large files.** The biggest was about 100,000 packets. The figure for ten million in the README is arithmetic, not a measurement.
- **Unusual link types.** Ethernet is tested. Wireless frames and Linux "any" interface captures are not.

A good first real test is a few minutes of your own lab traffic with a known `nmap` scan in it, checked against Wireshark's Conversations window.
