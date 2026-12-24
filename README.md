# pcap-triage

Reads a saved `.pcap` or `.pcapng` file and writes a Markdown report: who talked to whom, which protocols were used, what went over the wire in plaintext, and whether the DNS or TCP traffic deserves a closer look. It runs offline, uses scapy, and doesn't need tshark or an account anywhere.

[Field guide](docs/FIELD_GUIDE.md) · [How it works](docs/HOW_IT_WORKS.md) · [Build log](docs/BUILD_LOG.md) · [Sample report](examples/sample_report.md) · [Licence](LICENSE)

Use it for the first ten minutes with an unfamiliar capture, before you open Wireshark and start filtering. It tells you where to look. It doesn't tell you what happened.

## Quickstart

You need Python 3.10 or newer. From the project root:

```bash
python -m venv .venv
source .venv/bin/activate        # PowerShell: .venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt
python -m pcap_triage examples/sample_lab.pcap
```

That prints the report to the terminal. To save it, with a JSON copy:

```bash
python -m pcap_triage capture.pcapng --out report.md --json report.json
```

`python -m pip install .` also gives you a `pcap-triage` command that takes the same arguments. Existing output files are overwritten, but the tool refuses to write over the capture itself.

## What it flags

This is the findings table from the bundled sample, with the plaintext rows left out:

| Finding | Host | Detail |
| --- | --- | --- |
| Possible port scan | `10.0.10.66` | SYNs to 120 distinct destination ports (lowest 1, highest 120); distinct target hosts: 1 |
| Unanswered SYNs | `10.0.10.66` | 118 of 120 connection attempts got no SYN-ACK (98%) |
| Many TCP resets | `10.0.10.20` | sent 107 RSTs, 85% of its TCP packets |
| Possible DNS tunnelling | `10.0.10.45` | distinct long subdomains under example.org: 140, longest 49 characters |
| High DNS volume | `10.0.10.45` | 140 queries in one clock minute |

The host with the most resets is the one being scanned, not the scanner. Closed ports answer a SYN with a reset.

Each rule has a threshold you can change:

| Option | Default | Meaning |
| --- | --- | --- |
| `--scan-ports` | 20 | Distinct destination ports one source sent SYNs to |
| `--syn-min`, `--syn-ratio` | 20, 0.5 | Connection attempts from a host, and the share with no SYN-ACK |
| `--rst-min`, `--rst-ratio` | 20, 0.1 | Resets a host sent, and their share of its TCP packets |
| `--dns-per-minute` | 100 | DNS queries from one host in a clock minute |
| `--dns-long-name` | 40 | Characters before the base domain that count as long |
| `--dns-tunnel-names` | 10 | Distinct long names under one domain before it is called a possible tunnel |

The defaults are starting points I chose, not values measured against labelled traffic. The report prints the ones it used. `--top` sets how many rows each ranked table shows.

Plaintext protocols have no threshold. HTTP on port 80, Telnet on 23, FTP on 21 and MQTT on 1883 are listed as soon as one TCP segment carries data. A bare SYN doesn't count, so a port scan won't show up as Telnet use.

## False positives and misses

Ordinary machines trip these rules:

- **Port scan:** vulnerability scanners, monitoring servers and passive FTP clients all reach many ports. A slow scan spread over several captures is missed, and so are UDP, FIN and one-port-many-hosts scans.
- **DNS volume:** an internal resolver forwards everybody's queries under its own address, so it nearly always looks busy.
- **Long names:** some CDNs, antivirus lookups and tracking domains use long random-looking labels. A tunnel that keeps its labels short gets through.
- **Unanswered SYNs:** if the capture point only sees one direction, every connection looks unanswered.
- **Resets:** some clients and load balancers close normal connections with a reset.

Services are named by port number alone. SSH on port 80 would be reported as HTTP, and HTTP on port 8080 isn't reported at all. An empty findings section means no threshold was reached. It doesn't mean the traffic is clean.

## Large captures

The file is read one packet at a time, so its size on disk isn't what fills memory. Distinct things do: address pairs, connection attempts and DNS names are held until the end.

In my test container, 100,000 packets took 10 to 13 seconds. Repeated traffic added about 2 MiB of memory. The same number of SYNs from 100,000 different addresses added about 54 MiB. At that speed ten million packets would take around 20 minutes, so cut a large file down first with `editcap` or a `tcpdump` filter.

## Not an IDS

An IDS such as Suricata or Zeek watches traffic as it arrives, follows each stream, matches signatures and can raise an alert while something is still going on. This reads a file after the event. It has no signatures, no stream reassembly, no baseline of what is normal on your network, and no knowledge of anything before the first packet or after the last. If the capture started late, so does the report.

## Handling captures

A capture can contain passwords, session cookies and personal data. Only analyse traffic you're authorised to have. The report leaves payloads out, but it does include IP addresses and DNS names, so check it before you share it. `.gitignore` blocks every capture except the synthetic sample.

## Layout

| Path | Contents |
| --- | --- |
| `pcap_triage/analyzer.py` | Reads packets and counts. Makes no judgements |
| `pcap_triage/heuristics.py` | The six detectors and their default thresholds |
| `pcap_triage/report.py` | Builds the JSON structure and the Markdown |
| `pcap_triage/cli.py` | Arguments, file handling, exit codes |
| `scripts/generate_sample_pcap.py` | Writes the synthetic sample capture |
| `examples/` | `sample_lab.pcap` and the report made from it |
| `tests/` | pytest tests, using packets built in memory |

## Tests

```bash
python -m pip install pytest
python -m pytest
```

There are 45 tests. They pass on Linux with Python 3.10 and 3.13. Windows and macOS are untested. The [build log](docs/BUILD_LOG.md) has the versions.

## Licence

[MIT](LICENSE). scapy is a separate project under GPL-2.0, installed from PyPI and not included here.
