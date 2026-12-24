# Build log

Version 0.1.0, 24 December 2026.

## Decisions

- **scapy instead of tshark.** One `pip install` covers it. The cost is speed: tshark would get through a big file far sooner.
- **Counting is separate from judging.** `analyzer.py` holds the counters and `heuristics.py` holds the rules, so a threshold can be tested on a few packets.
- **Data is required before calling something plaintext.** Going by port alone, a scan that touched port 23 would have been reported as Telnet.
- **No severity levels.** The tool doesn't know which of your hosts matter, so a "high" or "low" label would be a guess.
- **No generation date in the report.** The same file and options always give the same report, which lets a test compare it with the committed sample.

## The sample capture

`scripts/generate_sample_pcap.py` builds `examples/sample_lab.pcap`: 695 packets covering just under three minutes. The seed and clock are fixed, so it writes the same bytes each time. Nothing in it was captured from a network.

| Host | Part it plays |
| --- | --- |
| `10.0.10.11` | Laptop: ARP, ping, NTP, DNS, port 443 sessions and one plain HTTP request |
| `10.0.10.31` | Sensor publishing temperatures over plaintext MQTT to `10.0.10.20` |
| `10.0.10.66` | Scanner sending SYNs to ports 1 to 120 on `10.0.10.20` |
| `10.0.10.45` | Sends 140 TXT queries with random labels under `t.example.org` |

The port 443 sessions carry random bytes, not real TLS. It is a tidy lab scenario, so finding all four parts says nothing about accuracy on real traffic.

## Tested

All 45 pytest tests passed on each of these, in an Ubuntu 24.04 container:

| Python | scapy |
| --- | --- |
| 3.13.18 | 2.8.0 |
| 3.10.20 | 2.8.0 |
| 3.10.20 | 2.7.0 |
| 3.10.20 | 2.6.1 |

scapy 2.6.0 crashed on import in that container while reading its IPv6 routes, so 2.6.1 is the minimum.

The tests cover each detector on both sides of its threshold, both capture formats, clipped frames, padding, IPv6, VLAN tags, a hostile DNS name, bad input and the committed sample. The command was also run from an installed wheel, and on a copy of the sample cut off partway through.

Speed and memory came from two made-up files of about 100,000 packets on Python 3.13: the sample repeated 144 times, and SYNs from 100,000 different source addresses. Each was run once.

## Not tested

- Windows and macOS.
- Real captures of any size. Every packet so far has been synthetic.
- Wireless and other unusual link types.
