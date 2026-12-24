# Packet capture triage

| Capture |  |
| --- | --- |
| File | `sample_lab.pcap` |
| SHA-256 | `5b632479b5c89f2924d9c2a16fda10f8259e194f614d1f4874f2c4df99c2b787` |
| Packets | 695 |
| Bytes on the wire | 108417 |
| First packet (UTC) | 2026-01-01 10:00:00 |
| Last packet (UTC) | 2026-01-01 10:02:56 |
| Duration | 176.608 s |

## Findings

These are prompts to look closer. None of them proves an attack.

| Finding | Host | Detail |
| --- | --- | --- |
| Possible port scan | `10.0.10.66` | SYNs to 120 distinct destination ports (lowest 1, highest 120); distinct target hosts: 1 |
| Unanswered SYNs | `10.0.10.66` | 118 of 120 connection attempts got no SYN-ACK (98%) |
| Many TCP resets | `10.0.10.20` | sent 107 RSTs, 85% of its TCP packets |
| Possible DNS tunnelling | `10.0.10.45` | distinct long subdomains under example.org: 140, longest 49 characters |
| High DNS volume | `10.0.10.45` | 140 queries in one clock minute |
| Plaintext protocol | `10.0.10.11` | HTTP data exchanged with 192.0.2.80 (2 segments, 157 payload bytes) |
| Plaintext protocol | `10.0.10.31` | MQTT data exchanged with 10.0.10.20 (15 segments, 441 payload bytes) |

## Top talkers

### By bytes

| Source | Destination | Packets | Bytes |
| --- | --- | --- | --- |
| `192.0.2.10` | `10.0.10.11` | 60 | 51049 |
| `10.0.10.1` | `10.0.10.45` | 140 | 17080 |
| `10.0.10.45` | `10.0.10.1` | 140 | 17080 |
| `10.0.10.66` | `10.0.10.20` | 122 | 6588 |
| `10.0.10.20` | `10.0.10.66` | 109 | 5886 |
| `10.0.10.11` | `192.0.2.10` | 48 | 5152 |
| `10.0.10.31` | `10.0.10.20` | 19 | 1463 |
| `10.0.10.1` | `10.0.10.11` | 13 | 1260 |
| `10.0.10.11` | `10.0.10.1` | 13 | 976 |
| `10.0.10.20` | `10.0.10.31` | 17 | 922 |

### By packets

| Source | Destination | Packets | Bytes |
| --- | --- | --- | --- |
| `10.0.10.1` | `10.0.10.45` | 140 | 17080 |
| `10.0.10.45` | `10.0.10.1` | 140 | 17080 |
| `10.0.10.66` | `10.0.10.20` | 122 | 6588 |
| `10.0.10.20` | `10.0.10.66` | 109 | 5886 |
| `192.0.2.10` | `10.0.10.11` | 60 | 51049 |
| `10.0.10.11` | `192.0.2.10` | 48 | 5152 |
| `10.0.10.31` | `10.0.10.20` | 19 | 1463 |
| `10.0.10.20` | `10.0.10.31` | 17 | 922 |
| `10.0.10.1` | `10.0.10.11` | 13 | 1260 |
| `10.0.10.11` | `10.0.10.1` | 13 | 976 |

## Protocols

| Protocol | Packets | Share of packets | Bytes |
| --- | --- | --- | --- |
| TCP | 385 | 55.4% | 71757 |
| UDP | 300 | 43.2% | 35984 |
| ICMP | 8 | 1.2% | 592 |
| ARP | 2 | 0.3% | 84 |

### Services, by port number

| Service | Packets | Share of packets | Bytes |
| --- | --- | --- | --- |
| DNS | 300 | 43.2% | 35912 |
| Other TCP | 216 | 31.1% | 11664 |
| HTTPS | 108 | 15.5% | 56201 |
| MQTT | 36 | 5.2% | 2385 |
| HTTP | 13 | 1.9% | 859 |
| SSH | 3 | 0.4% | 162 |
| FTP | 2 | 0.3% | 108 |
| NTP | 2 | 0.3% | 180 |
| SMTP | 2 | 0.3% | 108 |
| Telnet | 2 | 0.3% | 108 |
| POP3 | 1 | 0.1% | 54 |

## Plaintext protocols

| Protocol | Client | Server | Segments with data | Payload bytes |
| --- | --- | --- | --- | --- |
| HTTP | `10.0.10.11` | `192.0.2.80` | 2 | 157 |
| MQTT | `10.0.10.31` | `10.0.10.20` | 15 | 441 |

## DNS

Queries: 149. Responses: 149. Distinct names: 142.

| Host | Queries |
| --- | --- |
| `10.0.10.45` | 140 |
| `10.0.10.11` | 9 |

| Name | Queries |
| --- | --- |
| `www.example.com` | 8 |
| `2466lg6vcbfvpg2aamoefsh4wcbellfpajbyveueozozyhul.t.example.org` | 1 |
| `2g2letgeuq4oshdncngdvpyb4d5omdzhpzkmlzse4yoakzen.t.example.org` | 1 |
| `2wz7nfugnf5vsc3iasc7agsnks2eplrhc7fbyfo4i532fjhl.t.example.org` | 1 |
| `3dutgvrsv3v4dnl5cnnxsbytt7i65hjhlxrun24xni6kwjc4.t.example.org` | 1 |
| `3k3itxs24x2nsqozosylgbebebcoi7ti2eqgmir3up7vfkto.t.example.org` | 1 |
| `3pvhep6ihk5hdumnp6f7b76eigticxkxuypkn6fcofvsb5yy.t.example.org` | 1 |
| `3sza4rymrhpbn7ovxikl7lz3w77uueutf6tfijuo3gxbeer7.t.example.org` | 1 |
| `3uml37icydp2nsjvh7pp772gaoyq3qgvriahgmdyaciojf6q.t.example.org` | 1 |
| `3uq7bi5j6pt25nyb3u52e44znajgkkndentezi3f6k37wolg.t.example.org` | 1 |

| Query type | Queries |
| --- | --- |
| TXT | 140 |
| A | 9 |

## TCP connections

| Measure | Value |
| --- | --- |
| TCP packets | 385 |
| Connection attempts (distinct SYNs) | 130 |
| Attempts with no SYN-ACK | 118 |
| Share with no SYN-ACK | 90.8% |
| Resets | 109 |

| Reset sender | Resets |
| --- | --- |
| `10.0.10.20` | 107 |
| `10.0.10.66` | 2 |

## Thresholds used

| Setting | Value |
| --- | --- |
| `scan_ports` | 20 |
| `dns_per_minute` | 100 |
| `dns_long_name` | 40 |
| `dns_tunnel_names` | 10 |
| `syn_min` | 20 |
| `syn_ratio` | 0.5 |
| `rst_min` | 20 |
| `rst_ratio` | 0.1 |
