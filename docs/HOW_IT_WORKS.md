# How it works

`cli.py` calls `analyze_file()`, passes the counters to `run_all()`, and hands both to `build_result()`. The JSON file is that result written out. `render_markdown()` turns the same result into the report, so the two always agree.

## Reading packets

`analyze_file()` in `pcap_triage/analyzer.py` opens the capture with scapy's `PcapReader`, which handles both `.pcap` and `.pcapng`, and gives each packet to `CaptureStats.add()`. The packet is then thrown away and only the counters stay.

A few details affect the numbers:

- Sizes are the original length on the wire, even if the capture kept only the first part of each frame. The report says how many frames were clipped.
- Talkers are directional. A to B and B to A are separate rows.
- An ICMP error quotes the header of the packet that caused it. That quoted TCP or UDP header isn't counted as traffic.
- TCP payload size comes from the IP and TCP length fields. Short Ethernet frames are padded to a minimum size, and without this the padding would look like data.
- Only the first IP fragment has port numbers. Later ones are counted under "Other IP".

Frames with neither IP nor ARP go under "Other", and the report gives the count. If nearly every packet lands there, scapy probably doesn't know the capture's link type.

## Plaintext protocols

`_add_tcp()` records a segment when one side uses port 21, 23, 80 or 1883 and the segment carries at least one byte. Both directions are grouped under the client, meaning the side that isn't using the listed port.

The rule looks at the port and never at the content. TLS on port 1883 would be a false positive. FTP file transfers use other ports, so only the FTP control channel is listed.

## DNS

Only UDP port 53 is examined. DNS over TCP, TLS or HTTPS isn't counted, and neither is mDNS. Names are lower-cased first, because some resolvers randomise the case of their queries.

`find_dns_volume()` counts each host's queries per clock minute and uses the busiest one. A burst that straddles two minutes is split between them, so it can be up to twice the threshold and still go unflagged. The alternative was a total for the whole capture, which would flag any host if you recorded for long enough.

`find_long_dns_names()` removes the last two labels as the base domain and measures what is left, ignoring the dots. A tunnel has to put its data in that part of the name, and each query needs a new name or the resolver answers from its cache. So the rule looks at how many *different* long names sit under one domain:

- 1 to 9 long names: "Long DNS name"
- 10 or more: "Possible DNS tunnelling"

There is no public suffix list. For `a.example.co.uk` the base becomes `co.uk`, which makes the measured part longer and groups unrelated domains together. Names under `.arpa` are skipped, because every IPv6 reverse lookup has 32 one-character labels.

## TCP

A connection attempt is a distinct client address, client port, server address and server port with a SYN and no ACK. Retransmissions of the same SYN count once. The attempt is answered if a SYN-ACK for those same four values appears anywhere in the file.

- `find_port_scans()` counts the distinct destination ports each source sent SYNs to, across all targets. There is no time window. That catches a slow scan inside one file, and it also means a busy host in a day-long capture may pass 20 ports honestly.
- `find_unanswered_syns()` needs at least 20 attempts, with half or more unanswered. A closed port that replies with a reset counts as unanswered.
- `find_resets()` needs at least 20 resets that make up 10% or more of the TCP packets the host sent. The share keeps busy servers from being flagged for a handful of aborted connections.

Read the three together. A scan of a live host usually produces all of them: many ports from the scanner, few SYN-ACKs, and a pile of resets from the target. Unanswered SYNs with no resets suggest a firewall dropping packets, a host that is down, or a one-sided capture.

## Report safety

DNS names are chosen by whoever sent the packet. One could contain a line break, a pipe or HTML and try to forge a row in the report. `_text()` in `report.py` percent-encodes those characters. The JSON keeps the original name.

The report shows the capture's file name but not its folder, and a SHA-256 hash so you can tie the report to the exact file.

## Limits

Memory grows with the number of distinct address pairs, connection attempts and DNS names. A SYN flood from spoofed addresses is the worst case, because every packet adds an entry. The [README](../README.md#large-captures) has the measured figures. Processing uses one CPU core, and nearly all of the time goes on scapy decoding packets.

If the file was cut off mid-write, scapy stops at the break and the report covers only what came before it. scapy 2.8.0 prints a warning when that happens and 2.7.0 doesn't, so compare the last packet's time with when you expected the capture to end.

Exit codes are 0 for a finished report, with or without findings, and 2 for bad arguments or an unreadable file.
