# Packet Sniffer Technical Report

## Overview

The packet sniffer is a modular Python application built to capture network traffic for authorized monitoring, analysis, and alerting. It is designed with clean separation of concerns, robust logging, and built-in safeguards that highlight legal and ethical boundaries.

## Architecture

The project is structured into distinct components:

- `sniffer.py`
  - Manages live packet capture on a selected network interface.
  - Builds BPF filters from protocol and IP options.
  - Writes captured packets to a `.pcap` archive using `scapy.utils.PcapWriter`.
  - Streams packet summaries to standard output.

- `analyzer.py`
  - Extracts source/destination MAC and IP addresses, protocol names, port numbers, and payload hints.
  - Aggregates statistics: protocol distribution, top IPs, top ports, and traffic volume.
  - Preserves recent event summaries for dashboard display.

- `detector.py`
  - Implements heuristic threat detection for port scans, DoS-style floods, and plaintext content leaks.
  - Tracks sliding-window event history to identify suspicious behavior without external dependencies.
  - Records alerts for later review.

- `dashboard.py`
  - Provides a lightweight Flask dashboard with JSON endpoints for live statistics and alerts.
  - Serves a simple HTML front-end that refreshes every few seconds for near-real-time monitoring.

- `utils.py`
  - Provides interface validation and formatted byte-size display.
  - Prints an ethical/legal warning to ensure users remain aware of authorization requirements.

## Implementation Details

### Packet Capture

The `PacketSniffer` class encapsulates the capture lifecycle. It constructs a BPF filter string from user-supplied protocol and IP filters and uses `scapy.sniff()` to process packets in real time.

Captured packets are optionally written to disk with `PcapWriter`, supporting archival and retrospective analysis.

### Packet Analysis

Analysis extracts:

- Source and destination MAC and IP addresses
- Protocol type (TCP, UDP, ICMP, ARP, IPv6)
- Transport layer ports
- Packet length
- Payload metadata when available

The analyzer maintains counters to compute traffic summaries and provides a `get_stats()` interface consumed by the dashboard.

### Security Detection

Three detection strategies are implemented:

- Port scan detection:
  - Watches destination ports from a given source IP within a 10-second window.
  - Flags if 20+ unique ports appear across at least 25 packets.

- Denial-of-Service detection:
  - Monitors packet volume targeting a destination within a 5-second window.
  - Flags if 80+ packets are observed from one source to one destination.

- Plaintext leak detection:
  - Searches packet payload metadata for suspicious keywords such as `password`, `token`, and `api_key`.
  - Raises alerts when potential sensitive data is visible in an unencrypted session.

## Dashboard and Monitoring

The web dashboard provides:

- Capture summary with overall packet and byte totals
- Protocol distribution
- Top active IP addresses
- Recent security alerts

It is implemented with Flask and can run concurrently while live capture continues.

## Real-World Applications

This sniffer can be used for:

- Authorized network troubleshooting and performance analysis
- Early detection of reconnaissance and volumetric anomalies
- Incident response and forensic packet collection
- Training exercises on network monitoring and threat detection

## Limitations

- The tool is not a replacement for a full IDS/IPS system.
- Detection is heuristic-based and may generate false positives.
- Payload inspection is intentionally limited to simple keyword matching.
- Encrypted traffic cannot be fully analyzed for content leakage.
- Capturing on high-throughput interfaces may require a more optimized or compiled packet capture engine.

## Security and Compliance

- The code includes an explicit ethical warning before capture begins.
- It is recommended to run capture only in controlled, authorized environments.
- Users should consult applicable laws and organizational policies before enabling packet sniffing.

## Running a Demo

```bash
python -m packet_sniffer -i <interface> -o demo.pcap --protocols dns,http --dashboard-port 8080
```

Then browse to `http://127.0.0.1:8080/` to monitor live capture and alerts.

## Future Enhancements

- Add geolocation lookups for remote IP addresses.
- Extend detection rules with signatures or anomaly models.
- Integrate with Elasticsearch/Kibana for advanced visualization.
- Add CSV export and richer packet detail views.
