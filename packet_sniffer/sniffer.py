import threading
import time
from pathlib import Path
from typing import Dict, List, Optional

from scapy.all import PcapWriter, get_if_list, sniff

from .analyzer import PacketAnalyzer, PacketSummary
from .detector import SecurityDetector
from .utils import format_size


class PacketSniffer:
    def __init__(
        self,
        interface: str,
        output_pcap: Optional[str] = None,
        protocols: Optional[List[str]] = None,
        ips: Optional[List[str]] = None,
        timeout: Optional[int] = None,
        count: Optional[int] = None,
    ) -> None:
        self.interface = interface
        self.output_pcap = output_pcap
        self.protocols = [proto.lower() for proto in protocols] if protocols else []
        self.ips = ips or []
        self.timeout = timeout
        self.count = count
        self.analyzer = PacketAnalyzer()
        self.detector = SecurityDetector()
        self.pcap_writer: Optional[PcapWriter] = None
        self.running = False
        self._lock = threading.Lock()

        if output_pcap:
            path = Path(output_pcap)
            path.parent.mkdir(parents=True, exist_ok=True)
            self.pcap_writer = PcapWriter(str(path), append=True, sync=True)

    def build_bpf_filter(self) -> Optional[str]:
        expressions = []

        protocol_filters = []
        for protocol in self.protocols:
            normalized = protocol.lower()
            if normalized == "dns":
                protocol_filters.append("port 53")
            elif normalized == "http":
                protocol_filters.append("port 80 or port 8080")
            elif normalized == "https":
                protocol_filters.append("port 443")
            elif normalized == "ssh":
                protocol_filters.append("port 22")
            elif normalized in {"tcp", "udp", "icmp", "arp"}:
                protocol_filters.append(normalized)
            else:
                protocol_filters.append(normalized)

        if protocol_filters:
            expressions.append("(" + " or ".join(protocol_filters) + ")")

        if self.ips:
            ip_expr = " or ".join(f"host {ip}" for ip in self.ips)
            expressions.append(f"({ip_expr})")

        if not expressions:
            return None
        return " and ".join(expressions)

    def packet_callback(self, packet) -> None:
        with self._lock:
            summary = self.analyzer.process(packet)
            alerts = self.detector.process(summary)
            if self.pcap_writer:
                self.pcap_writer.write(packet)

        self.print_packet_line(summary, alerts)

    def print_packet_line(self, summary: PacketSummary, alerts: List[str]) -> None:
        line = (
            f"[{time.strftime('%H:%M:%S', time.localtime(summary.timestamp))}] "
            f"{summary.src_ip or summary.src_mac}->{summary.dst_ip or summary.dst_mac} "
            f"{summary.protocol.upper()} {summary.src_port or '-'}->{summary.dst_port or '-'} "
            f"len={summary.length}"
        )
        print(line)
        if alerts:
            for alert in alerts:
                print(f"! ALERT: {alert}")

    def start_capture(self) -> None:
        if self.running:
            raise RuntimeError("Capture already running")

        self.running = True
        bpf_filter = self.build_bpf_filter()
        print(f"Starting capture on interface '{self.interface}'")
        if bpf_filter:
            print(f"Using BPF filter: {bpf_filter}")
        if self.output_pcap:
            print(f"Writing packets to {self.output_pcap}")

        sniff(
            iface=self.interface,
            prn=self.packet_callback,
            lfilter=None,
            filter=bpf_filter,
            store=False,
            timeout=self.timeout,
            count=self.count,
        )
        self.running = False

    def get_summary(self) -> Dict[str, object]:
        stats = self.analyzer.get_stats()
        return {
            "interface": self.interface,
            "running": self.running,
            "captured_packets": stats["packet_count"],
            "captured_bytes": format_size(stats["byte_total"]),
            "protocol_counts": stats["protocol_counts"],
            "top_ips": stats["top_ips"],
            "top_ports": stats["top_ports"],
            "recent_alerts": self.detector.get_recent_alerts(20),
        }

    def stop_capture(self) -> None:
        self.running = False
        if self.pcap_writer:
            self.pcap_writer.flush()
            self.pcap_writer.close()
