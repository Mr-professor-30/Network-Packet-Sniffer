import re
import string
import time
from collections import Counter, defaultdict, deque
from dataclasses import dataclass
from typing import Dict, Optional, Tuple, Any

from scapy.all import Packet
from scapy.layers.inet import IP, TCP, UDP, ICMP
from scapy.layers.inet6 import IPv6
from scapy.layers.l2 import ARP, Ether
from scapy.packet import Raw


@dataclass
class PacketSummary:
    timestamp: float
    src_mac: Optional[str]
    dst_mac: Optional[str]
    src_ip: Optional[str]
    dst_ip: Optional[str]
    protocol: str
    src_port: Optional[int]
    dst_port: Optional[int]
    length: int
    info: str


class PacketAnalyzer:
    def __init__(self) -> None:
        self.protocol_counts: Counter[str] = Counter()
        self.ip_counts: Counter[str] = Counter()
        self.mac_counts: Counter[str] = Counter()
        self.port_counts: Counter[int] = Counter()
        self.byte_counts: Counter[str] = Counter()
        self.packet_count: int = 0
        self.byte_total: int = 0
        self.recent_events: deque[PacketSummary] = deque(maxlen=1000)

    def process(self, packet: Packet) -> PacketSummary:
        self.packet_count += 1
        length = len(packet)
        self.byte_total += length

        summary = self.extract_summary(packet, length)
        protocol_key = summary.protocol.lower() if summary.protocol else "unknown"
        self.protocol_counts[protocol_key] += 1

        if summary.src_ip:
            self.ip_counts[summary.src_ip] += 1
            self.byte_counts[summary.src_ip] += length
        if summary.dst_ip:
            self.ip_counts[summary.dst_ip] += 1
            self.byte_counts[summary.dst_ip] += length
        if summary.src_mac:
            self.mac_counts[summary.src_mac] += 1
        if summary.dst_mac:
            self.mac_counts[summary.dst_mac] += 1
        if summary.src_port:
            self.port_counts[summary.src_port] += 1
        if summary.dst_port:
            self.port_counts[summary.dst_port] += 1

        self.recent_events.append(summary)
        return summary

    def extract_summary(self, packet: Packet, length: int) -> PacketSummary:
        src_mac = dst_mac = None
        src_ip = dst_ip = None
        src_port = dst_port = None
        protocol = "unknown"
        info = ""

        if packet.haslayer(Ether):
            ether = packet.getlayer(Ether)
            src_mac = ether.src
            dst_mac = ether.dst

        if packet.haslayer(ARP):
            arp = packet.getlayer(ARP)
            src_ip = arp.psrc
            dst_ip = arp.pdst
            protocol = "arp"
            info = f"ARP {arp.op}" if arp.op else "ARP"
        elif packet.haslayer(IP):
            ip_layer = packet.getlayer(IP)
            src_ip = ip_layer.src
            dst_ip = ip_layer.dst
            protocol = self._identify_ip_protocol(packet)
            src_port, dst_port, info = self._parse_transport(packet)
        elif packet.haslayer(IPv6):
            ip_layer = packet.getlayer(IPv6)
            src_ip = ip_layer.src
            dst_ip = ip_layer.dst
            protocol = self._identify_ip_protocol(packet, ipv6=True)
            src_port, dst_port, info = self._parse_transport(packet)
        else:
            info = packet.summary()
            protocol = packet.name.lower()

        return PacketSummary(
            timestamp=time.time(),
            src_mac=src_mac,
            dst_mac=dst_mac,
            src_ip=src_ip,
            dst_ip=dst_ip,
            protocol=protocol,
            src_port=src_port,
            dst_port=dst_port,
            length=length,
            info=info,
        )

    def _identify_ip_protocol(self, packet: Packet, ipv6: bool = False) -> str:
        if packet.haslayer(TCP):
            return "tcp"
        if packet.haslayer(UDP):
            return "udp"
        if packet.haslayer(ICMP):
            return "icmp"
        if ipv6 and packet.haslayer(IPv6):
            return "ipv6"
        return "ip"

    def _parse_transport(self, packet: Packet) -> Tuple[Optional[int], Optional[int], str]:
        protocol = ""
        src_port = dst_port = None
        info = ""

        if packet.haslayer(TCP):
            tcp = packet.getlayer(TCP)
            src_port = int(tcp.sport)
            dst_port = int(tcp.dport)
            flags = tcp.flags
            info_fields = [f"flags={flags}"]
            if packet.haslayer(Raw):
                raw = packet.getlayer(Raw).load
                text = self._extract_printable(raw)
                if text:
                    info_fields.append(f"payload={text[:80]}")
            info = "tcp " + " ".join(info_fields)
        elif packet.haslayer(UDP):
            udp = packet.getlayer(UDP)
            src_port = int(udp.sport)
            dst_port = int(udp.dport)
            info = f"udp length={udp.len}"
        elif packet.haslayer(ICMP):
            icmp = packet.getlayer(ICMP)
            info = f"icmp type={icmp.type} code={icmp.code}"
        else:
            info = packet.summary()

        return src_port, dst_port, info

    def _extract_printable(self, raw_data: bytes) -> str:
        text = raw_data.decode(errors="ignore")
        printable = re.sub(r"[^\x20-\x7E]+", " ", text)
        printable = " ".join(printable.split())
        return printable

    def get_stats(self) -> Dict[str, Any]:
        return {
            "packet_count": self.packet_count,
            "byte_total": self.byte_total,
            "protocol_counts": dict(self.protocol_counts.most_common()),
            "top_ips": self.ip_counts.most_common(10),
            "top_macs": self.mac_counts.most_common(10),
            "top_ports": self.port_counts.most_common(10),
            "recent_events": list(self.recent_events)[-20:],
        }

    def get_top_active_ips(self, limit: int = 10):
        return self.ip_counts.most_common(limit)

    def get_packet_summary(self, packet: Packet) -> Dict[str, Any]:
        summary = self.extract_summary(packet, len(packet))
        return summary.__dict__
