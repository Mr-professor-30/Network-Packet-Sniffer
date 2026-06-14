import time
from collections import Counter, defaultdict, deque
from typing import Dict, List, Optional

from .analyzer import PacketSummary

SUSPICIOUS_KEYWORDS = [
    "password",
    "passwd",
    "login",
    "user",
    "username",
    "credential",
    "secret",
    "token",
    "apikey",
    "api_key",
    "ssh",
    "ftp",
]


class SecurityDetector:
    def __init__(self) -> None:
        self.port_scan_history: Dict[str, deque] = defaultdict(lambda: deque())
        self.dos_history: Dict[str, deque] = defaultdict(lambda: deque())
        self.alerts: deque = deque(maxlen=300)

    def process(self, packet_summary: PacketSummary) -> List[str]:
        now = packet_summary.timestamp
        alerts: List[str] = []

        if packet_summary.src_ip and packet_summary.dst_port is not None:
            alerts.extend(self._detect_port_scan(packet_summary.src_ip, packet_summary.dst_port, now))

        if packet_summary.src_ip and packet_summary.dst_ip:
            alerts.extend(self._detect_dos(packet_summary.src_ip, packet_summary.dst_ip, now))

        if self._detect_plaintext_leak(packet_summary):
            alert = (
                f"Plaintext data leak detected from {packet_summary.src_ip} to {packet_summary.dst_ip} "
                f"on port {packet_summary.dst_port}."
            )
            alerts.append(alert)

        for alert in alerts:
            self.alerts.appendleft({"timestamp": now, "alert": alert})
        return alerts

    def _detect_port_scan(self, src_ip: str, dst_port: int, now: float) -> List[str]:
        window = self.port_scan_history[src_ip]
        window.append((now, dst_port))
        while window and now - window[0][0] > 10:
            window.popleft()

        unique_ports = {entry[1] for entry in window}
        alerts: List[str] = []
        if len(unique_ports) >= 20 and len(window) >= 25:
            alerts.append(
                f"Possible port scan from {src_ip}: {len(unique_ports)} distinct destination ports within 10 seconds."
            )
            window.clear()
        return alerts

    def _detect_dos(self, src_ip: str, dst_ip: str, now: float) -> List[str]:
        key = f"{src_ip}->{dst_ip}"
        window = self.dos_history[key]
        window.append(now)
        while window and now - window[0] > 5:
            window.popleft()

        alerts: List[str] = []
        if len(window) >= 80:
            alerts.append(
                f"Potential DoS pattern detected from {src_ip} to {dst_ip}: {len(window)} packets in 5 seconds."
            )
            window.clear()
        return alerts

    def _detect_plaintext_leak(self, summary: PacketSummary) -> bool:
        payload = summary.info.lower() if summary.info else ""
        if not payload or "payload=" not in payload:
            return False

        for keyword in SUSPICIOUS_KEYWORDS:
            if keyword in payload:
                return True
        return False

    def get_recent_alerts(self, limit: int = 50):
        return list(self.alerts)[:limit]
