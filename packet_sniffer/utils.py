import os
import sys
from typing import List

from scapy.all import get_if_list


def print_ethical_warning() -> None:
    warning_text = (
        "\n"
        "*** ETHICAL & LEGAL NOTICE ***\n"
        "Packet sniffing is a powerful capability with serious legal and privacy implications. "
        "Only run this tool on networks and systems for which you have explicit authorization. "
        "Unauthorized interception of network traffic may violate laws, regulations, and corporate policy.\n"
    )
    print(warning_text)


def validate_interface(interface: str) -> bool:
    if not interface:
        return False

    available = get_if_list()
    return interface in available


def format_size(byte_count: int) -> str:
    thresholds = [(1 << 30, "GB"), (1 << 20, "MB"), (1 << 10, "KB")]
    for threshold, label in thresholds:
        if byte_count >= threshold:
            return f"{byte_count / threshold:.2f} {label}"
    return f"{byte_count} B"


def parse_protocol_list(protocol_string: str) -> List[str]:
    if not protocol_string:
        return []
    return [token.strip().lower() for token in protocol_string.split(",") if token.strip()]
