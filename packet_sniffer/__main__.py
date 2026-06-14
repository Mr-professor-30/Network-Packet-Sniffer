import argparse
import threading
import time

from scapy.all import get_if_list

from .sniffer import PacketSniffer
from .dashboard import create_dashboard_app
from .utils import print_ethical_warning, validate_interface


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Packet sniffer for authorized network monitoring and security analysis."
    )
    parser.add_argument("-i", "--interface", required=True, help="Network interface to monitor")
    parser.add_argument("-o", "--output", default="capture.pcap", help="PCAP output file")
    parser.add_argument(
        "-p",
        "--protocols",
        default="",
        help="Comma-separated protocol filters, e.g. dns,http,tcp",
    )
    parser.add_argument(
        "--ips",
        default="",
        help="Comma-separated host IP addresses to include in capture",
    )
    parser.add_argument("--duration", type=int, default=0, help="Capture duration in seconds (0=continuous)")
    parser.add_argument("--count", type=int, default=0, help="Maximum packet count (0=unlimited)")
    parser.add_argument("--dashboard-port", type=int, default=8080, help="Run dashboard on this port")
    parser.add_argument("--no-dashboard", action="store_true", help="Disable web dashboard")
    args = parser.parse_args()

    print_ethical_warning()

    if not validate_interface(args.interface):
        raise SystemExit(f"Interface '{args.interface}' was not found. Available interfaces: {', '.join(get_if_list())}")

    protocols = [proto.strip() for proto in args.protocols.split(",") if proto.strip()]
    ips = [ip.strip() for ip in args.ips.split(",") if ip.strip()]
    timeout = args.duration if args.duration > 0 else None
    count = args.count if args.count > 0 else None

    sniffer = PacketSniffer(
        interface=args.interface,
        output_pcap=args.output,
        protocols=protocols,
        ips=ips,
        timeout=timeout,
        count=count,
    )

    if not args.no_dashboard:
        app = create_dashboard_app(sniffer)
        dashboard_thread = threading.Thread(target=app.run_app, args=(args.dashboard_port,), daemon=True)
        dashboard_thread.start()
        print(f"Dashboard available at http://127.0.0.1:{args.dashboard_port}/")

    try:
        sniffer.start_capture()
    except KeyboardInterrupt:
        print("Capture interrupted by user.")
    finally:
        sniffer.stop_capture()
        print("Capture stopped.")


if __name__ == "__main__":
    main()
