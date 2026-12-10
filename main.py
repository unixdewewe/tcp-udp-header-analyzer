import argparse
import signal
import time
from collections import Counter
from pathlib import Path
from typing import Iterator, Tuple

from analyzer.decoders import decode_ethernet_ipv4
from analyzer.detector import AnomalyDetector
from analyzer.live_capture import (
    iter_live_frames_raw_linux,
    iter_live_frames_scapy,
    list_interfaces,
)
from analyzer.pcap_reader import read_pcap
from analyzer.storage import StorageSink

_STOP_REQUESTED = False


def _handle_sigint(signum, frame) -> None:
    global _STOP_REQUESTED
    _STOP_REQUESTED = True


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Intermediate TCP/UDP Packet Header Analyzer & Anomaly Detector"
    )
    source_group = parser.add_mutually_exclusive_group(required=True)
    source_group.add_argument("--pcap", type=Path, help="Path to input .pcap file")
    source_group.add_argument(
        "--iface",
        type=str,
        help="Live network interface name, description, IP, MAC, or index",
    )
    source_group.add_argument(
        "--list-ifaces",
        action="store_true",
        help="List available network interfaces and exit",
    )

    parser.add_argument(
        "--backend",
        choices=["scapy", "raw-linux"],
        default="scapy",
        help="Live capture backend when using --iface (default: scapy)",
    )
    parser.add_argument("--bpf", type=str, default=None, help="Optional BPF filter (scapy backend)")
    parser.add_argument("--db", type=Path, default=None, help="Output SQLite database path")
    parser.add_argument("--jsonl", type=Path, default=None, help="Output JSONL file path")
    parser.add_argument(
        "--window", type=float, default=10.0, help="Sliding window size in seconds (default: 10)"
    )
    parser.add_argument(
        "--port-threshold",
        type=int,
        default=15,
        help="Distinct destination ports in window to flag port sweep (default: 15)",
    )
    parser.add_argument(
        "--syn-threshold",
        type=int,
        default=25,
        help="Pure SYN packets in window to flag SYN burst (default: 25)",
    )
    return parser


def _get_frame_stream(args: argparse.Namespace) -> Iterator[Tuple[float, int, bytes]]:
    if args.pcap:
        return read_pcap(args.pcap)
    if args.backend == "raw-linux":
        return iter_live_frames_raw_linux(args.iface)
    return iter_live_frames_scapy(args.iface, bpf_filter=args.bpf)


def main() -> None:
    signal.signal(signal.SIGINT, _handle_sigint)
    args = build_parser().parse_args()

    if args.list_ifaces:
        interfaces = list_interfaces()
        if not interfaces:
            print("No network interfaces detected.")
        else:
            print("Available network interfaces:")
            for entry in interfaces:
                print(f"  - {entry}")
        return

    detector = AnomalyDetector(
        window_seconds=args.window,
        port_scan_threshold=args.port_threshold,
        syn_burst_threshold=args.syn_threshold,
    )
    sink = StorageSink(db_path=args.db, jsonl_path=args.jsonl)

    proto_counts: Counter = Counter()
    alert_counts: Counter = Counter()
    total_frames = 0
    last_flush = time.monotonic()

    try:
        for timestamp, _, frame in _get_frame_stream(args):
            if _STOP_REQUESTED:
                break

            total_frames += 1
            pkt, header_alerts = decode_ethernet_ipv4(timestamp, frame)
            all_alerts = list(header_alerts)

            if pkt is not None:
                proto_counts[pkt.protocol] += 1
                sink.write_packet(pkt)
                all_alerts.extend(detector.inspect(pkt))

            if all_alerts:
                sink.write_alerts(all_alerts)
                for alert in all_alerts:
                    alert_counts[alert.rule_id] += 1
                    print(
                        f"[{alert.severity}] {alert.rule_id} | {alert.src_ip}:{alert.src_port} "
                        f"-> {alert.dst_ip}:{alert.dst_port} | {alert.title}: {alert.details}"
                    )

            now = time.monotonic()
            if now - last_flush >= 2.0:
                sink.flush()
                last_flush = now
    finally:
        sink.close()

    print("\n--- Analysis Summary ---")
    print(f"Total Ethernet frames inspected : {total_frames}")
    print(f"Decoded TCP packets             : {proto_counts['TCP']}")
    print(f"Decoded UDP packets             : {proto_counts['UDP']}")
    print(f"Total alerts triggered          : {sum(alert_counts.values())}")
    for rule_id, count in sorted(alert_counts.items()):
        print(f"  - {rule_id}: {count}")


if __name__ == "__main__":
    main()