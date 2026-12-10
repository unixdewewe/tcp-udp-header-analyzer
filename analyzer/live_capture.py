from collections import deque
import socket
import threading
import time
from typing import Iterator, List, Optional, Tuple


def list_interfaces() -> List[str]:
    """Return human-readable identifiers for available network interfaces."""
    from scapy.all import conf  # type: ignore

    conf.ifaces.reload()
    entries: List[str] = []
    for key, dev in conf.ifaces.items():
        name = str(getattr(dev, "name", "") or "").strip()
        desc = str(getattr(dev, "description", "") or "").strip()
        ip = str(getattr(dev, "ip", "") or "").strip()
        idx = str(getattr(dev, "index", "") or "").strip()
        label = desc or name or str(key)
        parts = [label]
        if name and name != label:
            parts.append(f"name={name}")
        if ip:
            parts.append(f"ip={ip}")
        if idx:
            parts.append(f"idx={idx}")
        entries.append(" | ".join(parts))
    return entries


def resolve_interface(iface: str):
    """
    Resolve an interface identifier across any OS/PC by matching:
    - exact dict key / device path / Scapy name / description
    - IPv4 address, IPv6 address, MAC address, or interface index
    - prefix/substring match (handling truncated display names)
    """
    from scapy.all import conf  # type: ignore

    conf.ifaces.reload()
    target = iface.strip()
    needle = target.lower()
    clean_needle = needle.rstrip("_")

    # 1. Direct key lookup
    if target in conf.ifaces:
        return conf.ifaces[target]

    candidates = list(conf.ifaces.items())

    # 2. Exact match on metadata fields
    for key, dev in candidates:
        fields = {
            str(key).strip().lower(),
            str(getattr(dev, "name", "") or "").strip().lower(),
            str(getattr(dev, "description", "") or "").strip().lower(),
            str(getattr(dev, "ip", "") or "").strip().lower(),
            str(getattr(dev, "ip6", "") or "").strip().lower(),
            str(getattr(dev, "mac", "") or "").strip().lower(),
            str(getattr(dev, "index", "") or "").strip().lower(),
        }
        fields.discard("")
        if needle in fields or (clean_needle and clean_needle in fields):
            return dev

    # 3. Prefix match on name or description
    for _, dev in candidates:
        dev_name = str(getattr(dev, "name", "") or "").strip().lower()
        dev_desc = str(getattr(dev, "description", "") or "").strip().lower()
        if clean_needle and (
            dev_name.startswith(clean_needle) or dev_desc.startswith(clean_needle)
        ):
            return dev

    # 4. Substring fallback on description or name
    for _, dev in candidates:
        dev_name = str(getattr(dev, "name", "") or "").strip().lower()
        dev_desc = str(getattr(dev, "description", "") or "").strip().lower()
        if clean_needle and (clean_needle in dev_desc or clean_needle in dev_name):
            return dev

    available = "\n  - ".join(list_interfaces()) or "(none detected)"
    raise ValueError(
        f"Could not resolve network interface '{iface}'. Available interfaces:\n  - {available}"
    )


def iter_live_frames_scapy(
    iface: str, bpf_filter: Optional[str] = None
) -> Iterator[Tuple[float, int, bytes]]:
    """
    Yields (timestamp, orig_len, raw_ethernet_frame) in real time using Scapy.
    Accepts adapter names, descriptions, IPs, MACs, or indices across platforms.
    Requires Administrator (Windows) or root (Linux/macOS) and Npcap/libpcap.
    """
    try:
        from scapy.all import AsyncSniffer  # type: ignore
    except ImportError as exc:
        raise RuntimeError(
            "Scapy is not installed. Install it with 'pip install scapy' or use --backend raw-linux on Linux."
        ) from exc

    resolved_iface = resolve_interface(iface)
    queue: deque[Tuple[float, int, bytes]] = deque()
    condition = threading.Condition()
    stop_event = threading.Event()

    def _on_packet(pkt) -> None:
        raw = bytes(pkt)
        ts = float(getattr(pkt, "time", time.time()))
        orig_len = int(getattr(pkt, "wirelen", len(raw)))
        with condition:
            queue.append((ts, orig_len, raw))
            condition.notify()

    sniffer = AsyncSniffer(
        iface=resolved_iface,
        filter=bpf_filter,
        prn=_on_packet,
        store=False,
    )
    sniffer.start()
    try:
        while not stop_event.is_set():
            with condition:
                while not queue and not stop_event.is_set():
                    condition.wait(timeout=0.25)
                while queue:
                    yield queue.popleft()
    finally:
        stop_event.set()
        try:
            sniffer.stop()
        except Exception:
            pass


def iter_live_frames_raw_linux(iface: str) -> Iterator[Tuple[float, int, bytes]]:
    """
    Yields (timestamp, orig_len, raw_ethernet_frame) on Linux using AF_PACKET raw sockets.
    Requires CAP_NET_RAW or root privileges.
    """
    if not hasattr(socket, "AF_PACKET"):
        raise RuntimeError("AF_PACKET raw sockets are only supported on Linux.")

    # ETH_P_ALL = 0x0003 in network byte order
    raw_sock = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(0x0003))
    raw_sock.settimeout(0.5)
    try:
        raw_sock.bind((iface, 0))
        while True:
            try:
                frame, _ = raw_sock.recvfrom(65535)
            except TimeoutError:
                continue
            ts = time.time()
            yield ts, len(frame), frame
    finally:
        raw_sock.close()