from collections import defaultdict, deque
from typing import Deque, Dict, List, Tuple
from analyzer.models import Alert, ParsedPacket


class AnomalyDetector:
    """
    Evaluates decoded TCP/UDP headers for illegal flag combinations
    and sliding-window reconnaissance patterns (SYN bursts & port sweeps).
    """

    def __init__(
        self,
        window_seconds: float = 10.0,
        port_scan_threshold: int = 15,
        syn_burst_threshold: int = 25,
        cooldown_seconds: float = 30.0,
    ):
        self.window_seconds = window_seconds
        self.port_scan_threshold = port_scan_threshold
        self.syn_burst_threshold = syn_burst_threshold
        self.cooldown_seconds = cooldown_seconds

        # src_ip -> deque[(timestamp, dst_port)]
        self._dst_ports_by_src: Dict[str, Deque[Tuple[float, int]]] = defaultdict(deque)
        # src_ip -> deque[timestamp]
        self._syn_times_by_src: Dict[str, Deque[float]] = defaultdict(deque)
        # (rule_id, src_ip) -> last_alert_timestamp
        self._last_alerted: Dict[Tuple[str, str], float] = {}

    def _can_alert(self, rule_id: str, src_ip: str, now: float) -> bool:
        key = (rule_id, src_ip)
        last = self._last_alerted.get(key)
        if last is None or (now - last) >= self.cooldown_seconds:
            self._last_alerted[key] = now
            return True
        return False

    def inspect(self, pkt: ParsedPacket) -> List[Alert]:
        alerts: List[Alert] = []

        if pkt.protocol == "TCP" and pkt.tcp_flags is not None:
            alerts.extend(self._check_tcp_flags(pkt))
            alerts.extend(self._check_syn_burst(pkt))

        alerts.extend(self._check_port_sweep(pkt))
        return alerts

    def _check_tcp_flags(self, pkt: ParsedPacket) -> List[Alert]:
        f = pkt.tcp_flags
        assert f is not None
        alerts: List[Alert] = []

        # 1. NULL scan (no flags set)
        if not any(f.values()):
            alerts.append(
                Alert(
                    timestamp=pkt.timestamp,
                    rule_id="TCP-FLAG-001",
                    severity="HIGH",
                    title="TCP NULL Flag Packet Detected",
                    src_ip=pkt.src_ip,
                    dst_ip=pkt.dst_ip,
                    protocol="TCP",
                    src_port=pkt.src_port,
                    dst_port=pkt.dst_port,
                    details="All TCP control flags are 0 (common stealth scan probe).",
                )
            )

        # 2. XMAS scan (FIN + PSH + URG)
        if f["FIN"] and f["PSH"] and f["URG"]:
            alerts.append(
                Alert(
                    timestamp=pkt.timestamp,
                    rule_id="TCP-FLAG-002",
                    severity="HIGH",
                    title="TCP XMAS Flag Combination Detected",
                    src_ip=pkt.src_ip,
                    dst_ip=pkt.dst_ip,
                    protocol="TCP",
                    src_port=pkt.src_port,
                    dst_port=pkt.dst_port,
                    details=f"Flags set: {pkt.tcp_flags_str}.",
                )
            )

        # 3. Illegal SYN+FIN or SYN+RST
        if (f["SYN"] and f["FIN"]) or (f["SYN"] and f["RST"]):
            alerts.append(
                Alert(
                    timestamp=pkt.timestamp,
                    rule_id="TCP-FLAG-003",
                    severity="HIGH",
                    title="Illegal TCP Control Flag Combination",
                    src_ip=pkt.src_ip,
                    dst_ip=pkt.dst_ip,
                    protocol="TCP",
                    src_port=pkt.src_port,
                    dst_port=pkt.dst_port,
                    details=f"Mutually exclusive flags present: {pkt.tcp_flags_str}.",
                )
            )

        return alerts

    def _check_syn_burst(self, pkt: ParsedPacket) -> List[Alert]:
        f = pkt.tcp_flags
        assert f is not None
        if not (f["SYN"] and not f["ACK"]):
            return []

        history = self._syn_times_by_src[pkt.src_ip]
        history.append(pkt.timestamp)

        cutoff = pkt.timestamp - self.window_seconds
        while history and history[0] < cutoff:
            history.popleft()

        if len(history) >= self.syn_burst_threshold and self._can_alert(
            "SCAN-SYN-001", pkt.src_ip, pkt.timestamp
        ):
            return [
                Alert(
                    timestamp=pkt.timestamp,
                    rule_id="SCAN-SYN-001",
                    severity="HIGH",
                    title="High-Rate TCP SYN Burst",
                    src_ip=pkt.src_ip,
                    dst_ip=pkt.dst_ip,
                    protocol="TCP",
                    src_port=pkt.src_port,
                    dst_port=pkt.dst_port,
                    details=(
                        f"{len(history)} pure SYN packets from {pkt.src_ip} "
                        f"within {self.window_seconds}s."
                    ),
                )
            ]
        return []

    def _check_port_sweep(self, pkt: ParsedPacket) -> List[Alert]:
        history = self._dst_ports_by_src[pkt.src_ip]
        history.append((pkt.timestamp, pkt.dst_port))

        cutoff = pkt.timestamp - self.window_seconds
        while history and history[0][0] < cutoff:
            history.popleft()

        unique_ports = {port for _, port in history}
        if len(unique_ports) >= self.port_scan_threshold and self._can_alert(
            "SCAN-PORT-001", pkt.src_ip, pkt.timestamp
        ):
            sample_ports = sorted(unique_ports)[:10]
            return [
                Alert(
                    timestamp=pkt.timestamp,
                    rule_id="SCAN-PORT-001",
                    severity="MEDIUM",
                    title="Horizontal/Vertical Port Sweep Detected",
                    src_ip=pkt.src_ip,
                    dst_ip=pkt.dst_ip,
                    protocol=pkt.protocol,
                    src_port=pkt.src_port,
                    dst_port=pkt.dst_port,
                    details=(
                        f"{pkt.src_ip} probed {len(unique_ports)} distinct destination ports "
                        f"in {self.window_seconds}s (sample: {sample_ports})."
                    ),
                )
            ]
        return []