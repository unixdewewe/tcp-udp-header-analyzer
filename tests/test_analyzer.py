import socket
import struct
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from analyzer.decoders import decode_ethernet_ipv4
from analyzer.detector import AnomalyDetector
from analyzer.live_capture import list_interfaces, resolve_interface
from analyzer.pcap_reader import read_pcap


def build_eth_ipv4_frame(
    src_ip: str, dst_ip: str, proto: int, transport_payload: bytes, ihl: int = 5
) -> bytes:
    eth_hdr = b"\xaa\xbb\xcc\xdd\xee\xff" + b"\x11\x22\x33\x44\x55\x66" + struct.pack("!H", 0x0800)
    ip_hdr_len = ihl * 4
    options = b"\x00" * (ip_hdr_len - 20)
    total_len = ip_hdr_len + len(transport_payload)
    ver_ihl = (4 << 4) | ihl
    ip_hdr = (
        struct.pack(
            "!BBHHHBBH4s4s",
            ver_ihl,
            0,
            total_len,
            1234,
            0,
            64,
            proto,
            0,
            socket.inet_aton(src_ip),
            socket.inet_aton(dst_ip),
        )
        + options
    )
    return eth_hdr + ip_hdr + transport_payload


def build_tcp_segment(
    src_port: int, dst_port: int, flags: int, data_offset: int = 5, payload: bytes = b""
) -> bytes:
    tcp_hdr_len = data_offset * 4
    options = b"\x00" * (tcp_hdr_len - 20)
    hdr = (
        struct.pack(
            "!HHIIBBHHH",
            src_port,
            dst_port,
            1000,
            0,
            data_offset << 4,
            flags,
            65535,
            0,
            0,
        )
        + options
    )
    return hdr + payload


def build_udp_datagram(src_port: int, dst_port: int, payload: bytes, override_len=None) -> bytes:
    udp_len = override_len if override_len is not None else (8 + len(payload))
    return struct.pack("!HHHH", src_port, dst_port, udp_len, 0) + payload


class TestTcpUdpAnalyzer(unittest.TestCase):
    def test_variable_ip_and_tcp_headers(self):
        tcp_seg = build_tcp_segment(44444, 443, flags=0x18, data_offset=6, payload=b"hello")
        frame = build_eth_ipv4_frame("10.0.0.5", "10.0.0.10", 6, tcp_seg, ihl=6)

        pkt, alerts = decode_ethernet_ipv4(100.0, frame)
        self.assertEqual(alerts, [])
        self.assertIsNotNone(pkt)
        assert pkt is not None
        self.assertEqual(pkt.ip_header_len, 24)
        self.assertEqual(pkt.transport_header_len, 24)
        self.assertEqual(pkt.payload_len, 5)
        self.assertEqual(pkt.tcp_flags_str, "PSH|ACK")

    def test_xmas_and_null_flags_detected(self):
        detector = AnomalyDetector()

        xmas_frame = build_eth_ipv4_frame(
            "192.168.1.50", "192.168.1.1", 6, build_tcp_segment(50000, 22, flags=0x29)
        )
        pkt, _ = decode_ethernet_ipv4(1.0, xmas_frame)
        assert pkt is not None
        alerts = detector.inspect(pkt)
        self.assertTrue(any(a.rule_id == "TCP-FLAG-002" for a in alerts))

        null_frame = build_eth_ipv4_frame(
            "192.168.1.50", "192.168.1.1", 6, build_tcp_segment(50001, 80, flags=0x00)
        )
        pkt2, _ = decode_ethernet_ipv4(2.0, null_frame)
        assert pkt2 is not None
        alerts2 = detector.inspect(pkt2)
        self.assertTrue(any(a.rule_id == "TCP-FLAG-001" for a in alerts2))

    def test_udp_length_mismatch_alert(self):
        udp_dgram = build_udp_datagram(5353, 53, payload=b"abcd", override_len=20)
        frame = build_eth_ipv4_frame("10.1.1.2", "10.1.1.1", 17, udp_dgram)
        pkt, alerts = decode_ethernet_ipv4(5.0, frame)
        self.assertIsNotNone(pkt)
        self.assertTrue(any(a.rule_id == "HDR-UDP-002" for a in alerts))

    def test_sliding_window_port_sweep(self):
        detector = AnomalyDetector(window_seconds=5.0, port_scan_threshold=5, syn_burst_threshold=50)
        triggered = []
        for idx, port in enumerate(range(20, 25)):
            frame = build_eth_ipv4_frame(
                "172.16.0.99", "172.16.0.1", 6, build_tcp_segment(40000 + idx, port, flags=0x02)
            )
            pkt, _ = decode_ethernet_ipv4(10.0 + idx * 0.5, frame)
            assert pkt is not None
            triggered.extend(detector.inspect(pkt))

        self.assertTrue(any(a.rule_id == "SCAN-PORT-001" for a in triggered))


class _FakeIfaces(dict):
    def reload(self) -> None:
        return None


def _sample_ifaces() -> _FakeIfaces:
    wifi = SimpleNamespace(
        name="Intel(R) Dual Band Wireless-AC 8265",
        description="Intel(R) Dual Band Wireless-AC 8265",
        ip="192.168.1.178",
        ip6="fe80::240f:211e:3fb7:ced2",
        mac="00:11:22:33:44:55",
        index="9",
    )
    vpn = SimpleNamespace(
        name="TAP-Windows Adapter V9 for OpenVPN",
        description="TAP-Windows Adapter V9",
        ip="10.10.14.32",
        ip6="",
        mac="00:ff:71:b0:37:af",
        index="14",
    )
    ifaces = _FakeIfaces()
    ifaces[r"\Device\NPF_{11111111-2222-3333-4444-555555555555}"] = wifi
    ifaces[r"\Device\NPF_{AAAAAAAA-BBBB-CCCC-DDDD-EEEEEEEEEEEE}"] = vpn
    return ifaces


class TestInterfaceResolver(unittest.TestCase):
    def _fake_scapy_module(self, ifaces: _FakeIfaces):
        return SimpleNamespace(conf=SimpleNamespace(ifaces=ifaces))

    def test_list_interfaces_formats_entries(self):
        ifaces = _sample_ifaces()
        with patch.dict("sys.modules", {"scapy.all": self._fake_scapy_module(ifaces)}):
            entries = list_interfaces()

        self.assertEqual(len(entries), 2)
        self.assertTrue(any("192.168.1.178" in e and "idx=9" in e for e in entries))
        self.assertTrue(any("10.10.14.32" in e and "idx=14" in e for e in entries))

    def test_resolve_interface_by_name_ip_mac_index_and_truncated_prefix(self):
        ifaces = _sample_ifaces()
        expected_wifi = ifaces[r"\Device\NPF_{11111111-2222-3333-4444-555555555555}"]
        expected_vpn = ifaces[r"\Device\NPF_{AAAAAAAA-BBBB-CCCC-DDDD-EEEEEEEEEEEE}"]

        with patch.dict("sys.modules", {"scapy.all": self._fake_scapy_module(ifaces)}):
            self.assertIs(resolve_interface("Intel(R) Dual Band Wireless-AC 8265"), expected_wifi)
            self.assertIs(resolve_interface("192.168.1.178"), expected_wifi)
            self.assertIs(resolve_interface("00:11:22:33:44:55"), expected_wifi)
            self.assertIs(resolve_interface("9"), expected_wifi)
            self.assertIs(resolve_interface("TAP-Windows Adapter V9 for OpenV_"), expected_vpn)
            self.assertIs(resolve_interface("10.10.14.32"), expected_vpn)

    def test_resolve_interface_invalid_raises_value_error(self):
        ifaces = _sample_ifaces()
        with patch.dict("sys.modules", {"scapy.all": self._fake_scapy_module(ifaces)}):
            with self.assertRaises(ValueError) as ctx:
                resolve_interface("nonexistent-adapter-999")

        msg = str(ctx.exception)
        self.assertIn("nonexistent-adapter-999", msg)
        self.assertIn("192.168.1.178", msg)


def _pad32(data: bytes) -> bytes:
    rem = len(data) % 4
    if rem == 0:
        return data
    return data + (b"\x00" * (4 - rem))


def _make_pcapng_block(block_type: int, body: bytes, endian: str = "<") -> bytes:
    padded_body = _pad32(body)
    total_len = 12 + len(padded_body)
    return (
        struct.pack(f"{endian}II", block_type, total_len)
        + padded_body
        + struct.pack(f"{endian}I", total_len)
    )


def _make_shb(endian: str = "<", major: int = 1, minor: int = 0, section_len: int = -1) -> bytes:
    body = struct.pack(f"{endian}IHHq", 0x1A2B3C4D, major, minor, section_len)
    return _make_pcapng_block(0x0A0D0D0A, body, endian=endian)


def _make_idb(
    link_type: int = 1,
    snaplen: int = 65535,
    tsresol_byte: int | None = None,
    endian: str = "<",
) -> bytes:
    body = bytearray(struct.pack(f"{endian}HHI", link_type, 0, snaplen))
    if tsresol_byte is not None:
        opt = _pad32(struct.pack(f"{endian}HHB", 9, 1, tsresol_byte))
        body.extend(opt)
        body.extend(struct.pack(f"{endian}HH", 0, 0))
    return _make_pcapng_block(0x00000001, bytes(body), endian=endian)


def _make_epb(
    iface_id: int,
    ticks: int,
    frame_bytes: bytes,
    orig_len: int | None = None,
    endian: str = "<",
) -> bytes:
    ts_high = (ticks >> 32) & 0xFFFFFFFF
    ts_low = ticks & 0xFFFFFFFF
    cap_len = len(frame_bytes)
    real_orig_len = orig_len if orig_len is not None else cap_len
    header_fields = struct.pack(f"{endian}IIIII", iface_id, ts_high, ts_low, cap_len, real_orig_len)
    return _make_pcapng_block(0x00000006, header_fields + frame_bytes, endian=endian)


class TestPcapngReader(unittest.TestCase):
    def test_pcapng_little_endian_default_and_nanosecond_resolution(self):
        frame1 = build_eth_ipv4_frame(
            "10.0.0.1", "10.0.0.2", 6, build_tcp_segment(12345, 80, flags=0x02)
        )
        frame2 = build_eth_ipv4_frame(
            "10.0.0.2", "10.0.0.1", 17, build_udp_datagram(53, 5353, b"dns")
        )

        stream = (
            _make_shb(endian="<")
            + _make_idb(link_type=1, tsresol_byte=None, endian="<")
            + _make_idb(link_type=1, tsresol_byte=9, endian="<")
            + _make_epb(iface_id=0, ticks=1_500_000, frame_bytes=frame1, endian="<")
            + _make_epb(iface_id=1, ticks=2_500_000_000, frame_bytes=frame2, endian="<")
        )

        with tempfile.TemporaryDirectory() as tmpdir:
            pcapng_path = Path(tmpdir) / "sample_le.pcapng"
            pcapng_path.write_bytes(stream)
            records = list(read_pcap(pcapng_path))

        self.assertEqual(len(records), 2)
        self.assertAlmostEqual(records[0][0], 1.5, places=6)
        self.assertEqual(records[0][2], frame1)
        self.assertAlmostEqual(records[1][0], 2.5, places=9)
        self.assertEqual(records[1][2], frame2)

    def test_pcapng_big_endian_and_base2_resolution(self):
        frame = build_eth_ipv4_frame(
            "192.168.10.5", "192.168.10.1", 6, build_tcp_segment(5000, 443, flags=0x10)
        )

        ticks_64 = (1 << 32) + 5
        expected_ts = ticks_64 * (2.0 ** (-4))

        stream = (
            _make_shb(endian=">")
            + _make_idb(link_type=1, tsresol_byte=0x84, endian=">")
            + _make_epb(iface_id=0, ticks=ticks_64, frame_bytes=frame, endian=">")
        )

        with tempfile.TemporaryDirectory() as tmpdir:
            pcapng_path = Path(tmpdir) / "sample_be.pcapng"
            pcapng_path.write_bytes(stream)
            records = list(read_pcap(pcapng_path))

        self.assertEqual(len(records), 1)
        self.assertAlmostEqual(records[0][0], expected_ts, places=6)
        self.assertEqual(records[0][2], frame)


if __name__ == "__main__":
    unittest.main()