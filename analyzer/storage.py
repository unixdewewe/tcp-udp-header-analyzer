import json
import sqlite3
from pathlib import Path
from typing import Iterable, Optional
from analyzer.models import Alert, ParsedPacket


class StorageSink:
    def __init__(self, db_path: Optional[Path] = None, jsonl_path: Optional[Path] = None):
        self.db_path = db_path
        self.jsonl_path = jsonl_path
        self._conn: Optional[sqlite3.Connection] = None
        self._jsonl_file = None

        if self.db_path:
            self._conn = sqlite3.connect(str(self.db_path))
            self._init_db()

        if self.jsonl_path:
            self._jsonl_file = self.jsonl_path.open("w", encoding="utf-8")

    def _init_db(self) -> None:
        assert self._conn is not None
        cur = self._conn.cursor()
        cur.executescript(
            """
            CREATE TABLE IF NOT EXISTS packets (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp REAL NOT NULL,
                src_ip TEXT NOT NULL,
                dst_ip TEXT NOT NULL,
                protocol TEXT NOT NULL,
                src_port INTEGER NOT NULL,
                dst_port INTEGER NOT NULL,
                ip_header_len INTEGER NOT NULL,
                transport_header_len INTEGER NOT NULL,
                payload_len INTEGER NOT NULL,
                seq_num INTEGER,
                ack_num INTEGER,
                window_size INTEGER,
                tcp_flags_str TEXT,
                udp_declared_len INTEGER,
                checksum INTEGER
            );

            CREATE INDEX IF NOT EXISTS idx_packets_src_ip ON packets(src_ip);
            CREATE INDEX IF NOT EXISTS idx_packets_dst_port ON packets(dst_port);

            CREATE TABLE IF NOT EXISTS alerts (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp REAL NOT NULL,
                rule_id TEXT NOT NULL,
                severity TEXT NOT NULL,
                title TEXT NOT NULL,
                src_ip TEXT NOT NULL,
                dst_ip TEXT NOT NULL,
                protocol TEXT NOT NULL,
                src_port INTEGER,
                dst_port INTEGER,
                details TEXT NOT NULL
            );

            CREATE INDEX IF NOT EXISTS idx_alerts_rule_id ON alerts(rule_id);
            """
        )
        self._conn.commit()

    def write_packet(self, pkt: ParsedPacket) -> None:
        if self._conn:
            self._conn.execute(
                """
                INSERT INTO packets (
                    timestamp, src_ip, dst_ip, protocol, src_port, dst_port,
                    ip_header_len, transport_header_len, payload_len,
                    seq_num, ack_num, window_size, tcp_flags_str,
                    udp_declared_len, checksum
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    pkt.timestamp,
                    pkt.src_ip,
                    pkt.dst_ip,
                    pkt.protocol,
                    pkt.src_port,
                    pkt.dst_port,
                    pkt.ip_header_len,
                    pkt.transport_header_len,
                    pkt.payload_len,
                    pkt.seq_num,
                    pkt.ack_num,
                    pkt.window_size,
                    pkt.tcp_flags_str,
                    pkt.udp_declared_len,
                    pkt.checksum,
                ),
            )

        if self._jsonl_file:
            record = {"record_type": "packet", **pkt.to_dict()}
            self._jsonl_file.write(json.dumps(record) + "\n")

    def write_alerts(self, alerts: Iterable[Alert]) -> None:
        for alert in alerts:
            if self._conn:
                self._conn.execute(
                    """
                    INSERT INTO alerts (
                        timestamp, rule_id, severity, title,
                        src_ip, dst_ip, protocol, src_port, dst_port, details
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        alert.timestamp,
                        alert.rule_id,
                        alert.severity,
                        alert.title,
                        alert.src_ip,
                        alert.dst_ip,
                        alert.protocol,
                        alert.src_port,
                        alert.dst_port,
                        alert.details,
                    ),
                )
            if self._jsonl_file:
                record = {"record_type": "alert", **alert.to_dict()}
                self._jsonl_file.write(json.dumps(record) + "\n")

    def close(self) -> None:
        if self._conn:
            self._conn.commit()
            self._conn.close()
        if self._jsonl_file:
            self._jsonl_file.close()

    def flush(self) -> None:
        if self._conn:
            self._conn.commit()
        if self._jsonl_file:
            self._jsonl_file.flush()