import asyncio
import csv
import hashlib
import json
import os
import sqlite3
import statistics
import sys
from collections.abc import Callable, Iterable, Iterator
from dataclasses import asdict, dataclass
from datetime import datetime
from pathlib import Path
from typing import Any, cast

from pyshark.capture.file_capture import FileCapture


def _data_dir() -> Path:
    if getattr(sys, "frozen", False):  # running as a packaged exe
        d = Path(os.environ.get("LOCALAPPDATA") or Path.home()) / "CaptureAnalyzer"
        d.mkdir(parents=True, exist_ok=True)
        return d
    return Path(__file__).parent


DATA_DIR = _data_dir()
DB_PATH = DATA_DIR / "analysis_history.db"
EXPORT_DIR = Path("exports")
BATCH_SIZE = 1000
MAX_FIELDS_PER_LAYER = 200  # cap on fields returned per layer

# --- Anomaly detection thresholds -> can be updated to fit realistic conditions, currently tuned so some errors would show in original ~50 packet tester
SCAN_MIN_PORTS = 20  # one source hitting this many ports on one host
SWEEP_MIN_HOSTS = 20  # one source hitting one port on this many hosts
CHATTY_SHARE = 0.50  # a source responsible for this share of all packets...
CHATTY_MIN_PACKETS = 100  # ...as long as it also sent at least this many
BURST_SIGMA = 3.0  # a second is a burst if packets/sec > mean + N * stddev
BURST_MIN_PPS = 50  # ...and also above this absolute rate
BURST_MIN_SECONDS = 10  # need at least this many seconds of data to judge

SCHEMA = """
CREATE TABLE IF NOT EXISTS captures (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    file_name     TEXT    NOT NULL,
    file_path     TEXT    NOT NULL,
    sha256        TEXT    NOT NULL,
    analyzed_at   TEXT    NOT NULL,
    total_packets INTEGER NOT NULL DEFAULT 0,
    total_bytes   INTEGER NOT NULL DEFAULT 0,
    note          TEXT
);

CREATE TABLE IF NOT EXISTS packets (
    capture_id  INTEGER NOT NULL REFERENCES captures(id) ON DELETE CASCADE,
    number      INTEGER NOT NULL,
    timestamp   TEXT    NOT NULL,
    protocol    TEXT    NOT NULL,
    source      TEXT    NOT NULL,
    destination TEXT    NOT NULL,
    length      INTEGER NOT NULL,
    transport   TEXT,
    src_port    INTEGER,
    dst_port    INTEGER,
    PRIMARY KEY (capture_id, number)
);

CREATE INDEX IF NOT EXISTS idx_captures_sha256 ON captures(sha256);
CREATE INDEX IF NOT EXISTS idx_packets_protocol ON packets(capture_id, protocol);

CREATE TABLE IF NOT EXISTS tags (
    capture_id INTEGER NOT NULL REFERENCES captures(id) ON DELETE CASCADE,
    tag        TEXT    NOT NULL,
    PRIMARY KEY (capture_id, tag)
);
"""

# Columns added after the first release; used to upgrade existing databases.
MIGRATIONS = {
    "packets": {
        "transport": "TEXT",
        "src_port": "INTEGER",
        "dst_port": "INTEGER",
    },
    "captures": {
        "note": "TEXT",
    },
}


@dataclass
class PacketInfo:
    number: int
    timestamp: str
    protocol: str
    source: str
    destination: str
    length: int
    transport: str = ""
    src_port: int | None = None
    dst_port: int | None = None


@dataclass
class Finding:
    severity: str  # "high" | "medium" | "low"
    kind: str
    description: str


def analyze_packet(pkt: Any, number: int) -> PacketInfo:
    """Extract useful information from a PyShark packet."""

    ip_layer = getattr(pkt, "ip", None)
    ipv6_layer = getattr(pkt, "ipv6", None)

    network_layer = ip_layer or ipv6_layer

    transport = ""
    src_port: int | None = None
    dst_port: int | None = None
    for name in ("tcp", "udp"):
        layer = getattr(pkt, name, None)
        if layer is not None:
            transport = name.upper()
            try:
                src_port = int(layer.srcport)
                dst_port = int(layer.dstport)
            except (AttributeError, ValueError):
                pass
            break

    return PacketInfo(
        number=number,
        timestamp=str(pkt.sniff_time),
        protocol=str(pkt.highest_layer),
        source=getattr(network_layer, "src", "N/A"),
        destination=getattr(network_layer, "dst", "N/A"),
        length=int(pkt.length),
        transport=transport,
        src_port=src_port,
        dst_port=dst_port,
    )


class AnalysisStore:
    """SQLite-backed storage for past capture analyses."""

    def __init__(self, db_path: Path = DB_PATH) -> None:
        self.conn = sqlite3.connect(db_path, check_same_thread=False)
        self.conn.row_factory = sqlite3.Row
        self.conn.execute("PRAGMA foreign_keys = ON")
        self.conn.executescript(SCHEMA)
        self._migrate()

    def _migrate(self) -> None:
        """Add columns introduced after the first release to older databases."""
        for table, columns in MIGRATIONS.items():
            existing = {
                row["name"] for row in self.conn.execute(f"PRAGMA table_info({table})")
            }
            for column, col_type in columns.items():
                if column not in existing:
                    self.conn.execute(
                        f"ALTER TABLE {table} ADD COLUMN {column} {col_type}"
                    )
        self.conn.commit()

    def close(self) -> None:
        self.conn.close()

    def create_capture(
        self, path: Path, sha256: str, file_name: str | None = None
    ) -> int:
        cur = self.conn.execute(
            "INSERT INTO captures (file_name, file_path, sha256, analyzed_at) "
            "VALUES (?, ?, ?, ?)",
            (
                file_name or path.name,
                str(path.resolve()),
                sha256,
                datetime.now().isoformat(timespec="seconds"),
            ),
        )
        return cast(int, cur.lastrowid)

    def add_packets(self, capture_id: int, packets: list[PacketInfo]) -> None:
        self.conn.executemany(
            "INSERT INTO packets (capture_id, number, timestamp, protocol, source, "
            "destination, length, transport, src_port, dst_port) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            [
                (
                    capture_id,
                    p.number,
                    p.timestamp,
                    p.protocol,
                    p.source,
                    p.destination,
                    p.length,
                    p.transport,
                    p.src_port,
                    p.dst_port,
                )
                for p in packets
            ],
        )

    def finish_capture(self, capture_id: int) -> None:
        """Compute totals from stored packets and commit the transaction."""
        self.conn.execute(
            "UPDATE captures SET "
            "total_packets = (SELECT COUNT(*) FROM packets WHERE capture_id = ?), "
            "total_bytes   = (SELECT COALESCE(SUM(length), 0) FROM packets WHERE capture_id = ?) "
            "WHERE id = ?",
            (capture_id, capture_id, capture_id),
        )
        self.conn.commit()

    def rollback(self) -> None:
        self.conn.rollback()

    def delete_capture(self, capture_id: int) -> bool:
        cur = self.conn.execute("DELETE FROM captures WHERE id = ?", (capture_id,))
        self.conn.commit()
        return cur.rowcount > 0

    def find_by_hash(self, sha256: str) -> sqlite3.Row | None:
        return self.conn.execute(
            "SELECT * FROM captures WHERE sha256 = ? ORDER BY id DESC LIMIT 1",
            (sha256,),
        ).fetchone()

    def list_captures(self) -> list[sqlite3.Row]:
        return self.conn.execute("SELECT * FROM captures ORDER BY id DESC").fetchall()

    def get_capture(self, capture_id: int) -> sqlite3.Row | None:
        return self.conn.execute(
            "SELECT * FROM captures WHERE id = ?", (capture_id,)
        ).fetchone()

    def protocol_summary(self, capture_id: int) -> list[sqlite3.Row]:
        return self.conn.execute(
            "SELECT protocol, COUNT(*) AS packets, SUM(length) AS bytes "
            "FROM packets WHERE capture_id = ? "
            "GROUP BY protocol ORDER BY packets DESC",
            (capture_id,),
        ).fetchall()

    def iter_packets(self, capture_id: int) -> Iterator[sqlite3.Row]:
        cur = self.conn.execute(
            "SELECT number, timestamp, protocol, source, destination, length, "
            "transport, src_port, dst_port FROM packets WHERE capture_id = ? ORDER BY number",
            (capture_id,),
        )
        yield from cur

    def hosts(self, capture_id: int) -> set[str]:
        rows = self.conn.execute(
            "SELECT source AS h FROM packets WHERE capture_id = ? "
            "UNION SELECT destination FROM packets WHERE capture_id = ?",
            (capture_id, capture_id),
        )
        return {r["h"] for r in rows if r["h"] != "N/A"}

    def top_hosts(self, capture_id: int, limit: int = 5) -> list[sqlite3.Row]:
        """Hosts ranked by bytes sent + received (pass limit=-1 for all hosts)."""
        return self.conn.execute(
            "SELECT host, SUM(pkts) AS packets, SUM(bytes) AS bytes FROM ("
            "SELECT source AS host, COUNT(*) AS pkts, SUM(length) AS bytes FROM packets "
            "WHERE capture_id = ? AND source != 'N/A' GROUP BY source "
            "UNION ALL "
            "SELECT destination, COUNT(*), SUM(length) FROM packets "
            "WHERE capture_id = ? AND destination != 'N/A' GROUP BY destination"
            ") GROUP BY host ORDER BY bytes DESC LIMIT ?",
            (capture_id, capture_id, limit),
        ).fetchall()

    def top_conversations(self, capture_id: int, limit: int = 5) -> list[sqlite3.Row]:
        """Host pairs ranked by bytes, treating A->B and B->A as one conversation."""
        return self.conn.execute(
            "SELECT MIN(source, destination) AS a, MAX(source, destination) AS b, "
            "COUNT(*) AS packets, SUM(length) AS bytes FROM packets "
            "WHERE capture_id = ? AND source != 'N/A' AND destination != 'N/A' "
            "GROUP BY a, b ORDER BY bytes DESC LIMIT ?",
            (capture_id, limit),
        ).fetchall()

    @staticmethod
    def _clean_tag(tag: str) -> str:
        return " ".join(tag.strip().lower().split())

    def add_tag(self, capture_id: int, tag: str) -> bool:
        tag = self._clean_tag(tag)
        if not tag:
            return False
        cur = self.conn.execute(
            "INSERT OR IGNORE INTO tags (capture_id, tag) VALUES (?, ?)",
            (capture_id, tag),
        )
        self.conn.commit()
        return cur.rowcount > 0

    def remove_tag(self, capture_id: int, tag: str) -> bool:
        cur = self.conn.execute(
            "DELETE FROM tags WHERE capture_id = ? AND tag = ?",
            (capture_id, self._clean_tag(tag)),
        )
        self.conn.commit()
        return cur.rowcount > 0

    def get_tags(self, capture_id: int) -> list[str]:
        rows = self.conn.execute(
            "SELECT tag FROM tags WHERE capture_id = ? ORDER BY tag", (capture_id,)
        )
        return [r["tag"] for r in rows]

    def tags_by_capture(self) -> dict[int, list[str]]:
        result: dict[int, list[str]] = {}
        for r in self.conn.execute("SELECT capture_id, tag FROM tags ORDER BY tag"):
            result.setdefault(r["capture_id"], []).append(r["tag"])
        return result

    def set_note(self, capture_id: int, note: str | None) -> None:
        self.conn.execute(
            "UPDATE captures SET note = ? WHERE id = ?", (note, capture_id)
        )
        self.conn.commit()

    def copy_metadata(self, from_id: int, to_id: int) -> None:
        """Carry tags and note over when an analysis is re-run."""
        self.conn.execute(
            "INSERT OR IGNORE INTO tags (capture_id, tag) "
            "SELECT ?, tag FROM tags WHERE capture_id = ?",
            (to_id, from_id),
        )
        self.conn.execute(
            "UPDATE captures SET note = (SELECT note FROM captures WHERE id = ?) WHERE id = ?",
            (from_id, to_id),
        )
        self.conn.commit()

    def search_captures(self, term: str) -> list[sqlite3.Row]:
        """Match file name, note, or any tag (case-insensitive substring)."""
        like = f"%{term.strip()}%"
        return self.conn.execute(
            "SELECT DISTINCT c.* FROM captures c "
            "LEFT JOIN tags t ON t.capture_id = c.id "
            "WHERE c.file_name LIKE ? OR c.note LIKE ? OR t.tag LIKE ? "
            "ORDER BY c.id DESC",
            (like, like, like),
        ).fetchall()

    def search_packets(
        self,
        capture_id: int,
        *,
        protocol: str | None = None,
        ip: str | None = None,
        src: str | None = None,
        dst: str | None = None,
        port: int | None = None,
        transport: str | None = None,
        min_length: int | None = None,
        max_length: int | None = None,
        limit: int = 100,
        offset: int = 0,
    ) -> tuple[int, list[sqlite3.Row]]:
        """Filter stored packets. Returns (total matches, one page of rows)."""
        where, params = ["capture_id = ?"], [capture_id]

        def add(clause: str, *values: Any) -> None:
            where.append(clause)
            params.extend(values)

        if protocol:
            add("protocol = ? COLLATE NOCASE", protocol)
        if ip:
            add("(source = ? OR destination = ?)", ip, ip)
        if src:
            add("source = ?", src)
        if dst:
            add("destination = ?", dst)
        if port is not None:
            add("(src_port = ? OR dst_port = ?)", port, port)
        if transport:
            add("transport = ?", transport.upper())
        if min_length is not None:
            add("length >= ?", min_length)
        if max_length is not None:
            add("length <= ?", max_length)

        clause = " AND ".join(where)  # built only from the fixed clauses above
        total = self.conn.execute(
            f"SELECT COUNT(*) FROM packets WHERE {clause}", params
        ).fetchone()[0]
        rows = self.conn.execute(
            "SELECT number, timestamp, protocol, source, destination, length, "
            f"transport, src_port, dst_port FROM packets WHERE {clause} "
            "ORDER BY number LIMIT ? OFFSET ?",
            [*params, limit, offset],
        ).fetchall()
        return total, rows

    def get_packet(self, capture_id: int, number: int) -> sqlite3.Row | None:
        return self.conn.execute(
            "SELECT number, timestamp, protocol, source, destination, length, "
            "transport, src_port, dst_port FROM packets WHERE capture_id = ? AND number = ?",
            (capture_id, number),
        ).fetchone()

    def has_port_data(self, capture_id: int) -> bool:
        row = self.conn.execute(
            "SELECT 1 FROM packets WHERE capture_id = ? AND dst_port IS NOT NULL LIMIT 1",
            (capture_id,),
        ).fetchone()
        return row is not None

    def port_scan_candidates(self, capture_id: int) -> list[sqlite3.Row]:
        return self.conn.execute(
            "SELECT source, destination, COUNT(DISTINCT dst_port) AS n FROM packets "
            "WHERE capture_id = ? AND dst_port IS NOT NULL AND source != 'N/A' "
            "GROUP BY source, destination HAVING n >= ? ORDER BY n DESC LIMIT 10",
            (capture_id, SCAN_MIN_PORTS),
        ).fetchall()

    def host_sweep_candidates(self, capture_id: int) -> list[sqlite3.Row]:
        return self.conn.execute(
            "SELECT source, dst_port, COUNT(DISTINCT destination) AS n FROM packets "
            "WHERE capture_id = ? AND dst_port IS NOT NULL AND source != 'N/A' "
            "GROUP BY source, dst_port HAVING n >= ? ORDER BY n DESC LIMIT 10",
            (capture_id, SWEEP_MIN_HOSTS),
        ).fetchall()

    def top_sources(self, capture_id: int, limit: int = 5) -> list[sqlite3.Row]:
        return self.conn.execute(
            "SELECT source, COUNT(*) AS n FROM packets "
            "WHERE capture_id = ? AND source != 'N/A' "
            "GROUP BY source ORDER BY n DESC LIMIT ?",
            (capture_id, limit),
        ).fetchall()

    def packets_per_second(self, capture_id: int) -> list[sqlite3.Row]:
        # timestamps are stored as "YYYY-MM-DD HH:MM:SS.ffffff"; first 19 chars = second
        return self.conn.execute(
            "SELECT substr(timestamp, 1, 19) AS sec, COUNT(*) AS n FROM packets "
            "WHERE capture_id = ? GROUP BY sec ORDER BY sec",
            (capture_id,),
        ).fetchall()


def sha256_of_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def detect_anomalies(
    store: AnalysisStore, capture_id: int
) -> tuple[list[Finding], list[str]]:
    """Run simple Heuristic Checks Only. Returns (findings, notes about skipped checks)."""
    findings: list[Finding] = []
    notes: list[str] = []

    capture = store.get_capture(capture_id)
    total = capture["total_packets"] if capture else 0

    # Port scans / host sweeps (need TCP/UDP port data)
    if store.has_port_data(capture_id):
        for r in store.port_scan_candidates(capture_id):
            findings.append(
                Finding(
                    "high",
                    "Possible port scan",
                    f"{r['source']} contacted {r['n']} different ports on {r['destination']}",
                )
            )
        for r in store.host_sweep_candidates(capture_id):
            findings.append(
                Finding(
                    "medium",
                    "Possible host sweep",
                    f"{r['source']} contacted port {r['dst_port']} on {r['n']} different hosts",
                )
            )
    else:
        notes.append(
            "No TCP/UDP port data stored for this analysis, so scan checks were skipped "
            "(older analyses can be re-analyzed to enable them)."
        )

    # Chatty hosts
    if total:
        for r in store.top_sources(capture_id, limit=3):
            share = r["n"] / total
            if r["n"] >= CHATTY_MIN_PACKETS and share >= CHATTY_SHARE:
                findings.append(
                    Finding(
                        "low",
                        "Chatty host",
                        f"{r['source']} sent {r['n']} packets ({share:.0%} of the capture)",
                    )
                )

    # Traffic bursts
    per_second = store.packets_per_second(capture_id)
    if len(per_second) >= BURST_MIN_SECONDS:
        counts = [r["n"] for r in per_second]
        threshold = max(
            statistics.fmean(counts) + BURST_SIGMA * statistics.pstdev(counts),
            BURST_MIN_PPS,
        )
        bursts = sorted(
            (r for r in per_second if r["n"] > threshold),
            key=lambda r: r["n"],
            reverse=True,
        )
        for r in bursts[:5]:
            findings.append(
                Finding(
                    "medium",
                    "Traffic burst",
                    f"{r['n']} packets at {r['sec']} (burst threshold ~{threshold:.0f} packets/sec)",
                )
            )
    else:
        notes.append("Capture is too short for burst detection.")

    return findings, notes


def print_summary(store: AnalysisStore, capture_id: int) -> None:
    capture = store.get_capture(capture_id)
    if capture is None:
        print(f"No saved analysis with ID {capture_id}.")
        return

    print(f"\n=== Analysis #{capture['id']}: {capture['file_name']} ===")
    print(f"Analyzed at   : {capture['analyzed_at']}")
    print(f"Original path : {capture['file_path']}")
    print(f"Total packets : {capture['total_packets']}")
    print(f"Total bytes   : {capture['total_bytes']}")
    tags = store.get_tags(capture_id)
    if tags:
        print(f"Tags          : {', '.join(tags)}")
    if capture["note"]:
        print(f"Note          : {capture['note']}")
    print("\nProtocol breakdown:")
    for row in store.protocol_summary(capture_id):
        print(
            f"  {row['protocol']:<15} {row['packets']:>8} packets  {row['bytes']:>12} bytes"
        )
    print_top_talkers(store, capture_id)


def print_top_talkers(store: AnalysisStore, capture_id: int, limit: int = 5) -> None:
    hosts = store.top_hosts(capture_id, limit)
    if hosts:
        print("\nTop talkers (sent + received):")
        for r in hosts:
            print(f"  {r['host']:<40}{r['packets']:>8} packets  {r['bytes']:>12} bytes")

    conversations = store.top_conversations(capture_id, limit)
    if conversations:
        print("\nTop conversations:")
        for r in conversations:
            print(
                f"  {r['a']} <-> {r['b']}: {r['packets']} packets, {r['bytes']} bytes"
            )


def print_findings(store: AnalysisStore, capture_id: int) -> None:
    if store.get_capture(capture_id) is None:
        print(f"No saved analysis with ID {capture_id}.")
        return

    findings, notes = detect_anomalies(store, capture_id)
    order = {"high": 0, "medium": 1, "low": 2}

    print(f"\n--- Anomaly checks for analysis #{capture_id} ---")
    if findings:
        for f in sorted(findings, key=lambda x: order[x.severity]):
            print(f"  [{f.severity.upper():<6}] {f.kind}: {f.description}")
    else:
        print("  No anomalies flagged.")
    for note in notes:
        print(f"  Note: {note}")
    print("  (Heuristic Checks Only)")


def _delta(a: int, b: int) -> str:
    diff = b - a
    if a == 0:
        return f"{diff:+d}" if diff else "0"
    return f"{diff:+d} ({diff / a:+.0%})"


def print_comparison(store: AnalysisStore, id_a: int, id_b: int) -> None:
    a, b = store.get_capture(id_a), store.get_capture(id_b)
    if a is None or b is None:
        missing = id_a if a is None else id_b
        print(f"No saved analysis with ID {missing}.")
        return

    print(
        f"\n=== Comparing #{id_a} ({a['file_name']}) -> #{id_b} ({b['file_name']}) ==="
    )
    print(
        f"Packets : {a['total_packets']} -> {b['total_packets']}  "
        f"{_delta(a['total_packets'], b['total_packets'])}"
    )
    print(
        f"Bytes   : {a['total_bytes']} -> {b['total_bytes']}  "
        f"{_delta(a['total_bytes'], b['total_bytes'])}"
    )

    proto_a = {r["protocol"]: r["packets"] for r in store.protocol_summary(id_a)}
    proto_b = {r["protocol"]: r["packets"] for r in store.protocol_summary(id_b)}
    protocols = sorted(
        set(proto_a) | set(proto_b),
        key=lambda p: max(proto_a.get(p, 0), proto_b.get(p, 0)),
        reverse=True,
    )

    print(f"\n{'Protocol':<15}{'#' + str(id_a):>10}{'#' + str(id_b):>10}   Change")
    for p in protocols:
        pa, pb = proto_a.get(p, 0), proto_b.get(p, 0)
        tag = "  (new)" if pa == 0 else "  (gone)" if pb == 0 else ""
        print(f"{p:<15}{pa:>10}{pb:>10}   {_delta(pa, pb)}{tag}")

    hosts_a, hosts_b = store.hosts(id_a), store.hosts(id_b)
    only_a, only_b = sorted(hosts_a - hosts_b), sorted(hosts_b - hosts_a)
    print(f"\nHosts in both: {len(hosts_a & hosts_b)}")
    print(
        f"Only in #{id_a}: {len(only_a)}"
        + (f"  e.g. {', '.join(only_a[:10])}" if only_a else "")
    )
    print(
        f"Only in #{id_b}: {len(only_b)}"
        + (f"  e.g. {', '.join(only_b[:10])}" if only_b else "")
    )

    bytes_a = {r["host"]: r["bytes"] for r in store.top_hosts(id_a, limit=-1)}
    bytes_b = {r["host"]: r["bytes"] for r in store.top_hosts(id_b, limit=-1)}
    changes = sorted(
        set(bytes_a) | set(bytes_b),
        key=lambda h: abs(bytes_b.get(h, 0) - bytes_a.get(h, 0)),
        reverse=True,
    )[:5]
    if changes:
        print("\nBiggest host traffic changes (bytes, sent + received):")
        for h in changes:
            ba, bb = bytes_a.get(h, 0), bytes_b.get(h, 0)
            print(f"  {h:<40}{ba:>12} -> {bb:<12} {_delta(ba, bb)}")


class PacketDetailError(Exception):
    """Raised when a packet's full detail can't be loaded."""


def get_packet_detail(
    store: AnalysisStore, capture_id: int, number: int
) -> dict[str, Any]:
    """Re-read one packet from the original capture file and dump every layer's fields."""
    capture = store.get_capture(capture_id)
    stored = store.get_packet(capture_id, number)
    if capture is None or stored is None:
        raise PacketDetailError("Packet not found.")

    path = Path(capture["file_path"])
    if not path.is_file():
        raise PacketDetailError(f"The original capture file is no longer at {path}.")

    loop = asyncio.new_event_loop()
    asyncio.set_event_loop(loop)
    cap = None
    try:
        # frame.number keeps its original numbering even when a display filter is applied
        cap = FileCapture(
            input_file=str(path),
            display_filter=f"frame.number == {int(number)}",
            keep_packets=False,
            eventloop=loop,
        )
        pkt = None
        for pkt in cast(Iterable[Any], cap):
            break
        if pkt is None:
            raise PacketDetailError("Packet not found in the capture file.")
        if (
            str(pkt.sniff_time) != stored["timestamp"]
            or int(pkt.length) != stored["length"]
        ):
            raise PacketDetailError(
                "The capture file no longer matches the stored analysis."
            )

        layers = []
        for layer in pkt.layers:
            fields: dict[str, str] = {}
            for name in list(getattr(layer, "field_names", []))[:MAX_FIELDS_PER_LAYER]:
                try:
                    value = layer.get_field(name)
                except Exception:  # noqa: BLE001
                    value = None
                if value is not None:
                    fields[name] = str(value)[:500]
            layers.append({"layer": str(layer.layer_name), "fields": fields})  # type: ignore
        return {"summary": dict(stored), "layers": layers}
    finally:
        if cap is not None:
            try:
                cap.close()  # type: ignore
            except Exception:  # noqa: BLE001, S110
                pass
        asyncio.set_event_loop(None)
        loop.close()


def capture_overview(store: AnalysisStore, capture_id: int) -> dict[str, Any] | None:
    capture = store.get_capture(capture_id)
    if capture is None:
        return None
    return {
        "capture": dict(capture),
        "tags": store.get_tags(capture_id),
        "protocols": [dict(r) for r in store.protocol_summary(capture_id)],
        "top_hosts": [dict(r) for r in store.top_hosts(capture_id, 10)],
        "top_conversations": [dict(r) for r in store.top_conversations(capture_id, 10)],
    }


def compare_analyses(
    store: AnalysisStore, id_a: int, id_b: int
) -> dict[str, Any] | None:
    """Comparison as plain data (used by the API; print_comparison is the CLI version)."""
    a, b = store.get_capture(id_a), store.get_capture(id_b)
    if a is None or b is None:
        return None

    proto_a = {r["protocol"]: r["packets"] for r in store.protocol_summary(id_a)}
    proto_b = {r["protocol"]: r["packets"] for r in store.protocol_summary(id_b)}
    protocols = sorted(
        (
            {"protocol": p, "a": proto_a.get(p, 0), "b": proto_b.get(p, 0)}
            for p in set(proto_a) | set(proto_b)
        ),
        key=lambda r: max(r["a"], r["b"]),
        reverse=True,
    )

    bytes_a = {r["host"]: r["bytes"] for r in store.top_hosts(id_a, limit=-1)}
    bytes_b = {r["host"]: r["bytes"] for r in store.top_hosts(id_b, limit=-1)}
    host_changes = sorted(
        (
            {"host": h, "a": bytes_a.get(h, 0), "b": bytes_b.get(h, 0)}
            for h in set(bytes_a) | set(bytes_b)
        ),
        key=lambda r: abs(r["b"] - r["a"]),
        reverse=True,
    )[:10]

    only_a, only_b = set(bytes_a) - set(bytes_b), set(bytes_b) - set(bytes_a)
    return {
        "a": dict(a),
        "b": dict(b),
        "protocols": protocols,
        "host_changes": host_changes,
        "hosts_in_both": len(set(bytes_a) & set(bytes_b)),
        "only_a": sorted(only_a)[:20],
        "only_b": sorted(only_b)[:20],
        "only_a_count": len(only_a),
        "only_b_count": len(only_b),
    }


def export_analysis(
    store: AnalysisStore, capture_id: int, fmt: str, out_path: Path
) -> bool:
    capture = store.get_capture(capture_id)
    if capture is None:
        print(f"No saved analysis with ID {capture_id}.")
        return False

    out_path.parent.mkdir(parents=True, exist_ok=True)
    columns = [
        "number",
        "timestamp",
        "protocol",
        "source",
        "destination",
        "length",
        "transport",
        "src_port",
        "dst_port",
    ]

    if fmt == "csv":
        with out_path.open("w", newline="", encoding="utf-8") as f:
            writer = csv.writer(f)
            writer.writerow(columns)
            for row in store.iter_packets(capture_id):
                writer.writerow([row[c] for c in columns])
    else:
        findings, notes = detect_anomalies(store, capture_id)
        payload = {  # type: ignore
            "capture": dict(capture),
            "tags": store.get_tags(capture_id),
            "protocols": [dict(r) for r in store.protocol_summary(capture_id)],
            "findings": [asdict(f) for f in findings],
            "notes": notes,
            "packets": [dict(r) for r in store.iter_packets(capture_id)],
        }
        with out_path.open("w", encoding="utf-8") as f:
            json.dump(payload, f, indent=2)

    print(f"Exported analysis #{capture_id} to {out_path.resolve()}")
    return True


def ingest_capture(
    packet_path: Path,
    store: AnalysisStore,
    file_hash: str,
    file_name: str | None = None,
    replaces: int | None = None,
    progress: Callable[[PacketInfo], None] | None = None,
) -> int:
    """Parse a capture with PyShark and store it. Returns the new analysis ID.

    Raises on failure, in which case nothing is saved. If `replaces` is given, that
    older analysis's tags and note are carried over and the old analysis is deleted.
    """
    loop = asyncio.new_event_loop()
    asyncio.set_event_loop(loop)
    cap = None

    try:
        capture_id = store.create_capture(packet_path, file_hash, file_name)
        cap = FileCapture(
            input_file=str(packet_path.resolve()), keep_packets=False, eventloop=loop
        )

        batch: list[PacketInfo] = []
        for number, pkt in enumerate(cast(Iterable[Any], cap), start=1):
            info = analyze_packet(pkt, number)
            batch.append(info)
            if progress:
                progress(info)
            if len(batch) >= BATCH_SIZE:
                store.add_packets(capture_id, batch)
                batch.clear()

        if batch:
            store.add_packets(capture_id, batch)
        store.finish_capture(capture_id)

        if replaces is not None:
            store.copy_metadata(replaces, capture_id)
            store.delete_capture(replaces)
        return capture_id

    except Exception:
        store.rollback()  # discard the partial analysis
        raise

    finally:
        if cap is not None:
            try:
                cap.close()  # type: ignore
            except Exception as error:  # noqa: BLE001
                print(f"Capture cleanup warning: {error}")
        asyncio.set_event_loop(None)
        loop.close()


def run_analysis(packet_path: Path, store: AnalysisStore) -> None:
    file_hash = sha256_of_file(packet_path)

    previous = store.find_by_hash(file_hash)
    if previous is not None:
        print(
            f"\nThis capture was already analyzed on {previous['analyzed_at']} "
            f"(analysis #{previous['id']})."
        )
        answer = input("Re-analyze it anyway? [y/N]: ").strip().lower()
        if answer != "y":
            print_summary(store, previous["id"])
            print_findings(store, previous["id"])
            return

    try:
        print(f"\nLoading capture: {packet_path.resolve()}")
        capture_id = ingest_capture(
            packet_path,
            store,
            file_hash,
            replaces=previous["id"] if previous else None,
            progress=lambda i: print(
                f"Packet: {i.number} | Protocol: {i.protocol} | Length: {i.length}"
            ),
        )
    except Exception as error:  # noqa: BLE001
        print(f"\nCapture analysis failed: {error}")
        return

    print("\nAnalysis saved to history.")
    print_summary(store, capture_id)
    print_findings(store, capture_id)


def show_history(
    store: AnalysisStore,
    captures: list[sqlite3.Row] | None = None,
    empty_message: str = "\nNo saved analyses yet.",
) -> bool:
    if captures is None:
        captures = store.list_captures()
    if not captures:
        print(empty_message)
        return False

    tags = store.tags_by_capture()
    print(
        f"\n{'ID':<5}{'File':<35}{'Analyzed at':<22}{'Packets':>9}{'Bytes':>14}  Tags"
    )
    print("-" * 95)
    for c in captures:
        tag_text = ", ".join(tags.get(c["id"], []))
        print(
            f"{c['id']:<5}{c['file_name'][:33]:<35}{c['analyzed_at']:<22}"
            f"{c['total_packets']:>9}{c['total_bytes']:>14}  {tag_text}"
        )
    return True


def prompt_for_id(action: str) -> int | None:
    raw = input(f"Enter analysis ID to {action}: ").strip()
    if not raw.isdigit():
        print("Please enter a valid numeric ID.")
        return None
    return int(raw)


def handle_export(store: AnalysisStore) -> None:
    capture_id = prompt_for_id("export")
    if capture_id is None:
        return

    fmt = input(
        "Format - [c]sv (packets only) or [j]son (summary + findings + packets): "
    )
    fmt = "json" if fmt.strip().lower().startswith("j") else "csv"

    default = EXPORT_DIR / f"analysis_{capture_id}.{fmt}"
    raw = input(f"Output path [{default}]: ").strip().strip('"')
    out_path = Path(raw).expanduser() if raw else default

    export_analysis(store, capture_id, fmt, out_path)


def handle_tags_notes(store: AnalysisStore) -> None:
    if not show_history(store):
        return
    capture_id = prompt_for_id("tag or annotate")
    if capture_id is None:
        return
    if store.get_capture(capture_id) is None:
        print(f"No saved analysis with ID {capture_id}.")
        return

    while True:
        capture = store.get_capture(capture_id)
        tags = store.get_tags(capture_id)
        print(f"\nAnalysis #{capture_id}: {capture['file_name']}")  # type: ignore
        print(f"Tags: {', '.join(tags) if tags else '(none)'}")
        print(f"Note: {capture['note'] or '(none)'}")  # type: ignore

        action = (
            input("[a]dd tags, [r]emove tag, [n]ote (edit/clear), [b]ack: ")
            .strip()
            .lower()
        )
        if action == "a":
            raw = input("Tag(s), comma-separated: ")
            for tag in raw.split(","):
                store.add_tag(capture_id, tag)
        elif action == "r":
            tag = input("Tag to remove: ")
            if not store.remove_tag(capture_id, tag):
                print("That tag isn't on this analysis.")
        elif action == "n":
            note = input("Note (leave blank to clear): ").strip()
            store.set_note(capture_id, note or None)
        elif action in ("b", ""):
            return
        else:
            print("Invalid option.")


def handle_search(store: AnalysisStore) -> None:
    term = input("Search file names, tags and notes (blank lists everything): ")
    results = store.search_captures(term)
    show_history(store, results, empty_message=f"\nNo analyses match '{term.strip()}'.")


def main() -> None:
    store = AnalysisStore()

    try:
        while True:
            print(
                "\n--- Network Capture Analyzer ---\n"
                "1) Analyze a new capture\n"
                "2) List past analyses\n"
                "3) View a past analysis\n"
                "4) Run anomaly checks on a past analysis\n"
                "5) Compare two past analyses\n"
                "6) Export a past analysis (CSV / JSON)\n"
                "7) Delete a past analysis\n"
                "8) Manage tags and notes\n"
                "9) Search history\n"
                "10) Quit"
            )
            choice = input("Select an option: ").strip()

            if choice == "1":
                packet_path = Path(
                    input("Enter path to network capture: ").strip().strip('"')
                ).expanduser()
                if not packet_path.is_file():
                    print(f"Error: Capture file not found: {packet_path}")
                    continue
                run_analysis(packet_path, store)

            elif choice == "2":
                show_history(store)

            elif choice == "3":
                if show_history(store):
                    capture_id = prompt_for_id("view")
                    if capture_id is not None:
                        print_summary(store, capture_id)

            elif choice == "4":
                if show_history(store):
                    capture_id = prompt_for_id("check")
                    if capture_id is not None:
                        print_findings(store, capture_id)

            elif choice == "5":
                if show_history(store):
                    id_a = prompt_for_id("use as the baseline (older)")
                    id_b = prompt_for_id("compare against it (newer)")
                    if id_a is not None and id_b is not None:
                        print_comparison(store, id_a, id_b)

            elif choice == "6":
                if show_history(store):
                    handle_export(store)

            elif choice == "7":
                if show_history(store):
                    capture_id = prompt_for_id("delete")
                    if capture_id is not None:
                        if store.delete_capture(capture_id):
                            print(f"Deleted analysis #{capture_id}.")
                        else:
                            print(f"No saved analysis with ID {capture_id}.")

            elif choice == "8":
                handle_tags_notes(store)

            elif choice == "9":
                handle_search(store)

            elif choice == "10":
                break

            else:
                print("Invalid option.")
    finally:
        store.close()


if __name__ == "__main__":
    main()
