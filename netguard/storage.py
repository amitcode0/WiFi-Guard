import os
import re
import sqlite3
import threading
import time

MAC_PATTERN = re.compile(r"^([0-9a-f]{2}:){5}[0-9a-f]{2}$")

DEFAULT_SETTINGS = {
    "alerts": "1",
    "auto_guard": "0",
    "enforcement": "arp",
    "traffic_monitor": "0",
}

_BOOL_SETTINGS = {"alerts", "auto_guard", "traffic_monitor"}
_CHOICE_SETTINGS = {"enforcement": {"arp", "router"}}


def _normalize_mac(mac):
    value = (mac or "").strip().lower().replace("-", ":")
    return value if MAC_PATTERN.fullmatch(value) else None


def _normalize_days(days):
    try:
        value = int(days)
    except (TypeError, ValueError):
        return None
    return value if 0 < value < 128 else None


def _normalize_minutes(minutes):
    try:
        value = int(minutes)
    except (TypeError, ValueError):
        return None
    return value if 0 <= value < 24 * 60 else None


def default_db_path():
    base = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    return os.environ.get("WIFIGUARD_DB") or os.path.join(base, "wifi_guard.db")


class Store:
    def __init__(self, path=None):
        self.path = path or default_db_path()
        directory = os.path.dirname(os.path.abspath(self.path))
        if directory:
            os.makedirs(directory, exist_ok=True)
        self._guard = threading.RLock()
        self._conn = sqlite3.connect(self.path, check_same_thread=False, timeout=10)
        self._conn.row_factory = sqlite3.Row
        with self._guard:
            self._conn.execute("PRAGMA journal_mode=WAL")
            self._conn.execute("PRAGMA synchronous=NORMAL")
            self._migrate()

    def _migrate(self):
        self._conn.executescript(
            """
            CREATE TABLE IF NOT EXISTS devices (
                mac TEXT PRIMARY KEY,
                ip TEXT,
                hostname TEXT,
                vendor TEXT,
                trusted INTEGER NOT NULL DEFAULT 0,
                first_seen REAL NOT NULL,
                last_seen REAL NOT NULL
            );
            CREATE TABLE IF NOT EXISTS names (
                mac TEXT PRIMARY KEY,
                name TEXT NOT NULL,
                updated_at REAL NOT NULL
            );
            CREATE TABLE IF NOT EXISTS blocks (
                mac TEXT PRIMARY KEY,
                ip TEXT,
                since REAL NOT NULL,
                reason TEXT NOT NULL DEFAULT 'manual',
                method TEXT NOT NULL DEFAULT 'arp'
            );
            CREATE TABLE IF NOT EXISTS schedules (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                mac TEXT NOT NULL,
                label TEXT,
                days INTEGER NOT NULL,
                start_minutes INTEGER NOT NULL,
                end_minutes INTEGER NOT NULL,
                enabled INTEGER NOT NULL DEFAULT 1,
                created_at REAL NOT NULL
            );
            CREATE TABLE IF NOT EXISTS events (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                created_at REAL NOT NULL,
                kind TEXT NOT NULL,
                mac TEXT,
                ip TEXT,
                message TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS settings (
                key TEXT PRIMARY KEY,
                value TEXT NOT NULL
            );
            """
        )
        columns = {
            row["name"] for row in self._conn.execute("PRAGMA table_info(blocks)").fetchall()
        }
        if "method" not in columns:
            self._conn.execute(
                "ALTER TABLE blocks ADD COLUMN method TEXT NOT NULL DEFAULT 'arp'"
            )
        self._conn.commit()

    def close(self):
        with self._guard:
            self._conn.close()

    # -- settings ---------------------------------------------------------

    def get_settings(self):
        settings = dict(DEFAULT_SETTINGS)
        with self._guard:
            rows = self._conn.execute("SELECT key, value FROM settings").fetchall()
        for row in rows:
            if row["key"] in settings:
                settings[row["key"]] = row["value"]
        return settings

    def set_setting(self, key, value):
        if key not in DEFAULT_SETTINGS:
            raise ValueError(f"Unknown setting: {key}")
        if key in _BOOL_SETTINGS:
            text = "1" if str(value).lower() in ("1", "true", "on", "yes") else "0"
        elif key in _CHOICE_SETTINGS:
            text = str(value).lower()
            if text not in _CHOICE_SETTINGS[key]:
                raise ValueError(f"Invalid value for {key}: {value}")
        else:
            text = str(value)
        with self._guard:
            self._conn.execute(
                "INSERT INTO settings (key, value) VALUES (?, ?) "
                "ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                (key, text),
            )
            self._conn.commit()
        return text

    # -- devices and names ------------------------------------------------

    def count_devices(self):
        with self._guard:
            return self._conn.execute("SELECT COUNT(*) AS total FROM devices").fetchone()["total"]

    def observe(self, devices, now=None):
        """Record the latest scan. Returns (new_devices, baseline_was_empty)."""
        now = time.time() if now is None else now
        baseline = self.count_devices() == 0
        new_devices = []
        with self._guard:
            for device in devices:
                mac = _normalize_mac(device.get("mac"))
                if not mac:
                    continue
                seen_at = device.get("last_seen") or now
                row = self._conn.execute("SELECT mac FROM devices WHERE mac = ?", (mac,)).fetchone()
                if row is None:
                    self._conn.execute(
                        "INSERT INTO devices (mac, ip, hostname, vendor, first_seen, last_seen) "
                        "VALUES (?, ?, ?, ?, ?, ?)",
                        (
                            mac,
                            device.get("ip"),
                            device.get("hostname"),
                            device.get("vendor"),
                            now,
                            seen_at,
                        ),
                    )
                    new_devices.append({**device, "mac": mac})
                else:
                    self._conn.execute(
                        "UPDATE devices SET ip = COALESCE(NULLIF(?, ''), ip), "
                        "hostname = COALESCE(NULLIF(?, ''), hostname), "
                        "vendor = COALESCE(NULLIF(?, ''), vendor), "
                        "last_seen = MAX(last_seen, ?) WHERE mac = ?",
                        (device.get("ip"), device.get("hostname"), device.get("vendor"), seen_at, mac),
                    )
            self._conn.commit()
        return new_devices, baseline

    def devices(self):
        with self._guard:
            rows = self._conn.execute("SELECT * FROM devices ORDER BY last_seen DESC").fetchall()
        return [dict(row) for row in rows]

    def device(self, mac):
        mac = _normalize_mac(mac)
        if not mac:
            return None
        with self._guard:
            row = self._conn.execute("SELECT * FROM devices WHERE mac = ?", (mac,)).fetchone()
        return dict(row) if row else None

    def names(self):
        with self._guard:
            rows = self._conn.execute("SELECT mac, name FROM names").fetchall()
        return {row["mac"]: row["name"] for row in rows}

    def set_name(self, mac, name):
        mac = _normalize_mac(mac)
        if not mac:
            raise ValueError("Invalid MAC address")
        name = (name or "").strip()[:64]
        with self._guard:
            if name:
                self._conn.execute(
                    "INSERT INTO names (mac, name, updated_at) VALUES (?, ?, ?) "
                    "ON CONFLICT(mac) DO UPDATE SET name = excluded.name, updated_at = excluded.updated_at",
                    (mac, name, time.time()),
                )
            else:
                self._conn.execute("DELETE FROM names WHERE mac = ?", (mac,))
            self._conn.commit()

    def import_names(self, mapping):
        if not mapping or self.names():
            return 0
        count = 0
        for mac, name in mapping.items():
            if not _normalize_mac(mac) or not isinstance(name, str) or not name.strip():
                continue
            self.set_name(mac, name)
            count += 1
        return count

    def trusted_macs(self):
        with self._guard:
            rows = self._conn.execute("SELECT mac FROM devices WHERE trusted = 1").fetchall()
        return {row["mac"] for row in rows}

    def set_trusted(self, mac, trusted):
        mac = _normalize_mac(mac)
        if not mac:
            raise ValueError("Invalid MAC address")
        now = time.time()
        with self._guard:
            self._conn.execute(
                "INSERT INTO devices (mac, trusted, first_seen, last_seen) VALUES (?, ?, ?, ?) "
                "ON CONFLICT(mac) DO UPDATE SET trusted = excluded.trusted",
                (mac, 1 if trusted else 0, now, now),
            )
            self._conn.commit()

    def trust_all(self):
        with self._guard:
            cursor = self._conn.execute("UPDATE devices SET trusted = 1 WHERE trusted = 0")
            self._conn.commit()
            return cursor.rowcount

    # -- manual blocks ----------------------------------------------------

    def blocks(self):
        with self._guard:
            rows = self._conn.execute("SELECT * FROM blocks ORDER BY since DESC").fetchall()
        return {
            row["mac"]: {
                "ip": row["ip"],
                "since": row["since"],
                "reason": row["reason"],
                "method": row["method"],
            }
            for row in rows
        }

    def add_block(self, mac, ip, reason="manual", since=None, method="arp"):
        mac = _normalize_mac(mac)
        if not mac:
            raise ValueError("Invalid MAC address")
        with self._guard:
            if method not in ("arp", "router"):
                method = "arp"
            self._conn.execute(
                "INSERT INTO blocks (mac, ip, since, reason, method) VALUES (?, ?, ?, ?, ?) "
                "ON CONFLICT(mac) DO UPDATE SET ip = excluded.ip",
                (mac, ip, time.time() if since is None else since, reason, method),
            )
            self._conn.commit()

    def update_block_ip(self, mac, ip):
        mac = _normalize_mac(mac)
        if not mac:
            return
        with self._guard:
            self._conn.execute("UPDATE blocks SET ip = ? WHERE mac = ?", (ip, mac))
            self._conn.commit()

    def remove_block(self, mac):
        mac = _normalize_mac(mac)
        if not mac:
            return
        with self._guard:
            self._conn.execute("DELETE FROM blocks WHERE mac = ?", (mac,))
            self._conn.commit()

    def clear_blocks(self):
        with self._guard:
            self._conn.execute("DELETE FROM blocks")
            self._conn.commit()

    # -- events -----------------------------------------------------------

    def add_event(self, kind, message, mac=None, ip=None):
        with self._guard:
            cursor = self._conn.execute(
                "INSERT INTO events (created_at, kind, mac, ip, message) VALUES (?, ?, ?, ?, ?)",
                (time.time(), str(kind)[:32], _normalize_mac(mac) or None, ip, str(message)[:300]),
            )
            self._conn.execute(
                "DELETE FROM events WHERE id NOT IN (SELECT id FROM events ORDER BY id DESC LIMIT 500)"
            )
            self._conn.commit()
            return cursor.lastrowid

    def events(self, limit=50):
        limit = max(1, min(int(limit), 200))
        with self._guard:
            rows = self._conn.execute(
                "SELECT * FROM events ORDER BY id DESC LIMIT ?", (limit,)
            ).fetchall()
        return [dict(row) for row in rows]

    # -- schedules --------------------------------------------------------

    def list_schedules(self):
        with self._guard:
            rows = self._conn.execute("SELECT * FROM schedules ORDER BY id DESC").fetchall()
        return [self._schedule_row(row) for row in rows]

    def get_schedule(self, schedule_id):
        with self._guard:
            row = self._conn.execute("SELECT * FROM schedules WHERE id = ?", (schedule_id,)).fetchone()
        return self._schedule_row(row) if row else None

    @staticmethod
    def _schedule_row(row):
        item = dict(row)
        item["enabled"] = bool(item["enabled"])
        return item

    def create_schedule(self, mac, days, start_minutes, end_minutes, label=None, enabled=True):
        mac = _normalize_mac(mac)
        if not mac:
            raise ValueError("Invalid MAC address")
        days = _normalize_days(days)
        if days is None:
            raise ValueError("Pick at least one day")
        start = _normalize_minutes(start_minutes)
        end = _normalize_minutes(end_minutes)
        if start is None or end is None:
            raise ValueError("Invalid schedule time")
        if start == end:
            raise ValueError("Start and end time must be different")
        label = (label or "").strip()[:64] or None
        with self._guard:
            cursor = self._conn.execute(
                "INSERT INTO schedules (mac, label, days, start_minutes, end_minutes, enabled, created_at) "
                "VALUES (?, ?, ?, ?, ?, ?, ?)",
                (mac, label, days, start, end, 1 if enabled else 0, time.time()),
            )
            self._conn.commit()
            schedule_id = cursor.lastrowid
        return self.get_schedule(schedule_id)

    def set_schedule_enabled(self, schedule_id, enabled):
        with self._guard:
            cursor = self._conn.execute(
                "UPDATE schedules SET enabled = ? WHERE id = ?",
                (1 if enabled else 0, schedule_id),
            )
            self._conn.commit()
        return cursor.rowcount > 0

    def delete_schedule(self, schedule_id):
        with self._guard:
            cursor = self._conn.execute("DELETE FROM schedules WHERE id = ?", (schedule_id,))
            self._conn.commit()
        return cursor.rowcount > 0
