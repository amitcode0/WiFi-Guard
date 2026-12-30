import os
import tempfile
import threading
import unittest
from datetime import datetime
from unittest.mock import patch

from netguard import scanner
from netguard.blocker import BlockError
from netguard.guard import Guard, GuardError
from netguard.router import RouterNames
from netguard.scheduler import ScheduleRunner, format_days, schedule_active
from netguard.storage import Store


class StoreTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.db = os.path.join(self.tmp.name, "wifi_guard.db")
        self.store = Store(self.db)

    def tearDown(self):
        self.store.close()
        self.tmp.cleanup()

    def test_names_trust_blocks_schedules_and_events_persist(self):
        mac = "aa:bb:cc:dd:ee:ff"
        self.store.set_name(mac, "Living room TV")
        self.store.set_trusted(mac, True)
        self.store.add_block(mac, "192.168.1.50", reason="auto", method="arp")
        schedule = self.store.create_schedule(mac, 127, 22 * 60, 6 * 60)
        event_id = self.store.add_event("blocked", "Blocked Living room TV", mac=mac, ip="192.168.1.50")

        self.assertEqual(self.store.names()[mac], "Living room TV")
        self.assertIn(mac, self.store.trusted_macs())
        self.assertEqual(self.store.blocks()[mac]["reason"], "auto")
        self.assertEqual(self.store.list_schedules()[0]["id"], schedule["id"])
        self.assertEqual(self.store.events()[0]["id"], event_id)

        reopened = Store(self.db)
        try:
            self.assertEqual(reopened.names()[mac], "Living room TV")
            self.assertIn(mac, reopened.trusted_macs())
            self.assertEqual(reopened.blocks()[mac]["ip"], "192.168.1.50")
        finally:
            reopened.close()

    def test_setting_validation_and_defaults(self):
        settings = self.store.get_settings()
        self.assertEqual(settings["enforcement"], "arp")
        self.assertEqual(settings["alerts"], "1")

        self.store.set_setting("enforcement", "router")
        self.store.set_setting("traffic_monitor", "1")
        self.assertEqual(self.store.get_settings()["enforcement"], "router")
        self.assertEqual(self.store.get_settings()["traffic_monitor"], "1")

        with self.assertRaises(ValueError):
            self.store.set_setting("enforcement", "invalid")

    def test_observe_adds_and_updates_devices(self):
        mac = "10:20:30:40:50:60"
        first, baseline = self.store.observe(
            [{"mac": mac, "ip": "192.168.1.20", "hostname": "phone", "vendor": "Vendor"}]
        )
        self.assertTrue(baseline)
        self.assertEqual(len(first), 1)

        second, baseline = self.store.observe(
            [{"mac": mac, "ip": "192.168.1.21", "hostname": "phone", "vendor": "Vendor"}]
        )
        self.assertFalse(baseline)
        self.assertEqual(second, [])
        self.assertEqual(self.store.device(mac)["ip"], "192.168.1.21")


class ScannerTests(unittest.TestCase):
    class Response:
        def __init__(self, psrc, hwsrc):
            self.psrc = psrc
            self.hwsrc = hwsrc

    def test_arp_cache_normalizes_short_octets(self):
        output = "? (192.168.1.102) at f2:25:9:58:76:34 on en0 ifscope permanent [ethernet]\n"
        with patch.object(scanner, "_arp_cache_macos", return_value=None), \
            patch.object(scanner, "_arp_cache_linux", return_value=None), \
            patch.object(scanner, "_run", return_value=output):
            entries = scanner._arp_cache("en0")
        self.assertEqual(entries, {"192.168.1.102": "f2:25:09:58:76:34"})

    def test_scan_deduplicates_self_and_stale_arp_mac(self):
        self_mac = "f2:25:09:58:76:34"
        phone_mac = "86:2d:48:0d:cb:9a"
        other_mac = "16:bd:9f:cc:64:fd"
        gateway_mac = "74:da:88:38:64:20"
        info = {
            "interface": "en0",
            "ip": "192.168.1.102",
            "mac": self_mac,
            "netmask": "255.255.255.0",
            "cidr": "192.168.1.0/24",
            "gateway": "192.168.1.1",
            "is_root": True,
            "_hosts": ["192.168.1.1", "192.168.1.102", "192.168.1.104"],
        }
        arp_cache = {
            "192.168.1.102": self_mac,
            "192.168.1.105": phone_mac,
            "192.168.1.106": other_mac,
        }

        calls = {"count": 0}

        def fake_srp(packet, **kwargs):
            calls["count"] += 1
            if calls["count"] == 1:
                return ([(None, self.Response("192.168.1.104", phone_mac))], [])
            return ([], [])

        with patch.object(scanner, "get_network_info", side_effect=lambda: dict(info)), \
            patch.object(scanner, "_ensure_sniffer"), \
            patch.object(scanner, "_mdns_names", return_value={}), \
            patch.object(scanner, "_arp_cache", return_value=arp_cache), \
            patch.object(scanner, "srp", side_effect=fake_srp), \
            patch.object(scanner, "getmacbyip", return_value=gateway_mac), \
            patch.object(scanner, "_resolve_names", return_value={}):
            result = scanner.scan_devices()

        devices = {device["ip"]: device for device in result["devices"]}
        self.assertEqual(len(result["devices"]), len(devices))
        self.assertEqual(
            set(devices), {"192.168.1.1", "192.168.1.102", "192.168.1.104", "192.168.1.106"}
        )
        self.assertEqual(devices["192.168.1.102"]["mac"], self_mac)
        self.assertTrue(devices["192.168.1.102"]["is_self"])
        self.assertEqual(devices["192.168.1.104"]["mac"], phone_mac)
        self.assertEqual(devices["192.168.1.106"]["mac"], other_mac)
        self.assertFalse(devices["192.168.1.106"]["online"])

    def test_observe_remembers_ip_source_for_passive_discovery(self):
        from scapy.all import Ether, IP, UDP

        packet = (
            Ether(src="aa:bb:cc:dd:ee:ff", dst="01:00:5e:00:00:fb")
            / IP(src="192.168.1.55", dst="224.0.0.251")
            / UDP(sport=5353, dport=5353)
        )
        with patch.dict(scanner._seen_devices, clear=True):
            scanner._observe(packet)
            self.assertEqual(scanner._seen_devices["192.168.1.55"]["mac"], "aa:bb:cc:dd:ee:ff")
        self.assertEqual(scanner.traffic_snapshot(), {})


class RouterTests(unittest.TestCase):
    def test_status_does_not_deadlock(self):
        names = RouterNames()
        result = {}
        thread = threading.Thread(target=lambda: result.update(names.status()), daemon=True)
        thread.start()
        thread.join(1.0)
        self.assertFalse(thread.is_alive())
        self.assertIn("blocking", result)


class FakeBlocker:
    def __init__(self, ips):
        self._blocks = {ip: {"since": 1.0} for ip in ips}
        self.unblocked = []

    def blocked(self):
        return {ip: dict(entry) for ip, entry in self._blocks.items()}

    def unblock(self, ip):
        if ip not in self._blocks:
            raise BlockError("not blocked")
        self.unblocked.append(ip)
        self._blocks.pop(ip)


class FakeStore:
    def __init__(self, blocks):
        self._blocks = {mac: dict(entry) for mac, entry in blocks.items()}

    def blocks(self):
        return {mac: dict(entry) for mac, entry in self._blocks.items()}

    def get_settings(self):
        return {"enforcement": "arp"}

    def remove_block(self, mac):
        self._blocks.pop(mac, None)


class FakeRouter:
    connected = False

    def supports_blocking(self):
        return False


class GuardUnblockTests(unittest.TestCase):
    OLD_MAC = "86:2d:48:0d:cb:9a"
    NEW_MAC = "f2:25:09:58:76:34"
    IP = "192.168.1.104"

    def make_guard(self):
        store = FakeStore(
            {
                self.OLD_MAC: {
                    "ip": self.IP,
                    "since": 1.0,
                    "reason": "manual",
                    "method": "arp",
                }
            }
        )
        blocker = FakeBlocker([self.IP])
        guard = Guard(blocker, store, FakeRouter())
        guard._devices = {self.NEW_MAC: {"ip": self.IP, "mac": self.NEW_MAC}}
        return guard, blocker, store

    def test_unblock_removes_stale_block_from_old_mac_at_same_ip(self):
        guard, blocker, store = self.make_guard()
        guard.unblock(ip=self.IP, mac=self.NEW_MAC)
        self.assertEqual(blocker.blocked(), {})
        self.assertEqual(store.blocks(), {})
        self.assertEqual(guard.blocked_map(), {})

    def test_unblock_by_ip_cleans_old_mac_and_device_mac(self):
        guard, blocker, store = self.make_guard()
        guard.unblock(ip=self.IP)
        self.assertEqual(blocker.blocked(), {})
        self.assertEqual(store.blocks(), {})
        self.assertEqual(guard.blocked_map(), {})

    def test_unblock_scheduled_device_is_rejected(self):
        guard, blocker, store = self.make_guard()
        guard._scheduled[self.NEW_MAC] = {"ip": self.IP, "since": 1.0, "blocked": True}
        with self.assertRaises(GuardError):
            guard.unblock(ip=self.IP)
        self.assertIn(self.IP, blocker.blocked())


class ScheduleTests(unittest.TestCase):
    def test_runner_stops_and_joins_cleanly(self):
        class Guard:
            def apply_schedules(self, active_macs):
                return []

        class Store:
            def list_schedules(self):
                return []

        runner = ScheduleRunner(Guard(), Store(), interval=0.01)
        runner.start()
        runner.stop()
        self.assertFalse(runner.is_alive())

    def test_overnight_window_wraps_across_midnight(self):
        schedule = {"days": 127, "start_minutes": 22 * 60, "end_minutes": 6 * 60}
        self.assertTrue(schedule_active(schedule, datetime(2026, 1, 5, 23, 30)))
        self.assertTrue(schedule_active(schedule, datetime(2026, 1, 6, 5, 30)))
        self.assertFalse(schedule_active(schedule, datetime(2026, 1, 6, 12, 0)))

    def test_weekday_window_and_labels(self):
        schedule = {"days": 31, "start_minutes": 9 * 60, "end_minutes": 17 * 60}
        self.assertTrue(schedule_active(schedule, datetime(2026, 1, 5, 10, 0)))
        self.assertFalse(schedule_active(schedule, datetime(2026, 1, 4, 10, 0)))
        self.assertEqual(format_days(31), "Weekdays")
        self.assertEqual(format_days(127), "Every day")


class FlaskApiTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        os.environ["WIFIGUARD_DB"] = os.path.join(cls.tmp.name, "api.db")
        import app as app_module

        cls.app_module = app_module
        cls.client = app_module.app.test_client()

    @classmethod
    def tearDownClass(cls):
        cls.app_module.store.close()
        cls.tmp.cleanup()

    def test_home_and_settings_routes(self):
        response = self.client.get("/")
        self.assertEqual(response.status_code, 200)

        response = self.client.get("/static/app.js")
        self.assertEqual(response.status_code, 200)
        response.get_data()
        self.assertEqual(response.headers.get("Cache-Control"), "no-store")
        response.close()

        response = self.client.get("/api/settings")
        self.assertEqual(response.status_code, 200)
        self.assertIn("enforcement", response.get_json())

        response = self.client.post("/api/settings", json={"alerts": "0"})
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.get_json()["settings"]["alerts"], "0")

    def test_schedule_api_validation(self):
        response = self.client.post(
            "/api/schedules",
            json={"mac": "bad-mac", "days": 31, "start": "09:00", "end": "17:00"},
        )
        self.assertEqual(response.status_code, 400)
        self.assertIn("valid MAC", response.get_json()["error"])


if __name__ == "__main__":
    unittest.main()
