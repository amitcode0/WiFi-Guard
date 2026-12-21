import ipaddress
import re
import threading
import time

from .blocker import BlockError

MAC_PATTERN = re.compile(r"^([0-9a-f]{2}:){5}[0-9a-f]{2}$")
_ARP_INTERVAL = 1.0


class GuardError(Exception):
    pass


class Guard:
    """Keeps the logical block list in sync with ARP spoofing or the router."""

    def __init__(self, blocker, store, router):
        self.blocker = blocker
        self.store = store
        self.router = router
        self._guard = threading.RLock()
        self._devices = {}
        self._manual = {}
        self._scheduled = {}
        self._router_macs = {}
        self._router_synced_at = 0.0
        self._restore_failed = set()
        self._reload_blocks()

    # -- state ------------------------------------------------------------

    def _reload_blocks(self):
        with self._guard:
            self._manual = self.store.blocks()

    def mode(self):
        return self.store.get_settings().get("enforcement", "arp")

    def _normalize(self, mac):
        value = (mac or "").strip().lower().replace("-", ":")
        return value if MAC_PATTERN.fullmatch(value) else None

    def display_name(self, mac, fallback="Unknown device"):
        names = self.store.names()
        if names.get(mac):
            return names[mac]
        device = self._devices.get(mac)
        if device:
            return device.get("hostname") or device.get("vendor") or fallback
        row = self.store.device(mac)
        if row:
            return row.get("hostname") or row.get("vendor") or fallback
        return fallback

    def refresh(self, devices):
        """Update the device map, sync router state, and restore persisted blocks."""
        now = time.time()
        with self._guard:
            self._devices = {
                device["mac"]: dict(device)
                for device in devices
                if self._normalize(device.get("mac")) and device.get("ip")
            }
            self._sync_router(now)
            self._move_blocks()
            self._restore_manual(now)

    def _sync_router(self, now):
        if not self.router.connected or not self.router.supports_blocking():
            self._router_macs = {}
            return
        if now - self._router_synced_at < 30:
            return
        self._router_synced_at = now
        try:
            blocked = self.router.blocked_devices()
        except Exception:
            return
        self._router_macs = {
            self._normalize(item.get("mac")): {"since": item.get("since"), "name": item.get("name")}
            for item in blocked
            if self._normalize(item.get("mac"))
        }
        for mac, entry in list(self._manual.items()):
            if entry.get("method") != "router" or mac in self._router_macs:
                continue
            self._manual.pop(mac, None)
            self.store.remove_block(mac)

    def _move_blocks(self):
        for mac, entry in list(self._manual.items()):
            device = self._devices.get(mac)
            if not device or device["ip"] == entry["ip"]:
                continue
            old_ip = entry["ip"]
            new_ip = device["ip"]
            entry["ip"] = new_ip
            self.store.update_block_ip(mac, new_ip)
            if entry.get("method", "arp") == "arp":
                if old_ip and old_ip in self.blocker.blocked():
                    try:
                        self.blocker.unblock(old_ip)
                    except BlockError:
                        pass
                try:
                    self.blocker.start(new_ip, mac)
                except BlockError:
                    self._restore_failed.add(mac)

        for mac, entry in list(self._scheduled.items()):
            device = self._devices.get(mac)
            if not device or not entry.get("blocked") or device["ip"] == entry["ip"]:
                continue
            old_ip = entry["ip"]
            new_ip = device["ip"]
            if old_ip and old_ip in self.blocker.blocked():
                try:
                    self.blocker.unblock(old_ip)
                except BlockError:
                    pass
            try:
                self.blocker.start(new_ip, mac)
                entry["ip"] = new_ip
            except BlockError:
                entry["blocked"] = False

    def _restore_manual(self, now):
        known_ips = set(self.blocker.blocked())
        for mac, entry in self._manual.items():
            if entry.get("method", "arp") != "arp":
                continue
            if mac in self._restore_failed:
                continue
            device = self._devices.get(mac)
            if not device:
                continue
            ip = device["ip"]
            if ip in known_ips:
                continue
            try:
                self.blocker.start(ip, mac)
                entry["ip"] = ip
                self.store.update_block_ip(mac, ip)
                known_ips.add(ip)
            except BlockError:
                self._restore_failed.add(mac)

    # -- blocking ---------------------------------------------------------

    def is_blocked(self, device):
        mac = self._normalize(device.get("mac"))
        ip = device.get("ip")
        if not mac:
            return bool(ip and ip in self.blocker.blocked())
        scheduled = self._scheduled.get(mac)
        return (
            mac in self._manual
            or bool(scheduled and scheduled.get("blocked"))
            or mac in self._router_macs
            or (ip and ip in self.blocker.blocked())
        )

    def is_scheduled(self, mac):
        return self._normalize(mac) in self._scheduled

    def blocked_map(self):
        arp = self.blocker.blocked()
        with self._guard:
            manual = dict(self._manual)
            scheduled = dict(self._scheduled)
            router_blocks = dict(self._router_macs)
            result = {}
            for mac, device in self._devices.items():
                ip = device["ip"]
                since = None
                reason = None
                if mac in manual:
                    since = manual[mac].get("since")
                    reason = manual[mac].get("reason") or "manual"
                    if reason == "manual" and manual[mac].get("method") == "router":
                        reason = "router"
                elif mac in scheduled and scheduled[mac].get("blocked"):
                    since = scheduled[mac].get("since")
                    reason = "schedule"
                elif mac in router_blocks:
                    since = router_blocks[mac].get("since")
                    reason = "router"
                elif ip in arp:
                    since = arp[ip].get("since")
                    reason = "arp"
                if reason:
                    result[ip] = {"since": since, "reason": reason, "mac": mac}
            for ip, entry in arp.items():
                if ip not in result:
                    result[ip] = {"since": entry.get("since"), "reason": "arp", "mac": None}
            return result

    def block_device(self, device, reason="manual"):
        mac = self._normalize(device.get("mac"))
        ip = str(device.get("ip") or "").strip()
        if not mac or not ip:
            raise GuardError("That device has no usable MAC or IP address.")
        try:
            ipaddress.IPv4Address(ip)
        except ValueError:
            raise GuardError("Invalid IP address.") from None

        mode = self.mode()
        with self._guard:
            if mode == "router":
                if not self.router.connected:
                    raise GuardError(
                        "Router enforcement is on but the router is not connected. "
                        "Connect the router or switch to ARP blocking in Settings."
                    )
                if not self.router.supports_blocking():
                    raise GuardError("This router does not support MAC blacklisting through its API.")
                try:
                    self.router.block(mac, self.display_name(mac))
                except Exception as exc:
                    raise GuardError(str(exc)) from exc
            else:
                if ip not in self.blocker.blocked():
                    try:
                        self.blocker.start(ip, mac)
                    except BlockError as exc:
                        raise GuardError(str(exc)) from exc
            self._manual[mac] = {
                "ip": ip,
                "since": time.time(),
                "reason": reason,
                "method": mode,
            }
            self.store.add_block(mac, ip, reason, method=mode)
            self._restore_failed.discard(mac)
        return True

    def auto_block(self, device):
        if self.is_blocked(device):
            return False
        try:
            self.block_device(device, reason="auto")
            return True
        except GuardError:
            return False

    def unblock(self, ip=None, mac=None):
        mac = self._normalize(mac)
        ip = str(ip or "").strip() or None
        with self._guard:
            targets = set()
            if mac:
                targets.add(mac)
            if ip:
                for known_mac, entry in self._manual.items():
                    if entry.get("ip") == ip:
                        targets.add(known_mac)
                for known_mac, device in self._devices.items():
                    if device.get("ip") == ip:
                        targets.add(known_mac)

            if any(target in self._scheduled for target in targets):
                raise GuardError(
                    "A schedule is currently blocking this device. Turn the schedule off to unblock it."
                )

            arp = self.blocker.blocked()
            router_targets = {
                target
                for target in targets
                if target in self._router_macs
                or (self._manual.get(target) or {}).get("method") == "router"
            }
            if router_targets:
                if not self.router.connected or not self.router.supports_blocking():
                    raise GuardError(
                        "This device is blocked on the router. Reconnect the router to remove "
                        "its blacklist entry."
                    )
                for target in router_targets:
                    try:
                        self.router.unblock(target)
                    except Exception as exc:
                        raise GuardError(str(exc)) from exc

            ips_to_unblock = set()
            if ip:
                ips_to_unblock.add(ip)
            for target in targets:
                entry = self._manual.get(target)
                if entry and entry.get("ip"):
                    ips_to_unblock.add(entry["ip"])
                device = self._devices.get(target)
                if device and device.get("ip"):
                    ips_to_unblock.add(device["ip"])

            if not targets:
                if ip and ip in arp:
                    try:
                        self.blocker.unblock(ip)
                    except BlockError:
                        pass
                    return True
                raise GuardError("That device has no usable MAC address.")

            has_manual = any(target in self._manual for target in targets)
            has_arp = any(blocked_ip in arp for blocked_ip in ips_to_unblock)
            has_router = bool(router_targets) or any(
                target in self._router_macs for target in targets
            )
            if not has_manual and not has_arp and not has_router:
                raise GuardError("That device is not blocked.")

            for blocked_ip in ips_to_unblock:
                if blocked_ip in arp:
                    try:
                        self.blocker.unblock(blocked_ip)
                    except BlockError:
                        pass

            for target in targets:
                self._manual.pop(target, None)
                self._router_macs.pop(target, None)
                self._restore_failed.discard(target)
                self.store.remove_block(target)
        return True

    def block_all(self, devices, is_blockable):
        started = 0
        skipped = 0
        failures = []
        for device in devices:
            if not is_blockable(device):
                continue
            if self.is_blocked(device):
                skipped += 1
                continue
            try:
                self.block_device(device)
                started += 1
            except GuardError as exc:
                failures.append({"ip": device.get("ip"), "error": str(exc)})
        return {"blocked": started, "skipped": skipped, "failed": failures}

    def unblock_all(self):
        with self._guard:
            manual = dict(self._manual)
            failed = []
            count = 0
            for mac in manual:
                if mac in self._scheduled:
                    failed.append(
                        {"ip": manual[mac].get("ip"), "error": "Device is blocked by an active schedule."}
                    )
                    continue
                try:
                    self.unblock(mac=mac)
                    count += 1
                except GuardError as exc:
                    failed.append({"ip": manual[mac].get("ip"), "error": str(exc)})
            return {"unblocked": count, "failed": failed}

    # -- schedules --------------------------------------------------------

    def apply_schedules(self, active_macs):
        active = {self._normalize(mac) for mac in active_macs}
        active.discard(None)
        errors = []
        with self._guard:
            for mac in active:
                if mac in self._manual:
                    entry = self._scheduled.setdefault(
                        mac,
                        {"ip": self._devices.get(mac, {}).get("ip"), "since": time.time(), "blocked": False},
                    )
                    entry["blocked"] = False
                    continue
                device = self._devices.get(mac)
                entry = self._scheduled.get(mac)
                ip = (device or {}).get("ip") or (entry or {}).get("ip")
                if not ip:
                    errors.append(f"No recent IP for {mac}; waiting for a scan.")
                    continue
                if ip in self.blocker.blocked():
                    self._scheduled[mac] = {
                        "ip": ip,
                        "since": (entry or {}).get("since") or time.time(),
                        "blocked": True,
                    }
                    continue
                try:
                    self.blocker.start(ip, mac)
                    self._scheduled[mac] = {
                        "ip": ip,
                        "since": (entry or {}).get("since") or time.time(),
                        "blocked": True,
                    }
                except BlockError as exc:
                    errors.append(str(exc))

            for mac in list(self._scheduled):
                if mac in active:
                    continue
                entry = self._scheduled.get(mac) or {}
                if entry.get("blocked") and mac not in self._manual:
                    ip = entry.get("ip")
                    if ip:
                        try:
                            self.blocker.unblock(ip)
                        except BlockError:
                            pass
                self._scheduled.pop(mac, None)
        return errors
