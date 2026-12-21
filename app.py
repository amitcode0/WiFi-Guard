import atexit
import ipaddress
import json
import os
import re
import threading
import time
from flask import Flask, jsonify, render_template, request

from netguard import scanner, security
from netguard.alerts import Notifier
from netguard.blocker import ArpBlocker
from netguard.guard import Guard, GuardError
from netguard.router import RouterError, RouterNames
from netguard.scheduler import ScheduleRunner, format_days, schedule_active
from netguard.storage import Store, default_db_path

app = Flask(__name__)
app.config["TEMPLATES_AUTO_RELOAD"] = True

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
NAMES_FILE = os.path.join(BASE_DIR, "names.json")

store = Store(default_db_path())
notifier = Notifier(store)
blocker = ArpBlocker()
router_names = RouterNames()
guard = Guard(blocker, store, router_names)

CACHE_TTL = 15.0
SCAN_TIMEOUT = 10.0
_cache = {"fetched_at": 0.0, "network": None, "devices": None}
_devices_lock = threading.RLock()
_scan_lock = threading.Lock()
MAC_PATTERN = re.compile(r"^([0-9a-f]{2}:){5}[0-9a-f]{2}$")


def _fallback_network():
    try:
        info = scanner.get_network_info()
        info.pop("_hosts", None)
        return info
    except Exception:
        return {
            "cidr": None,
            "gateway": None,
            "interface": None,
            "ip": None,
            "netmask": None,
            "mac": None,
            "is_root": os.geteuid() == 0,
        }


def _scan_with_timeout(timeout=SCAN_TIMEOUT):
    box = {}

    def run():
        try:
            box["result"] = scanner.scan_devices()
        except Exception as exc:
            box["error"] = exc

    thread = threading.Thread(target=run, daemon=True, name="network-scan")
    thread.start()
    thread.join(timeout)
    if thread.is_alive():
        app.logger.warning("Network scan timed out after %.0fs", timeout)
        return None
    if "error" in box:
        app.logger.warning("Network scan failed: %s", box["error"])
        return None
    return box.get("result")


def _load_legacy_names():
    try:
        with open(NAMES_FILE, encoding="utf-8") as handle:
            data = json.load(handle)
    except (OSError, ValueError):
        return {}
    if not isinstance(data, dict):
        return {}
    return {str(key).lower(): str(value)[:64] for key, value in data.items() if isinstance(value, str)}


if store.import_names(_load_legacy_names()):
    app.logger.info("Migrated custom names from names.json into the database")

scanner.set_traffic_enabled(store.get_settings().get("traffic_monitor") == "1")


@app.after_request
def no_stale_ui(response):
    if response.mimetype in (
        "text/html",
        "application/javascript",
        "text/javascript",
        "text/css",
    ):
        response.headers["Cache-Control"] = "no-store"
    return response


@app.get("/")
def index():
    return render_template("index.html")


@app.get("/api/info")
def api_info():
    try:
        info = scanner.get_network_info()
    except Exception as exc:
        return jsonify({"error": str(exc)}), 500
    info.pop("_hosts", None)
    return jsonify(info)


def _merge_router_clients(devices, network):
    if not router_names.connected:
        return devices

    router_clients = router_names.clients()
    by_mac = {}
    for client in router_clients:
        by_mac.setdefault(client["mac"], client)

    subnet = None
    if network and network.get("cidr"):
        subnet = ipaddress.IPv4Network(network["cidr"], strict=False)

    known_macs = set()
    known_ips = set()
    for device in devices:
        device.setdefault("online", True)
        device.setdefault("source", "scan")
        known_macs.add(device["mac"])
        known_ips.add(device["ip"])
        match = by_mac.get(device["mac"])
        if not device.get("hostname") and match and match["hostname"]:
            device["hostname"] = match["hostname"]

    for client in router_clients:
        ip = client["ip"]
        if client["mac"] in known_macs or ip in known_ips:
            continue
        try:
            address = ipaddress.IPv4Address(ip)
        except ValueError:
            continue
        if address.is_multicast or address.is_link_local:
            continue
        if subnet is not None:
            if address not in subnet:
                continue
            if address in (subnet.network_address, subnet.broadcast_address):
                continue
        devices.append(
            {
                "ip": ip,
                "mac": client["mac"],
                "hostname": client["hostname"],
                "vendor": scanner.vendor_for(client["mac"]),
                "is_self": bool(network) and ip == network.get("ip"),
                "is_gateway": bool(network) and ip == network.get("gateway"),
                "online": client["active"],
                "source": "router",
            }
        )
        known_macs.add(client["mac"])
        known_ips.add(ip)

    return devices


def _merge_recent_devices(devices, network):
    if not network:
        return devices

    by_ip = {device["ip"]: device for device in devices}
    by_mac = {device["mac"]: device for device in devices if device.get("mac")}

    for recent in scanner.recent_devices(network):
        existing = by_ip.get(recent["ip"]) or by_mac.get(recent["mac"])
        if existing is not None:
            if not existing.get("hostname") and recent.get("hostname"):
                existing["hostname"] = recent["hostname"]
            existing["online"] = True
            continue
        devices.append(recent)
        by_ip[recent["ip"]] = recent
        by_mac[recent["mac"]] = recent
    return devices


def _sort_devices(devices):
    try:
        devices.sort(
            key=lambda device: (
                not device.get("is_gateway"),
                not device.get("is_self"),
                ipaddress.IPv4Address(device["ip"]),
            )
        )
    except (KeyError, ValueError):
        pass
    return devices


def _is_blockable(device, network):
    if device.get("is_gateway") or device.get("is_self"):
        return False
    if not MAC_PATTERN.fullmatch(device.get("mac") or ""):
        return False
    try:
        address = ipaddress.IPv4Address(device["ip"])
    except ValueError:
        return False
    if address.is_multicast or address.is_link_local:
        return False
    if network and network.get("cidr"):
        subnet = ipaddress.IPv4Network(network["cidr"], strict=False)
        if address not in subnet or address in (subnet.network_address, subnet.broadcast_address):
            return False
    return True


def _display_name(device, names=None):
    names = names or {}
    mac = device.get("mac")
    if names.get(mac):
        return names[mac]
    if device.get("custom_name"):
        return device["custom_name"]
    if device.get("hostname"):
        return device["hostname"]
    if device.get("is_gateway"):
        return "Router"
    if device.get("is_self"):
        return "This computer"
    vendor = (device.get("vendor") or "").split()[0] if device.get("vendor") else None
    if vendor:
        suffix = (mac or "").replace(":", "")[-4:].upper()
        return f"{vendor} device ({suffix})" if suffix else f"{vendor} device"
    return "Unknown device"


def _auto_guard_eligible(device, trusted):
    if device.get("is_gateway") or device.get("is_self"):
        return False
    if device.get("online") is False:
        return False
    if device.get("mac") in trusted:
        return False
    return _is_blockable(device, _cache["network"])


def _current_devices(force=False):
    requested_at = time.time()
    with _devices_lock:
        stale = _cache["devices"] is None or requested_at - _cache["fetched_at"] > CACHE_TTL

    if force or stale:
        with _scan_lock:
            with _devices_lock:
                refreshed_while_waiting = (
                    _cache["devices"] is not None and _cache["fetched_at"] >= requested_at
                )
                stale = _cache["devices"] is None or time.time() - _cache["fetched_at"] > CACHE_TTL
            if (stale or force) and not refreshed_while_waiting:
                result = _scan_with_timeout()
                if result:
                    with _devices_lock:
                        _cache.update(
                            fetched_at=time.time(),
                            network=result["network"],
                            devices=result["devices"],
                        )
                else:
                    with _devices_lock:
                        if _cache["devices"] is None:
                            _cache.update(
                                fetched_at=time.time(),
                                network=_fallback_network(),
                                devices=[],
                            )

    with _devices_lock:
        network = _cache["network"] or _fallback_network()
        devices = [dict(device) for device in (_cache["devices"] or [])]
        for device in devices:
            device.setdefault("online", True)
            device.setdefault("source", "scan")

        devices = _merge_router_clients(devices, network)
        devices = _merge_recent_devices(devices, network)
        devices = _sort_devices(devices)

        names = store.names()
        for device in devices:
            device["custom_name"] = names.get(device["mac"])

        guard.refresh(devices)

        for alert in scanner.take_security_alerts():
            notifier.emit(
                "security",
                alert.get("message", "Possible ARP spoofing detected."),
                mac=alert.get("mac"),
                ip=alert.get("ip"),
            )

        try:
            new_devices, baseline = store.observe(devices)
        except Exception:
            app.logger.exception("Could not save scan results to the database")
            new_devices, baseline = [], True

        if not baseline:
            for device in new_devices:
                if device.get("is_gateway") or device.get("is_self"):
                    continue
                label = _display_name(device, names)
                notifier.emit(
                    "new_device",
                    f"New device joined: {label} ({device.get('ip')})",
                    mac=device.get("mac"),
                    ip=device.get("ip"),
                )
        elif new_devices:
            store.add_event(
                "info",
                f"Saved a baseline of {len(new_devices)} device(s) for future alerts.",
            )

        trusted = store.trusted_macs()
        blocked = guard.blocked_map()
        for device in devices:
            device["trusted"] = device["mac"] in trusted or bool(
                device.get("is_self") or device.get("is_gateway")
            )
            info = blocked.get(device["ip"])
            device["blocked"] = bool(info)
            device["blocked_since"] = info.get("since") if info else None
            device["blocked_reason"] = info.get("reason") if info else None

        settings = store.get_settings()
        if settings.get("auto_guard") == "1":
            for device in devices:
                if device["blocked"] or not _auto_guard_eligible(device, trusted):
                    continue
                if guard.auto_block(device):
                    label = _display_name(device, names)
                    notifier.emit(
                        "auto_guard",
                        f"Auto-guard blocked {label} ({device['ip']})",
                        mac=device["mac"],
                        ip=device["ip"],
                    )
                    device["blocked"] = True
                    device["blocked_since"] = time.time()
                    device["blocked_reason"] = "auto"

        return devices


def _activity_events():
    return store.events(50)


def _schedules_payload():
    schedules = store.list_schedules()
    names = store.names()
    for item in schedules:
        item["active"] = bool(item["enabled"]) and schedule_active(item)
        item["days_label"] = format_days(item["days"])
        item["name"] = names.get(item["mac"]) or guard.display_name(item["mac"])
    return schedules


def _payload(devices):
    events = _activity_events()
    return {
        "network": _cache["network"],
        "devices": devices,
        "fetched_at": _cache["fetched_at"],
        "is_root": os.geteuid() == 0,
        "router": router_names.status(),
        "settings": store.get_settings(),
        "events": events,
        "latest_event_id": events[0]["id"] if events else 0,
        "schedules": _schedules_payload(),
        "enforcement": guard.mode(),
    }


@app.get("/api/devices")
def api_devices():
    try:
        devices = _current_devices(force=request.args.get("refresh") == "1")
    except PermissionError:
        return jsonify({"error": "Scanning requires root. Start the app with: sudo .venv/bin/python app.py"}), 403
    except Exception as exc:
        app.logger.exception("Network scan failed")
        hint = "" if os.geteuid() == 0 else " (try running with sudo)"
        return jsonify({"error": f"Scan failed{hint}: {exc}"}), 500

    traffic = scanner.traffic_snapshot()
    for device in devices:
        device["traffic"] = traffic.get(device["mac"])
    return jsonify(_payload(devices))


@app.post("/api/block")
def api_block():
    data = request.get_json(silent=True) or {}
    ip = str(data.get("ip", "")).strip()
    mac = str(data.get("mac", "")).strip().lower()
    if not ip:
        return jsonify({"error": "Missing device IP."}), 400
    if mac and not MAC_PATTERN.fullmatch(mac):
        mac = ""

    try:
        devices = _current_devices()
    except Exception:
        devices = []
    device = next((item for item in devices if item["ip"] == ip), None)
    if device is None:
        if not mac:
            return jsonify({"error": "That device is no longer visible. Scan again and retry."}), 400
        device = {"ip": ip, "mac": mac}
    if not _is_blockable(device, _cache["network"]):
        return jsonify({"error": "That device cannot be blocked."}), 400

    try:
        guard.block_device(device)
    except GuardError as exc:
        return jsonify({"error": str(exc)}), 400

    label = _display_name(device, store.names())
    notifier.emit("blocked", f"Blocked {label} ({ip})", mac=mac or device.get("mac"), ip=ip)
    app.logger.info("Blocked device %s", ip)
    return jsonify({"ok": True})


@app.post("/api/unblock")
def api_unblock():
    data = request.get_json(silent=True) or {}
    ip = str(data.get("ip", "")).strip()
    mac = str(data.get("mac", "")).strip().lower()
    if not ip and not mac:
        return jsonify({"error": "Missing device IP."}), 400
    label = ip or mac
    row = store.device(mac) if mac else None
    if row:
        label = _display_name(row, store.names())

    try:
        guard.unblock(ip=ip or None, mac=mac or None)
    except GuardError as exc:
        return jsonify({"error": str(exc)}), 400

    notifier.emit("unblocked", f"Unblocked {label}", mac=mac or None, ip=ip or None)
    app.logger.info("Unblocked device %s", ip or mac)
    return jsonify({"ok": True})


@app.post("/api/name")
def api_name():
    data = request.get_json(silent=True) or {}
    mac = str(data.get("mac", "")).strip().lower()
    name = str(data.get("name", "")).strip()[:64]
    if not MAC_PATTERN.fullmatch(mac):
        return jsonify({"error": "Invalid device MAC address."}), 400
    try:
        store.set_name(mac, name)
    except ValueError as exc:
        return jsonify({"error": str(exc)}), 400
    return jsonify({"ok": True})


@app.post("/api/trust")
def api_trust():
    data = request.get_json(silent=True) or {}
    mac = str(data.get("mac", "")).strip().lower()
    if not MAC_PATTERN.fullmatch(mac):
        return jsonify({"error": "Invalid device MAC address."}), 400
    trusted = bool(data.get("trusted"))
    try:
        store.set_trusted(mac, trusted)
    except ValueError as exc:
        return jsonify({"error": str(exc)}), 400
    label = guard.display_name(mac)
    notifier.emit(
        "trust",
        f"{'Trusted' if trusted else 'Untrusted'} {label}",
        mac=mac,
        notify=False,
    )
    return jsonify({"ok": True, "trusted": trusted})


def _parse_time(value):
    if isinstance(value, int):
        return value
    match = re.fullmatch(r"(\d{1,2}):(\d{2})", str(value or "").strip())
    if not match:
        return None
    hours = int(match.group(1))
    minutes = int(match.group(2))
    if hours > 23 or minutes > 59:
        return None
    return hours * 60 + minutes


def _protected_mac(mac):
    network = _cache["network"] or {}
    row = store.device(mac)
    if row and row.get("ip") in (network.get("ip"), network.get("gateway")):
        return True
    return False


@app.get("/api/schedules")
def api_schedules():
    return jsonify({"schedules": _schedules_payload()})


@app.post("/api/schedules")
def api_schedule_create():
    data = request.get_json(silent=True) or {}
    mac = str(data.get("mac", "")).strip().lower()
    if not MAC_PATTERN.fullmatch(mac):
        return jsonify({"error": "Pick a device with a valid MAC address."}), 400
    if _protected_mac(mac):
        return jsonify({"error": "The router and this computer cannot be scheduled."}), 400
    start = _parse_time(data.get("start"))
    end = _parse_time(data.get("end"))
    if start is None or end is None:
        return jsonify({"error": "Use a valid start and end time (HH:MM)."}), 400
    try:
        schedule = store.create_schedule(
            mac,
            data.get("days"),
            start,
            end,
            label=data.get("label"),
        )
    except ValueError as exc:
        return jsonify({"error": str(exc)}), 400
    scheduler.kick()
    notifier.emit(
        "schedule",
        f"Schedule added for {guard.display_name(mac)}.",
        mac=mac,
        notify=False,
    )
    return jsonify({"ok": True, "schedule": schedule, "schedules": _schedules_payload()})


@app.patch("/api/schedules/<int:schedule_id>")
def api_schedule_update(schedule_id):
    data = request.get_json(silent=True) or {}
    if "enabled" not in data:
        return jsonify({"error": "Missing enabled state."}), 400
    if not store.set_schedule_enabled(schedule_id, bool(data.get("enabled"))):
        return jsonify({"error": "Schedule not found."}), 404
    scheduler.kick()
    return jsonify({"ok": True, "schedules": _schedules_payload()})


@app.delete("/api/schedules/<int:schedule_id>")
def api_schedule_delete(schedule_id):
    if not store.delete_schedule(schedule_id):
        return jsonify({"error": "Schedule not found."}), 404
    scheduler.kick()
    return jsonify({"ok": True, "schedules": _schedules_payload()})


@app.get("/api/settings")
def api_settings_get():
    return jsonify(store.get_settings())


@app.post("/api/settings")
def api_settings_save():
    data = request.get_json(silent=True) or {}
    if not isinstance(data, dict) or not data:
        return jsonify({"error": "No settings supplied."}), 400

    old = store.get_settings()
    changed = {}
    for key, value in data.items():
        try:
            changed[key] = store.set_setting(key, value)
        except ValueError as exc:
            for saved_key, saved_value in changed.items():
                store.set_setting(saved_key, saved_value)
            return jsonify({"error": str(exc)}), 400

    new = store.get_settings()
    if old.get("auto_guard") != "1" and new.get("auto_guard") == "1":
        count = store.trust_all()
        notifier.emit(
            "info",
            f"Auto-guard enabled — {count} existing device(s) marked trusted. New devices will be blocked.",
            notify=False,
        )
    if old.get("traffic_monitor") != new.get("traffic_monitor"):
        scanner.set_traffic_enabled(new.get("traffic_monitor") == "1")

    warnings = []
    if new.get("enforcement") == "router":
        if not router_names.connected:
            warnings.append("Router enforcement is selected, but no router is connected.")
        elif not router_names.supports_blocking():
            warnings.append("This router does not support MAC blacklisting; ARP blocking will fail.")

    return jsonify({"ok": True, "settings": new, "warnings": warnings})


@app.post("/api/security/scan")
def api_security_scan():
    if os.geteuid() != 0:
        return jsonify({"error": "Port scanning requires root. Restart the app with sudo."}), 400
    data = request.get_json(silent=True) or {}
    ip = str(data.get("ip", "")).strip()
    try:
        devices = _current_devices()
    except Exception:
        devices = []
    device = next((item for item in devices if item["ip"] == ip), None)
    if device is None or device.get("is_self") or device.get("is_gateway"):
        return jsonify({"error": "Pick a visible non-router device."}), 400
    try:
        result = security.scan_host(ip)
    except Exception as exc:
        app.logger.exception("Security scan failed")
        return jsonify({"error": f"Scan failed: {exc}"}), 500
    if result.get("risks"):
        notifier.emit(
            "security",
            f"Security scan found risky ports on {_display_name(device, store.names())}: "
            + ", ".join(result["risks"]),
            mac=device.get("mac"),
            ip=ip,
        )
    return jsonify(result)


@app.post("/api/block-all")
def api_block_all():
    try:
        devices = _current_devices()
    except Exception as exc:
        app.logger.exception("Bulk block scan failed")
        return jsonify({"error": f"Scan failed: {exc}"}), 500

    if os.geteuid() != 0 and guard.mode() == "arp":
        return jsonify({"error": "Blocking requires root. Restart the app with sudo."}), 400

    result = guard.block_all(
        devices, lambda device: _is_blockable(device, _cache["network"])
    )
    if result["blocked"]:
        notifier.emit(
            "blocked",
            f"Block all: {result['blocked']} device(s) blocked.",
            notify=False,
        )
    app.logger.info(
        "Bulk block: %d started, %d skipped, %d failed",
        result["blocked"],
        result["skipped"],
        len(result["failed"]),
    )
    return jsonify({**result, "total_blocked": len(guard.blocked_map())})


@app.post("/api/unblock-all")
def api_unblock_all():
    result = guard.unblock_all()
    if result["unblocked"]:
        notifier.emit(
            "unblocked",
            f"Unblocked {result['unblocked']} device(s).",
            notify=False,
        )
    app.logger.info("Bulk unblock: %d unblocked, %d failed", result["unblocked"], len(result["failed"]))
    return jsonify(result)


@app.get("/api/router")
def api_router():
    return jsonify(router_names.status())


@app.post("/api/router/login")
def api_router_login():
    data = request.get_json(silent=True) or {}
    host = str(data.get("host", "")).strip()
    username = str(data.get("username", "admin")).strip() or "admin"
    password = str(data.get("password", ""))
    vendor = str(data.get("vendor", "tplink")).strip() or "tplink"

    if not host:
        try:
            host = scanner.get_network_info().get("gateway") or ""
        except Exception:
            host = ""
    if host and not host.startswith(("http://", "https://")):
        host = f"http://{host}"

    if not host or not password:
        return jsonify({"error": "Router address and password are required."}), 400

    try:
        count = router_names.connect(host, username, password, vendor=vendor)
    except RouterError as exc:
        return jsonify({"error": f"Could not connect to the router: {exc}"}), 400

    notifier.emit("info", f"Connected to router at {host} ({count} clients).", notify=False)
    app.logger.info("Connected to router at %s (%d clients)", host, count)
    return jsonify({"ok": True, "clients": count, "router": router_names.status()})


@app.post("/api/router/logout")
def api_router_logout():
    router_names.disconnect()
    return jsonify({"ok": True, "router": router_names.status()})


def _background_refresh():
    try:
        _current_devices(force=True)
    except PermissionError:
        pass
    except Exception:
        app.logger.exception("Background network refresh failed")


scheduler = ScheduleRunner(guard, store, notifier=notifier, refresh=_background_refresh)
scheduler.start()

atexit.register(store.close)
atexit.register(router_names.disconnect)
atexit.register(blocker.stop_all)
atexit.register(scheduler.stop)


if __name__ == "__main__":
    host = os.environ.get("HOST", "127.0.0.1")
    port = int(os.environ.get("PORT", "8090"))
    url = f"http://{host}:{port}"
    if os.geteuid() != 0:
        print("WARNING: not running as root. Scanning and blocking will not work.")
        print("Restart with: sudo .venv/bin/python app.py")
    print(f"WiFi Guard running at {url}")
    print(f"State database: {store.path}")
    app.run(host=host, port=port, debug=False)
