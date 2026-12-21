import re
import threading
import time

from tplinkrouterc6u import TplinkRouterProvider

MAC_PATTERN = re.compile(r"^([0-9a-f]{2}:){5}[0-9a-f]{2}$")
ROUTER_CLIENTS = {}


def register_router_client(cls):
    ROUTER_CLIENTS[cls.vendor] = cls
    return cls


def _normalize_mac(mac):
    value = str(mac or "").strip().lower().replace("-", ":")
    return value if MAC_PATTERN.fullmatch(value) else None


def _row_value(row, name, default=""):
    if hasattr(row, name):
        return getattr(row, name)
    if isinstance(row, dict):
        return row.get(name, default)
    return default


class RouterError(Exception):
    pass


class RouterClient:
    vendor = "generic"
    label = "Generic router"

    def __init__(self, host, username, password, timeout=10):
        self.host = host
        self.username = username or "admin"
        self.password = password
        self.timeout = timeout

    def authorize(self):
        raise NotImplementedError

    def get_clients(self):
        raise NotImplementedError

    def supports_blocking(self):
        return False

    def ensure_blacklist(self):
        return None

    def block_device(self, mac, name=""):
        raise NotImplementedError

    def unblock_device(self, mac):
        raise NotImplementedError

    def get_blocked_devices(self):
        return []

    def logout(self):
        return None


@register_router_client
class TplinkRouterClient(RouterClient):
    vendor = "tplink"
    label = "TP-Link"

    def authorize(self):
        self.provider = TplinkRouterProvider.get_client(
            self.host, self.password, self.username, timeout=self.timeout
        )
        self.provider.authorize()

    def get_clients(self):
        status = self.provider.get_status()
        clients = []
        for device in getattr(status, "devices", None) or []:
            ip = str(_row_value(device, "ipaddr", "") or "").strip()
            mac = _normalize_mac(_row_value(device, "macaddr", ""))
            name = (_row_value(device, "hostname", "") or "").strip() or None
            if not ip or not mac or mac == "00:00:00:00:00:00":
                continue
            clients.append(
                {
                    "ip": ip,
                    "mac": mac,
                    "hostname": name,
                    "active": bool(_row_value(device, "active", False)),
                }
            )
        return clients

    def supports_blocking(self):
        return bool(
            self.provider is not None
            and hasattr(self.provider, "block_device")
            and hasattr(self.provider, "unblock_device")
        )

    def ensure_blacklist(self):
        if not hasattr(self.provider, "get_access_control"):
            return
        status = self.provider.get_access_control()
        if getattr(status, "mode", "blacklist") != "blacklist":
            raise RouterError(
                "Router Access Control is in whitelist mode. "
                "Switch it to blacklist in the router admin UI first."
            )
        if not getattr(status, "enable", True):
            self.provider.set_access_control(enable=True, mode="blacklist")

    def block_device(self, mac, name=""):
        self.provider.block_device(mac, (name or mac)[:64])

    def unblock_device(self, mac):
        self.provider.unblock_device(mac)

    def get_blocked_devices(self):
        if not hasattr(self.provider, "get_blocked_devices"):
            return []
        rows = self.provider.get_blocked_devices()
        blocked = []
        for row in rows:
            mac = _normalize_mac(_row_value(row, "macaddr", ""))
            if not mac:
                continue
            blocked.append(
                {"mac": mac, "name": (_row_value(row, "hostname", "") or "")}
            )
        return blocked

    def logout(self):
        if self.provider is not None:
            try:
                self.provider.logout()
            except Exception:
                pass


class RouterNames:
    def __init__(self):
        self._guard = threading.RLock()
        self._router = None
        self._clients = []
        self._fetched_at = 0.0
        self._blocked = []
        self._blocked_at = 0.0
        self.host = None
        self.username = "admin"
        self.vendor = None

    @property
    def connected(self):
        return self._router is not None

    @staticmethod
    def _label(vendor):
        cls = ROUTER_CLIENTS.get(vendor)
        return cls.label if cls else vendor

    def status(self):
        with self._guard:
            return {
                "connected": self._router is not None,
                "vendor": self.vendor,
                "label": self._label(self.vendor),
                "host": self.host,
                "clients": len(self._clients),
                "blocking": self.supports_blocking(),
            }

    def supports_blocking(self):
        with self._guard:
            router = self._router
            if router is None:
                return False
            return router.supports_blocking()

    def connect(self, host, username, password, vendor="tplink"):
        if not host or not password:
            raise RouterError("Router address and password are required.")
        vendor = vendor or "tplink"
        cls = ROUTER_CLIENTS.get(vendor)
        if cls is None:
            raise RouterError(
                f"Router brand '{vendor}' is not implemented yet. Add a RouterClient subclass in netguard/router.py."
            )
        try:
            router = cls(host, username or "admin", password)
            router.authorize()
            clients = router.get_clients()
        except Exception as exc:
            raise RouterError(str(exc)) from exc

        with self._guard:
            old = self._router
            self._router = router
            self._clients = clients
            self._fetched_at = time.time()
            self._blocked = []
            self._blocked_at = 0.0
            self.host = host
            self.username = username or "admin"
            self.vendor = vendor

        if old is not None:
            self._safe_logout(old)
        return len(clients)

    def disconnect(self):
        with self._guard:
            router = self._router
            self._router = None
            self._clients = []
            self._blocked = []
            self._blocked_at = 0.0
            self.host = None
            self.username = "admin"
            self.vendor = None
        self._safe_logout(router)

    def clients(self, max_age=30.0):
        with self._guard:
            router = self._router
            if router is None:
                return []
            if time.time() - self._fetched_at < max_age:
                return list(self._clients)

        try:
            clients = router.get_clients()
        except Exception:
            with self._guard:
                return list(self._clients)

        with self._guard:
            if self._router is router:
                self._clients = clients
                self._fetched_at = time.time()
        return clients

    def block(self, mac, name=""):
        mac = _normalize_mac(mac)
        if not mac:
            raise RouterError("Invalid MAC address.")
        with self._guard:
            router = self._router
            if router is None:
                raise RouterError("Connect the router first.")
            if not router.supports_blocking():
                raise RouterError(
                    "This router does not support MAC blacklisting through its API."
                )
            try:
                router.ensure_blacklist()
                router.block_device(mac, (name or mac)[:64])
            except RouterError:
                raise
            except Exception as exc:
                raise RouterError(str(exc)) from exc
            self._blocked_at = 0.0

    def unblock(self, mac):
        mac = _normalize_mac(mac)
        if not mac:
            raise RouterError("Invalid MAC address.")
        with self._guard:
            router = self._router
            if router is None:
                raise RouterError("Connect the router first.")
            if not router.supports_blocking():
                raise RouterError(
                    "This router does not support MAC blacklisting through its API."
                )
            try:
                router.unblock_device(mac)
            except Exception as exc:
                raise RouterError(str(exc)) from exc
            self._blocked_at = 0.0

    def blocked_devices(self, max_age=30.0):
        with self._guard:
            router = self._router
            if router is None:
                return []
            if time.time() - self._blocked_at < max_age:
                return list(self._blocked)
            if not hasattr(router, "get_blocked_devices"):
                self._blocked = []
                self._blocked_at = time.time()
                return []
            try:
                rows = router.get_blocked_devices()
            except Exception:
                return list(self._blocked)
            blocked = []
            for row in rows:
                mac = _normalize_mac(_row_value(row, "macaddr", ""))
                if not mac:
                    continue
                blocked.append(
                    {"mac": mac, "name": (_row_value(row, "hostname", "") or "")}
                )
            self._blocked = blocked
            self._blocked_at = time.time()
            return list(blocked)

    @staticmethod
    def _safe_logout(router):
        if router is not None:
            try:
                router.logout()
            except Exception:
                pass
