import re
import threading
import time

from tplinkrouterc6u import TplinkRouterProvider

MAC_PATTERN = re.compile(r"^([0-9a-f]{2}:){5}[0-9a-f]{2}$")


class RouterError(Exception):
    pass


def _normalize_mac(mac):
    value = str(mac or "").strip().lower().replace("-", ":")
    return value if MAC_PATTERN.fullmatch(value) else None


class RouterNames:
    def __init__(self):
        self._guard = threading.Lock()
        self._router = None
        self._clients = []
        self._fetched_at = 0.0
        self._blocked = []
        self._blocked_at = 0.0
        self.host = None
        self.username = "admin"

    @property
    def connected(self):
        return self._router is not None

    def status(self):
        with self._guard:
            return {
                "connected": self._router is not None,
                "host": self.host,
                "clients": len(self._clients),
                "blocking": self._supports_blocking(self._router),
            }

    def supports_blocking(self):
        with self._guard:
            return self._supports_blocking(self._router)

    @staticmethod
    def _supports_blocking(router):
        return bool(
            router is not None
            and hasattr(router, "block_device")
            and hasattr(router, "unblock_device")
        )

    def connect(self, host, username, password):
        if not host or not password:
            raise RouterError("Router address and password are required.")
        try:
            router = TplinkRouterProvider.get_client(host, password, username or "admin", timeout=10)
            router.authorize()
            clients = self._fetch(router)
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
        self._safe_logout(router)

    def clients(self, max_age=30.0):
        with self._guard:
            router = self._router
            if router is None:
                return []
            if time.time() - self._fetched_at < max_age:
                return list(self._clients)

        try:
            clients = self._fetch(router)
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
            if not self._supports_blocking(router):
                raise RouterError("This router does not support MAC blacklisting through its API.")
            try:
                self._ensure_blacklist(router)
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
            if not self._supports_blocking(router):
                raise RouterError("This router does not support MAC blacklisting through its API.")
            try:
                router.unblock_device(mac)
            except Exception as exc:
                raise RouterError(str(exc)) from exc
            self._blocked_at = 0.0

    @staticmethod
    def _ensure_blacklist(router):
        if not hasattr(router, "get_access_control"):
            return
        status = router.get_access_control()
        if getattr(status, "mode", "blacklist") != "blacklist":
            raise RouterError(
                "Router Access Control is in whitelist mode. "
                "Switch it to blacklist in the router admin UI first."
            )
        if not getattr(status, "enable", True):
            router.set_access_control(enable=True, mode="blacklist")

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
                mac = _normalize_mac(getattr(row, "macaddr", ""))
                if not mac:
                    continue
                blocked.append({"mac": mac, "name": getattr(row, "hostname", "") or ""})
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

    @staticmethod
    def _fetch(router):
        status = router.get_status()
        clients = []
        for device in getattr(status, "devices", None) or []:
            ip = str(getattr(device, "ipaddr", "") or "").strip()
            mac = _normalize_mac(getattr(device, "macaddr", ""))
            name = (getattr(device, "hostname", "") or "").strip() or None
            if not ip or not mac or mac == "00:00:00:00:00:00":
                continue
            clients.append(
                {
                    "ip": ip,
                    "mac": mac,
                    "hostname": name,
                    "active": bool(getattr(device, "active", False)),
                }
            )
        return clients
