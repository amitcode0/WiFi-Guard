import ctypes
import ctypes.util
import ipaddress
import os
import re
import socket
import struct
import subprocess
import sys
import threading
import time
from concurrent.futures import ThreadPoolExecutor, wait

from scapy.all import ARP, BOOTP, DHCP, IP, AsyncSniffer, Ether, conf, get_if_hwaddr, getmacbyip, srp

conf.timeout = 1

try:
    from zeroconf import ServiceBrowser, ServiceListener, Zeroconf
except ImportError:
    ServiceBrowser = ServiceListener = Zeroconf = None

MDNS_TYPES = [
    "_companion-link._tcp.local.",
    "_airplay._tcp.local.",
    "_raop._tcp.local.",
    "_googlecast._tcp.local.",
    "_spotify-connect._tcp.local.",
    "_http._tcp.local.",
    "_ipp._tcp.local.",
    "_printer._tcp.local.",
    "_smb._tcp.local.",
    "_afpovertcp._tcp.local.",
    "_ssh._tcp.local.",
    "_workstation._tcp.local.",
    "_device-info._tcp.local.",
]

_mdns_cache = {"at": 0.0, "map": {}}


def _run(cmd):
    try:
        return subprocess.run(cmd, capture_output=True, text=True, timeout=5).stdout
    except (FileNotFoundError, subprocess.TimeoutExpired):
        return ""


def _iface_ipv4(iface):
    out = _run(["ifconfig", iface])
    match = re.search(r"inet (\d+\.\d+\.\d+\.\d+)\s+netmask (0x[0-9a-fA-F]+)", out)
    if match:
        netmask = socket.inet_ntoa(struct.pack(">I", int(match.group(2), 16)))
        return match.group(1), netmask

    out = _run(["ip", "-4", "addr", "show", iface])
    match = re.search(r"inet (\d+\.\d+\.\d+\.\d+)/(\d+)", out)
    if match:
        return match.group(1), match.group(2)

    raise RuntimeError(f"Could not read the IPv4 address of interface {iface}")


def get_network_info():
    iface = None
    gateway = None

    for line in _run(["route", "-n", "get", "default"]).splitlines():
        key, _, value = line.partition(":")
        key = key.strip()
        if key == "interface":
            iface = value.strip()
        elif key == "gateway":
            gateway = value.strip()

    if not iface:
        match = re.search(r"default via (\S+) dev (\S+)", _run(["ip", "route", "show", "default"]))
        if match:
            gateway, iface = match.group(1), match.group(2)

    if not iface:
        raise RuntimeError("Could not detect the active network interface")

    ip, netmask = _iface_ipv4(iface)
    network = ipaddress.IPv4Network(f"{ip}/{netmask}", strict=False)
    hosts = list(network.hosts())[:4096]
    my_mac = get_if_hwaddr(iface).lower()
    _self_macs.add(my_mac)

    return {
        "interface": iface,
        "ip": ip,
        "mac": my_mac,
        "netmask": netmask,
        "cidr": str(network),
        "gateway": gateway,
        "is_root": os.geteuid() == 0,
        "_hosts": hosts,
    }


def vendor_for(mac):
    if not mac:
        return None
    try:
        name = conf.manufdb._get_manuf(mac)
    except Exception:
        return None
    if not name or name.lower() == mac.lower():
        return None
    return name


def _clean_hostname(name):
    name = (name or "").strip().rstrip(".")
    if name.lower().endswith(".local"):
        name = name[:-6]
    return name or None


PASSIVE_TTL = 30 * 60
PASSIVE_NAME_TTL = 12 * 60 * 60

_seen_devices = {}
_seen_names = {}
_seen_lock = threading.Lock()
_self_macs = set()
_sniffer = None
_sniffer_iface = None
_sniffer_traffic = False
_sniffer_lock = threading.Lock()

_traffic_enabled = False
_traffic = {}
_traffic_prev = {"at": 0.0, "totals": {}}
_traffic_lock = threading.Lock()
TRAFFIC_TTL = 10 * 60

_gateway_watch = {"ip": None, "mac": None}
_gateway_lock = threading.Lock()
_spoof_seen = {}
_security_alerts = []
_security_lock = threading.Lock()
SPOOF_COOLDOWN = 300


def _is_unicast_mac(mac):
    try:
        first = int(mac.split(":", 1)[0], 16)
    except (AttributeError, ValueError):
        return False
    return not first & 1 and mac not in ("00:00:00:00:00:00", "ff:ff:ff:ff:ff:ff")


def _mac_from_bytes(value):
    try:
        raw = bytes(value)[:6]
    except (TypeError, ValueError):
        return None
    if len(raw) < 6:
        return None
    return ":".join(f"{byte:02x}" for byte in raw)


def _remember(mac, ip=None, hostname=None):
    mac = (mac or "").strip().lower()
    if not _is_unicast_mac(mac):
        return
    now = time.time()
    name = _clean_hostname(hostname)
    if name:
        with _seen_lock:
            _seen_names[mac] = {"name": name[:64], "at": now}
    if not ip:
        return
    try:
        address = ipaddress.IPv4Address(ip)
    except ValueError:
        return
    if address.is_multicast or address.is_link_local or address.is_unspecified:
        return
    with _seen_lock:
        _seen_devices[ip] = {"mac": mac, "at": now}


def _dhcp_hostname(packet):
    if not packet.haslayer(DHCP):
        return None
    for option in packet[DHCP].options:
        if isinstance(option, tuple) and option[0] == "hostname":
            value = option[1]
            if isinstance(value, bytes):
                value = value.decode("utf-8", "ignore")
            return str(value)
    return None


def _dhcp_ip(packet, bootp):
    if packet.haslayer(IP) and packet[IP].src not in ("0.0.0.0", ""):
        return packet[IP].src
    ciaddr = getattr(bootp, "ciaddr", None)
    if ciaddr and ciaddr != "0.0.0.0":
        return ciaddr
    if packet.haslayer(DHCP):
        message_type = None
        requested = None
        for option in packet[DHCP].options:
            if not isinstance(option, tuple):
                continue
            if option[0] == "message-type":
                message_type = option[1]
            elif option[0] == "requested_addr":
                requested = str(option[1])
        if message_type == 3 and requested:
            return requested
    return None


def _count_traffic(packet):
    if not _traffic_enabled:
        return
    if not packet.haslayer(IP) or not packet.haslayer(Ether):
        return
    try:
        size = len(packet)
        ether = packet[Ether]
        src = (ether.src or "").lower()
        dst = (ether.dst or "").lower()
    except Exception:
        return
    if not src:
        return
    now = time.time()
    with _traffic_lock:
        entry = _traffic.setdefault(src, {"rx": 0, "tx": 0, "at": now})
        entry["tx"] += size
        entry["at"] = now
        if _is_unicast_mac(dst):
            other = _traffic.setdefault(dst, {"rx": 0, "tx": 0, "at": now})
            other["rx"] += size
            other["at"] = now


def traffic_snapshot():
    if not _traffic_enabled:
        return {}
    now = time.time()
    with _traffic_lock:
        for mac in [mac for mac, entry in _traffic.items() if now - entry["at"] > TRAFFIC_TTL]:
            _traffic.pop(mac, None)
        totals = {
            mac: {"rx": entry["rx"], "tx": entry["tx"]}
            for mac, entry in _traffic.items()
        }
        previous = _traffic_prev["totals"]
        elapsed = max(now - _traffic_prev["at"], 1.0)
        snapshot = {}
        for mac, current in totals.items():
            old = previous.get(mac) or {"rx": 0, "tx": 0}
            snapshot[mac] = {
                "rx_rate": max(0, current["rx"] - old["rx"]) / elapsed,
                "tx_rate": max(0, current["tx"] - old["tx"]) / elapsed,
                "rx_total": current["rx"],
                "tx_total": current["tx"],
            }
        _traffic_prev["at"] = now
        _traffic_prev["totals"] = totals
    return snapshot


def set_traffic_enabled(enabled):
    global _traffic_enabled
    enabled = bool(enabled)
    if enabled == _traffic_enabled:
        return
    _traffic_enabled = enabled
    with _traffic_lock:
        _traffic_prev["at"] = time.time()
        _traffic_prev["totals"] = {}
    iface = _sniffer_iface
    if iface:
        _ensure_sniffer(iface)


def _security_alert(message, mac, ip):
    now = time.time()
    key = (mac, ip)
    with _security_lock:
        if now - _spoof_seen.get(key, 0) < SPOOF_COOLDOWN:
            return
        for other, at in list(_spoof_seen.items()):
            if now - at > SPOOF_COOLDOWN * 2:
                _spoof_seen.pop(other, None)
        _spoof_seen[key] = now
        _security_alerts.append(
            {"kind": "arp_spoof", "mac": mac, "ip": ip, "message": message, "at": now}
        )
        if len(_security_alerts) > 50:
            del _security_alerts[:-50]


def take_security_alerts():
    with _security_lock:
        alerts = list(_security_alerts)
        _security_alerts.clear()
    return alerts


def _observe(packet):
    try:
        _count_traffic(packet)
        if packet.haslayer(ARP):
            arp = packet[ARP]
            mac = (arp.hwsrc or "").lower()
            if mac and mac not in _self_macs:
                _remember(mac, arp.psrc)
                if int(getattr(arp, "op", 0) or 0) == 2:
                    with _gateway_lock:
                        gateway_ip = _gateway_watch["ip"]
                        gateway_mac = _gateway_watch["mac"]
                    if gateway_ip and arp.psrc == gateway_ip and mac != gateway_mac:
                        _security_alert(
                            f"Possible ARP spoofing: {mac} is claiming the router IP {gateway_ip}.",
                            mac,
                            gateway_ip,
                        )
            return
        if packet.haslayer(IP) and packet.haslayer(Ether):
            mac = (packet[Ether].src or "").lower()
            if mac and mac not in _self_macs:
                _remember(mac, packet[IP].src)
        if packet.haslayer(BOOTP):
            bootp = packet[BOOTP]
            if getattr(bootp, "op", None) != 1:
                return
            mac = _mac_from_bytes(getattr(bootp, "chaddr", b""))
            if not mac:
                return
            _remember(mac, _dhcp_ip(packet, bootp), _dhcp_hostname(packet))
    except Exception:
        pass


def _stop_sniffer():
    global _sniffer, _sniffer_iface, _sniffer_traffic
    if _sniffer is not None:
        try:
            _sniffer.stop()
        except Exception:
            pass
    _sniffer = None
    _sniffer_iface = None
    _sniffer_traffic = False


def _ensure_sniffer(iface):
    global _sniffer, _sniffer_iface, _sniffer_traffic
    with _sniffer_lock:
        current = _sniffer
        if (
            current is not None
            and _sniffer_iface == iface
            and _sniffer_traffic == _traffic_enabled
            and current.thread is not None
            and current.thread.is_alive()
        ):
            return
        _stop_sniffer()
        bpf = (
            "arp or ip"
            if _traffic_enabled
            else "arp or (udp port 67 or udp port 68) or ether multicast"
        )
        sniffer = AsyncSniffer(
            iface=iface,
            filter=bpf,
            prn=_observe,
            store=False,
        )
        try:
            sniffer.start()
        except Exception:
            return
        _sniffer = sniffer
        _sniffer_iface = iface
        _sniffer_traffic = _traffic_enabled


def recent_devices(network):
    now = time.time()
    with _seen_lock:
        for ip in [ip for ip, entry in _seen_devices.items() if now - entry["at"] > PASSIVE_TTL]:
            _seen_devices.pop(ip, None)
        for mac in [mac for mac, entry in _seen_names.items() if now - entry["at"] > PASSIVE_NAME_TTL]:
            _seen_names.pop(mac, None)
        seen = {ip: dict(entry) for ip, entry in _seen_devices.items()}
        names = {mac: entry["name"] for mac, entry in _seen_names.items()}

    subnet = None
    if network and network.get("cidr"):
        subnet = ipaddress.IPv4Network(network["cidr"], strict=False)

    by_mac = {}
    for ip, entry in seen.items():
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
        mac = entry["mac"]
        previous = by_mac.get(mac)
        if previous is not None and previous["last_seen"] >= entry["at"]:
            continue
        by_mac[mac] = {
            "ip": ip,
            "mac": mac,
            "hostname": names.get(mac),
            "vendor": vendor_for(mac),
            "is_self": bool(network) and ip == network.get("ip"),
            "is_gateway": bool(network) and ip == network.get("gateway"),
            "online": True,
            "source": "passive",
            "last_seen": entry["at"],
        }

    devices = sorted(by_mac.values(), key=lambda device: ipaddress.IPv4Address(device["ip"]))
    return devices


class _MdnsListener(ServiceListener):
    def __init__(self):
        self.found = []

    def add_service(self, zc, service_type, name):
        try:
            info = zc.get_service_info(service_type, name, timeout=800)
        except Exception:
            return
        if info:
            self.found.append(info)

    def update_service(self, zc, service_type, name):
        self.add_service(zc, service_type, name)

    def remove_service(self, zc, service_type, name):
        pass


def _mdns_names(timeout=3.0, ttl=90):
    now = time.time()
    if now - _mdns_cache["at"] < ttl:
        return _mdns_cache["map"]
    if Zeroconf is None:
        return {}

    listener = _MdnsListener()
    zc = None
    try:
        zc = Zeroconf()
        for service_type in MDNS_TYPES:
            ServiceBrowser(zc, service_type, listener)
        time.sleep(timeout)
    except Exception:
        return _mdns_cache["map"]
    finally:
        if zc is not None:
            try:
                zc.close()
            except Exception:
                pass

    mapping = {}
    for info in listener.found:
        hostname = _clean_hostname(info.server)
        if not hostname:
            continue
        for address in info.parsed_addresses():
            mapping.setdefault(address, hostname)

    _mdns_cache.update(at=time.time(), map=mapping)
    return mapping


def _netbios_name(ip, timeout=0.6):
    packet = (
        b"\x82\x28\x00\x00\x00\x01\x00\x00\x00\x00\x00\x00"
        b"\x20CK" + b"A" * 30 + b"\x00"
        b"\x00\x21\x00\x01"
    )
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.settimeout(timeout)
    try:
        sock.sendto(packet, (ip, 137))
        data, _ = sock.recvfrom(2048)
    except OSError:
        return None
    finally:
        sock.close()

    if len(data) < 62 or data[:2] != b"\x82\x28":
        return None

    def skip_name(offset):
        while offset < len(data) and data[offset]:
            length = data[offset]
            if length & 0xC0:
                return offset + 2
            offset += length + 1
        return offset + 1

    try:
        offset = skip_name(12) + 4
        answers = struct.unpack(">H", data[6:8])[0]
        for _ in range(max(1, answers)):
            offset = skip_name(offset)
            rtype, _, _, rdlength = struct.unpack(">HHIH", data[offset : offset + 10])
            offset += 10
            if rtype == 0x0021 and rdlength >= 18:
                raw = data[offset + 1 : offset + 16]
                suffix = data[offset + 16]
                name = raw.decode("ascii", "ignore").strip()
                if name and suffix == 0:
                    return name
            offset += rdlength
    except (struct.error, IndexError):
        return None
    return None


def _reverse_dns(ip):
    previous = socket.getdefaulttimeout()
    socket.setdefaulttimeout(0.8)
    try:
        return _clean_hostname(socket.gethostbyaddr(ip)[0])
    except OSError:
        return None
    finally:
        socket.setdefaulttimeout(previous)


def _resolve_names(ips, mdns_map, timeout=2.0):
    names = {}

    def resolve(ip):
        if ip in mdns_map:
            return ip, mdns_map[ip]
        return ip, _netbios_name(ip) or _reverse_dns(ip)

    if not ips:
        return names

    pool = ThreadPoolExecutor(max_workers=min(32, len(ips)))
    done = set()
    try:
        futures = [pool.submit(resolve, ip) for ip in ips]
        done, _ = wait(futures, timeout=timeout)
    finally:
        pool.shutdown(wait=False, cancel_futures=True)

    for future in done:
        try:
            ip, name = future.result()
        except Exception:
            continue
        if name:
            names[ip] = name
    return names


def _normalize_mac(mac):
    parts = (mac or "").strip().lower().replace("-", ":").split(":")
    if len(parts) != 6:
        return None
    try:
        return ":".join(f"{int(part, 16):02x}" for part in parts)
    except ValueError:
        return None


def _sockaddr_ipv4(msg, pos):
    if pos + 8 > len(msg) or msg[pos] < 8 or msg[pos + 1] != socket.AF_INET:
        return None
    return socket.inet_ntoa(msg[pos + 4 : pos + 8])


def _sockaddr_mac(msg, pos):
    if pos + 8 > len(msg) or msg[pos] < 8 or msg[pos + 1] != 18:
        return None
    nlen = msg[pos + 5]
    alen = msg[pos + 6]
    if alen != 6:
        return None
    start = pos + 8 + nlen
    if start + 6 > len(msg):
        return None
    return ":".join(f"{byte:02x}" for byte in msg[start : start + 6])


def _arp_cache_macos(iface):
    if sys.platform != "darwin":
        return None
    try:
        libc = ctypes.CDLL(ctypes.util.find_library("c"), use_errno=True)
        mib = (ctypes.c_int * 6)(4, 17, 0, 0, 2, 0x400)
        size = ctypes.c_size_t(0)
        if libc.sysctl(mib, 6, None, ctypes.byref(size), None, 0) != 0:
            return None
        buffer = ctypes.create_string_buffer(size.value)
        if libc.sysctl(mib, 6, buffer, ctypes.byref(size), None, 0) != 0:
            return None
        data = buffer.raw[: size.value]
        ifindex = socket.if_nametoindex(iface)
    except (OSError, ValueError, AttributeError):
        return None

    entries = {}
    offset = 0
    while offset + 4 <= len(data):
        msg_len = struct.unpack_from("<H", data, offset)[0]
        if msg_len < 4 or offset + msg_len > len(data):
            break
        msg = data[offset : offset + msg_len]
        offset += msg_len
        if struct.unpack_from("<i", msg, 4)[0] != ifindex:
            continue
        addrs = struct.unpack_from("<i", msg, 12)[0]
        if not addrs & 0x3:
            continue
        pos = 92
        ip = None
        mac = None
        for bit, kind in ((0x1, "dst"), (0x2, "gateway")):
            if not addrs & bit:
                continue
            if pos >= len(msg):
                break
            if kind == "dst":
                ip = _sockaddr_ipv4(msg, pos)
            else:
                mac = _sockaddr_mac(msg, pos)
            pos += (msg[pos] + 3) & ~3
        mac = _normalize_mac(mac)
        if ip and mac:
            entries[ip] = mac
    return entries


def _arp_cache_linux(iface):
    if not os.path.exists("/proc/net/arp"):
        return None
    entries = {}
    try:
        with open("/proc/net/arp", encoding="utf-8") as handle:
            next(handle, None)
            for line in handle:
                fields = line.split()
                if len(fields) < 6 or fields[5] != iface:
                    continue
                try:
                    flags = int(fields[2], 16)
                except ValueError:
                    continue
                mac = _normalize_mac(fields[3])
                if flags & 0x2 and mac and mac != "00:00:00:00:00:00":
                    entries[fields[0]] = mac
    except OSError:
        return None
    return entries


def _arp_cache(iface):
    entries = _arp_cache_macos(iface)
    if entries is None:
        entries = _arp_cache_linux(iface)
    if entries is not None:
        return entries
    entries = {}
    out = _run(["arp", "-an"])
    for line in out.splitlines():
        if "incomplete" in line or iface not in line:
            continue
        match = re.search(r"\((\d+\.\d+\.\d+\.\d+)\) at ([0-9a-f:]+)", line)
        if match:
            mac = _normalize_mac(match.group(2))
            if mac:
                entries[match.group(1)] = mac
    return entries


def scan_devices(timeout=1.5):
    info = get_network_info()
    hosts = info.pop("_hosts")
    iface = info["interface"]
    _ensure_sniffer(iface)

    mdns_box = {}

    def _collect_mdns():
        try:
            mdns_box["map"] = _mdns_names()
        except Exception:
            mdns_box["map"] = {}

    mdns_thread = threading.Thread(target=_collect_mdns, daemon=True, name="mdns-scan")
    mdns_thread.start()

    packet = Ether(dst="ff:ff:ff:ff:ff:ff") / ARP(pdst=[str(host) for host in hosts])
    answered, _ = srp(packet, timeout=timeout, iface=iface, verbose=False, retry=0)

    network = ipaddress.IPv4Network(info["cidr"], strict=False)

    def _is_visible(ip):
        address = ipaddress.IPv4Address(ip)
        if address.is_multicast or address.is_link_local:
            return False
        return address not in (network.network_address, network.broadcast_address)

    found = {}
    self_mac = _normalize_mac(info["mac"]) or (info["mac"] or "").lower()
    for _, response in answered:
        source_mac = _normalize_mac(response.hwsrc) or response.hwsrc.lower()
        if source_mac == self_mac:
            continue
        found[response.psrc] = source_mac

    found.setdefault(info["ip"], self_mac)
    cached = {
        ip: mac
        for ip, mac in _arp_cache(iface).items()
        if ip not in found and ip != info["gateway"] and _is_visible(ip)
    }
    idle = {}
    if cached:
        probes = [Ether(dst=mac) / ARP(pdst=ip) for ip, mac in cached.items()]
        alive, _ = srp(probes, timeout=1.2, iface=iface, verbose=False, retry=0)
        for _, response in alive:
            source_mac = _normalize_mac(response.hwsrc) or response.hwsrc.lower()
            if source_mac == self_mac:
                continue
            found[response.psrc] = source_mac
        found_macs = set(found.values())
        idle = {
            ip: mac
            for ip, mac in cached.items()
            if ip not in found and mac not in found_macs
        }
        if len(idle) > 20:
            idle = dict(list(idle.items())[:20])

    if info["gateway"] and info["gateway"] not in found:
        try:
            gateway_mac = getmacbyip(info["gateway"])
        except Exception:
            gateway_mac = None
        if gateway_mac:
            found[info["gateway"]] = _normalize_mac(gateway_mac) or gateway_mac.lower()

    found = {ip: mac for ip, mac in found.items() if _is_visible(ip)}
    idle = {ip: mac for ip, mac in idle.items() if _is_visible(ip)}

    with _gateway_lock:
        _gateway_watch["ip"] = info["gateway"]
        _gateway_watch["mac"] = found.get(info["gateway"])

    mdns_thread.join(timeout=2.0)
    mdns_map = mdns_box.get("map", {})
    hostnames = _resolve_names(list(found) + list(idle), mdns_map)

    devices = []
    seen_ips = set()
    seen_macs = set()

    def add_device(ip, mac, online, source):
        if ip in seen_ips or mac in seen_macs:
            return
        seen_ips.add(ip)
        seen_macs.add(mac)
        devices.append(
            {
                "ip": ip,
                "mac": mac,
                "hostname": hostnames.get(ip),
                "vendor": vendor_for(mac),
                "is_self": ip == info["ip"],
                "is_gateway": ip == info["gateway"],
                "online": online,
                "source": source,
            }
        )

    for ip, mac in found.items():
        add_device(ip, mac, True, "scan")
    for ip, mac in idle.items():
        add_device(ip, mac, False, "cache")

    devices.sort(key=lambda device: (not device["is_gateway"], not device["is_self"], ipaddress.IPv4Address(device["ip"])))
    return {"network": info, "devices": devices}
