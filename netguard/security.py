from scapy.all import IP, TCP, sr

from . import scanner

PORTS = [21, 22, 23, 53, 80, 139, 443, 445, 3389, 5555, 8080, 8443]

SERVICES = {
    21: "FTP",
    22: "SSH",
    23: "Telnet",
    53: "DNS",
    80: "HTTP",
    139: "NetBIOS",
    443: "HTTPS",
    445: "SMB",
    3389: "Remote Desktop",
    5555: "Android ADB",
    8080: "HTTP admin",
    8443: "HTTPS admin",
}

RISKY = {21, 23, 445, 3389, 5555}


def scan_host(ip, timeout=1.5):
    info = scanner.get_network_info()
    iface = info["interface"]
    if ip in (info.get("ip"), info.get("gateway")):
        raise ValueError("Refusing to scan this computer or the router.")
    packets = [IP(dst=ip) / TCP(dport=port, flags="S") for port in PORTS]
    answered, _ = sr(packets, timeout=timeout, iface=iface, verbose=0, retry=0)

    open_ports = []
    for _, response in answered:
        if not response.haslayer(TCP):
            continue
        flags = int(response[TCP].flags)
        if flags & 0x12 != 0x12:
            continue
        port = int(response[TCP].sport)
        if port in SERVICES and port not in [item["port"] for item in open_ports]:
            open_ports.append(
                {
                    "port": port,
                    "service": SERVICES[port],
                    "risk": port in RISKY,
                }
            )
    open_ports.sort(key=lambda item: item["port"])
    return {
        "ip": ip,
        "scanned": len(PORTS),
        "open_ports": open_ports,
        "risks": [item["service"] for item in open_ports if item["risk"]],
    }
