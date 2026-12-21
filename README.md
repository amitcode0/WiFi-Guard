# WiFi Guard

A small local web dashboard to see every device on your WiFi/LAN, block the ones you don't trust, and keep an eye on what joins the network.

![status](https://img.shields.io/badge/platform-macOS%20%7C%20Linux-blue)

## Features

- **Device discovery** — ARP scan of your subnet (with retries) plus ARP cache, and a background listener that keeps collecting devices and DHCP hostnames as they talk, so devices that missed a scan still appear; names also come from Bonjour/mDNS, NetBIOS, and reverse DNS, with MAC vendor lookup as fallback
- **Router client list** — optional TP-Link login pulls friendly names and sleeping devices straight from the router's DHCP table (credentials stay in memory only)
- **Trusted devices** — mark known gear as trusted; trust is persisted and excluded from auto-guard
- **Blocking** — cut a device off with ARP interception, or add it to your TP-Link router's Access Control blacklist so the block survives app restarts
- **Blocking schedules** — block a device automatically during set hours and weekdays, like bedtime for a kid's iPad; schedules run while the dashboard is open
- **Auto-guard** — optionally block every new, untrusted device as soon as it appears; enabling it trusts everything already on the network
- **Activity feed and macOS notifications** — new devices, blocks, schedule changes, auto-guard actions, and security alerts are recorded in the dashboard; when alerts are enabled, macOS also shows a native notification
- **Traffic monitor** — opt-in per-device upload/download rates, with totals, shown in the device table
- **Security scan** — probe a device for common open ports and flag risky services such as Telnet, SMB, or RDP
- **Persistent state** — devices, custom names, trusted flags, manual blocks, schedules, events, and settings live in a local SQLite database
- **Total and per-device view** — live count of visible devices, status pills, blocked counter, auto-refresh every 30s, plus background monitoring while the app is open
- **Search, filters, and device icons** — find devices by name, IP, MAC, or vendor; filter by Online/Idle/Blocked/Trusted; devices get type icons (phone, TV, speaker, printer, console, IoT) and the dashboard is fully responsive on phones
- **One-click block/unblock and bulk actions** — Block all cuts off every device except the router and this Mac; Unblock all restores everyone instantly
- **Rename devices** — click the pencil next to any device to set your own name, matched by MAC
- **Safe by design** — refuses to block the gateway or your own machine; only works on the local subnet; unblocking restores the ARP tables

## Requirements

- macOS or Linux
- Python 3.10+
- Root/sudo (raw ARP packets, schedules, traffic monitoring, and port scans require it)

## Quick start

Double-click `start.command` in Finder, or run it from Terminal:

```bash
cd wifi-guard
./start.command
```

It stops any running WiFi Guard instance, creates the virtualenv and installs dependencies if needed, elevates with `sudo`, streams the log to the Terminal, and also appends it to `logs/wifi-guard.log`. It listens on all interfaces by default and prints both URLs:

```
http://127.0.0.1:8090
http://<your-mac-wifi-ip>:8090
```

`restart.command` does the same thing, for anyone used to the old name. To start without stopping an existing instance, use `./run.sh`.

To run without elevation (dashboard works, scanning and blocking disabled):

```bash
.venv/bin/python app.py
```

Use a different port with `PORT=9000 ./start.command`.

To keep the dashboard local to the Mac only, start with `HOST=127.0.0.1 ./start.command`.

### Control from iPhone on the same WiFi

`start.command` prints a line like:

```
Open on iPhone / same WiFi: http://192.168.1.115:8090
```

Open that URL in Safari on iPhone (the Mac and iPhone must be on the same WiFi, and the Mac must stay awake). If the server is not listening on `0.0.0.0`, start it with:

```bash
HOST=0.0.0.0 PORT=8090 ./start.command
```

⚠️ Listening on `0.0.0.0` exposes the dashboard to every device on your WiFi. There is no login yet, so only do this on a trusted home network.

## How it works

1. **Scan** — sends ARP requests for every host in the local subnet (`srp` via scapy, with one retry), merges results with the ARP cache, then names devices using Bonjour/mDNS services, NetBIOS (Windows), and reverse DNS. A passive sniffer also watches ARP and DHCP traffic in the background and remembers recently seen devices and DHCP hostnames, so phones and IoT gear show up as soon as they send anything. Unnamed devices fall back to vendor names like `TP-Link device (8888)`.
2. **Block (ARP)** — sends periodic ARP replies to both the target and the gateway, telling each that the other's IP belongs to this machine. The target's traffic no longer reaches the router. Manual blocks are saved and restored the next time the app starts with root.
3. **Block (router)** — adds the MAC to your TP-Link router's Access Control blacklist, so the router enforces the block even after WiFi Guard exits. WiFi Guard enables Access Control if it is disabled, but refuses to change a router configured in whitelist mode; use the router's web UI to switch it to blacklist first.
4. **Schedules** — the background scheduler checks every 15 seconds and applies or removes the ARP block when a schedule window opens or closes. Schedule blocks always use ARP and require the app to stay open with root.
5. **Unblock** — stops the poisoning loop and sends the correct ARP mappings back to both sides, or removes the MAC from the router blacklist.

Background monitoring refreshes the device list every 30 seconds while the app is running, which powers new-device alerts, auto-guard, and schedules.

## State database

State is stored in `wifi_guard.db` next to `app.py` (SQLite, created on first run). Set `WIFIGUARD_DB=/path/to/file.db` to use a different location. The first launch imports custom names from an existing `names.json`; after that the database is the source of truth. The app prints the active database path on startup.

Tables: devices, names, manual blocks, schedules, events (last 500), and settings. Deleting the database resets trust, names, blocks, schedules, and history.

## Router (optional)

Many devices — phones, IoT plugs, extenders — never announce a hostname on the network, so they can only be shown by vendor. Your router, however, records the name each device reports when it gets a DHCP lease. Click **Router** in the top-right, enter your router's local admin address (`192.168.1.1`), username (usually `admin`), and password. WiFi Guard then:

- fills in missing device names from the router's client list (matched by MAC),
- adds sleeping devices that the ARP scan cannot see (shown as **Idle**),
- lets you block those devices too, since their MAC is already known.

Router brand support is pluggable in `netguard/router.py`. The router login modal now lets you choose a brand; only TP-Link is implemented, implemented through [`tplinkrouterc6u`](https://pypi.org/project/tplinkrouterc6u/) for many Archer and Deco models. If your firmware is unsupported you'll see the library's error in the dialog. Other brands show "not implemented yet" until someone adds a `RouterClient` subclass and registers it. Credentials are held in memory only — never written to disk or logs. Router-side blocking requires the client and Access Control mode described above.

### Adding another router brand
Subclass `RouterClient` in `netguard/router.py`: implement `authorize()`, `get_clients()`, `supports_blocking()`, `block_device()`, and `unblock_device()`; optionally override `ensure_blacklist()`, `get_blocked_devices()`, and `logout()`. Set `vendor` and `label`, decorate the class with `@register_router_client`, then choose the brand in the router login modal.

## Settings

Open the gear icon in the top bar:

- **Alerts** — native macOS notifications for new devices, blocks, auto-guard, and security alerts (the activity feed always records events)
- **Auto-guard** — trust all current devices, then block every new untrusted device automatically while running
- **Traffic monitor** — opt-in packet counting; uses extra CPU and restarts the packet listener
- **Blocking method** — ARP interception (temporary) or connected router blacklist (persistent; brand chosen at login, TP-Link implemented)
- **Security scan** — choose a device and probe its common TCP ports

## Safety and limits

- Use this only on networks you own or are explicitly authorized to administer.
- The app refuses to block the router/gateway or the machine it runs on.
- Blocked devices must be on the same subnet, and they must be online when you block them so their MAC can be resolved.
- ARP blocking is local to the LAN and stops when the app exits, though manual blocks are restored on the next root launch. Schedules only work while the app is open. For permanent controls, use router-side enforcement or your router's MAC filtering.
- If the app is force-killed (`kill -9`), the fake ARP entries expire on their own within a few minutes. Router blacklist entries persist on the router.
- Auto-guard trusts every device present when enabled, so review the device list first.
- Traffic monitoring sees all IP traffic on the interface and can be CPU-heavy on busy networks.
- Port scanning can trigger firewall or IDS alerts; only scan devices you administer.

## Project layout

```
wifi-guard/
├── app.py               # Flask app and JSON API
├── netguard/
│   ├── scanner.py       # network detection, ARP scan, passive discovery, traffic/security watch
│   ├── blocker.py       # ARP block/unblock engine
│   ├── storage.py       # SQLite state, names, trust, blocks, schedules, events, settings
│   ├── guard.py         # enforcement layer (ARP or router, auto-guard, schedule application)
│   ├── scheduler.py     # schedule windows and the background runner
│   ├── alerts.py        # activity events + macOS notifications
│   ├── router.py        # TP-Link client list and Access Control blacklist
│   └── security.py      # common-port TCP scan
├── templates/index.html # dashboard
├── static/style.css
├── static/app.js
├── start.command        # stop old instance, bootstrap venv, stream logs
├── restart.command      # alias for start.command
├── run.sh               # venv bootstrap + sudo launcher (does not stop old instance)
├── logs/                # wifi-guard.log when started with start.command
└── requirements.txt
```

## Troubleshooting

- **"Scanning requires root"** — start with `./start.command` (or `sudo .venv/bin/python app.py`).
- **Wrong interface/subnet detected** — the app follows the default route; connect to the WiFi you want to manage and restart.
- **A blocked device still shows as online** — it is still associated with the WiFi; blocking cuts its traffic to the gateway, it does not disconnect it from the access point.
- **Router block fails or says whitelist** — connect the router, make sure it supports Access Control, and switch its mode to blacklist in the router's web UI.
- **No macOS notifications** — allow notifications for Script Editor (the app sends them via `osascript`), or check System Settings → Notifications. The in-app activity feed always works.
- **Schedules don't apply** — schedules need the app running with root, and the device must have been seen recently so its IP is known. Check the activity feed for errors such as a missing IP.
- **Auto-guard blocked something it shouldn't** — mark the device trusted (shield icon in its row) or disable auto-guard in Settings.
- **A device shows as "Vendor device (ABCD)"** — it does not announce a Bonjour/NetBIOS name. Names like iPhone/Mac/Windows usually resolve automatically. Connect your router to pull its DHCP client list, including sleeping devices.
- **The count seems low** — devices must answer ARP or send any traffic to be seen; the background listener catches them once they talk, and recently seen devices stay listed for 30 minutes. Phones and IoT devices that stay asleep still won't answer ARP, so connect your router (Router button).
- **Where is my data?** — `wifi_guard.db` in the project folder (or `WIFIGUARD_DB`). Restart the app after deleting the database to reset all state.
- **Port 8090 busy** — `start.command` stops the old WiFi Guard process automatically. If another program owns the port, set `PORT=9000 ./start.command` or edit the default in `app.py`.

## Tests

Run the project test suite without network or root access:

```bash
.venv/bin/python -m unittest discover -s tests -v
```
