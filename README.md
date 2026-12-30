# WiFi Guard

WiFi Guard is a local web dashboard for your home Wi-Fi/LAN. It shows which devices are connected, helps you spot unknown ones, and lets you block untrusted devices from reaching your router.

> Use WiFi Guard only on networks you own or are authorized to manage.

![Platform](https://img.shields.io/badge/platform-macOS%20%7C%20Linux-blue)

## Contents

- [Features](#features)
- [Requirements](#requirements)
- [Quick start](#quick-start)
- [Open from iPhone or another device](#open-from-iphone-or-another-device)
- [Using the dashboard](#using-the-dashboard)
- [How blocking works](#how-blocking-works)
- [Connect your router (optional)](#connect-your-router-optional)
- [Settings](#settings)
- [Data and state](#data-and-state)
- [Safety and limitations](#safety-and-limitations)
- [Troubleshooting](#troubleshooting)
- [Project structure](#project-structure)
- [Development and tests](#development-and-tests)

## Features

- **Device discovery**: scans your subnet with ARP, reads the system ARP cache, and listens in the background for ARP, DHCP, and multicast traffic (mDNS, SSDP, and similar). Devices that missed a scan appear as soon as they talk.
- **Readable names**: uses Bonjour/mDNS, NetBIOS, reverse DNS, and MAC vendor lookup to label devices. You can also rename any device yourself.
- **Router client list (optional)**: connect a TP-Link router to pull DHCP names and see sleeping devices that do not answer scans.
- **Trusted devices**: mark known devices as trusted. Trusted devices are skipped by auto-guard.
- **Blocking**: cut a device off with ARP interception, or add it to your TP-Link router's Access Control blacklist so the block survives app restarts.
- **Blocking schedules**: block a device automatically during chosen days and hours, such as bedtime for a kid's tablet.
- **Auto-guard**: optionally block every new, untrusted device as soon as it appears. Enabling it trusts the devices already on the network.
- **Activity feed and alerts**: records new devices, blocks, schedule changes, auto-guard actions, and security alerts. macOS notifications are optional.
- **Traffic monitor**: optional live upload/download rates per device.
- **Security scan**: checks a device for common open ports and flags risky services such as Telnet, SMB, RDP, and Android ADB.
- **Saved state**: devices, custom names, trust, blocks, schedules, events, and settings are stored in a local SQLite database.
- **Easy to use**: search, filters, device icons, bulk block/unblock, auto-refresh every 30 seconds, and a layout that works on phones.
- **Safe by design**: refuses to block the router or the computer running WiFi Guard, only acts on the local subnet, and repairs ARP tables when unblocking.

## Requirements

- macOS or Linux. The `start.command` launcher is intended for macOS.
- Python 3.10 or newer.
- `sudo`/root access for ARP scanning, blocking, schedules, traffic monitoring, and port scans.
- Dependencies are listed in `requirements.txt` and installed automatically by the launchers.

## Quick start

1. Open Terminal and go to the project folder:

   ```bash
   cd WiFi-Guard
   ```

2. Start WiFi Guard:

   ```bash
   ./start.command
   ```

   On macOS you can also double-click `start.command` in Finder.

3. Enter your Mac password when `sudo` asks. Then open:

   ```
   http://127.0.0.1:8090
   ```

`start.command` stops any old WiFi Guard instance, creates the virtual environment if needed, installs dependencies, starts the app with root privileges, and writes logs to `logs/wifi-guard.log`. It listens on all interfaces by default and prints both the local URL and the URL for other devices on your Wi-Fi.

### Other ways to start

| Command | What it does |
| --- | --- |
| `./start.command` | Recommended. Stops the old instance, starts with root, allows access from iPhone/LAN. |
| `HOST=127.0.0.1 ./start.command` | Local Mac only; no other device can open the dashboard. |
| `PORT=9000 ./start.command` | Use a different port. |
| `./restart.command` | Alias for `./start.command`. |
| `./run.sh` | Starts with root without stopping an existing instance. On Linux, use this script. |
| `sudo .venv/bin/python app.py` | Runs directly with root, defaulting to `127.0.0.1:8090`. |
| `.venv/bin/python app.py` | Runs without root. The dashboard opens, but blocking and privileged scans are unavailable. |

### Configuration

| Variable | Default | Purpose |
| --- | --- | --- |
| `HOST` | `127.0.0.1` in `app.py`; `0.0.0.0` in `start.command` and `run.sh` | Address the web server listens on. |
| `PORT` | `8090` | Web server port. |
| `WIFIGUARD_DB` | `wifi_guard.db` | Path to the SQLite state database. |

## Open from iPhone or another device

`start.command` binds to `0.0.0.0` by default and prints a line like:

```
Open on iPhone / same WiFi: http://<your-mac-ip>:8090
```

Open that URL in Safari on the iPhone. The iPhone is only a remote browser for the dashboard; the Mac must stay awake and keep WiFi Guard running. Both devices must be on the same Wi-Fi network.

If the server is not already listening on all interfaces, start it with:

```bash
HOST=0.0.0.0 PORT=8090 ./start.command
```

**Warning:** there is no login screen. Anyone on the same Wi-Fi can open the dashboard and block or unblock devices. Only expose it on a trusted home network. Use `HOST=127.0.0.1` to keep it local to the Mac.

## Using the dashboard

- **Summary cards**: show the number of devices, blocked devices, network subnet/interface, gateway, and this Mac's IP.
- **Router**: opens the optional router login dialog.
- **Scan network**: forces a fresh scan.
- **Bell icon**: opens the activity feed.
- **Clock icon**: opens blocking schedules.
- **Gear icon**: opens settings, traffic monitoring, and security scan.
- **Search and filters**: filter by Online, Idle, Blocked, or Trusted; search by name, IP, MAC, or vendor.
- **Device row actions**: use the shield to trust/untrust a device, the pencil to rename it, and the button to block or unblock it.
- **Block all / Unblock all**: block or restore every eligible device except the router and this Mac.
- **Status**:
  - **Online**: answered the latest scan.
  - **Idle**: known from cache or the router list but did not answer the scan.
  - **Blocked**: currently cut off from the gateway.

## How blocking works

Choose the blocking method in **Settings > Blocking method**.

| Mode | How it works | How long it lasts |
| --- | --- | --- |
| **ARP interception** (default) | Sends ARP replies to the target and the gateway, telling each that the other is at this Mac's address. The target's traffic to the router is cut off. | Stops when WiFi Guard exits. Manual blocks are restored on the next root launch. |
| **Router blacklist** (TP-Link) | Adds the device's MAC to the router's Access Control blacklist. | Persists on the router even after WiFi Guard stops. |

- A blocked device is still connected to Wi-Fi; blocking cuts its traffic to the gateway, not its Wi-Fi association.
- **Unblock** stops the ARP poisoning loop and sends correct ARP mappings back to both sides, or removes the MAC from the router blacklist.
- **Schedules** always use ARP blocking and only run while WiFi Guard is open with root.
- If the app is force-killed (`kill -9`), fake ARP entries expire on their own within a few minutes.

## Connect your router (optional)

Many phones, IoT plugs, and extenders never announce a hostname or answer ARP while asleep. Your router already knows them from DHCP.

1. Click **Router** in the top-right corner.
2. Choose the router brand. **TP-Link** is currently implemented.
3. Enter the router address (usually `192.168.1.1`), username (usually `admin`), and password.

When connected, WiFi Guard:

- fills in missing device names from the router's client list,
- adds sleeping devices shown as **Idle**,
- lets you block those devices using the router blacklist.

Router credentials are held in memory only and are never written to disk or logs. TP-Link support uses [`tplinkrouterc6u`](https://pypi.org/project/tplinkrouterc6u/) and works with many Archer and Deco models. Unsupported firmware shows the library's error in the dialog. Router-side blocking requires Access Control in blacklist mode; WiFi Guard refuses to change a router configured in whitelist mode.

Other brands show **not implemented yet**. To add one, subclass `RouterClient` in `netguard/router.py` and implement `authorize()`, `get_clients()`, `supports_blocking()`, `block_device()`, and `unblock_device()`. Optionally override `ensure_blacklist()`, `get_blocked_devices()`, and `logout()`. Set `vendor` and `label`, decorate the class with `@register_router_client`, and choose it in the router modal.

## Settings

Open the gear icon in the top bar.

- **Alerts**: send macOS notifications for new devices, blocks, auto-guard actions, and security alerts. The activity feed always records events.
- **Auto-guard**: trust all current devices, then block every new untrusted device automatically while WiFi Guard is running.
- **Traffic monitor**: enable live per-device upload/download rates. Uses extra CPU and restarts the packet listener.
- **Blocking method**: choose ARP interception (temporary) or router blacklist (persistent; requires a connected TP-Link router).
- **Security scan**: choose a device and probe common TCP ports. Port scans can trigger firewall or IDS alerts, so only scan devices you manage.

## Data and state

State is stored in `wifi_guard.db` next to `app.py` (SQLite). Set `WIFIGUARD_DB=/path/to/file.db` to use a different location. The app prints the active database path on startup.

- Tables: devices, names, blocks, schedules, events (last 500), and settings.
- On first launch, custom names from an existing `names.json` are imported.
- Deleting the database resets trust, names, blocks, schedules, and history. Restart the app after deleting it.

## Safety and limitations

- Use only on networks you own or are explicitly authorized to administer.
- WiFi Guard refuses to block the gateway/router or the machine it runs on.
- ARP blocks only work on the local subnet and need root.
- ARP blocks are temporary; use router-side blocking for controls that must survive app restarts.
- Auto-guard trusts every device present when enabled, so review the device list first.
- Traffic monitoring sees all IP traffic on the interface and can be CPU-heavy on busy networks.
- There is no login. Do not expose the dashboard to an untrusted network or the public internet.

## Troubleshooting

| Problem | Fix |
| --- | --- |
| **"Scanning requires root"** or Block is disabled | Start with `./start.command` or `sudo .venv/bin/python app.py`. |
| **Wrong network or interface** | Connect to the Wi-Fi you want to manage, then restart WiFi Guard. |
| **Devices are missing or the count is low** | Sleeping phones and IoT devices often do not answer ARP. Wait until they send traffic, or connect your router to include sleeping devices. Guest networks and AP isolation can also hide devices. |
| **A blocked device still shows Online** | It is still associated with Wi-Fi. Blocking cuts its traffic to the gateway; it does not disconnect it from the access point. |
| **Unblock does not work** | Make sure the app is running as root. If the device is blocked on the router, reconnect the router first. |
| **Router login fails or mentions whitelist** | Confirm the model is supported, use the router's local admin address, and switch Access Control to blacklist mode in the router's web UI. |
| **Schedules do not apply** | Keep WiFi Guard open with root, make sure the device was seen recently so its IP is known, and check the activity feed for errors. |
| **iPhone cannot open the dashboard** | Use the LAN URL printed by `start.command`, confirm both devices are on the same Wi-Fi, keep the Mac awake, and allow Local Network access if macOS asks. |
| **No macOS notifications** | Enable Alerts in Settings and allow notifications for Script Editor in System Settings. The activity feed always works. |
| **Port 8090 is busy** | `start.command` stops the old WiFi Guard process automatically. If another program owns the port, run `PORT=9000 ./start.command`. |
| **Where is my data?** | `wifi_guard.db` in the project folder, or the path in `WIFIGUARD_DB`. |

## Project structure

```text
WiFi-Guard/
├── app.py                    # Flask app and JSON API
├── netguard/
│   ├── scanner.py            # network detection, ARP scan, passive discovery, traffic/security watch
│   ├── blocker.py            # ARP block/unblock engine
│   ├── storage.py            # SQLite state: devices, names, trust, blocks, schedules, events, settings
│   ├── guard.py              # enforcement layer for ARP/router blocking, auto-guard, schedules
│   ├── scheduler.py          # schedule windows and background runner
│   ├── alerts.py             # activity events and macOS notifications
│   ├── router.py             # router client registry and TP-Link client
│   └── security.py           # common-port TCP scan
├── templates/
│   └── index.html            # dashboard page
├── static/
│   ├── app.js                # dashboard logic
│   └── style.css             # dashboard styling
├── tests/
│   └── test_features.py      # unit and API tests
├── start.command             # recommended launcher: stop old instance, set up venv, stream logs
├── restart.command           # alias for start.command
├── run.sh                    # venv bootstrap + sudo launcher (does not stop old instance)
├── requirements.txt
└── README.md
```

## Development and tests

```bash
python3 -m venv .venv
.venv/bin/pip install -r requirements.txt
.venv/bin/python -m unittest discover -s tests -v
```

The tests run without network access or root privileges.
