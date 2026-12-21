const $ = (id) => document.getElementById(id);

const refs = {
  rows: $("device-rows"),
  loading: $("loading"),
  empty: $("empty-state"),
  count: $("device-count"),
  meta: $("scan-meta"),
  scanBtn: $("scan-btn"),
  autoRefresh: $("auto-refresh"),
  warning: $("root-warning"),
  netCidr: $("net-cidr"),
  netGateway: $("net-gateway"),
  netIface: $("net-iface"),
  netSelf: $("net-self"),
  netDevices: $("net-devices"),
  netBlocked: $("net-blocked"),
  modal: $("modal"),
  modalText: $("modal-text"),
  modalCancel: $("modal-cancel"),
  modalConfirm: $("modal-confirm"),
  toast: $("toast"),
  search: $("device-search"),
  filters: $("device-filters"),
  routerBtn: $("router-btn"),
  routerBtnLabel: $("router-btn-label"),
  routerModal: $("router-modal"),
  routerForm: $("router-form"),
  routerHost: $("router-host"),
  routerUser: $("router-user"),
  routerPass: $("router-pass"),
  routerVendor: $("router-vendor"),
  routerError: $("router-error"),
  routerConnected: $("router-connected"),
  routerConnectedText: $("router-connected-text"),
  routerSubmit: $("router-submit"),
  routerDisconnect: $("router-disconnect"),
  routerCancel: $("router-cancel"),
  routerHint: $("router-hint"),
  routerHintBtn: $("router-hint-btn"),
  renameModal: $("rename-modal"),
  renameInput: $("rename-input"),
  renameSave: $("rename-save"),
  renameCancel: $("rename-cancel"),
  blockAllBtn: $("block-all-btn"),
  unblockAllBtn: $("unblock-all-btn"),
  bulkModal: $("bulk-modal"),
  bulkTitle: $("bulk-title"),
  bulkText: $("bulk-text"),
  bulkConfirm: $("bulk-confirm"),
  bulkCancel: $("bulk-cancel"),
  activityBtn: $("activity-btn"),
  activityBadge: $("activity-badge"),
  activityModal: $("activity-modal"),
  activityList: $("activity-list"),
  activityEmpty: $("activity-empty"),
  activityClose: $("activity-close"),
  schedulesBtn: $("schedules-btn"),
  schedulesModal: $("schedules-modal"),
  schedulesClose: $("schedules-close"),
  scheduleDevice: $("schedule-device"),
  scheduleLabel: $("schedule-label"),
  scheduleStart: $("schedule-start"),
  scheduleEnd: $("schedule-end"),
  scheduleDays: $("schedule-days"),
  scheduleAdd: $("schedule-add"),
  scheduleError: $("schedule-error"),
  scheduleList: $("schedule-list"),
  scheduleEmpty: $("schedule-empty"),
  settingsBtn: $("settings-btn"),
  settingsModal: $("settings-modal"),
  settingsClose: $("settings-close"),
  settingsCancel: $("settings-cancel"),
  settingsSave: $("settings-save"),
  settingsError: $("settings-error"),
  settingAlerts: $("setting-alerts"),
  settingAutoGuard: $("setting-autoguard"),
  settingTraffic: $("setting-traffic"),
  settingEnforcement: $("setting-enforcement"),
  enforcementNote: $("enforcement-note"),
  securityDevice: $("security-device"),
  securityScanBtn: $("security-scan-btn"),
  securityResults: $("security-results"),
  securityError: $("security-error"),
};

const icons = {
  router:
    '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round"><rect x="3" y="13" width="18" height="7" rx="2"/><path d="M7 16.5h.01M11 16.5h.01"/><path d="M12 10V7.5"/><path d="M8.6 5a5 5 0 016.8 0"/></svg>',
  laptop:
    '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round"><rect x="4" y="5" width="16" height="11" rx="2"/><path d="M2 19h20"/></svg>',
  phone:
    '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round"><rect x="7" y="2.5" width="10" height="19" rx="2.5"/><path d="M11 18.5h2"/></svg>',
  tv:
    '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round"><rect x="2.5" y="4" width="19" height="12.5" rx="2"/><path d="M8 20.5h8M12 16.5v4"/></svg>',
  speaker:
    '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round"><rect x="6" y="2.5" width="12" height="19" rx="3"/><circle cx="12" cy="14.5" r="3.2"/><path d="M12 6.5h.01"/></svg>',
  printer:
    '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M6 9V3h12v6"/><rect x="4" y="9" width="16" height="7" rx="2"/><path d="M7 16h10v5H7z"/></svg>',
  console:
    '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round"><rect x="2.5" y="7.5" width="19" height="10" rx="4"/><path d="M7 10.5v4M5 12.5h4"/><circle cx="16" cy="11.5" r=".9"/><circle cx="18" cy="14" r=".9"/></svg>',
  camera:
    '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M3 8.5A2.5 2.5 0 015.5 6h1L8 4h8l1.5 2h1A2.5 2.5 0 0121 8.5v8A2.5 2.5 0 0118.5 19h-13A2.5 2.5 0 013 16.5z"/><circle cx="12" cy="12.5" r="3.2"/></svg>',
  iot:
    '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round"><path d="M9 2.5v5M15 2.5v5"/><path d="M7 7.5h10v5a5 5 0 01-5 5 5 5 0 01-5-5z"/><path d="M12 17.5v4"/></svg>',
  shield:
    '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M12 3l7 3v5c0 4.5-3 8.5-7 10-4-1.5-7-5.5-7-10V6z"/></svg>',
  shieldFilled:
    '<svg viewBox="0 0 24 24" fill="currentColor" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round"><path d="M12 3l7 3v5c0 4.5-3 8.5-7 10-4-1.5-7-5.5-7-10V6z"/><path d="M9 12l2 2 4-4" fill="none" stroke="#0b1428" stroke-width="2"/></svg>',
  trash:
    '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round"><path d="M4 7h16"/><path d="M9 7V5h6v2"/><path d="M6 7l1 13h10l1-13"/></svg>',
};

const state = {
  busy: false,
  refreshQueued: false,
  forceQueued: false,
  hasData: false,
  timer: null,
  toastTimer: null,
  pendingIp: null,
  pendingMac: null,
  renameMac: null,
  network: null,
  router: { connected: false, host: null, clients: 0 },
  payload: null,
  query: "",
  filter: "all",
  events: [],
  schedules: [],
  settings: {},
};

async function api(path, options = {}) {
  const { timeout = 15000, ...fetchOptions } = options;
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeout);
  try {
    const response = await fetch(path, {
      headers: { "Content-Type": "application/json" },
      ...fetchOptions,
      signal: controller.signal,
    });
    const data = await response.json().catch(() => ({}));
    if (!response.ok) {
      throw new Error(data.error || `Request failed (${response.status})`);
    }
    return data;
  } catch (error) {
    if (error.name === "AbortError") {
      throw new Error("Request timed out. Check the WiFi Guard terminal window.");
    }
    throw error;
  } finally {
    clearTimeout(timer);
  }
}

function el(tag, className, text) {
  const node = document.createElement(tag);
  if (className) node.className = className;
  if (text !== undefined) node.textContent = text;
  return node;
}

function showToast(message, isError = false) {
  clearTimeout(state.toastTimer);
  refs.toast.textContent = message;
  refs.toast.classList.toggle("error", isError);
  refs.toast.classList.remove("hidden");
  state.toastTimer = setTimeout(() => refs.toast.classList.add("hidden"), 4000);
}

function relativeTime(timestamp) {
  if (!timestamp) return "";
  const seconds = Math.max(0, Math.round(Date.now() / 1000 - timestamp));
  if (seconds < 60) return `${seconds}s ago`;
  const minutes = Math.round(seconds / 60);
  if (minutes < 60) return `${minutes}m ago`;
  return `${Math.round(minutes / 60)}h ago`;
}

function hueFor(mac) {
  let hash = 0;
  for (const character of mac || "") {
    hash = (hash * 31 + character.charCodeAt(0)) % 360;
  }
  return hash;
}

const kindHue = {
  phone: 212,
  tv: 262,
  speaker: 322,
  printer: 38,
  console: 150,
  camera: 348,
  iot: 188,
  laptop: 222,
};

function deviceKind(device) {
  if (device.is_gateway) return "router";
  if (device.is_self) return "laptop";
  const hay = [device.hostname, device.custom_name, device.vendor].filter(Boolean).join(" ").toLowerCase();
  if (!hay) return "";
  if (/(iphone|ipad|android|pixel|galaxy|oneplus|xiaomi|redmi|huawei|phone|mobile|tablet)/.test(hay)) {
    return "phone";
  }
  if (/(apple ?tv|chromecast|roku|fire ?tv|smart ?tv|\btv\b|bravia|webos|tizen|shield)/.test(hay)) {
    return "tv";
  }
  if (/(sonos|homepod|echo|alexa|speaker|soundbar|audio|bose|harman)/.test(hay)) {
    return "speaker";
  }
  if (/(printer|epson|brother|canon|laserjet|deskjet|officejet)/.test(hay)) {
    return "printer";
  }
  if (/(playstation|xbox|nintendo|gamepad|console)/.test(hay)) {
    return "console";
  }
  if (/(camera|doorbell|arlo|ring\b|nest ?cam|webcam)/.test(hay)) {
    return "camera";
  }
  if (/(plug|bulb|light|sensor|thermostat|iot|smart ?home|smart ?plug)/.test(hay)) {
    return "iot";
  }
  if (/(macbook|imac|mac mini|laptop|notebook|windows|desktop|desktop-|pc\b)/.test(hay)) {
    return "laptop";
  }
  return "";
}

function avatarFor(device, name) {
  if (device.is_gateway) {
    const avatar = el("div", "avatar avatar-router");
    avatar.innerHTML = icons.router;
    return avatar;
  }
  if (device.is_self) {
    const avatar = el("div", "avatar avatar-self");
    avatar.innerHTML = icons.laptop;
    return avatar;
  }
  const kind = deviceKind(device);
  const avatar = el("div", "avatar");
  avatar.style.setProperty("--hue", kind ? kindHue[kind] : hueFor(device.mac));
  if (kind && icons[kind]) {
    avatar.innerHTML = icons[kind];
  } else {
    avatar.textContent = (name.replace(/[^a-z0-9]/gi, "")[0] || "?").toUpperCase();
  }
  return avatar;
}

function shortVendor(vendor) {
  if (!vendor) return "";
  const first = vendor.split(/[\s,]+/).filter(Boolean)[0] || "";
  if (/^tp-link$/i.test(first)) return "TP-Link";
  if (/^(hewlett|hp)$/i.test(first)) return "HP";
  return first;
}

function nameFor(device) {
  if (device.custom_name) return device.custom_name;
  if (device.hostname) return device.hostname;
  if (device.is_gateway) return "Router";
  if (device.is_self) return "This computer";
  const vendor = shortVendor(device.vendor);
  if (vendor) {
    const suffix = (device.mac || "").replace(/:/g, "").slice(-4).toUpperCase();
    return suffix ? `${vendor} device (${suffix})` : `${vendor} device`;
  }
  return "Unknown device";
}

function subtitleFor(device) {
  if (device.is_self) return "You are here";
  if (device.is_gateway) return "Network gateway";
  if (device.blocked) {
    const labels = {
      schedule: "Blocked by schedule",
      router: "Blocked on router",
      auto: "Blocked by auto-guard",
      arp: "Blocked",
      manual: "Blocked",
    };
    const label = labels[device.blocked_reason] || "Blocked";
    return device.blocked_since ? `${label} ${relativeTime(device.blocked_since)}` : label;
  }
  if (device.source === "passive") {
    return device.last_seen ? `Seen ${relativeTime(device.last_seen)}` : "Seen recently";
  }
  if (device.online === false) {
    return device.source === "router" ? "Listed by router \u2014 not responding" : "Not responding";
  }
  return "On the network";
}

function statusPill(device) {
  let label = "Online";
  let className = "pill pill-online";
  if (device.is_self) {
    label = "This device";
    className = "pill pill-self";
  } else if (device.is_gateway) {
    label = "Gateway";
    className = "pill pill-gateway";
  } else if (device.blocked) {
    label = "Blocked";
    className = "pill pill-blocked";
  } else if (device.online === false) {
    label = "Idle";
    className = "pill pill-idle";
  }
  const pill = el("span", className);
  pill.append(el("span", "dot"), document.createTextNode(label));
  return pill;
}

function renderRow(device, isRoot) {
  const row = el("tr");
  if (device.blocked) row.classList.add("row-blocked");

  const name = nameFor(device);
  const deviceCell = el("td", "td-device");
  const cellWrap = el("div", "device-cell");
  const info = el("div", "device-info");
  const nameRow = el("div", "device-name-row");
  nameRow.append(el("span", "device-name", name));
  if (!device.is_gateway && !device.is_self) {
    const trustButton = el("button", `icon-btn trust-btn${device.trusted ? " trusted" : ""}`);
    trustButton.type = "button";
    trustButton.title = device.trusted ? "Trusted \u2014 click to untrust" : "Mark as trusted";
    trustButton.setAttribute("aria-pressed", device.trusted ? "true" : "false");
    trustButton.innerHTML = device.trusted ? icons.shieldFilled : icons.shield;
    trustButton.addEventListener("click", () => toggleTrust(device, trustButton));
    nameRow.append(trustButton);
  }
  const renameButton = el("button", "icon-btn");
  renameButton.type = "button";
  renameButton.title = "Rename device";
  renameButton.innerHTML =
    '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M12 20h9"/><path d="M16.5 3.5a2.1 2.1 0 013 3L7 19l-4 1 1-4z"/></svg>';
  renameButton.addEventListener("click", () => openRenameModal(device));
  nameRow.append(renameButton);
  info.append(nameRow, el("span", "device-sub", subtitleFor(device)));
  cellWrap.append(avatarFor(device, name), info);
  deviceCell.append(cellWrap);

  const statusCell = el("td", "td-status");
  statusCell.append(statusPill(device));

  const actionCell = el("td", "action-cell td-action");
  if (device.is_gateway || device.is_self) {
    actionCell.append(el("span", "action-dash", "\u2014"));
  } else if (device.blocked) {
    const button = el("button", "btn btn-sm btn-unblock", "Unblock");
    button.addEventListener("click", () => unblock(device, button));
    actionCell.append(button);
  } else {
    const button = el("button", "btn btn-sm btn-block", "Block");
    button.disabled = !isRoot;
    if (!isRoot) button.title = "Requires root";
    button.addEventListener("click", () => askBlock(device, name));
    actionCell.append(button);
  }

  const trafficCell = el("td", "mono muted-cell td-traffic", trafficLabel(device));
  trafficCell.title = "Live throughput from the traffic monitor";

  row.append(
    deviceCell,
    el("td", "mono td-ip", device.ip),
    el("td", "mono muted-cell td-mac", device.mac || "unknown"),
    el("td", "vendor col-vendor td-vendor", device.vendor || "\u2014"),
    trafficCell,
    statusCell,
    actionCell
  );
  return row;
}

function ipToInt(ip) {
  return ip.split(".").reduce((acc, part) => ((acc << 8) + Number(part)) >>> 0, 0) >>> 0;
}

function isVisibleDevice(ip, network) {
  const firstOctet = Number(ip.split(".")[0]);
  if (firstOctet >= 224 && firstOctet <= 239) return false;
  if (firstOctet === 0 || firstOctet === 127) return false;
  if (ip === "255.255.255.255") return false;
  if (network && network.cidr) {
    const [base, bitsText] = network.cidr.split("/");
    const bits = Number(bitsText || 24);
    const mask = bits === 0 ? 0 : (~0 << (32 - bits)) >>> 0;
    const baseInt = ipToInt(base) & mask;
    const value = ipToInt(ip);
    const broadcast = (baseInt | (~mask >>> 0)) >>> 0;
    if ((value & mask) === baseInt && (value === baseInt || value === broadcast)) return false;
  }
  return true;
}

function compactRate(bytes) {
  const value = Number(bytes) || 0;
  if (value >= 1000000) return `${(value / 1000000).toFixed(1)}M`;
  if (value >= 1000) return `${Math.round(value / 1000)}K`;
  return `${Math.round(value)}B`;
}

function trafficLabel(device) {
  if (!device.traffic) return "\u2014";
  const tx = device.traffic.tx_rate || 0;
  const rx = device.traffic.rx_rate || 0;
  if (tx < 1 && rx < 1) return "\u2014";
  return `\u2191 ${compactRate(tx)} \u00b7 \u2193 ${compactRate(rx)}`;
}

function applyFilters(devices) {
  const query = state.query.trim().toLowerCase();
  return devices.filter((device) => {
    if (state.filter === "blocked" && !device.blocked) return false;
    if (state.filter === "idle" && (device.blocked || device.online !== false)) return false;
    if (state.filter === "online" && (device.blocked || device.online === false)) return false;
    if (state.filter === "trusted" && !device.trusted) return false;
    if (!query) return true;
    return [nameFor(device), device.hostname, device.custom_name, device.ip, device.mac, device.vendor]
      .filter(Boolean)
      .some((value) => String(value).toLowerCase().includes(query));
  });
}

function renderDevices(payload) {
  state.payload = payload;
  state.events = payload.events || [];
  state.schedules = payload.schedules || [];
  state.settings = payload.settings || {};
  const network = payload.network || {};
  refs.netCidr.textContent = network.cidr || "\u2014";
  refs.netGateway.textContent = network.gateway || "\u2014";
  refs.netIface.textContent = network.interface || "\u2014";
  refs.netSelf.textContent = network.ip || "\u2014";

  const devices = (payload.devices || []).filter((device) => isVisibleDevice(device.ip, network));
  const visible = applyFilters(devices);
  const blockedCount = devices.filter((device) => device.blocked).length;
  refs.netDevices.textContent = String(devices.length);
  refs.netBlocked.textContent = String(blockedCount);
  refs.count.textContent =
    visible.length === devices.length ? String(devices.length) : `${visible.length}/${devices.length}`;
  refs.meta.textContent = payload.fetched_at
    ? `Updated ${new Date(payload.fetched_at * 1000).toLocaleTimeString()}`
    : "";

  state.network = network;
  updateRouterUi(payload.router);

  refs.rows.replaceChildren();
  for (const device of visible) {
    refs.rows.append(renderRow(device, payload.is_root));
  }

  if (devices.length === 0) {
    refs.empty.textContent =
      "No devices answered the scan yet. Try scanning again \u2014 devices appear as they talk on the network.";
  } else {
    refs.empty.textContent = "No devices match your search or filter.";
  }
  refs.empty.classList.toggle("hidden", visible.length > 0);
  refs.warning.classList.toggle("hidden", payload.is_root);
  refs.blockAllBtn.disabled = !payload.is_root || devices.length === 0;
  refs.blockAllBtn.title = payload.is_root ? "Block every device except the router and this Mac" : "Requires root";
  refs.unblockAllBtn.disabled = blockedCount === 0;

  refreshDeviceSelects(devices);
  updateActivityBadge();
  if (refs.activityModal && !refs.activityModal.classList.contains("hidden")) renderActivity();
  if (refs.schedulesModal && !refs.schedulesModal.classList.contains("hidden")) renderSchedules();
}

function refreshView() {
  if (state.payload) renderDevices(state.payload);
}

async function loadDevices(force = false) {
  if (state.busy) {
    state.refreshQueued = true;
    state.forceQueued ||= force;
    return;
  }
  state.busy = true;
  refs.scanBtn.disabled = true;
  refs.scanBtn.classList.add("spinning");
  if (!state.hasData) refs.loading.classList.remove("hidden");

  try {
    const payload = await api(`/api/devices${force ? "?refresh=1" : ""}`);
    state.hasData = true;
    renderDevices(payload);
  } catch (error) {
    showToast(error.message, true);
    if (!state.hasData) {
      refs.empty.textContent = `Scan failed. ${error.message}`;
      refs.empty.classList.remove("hidden");
    }
  } finally {
    state.busy = false;
    refs.scanBtn.disabled = false;
    refs.scanBtn.classList.remove("spinning");
    refs.loading.classList.add("hidden");
    if (state.refreshQueued) {
      const queuedForce = state.forceQueued;
      state.refreshQueued = false;
      state.forceQueued = false;
      loadDevices(queuedForce);
    }
  }
}

function askBlock(device, name) {
  state.pendingIp = device.ip;
  state.pendingMac = device.mac || null;
  refs.modalText.textContent = `"${name}" (${device.ip}) will lose access to the network until you unblock it.`;
  refs.modal.classList.remove("hidden");
  refs.modalConfirm.focus();
}

function closeModal() {
  state.pendingIp = null;
  state.pendingMac = null;
  refs.modal.classList.add("hidden");
}

async function confirmBlock() {
  const ip = state.pendingIp;
  const mac = state.pendingMac;
  closeModal();
  if (!ip) return;
  refs.modalConfirm.disabled = true;
  try {
    await api("/api/block", { method: "POST", body: JSON.stringify({ ip, mac }) });
    showToast("Device blocked.");
    await loadDevices(false);
  } catch (error) {
    showToast(error.message, true);
  } finally {
    refs.modalConfirm.disabled = false;
  }
}

async function unblock(device, button) {
  button.disabled = true;
  button.textContent = "Unblocking\u2026";
  try {
    await api("/api/unblock", {
      method: "POST",
      body: JSON.stringify({ ip: device.ip, mac: device.mac }),
    });
    showToast("Device unblocked.");
    await loadDevices(false);
  } catch (error) {
    showToast(error.message, true);
    button.disabled = false;
    button.textContent = "Unblock";
  }
}

function openBulkConfirm() {
  if (!refs.bulkModal) return;
  refs.bulkTitle.textContent = "Block all devices?";
  refs.bulkText.textContent =
    "Every device except the router and this Mac will lose network access until you unblock them. You can unblock everyone at any time.";
  refs.bulkConfirm.textContent = "Block all";
  refs.bulkConfirm.className = "btn btn-danger";
  refs.bulkModal.classList.remove("hidden");
  refs.bulkConfirm.focus();
}

function closeBulkModal() {
  if (refs.bulkModal) refs.bulkModal.classList.add("hidden");
}

async function confirmBlockAll() {
  closeBulkModal();
  refs.bulkConfirm.disabled = true;
  try {
    const result = await api("/api/block-all", { method: "POST" });
    const failed = (result.failed || []).length;
    const count = result.blocked || 0;
    const message = `Blocked ${count} device${count === 1 ? "" : "s"}${failed ? ` \u2014 ${failed} failed` : ""}.`;
    showToast(message, failed > 0);
    await loadDevices(false);
  } catch (error) {
    showToast(error.message, true);
  } finally {
    refs.bulkConfirm.disabled = false;
  }
}

async function unblockAll() {
  refs.unblockAllBtn.disabled = true;
  try {
    const result = await api("/api/unblock-all", { method: "POST" });
    const count = result.unblocked || 0;
    showToast(`Unblocked ${count} device${count === 1 ? "" : "s"}.`);
    await loadDevices(false);
  } catch (error) {
    showToast(error.message, true);
  } finally {
    refs.unblockAllBtn.disabled = false;
  }
}

function updateRouterUi(router) {
  if (router) state.router = router;
  if (!refs.routerBtn || !refs.routerForm) return;
  const connected = Boolean(state.router.connected);
  refs.routerBtn.classList.toggle("connected", connected);
  refs.routerBtnLabel.textContent = connected ? `Router \u00b7 ${state.router.clients || 0}` : "Router";
  refs.routerForm.classList.toggle("hidden", connected);
  refs.routerConnected.classList.toggle("hidden", !connected);
  refs.routerSubmit.classList.toggle("hidden", connected);
  refs.routerDisconnect.classList.toggle("hidden", !connected);
  if (refs.routerHint) refs.routerHint.classList.toggle("hidden", connected);
  if (connected) {
    const label = state.router.label || "Router";
    const blocking = state.router.blocking
      ? " Router MAC blacklisting is supported."
      : " Router MAC blacklisting is not supported on this model.";
    refs.routerConnectedText.textContent = `Connected to ${label} at ${state.router.host || "the router"} \u2014 ${state.router.clients || 0} devices known. Names are pulled from the router automatically.${blocking}`;
  }
}

async function openRouterModal() {
  if (!refs.routerModal) return;
  refs.routerError.classList.add("hidden");
  refs.routerPass.value = "";
  if (!refs.routerHost.value) {
    refs.routerHost.value = (state.network && state.network.gateway) || "";
  }
  if (refs.routerVendor) {
    refs.routerHint.textContent = refs.routerVendor.value === "tplink"
      ? "Read names and block via TP-Link Access Control."
      : "This brand is not implemented yet. Add a RouterClient subclass in netguard/router.py.";
  }
  updateRouterUi();
  refs.routerModal.classList.remove("hidden");
  try {
    updateRouterUi(await api("/api/router"));
  } catch (error) {
    // keep last known state
  }
  if (!state.router.connected) refs.routerPass.focus();
}

function closeRouterModal() {
  if (refs.routerModal) refs.routerModal.classList.add("hidden");
}

function openRenameModal(device) {
  if (!refs.renameModal) return;
  state.renameMac = device.mac;
  refs.renameInput.value = device.custom_name || device.hostname || "";
  refs.renameModal.classList.remove("hidden");
  refs.renameInput.focus();
  refs.renameInput.select();
}

function closeRenameModal() {
  if (refs.renameModal) refs.renameModal.classList.add("hidden");
  state.renameMac = null;
}

async function saveDeviceName() {
  const mac = state.renameMac;
  const name = refs.renameInput.value.trim();
  if (!mac) return;
  refs.renameSave.disabled = true;
  try {
    await api("/api/name", { method: "POST", body: JSON.stringify({ mac, name }) });
    closeRenameModal();
    showToast(name ? "Device name saved." : "Custom name removed.");
    await loadDevices(false);
  } catch (error) {
    showToast(error.message, true);
  } finally {
    refs.renameSave.disabled = false;
  }
}

async function connectRouter() {
  refs.routerSubmit.disabled = true;
  refs.routerSubmit.textContent = "Connecting\u2026";
  refs.routerError.classList.add("hidden");
  try {
    const result = await api("/api/router/login", {
      method: "POST",
      body: JSON.stringify({
        host: refs.routerHost.value.trim(),
        username: refs.routerUser.value.trim() || "admin",
        password: refs.routerPass.value,
        vendor: refs.routerVendor ? refs.routerVendor.value : "tplink",
      }),
    });
    updateRouterUi(result.router);
    refs.routerPass.value = "";
    closeRouterModal();
    showToast(`Router connected \u2014 ${result.clients} devices known.`);
    await loadDevices(true);
  } catch (error) {
    refs.routerError.textContent = error.message;
    refs.routerError.classList.remove("hidden");
  } finally {
    refs.routerSubmit.disabled = false;
    refs.routerSubmit.textContent = "Connect";
  }
}

async function disconnectRouter() {
  refs.routerDisconnect.disabled = true;
  try {
    updateRouterUi((await api("/api/router/logout", { method: "POST" })).router);
    closeRouterModal();
    showToast("Router disconnected.");
    await loadDevices(true);
  } catch (error) {
    showToast(error.message, true);
  } finally {
    refs.routerDisconnect.disabled = false;
  }
}

const eventMeta = {
  new_device: { label: "New device", tone: "blue" },
  blocked: { label: "Blocked", tone: "red" },
  unblocked: { label: "Unblocked", tone: "green" },
  auto_guard: { label: "Auto-guard", tone: "red" },
  schedule: { label: "Schedule", tone: "violet" },
  security: { label: "Security", tone: "amber" },
  trust: { label: "Trust", tone: "cyan" },
  info: { label: "Info", tone: "muted" },
  error: { label: "Error", tone: "red" },
};

const dayNames = ["Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun"];

function formatDays(mask) {
  const days = Number(mask) || 0;
  const selected = dayNames.filter((_, index) => days & (1 << index));
  if (selected.length === 7) return "Every day";
  if (selected.join(",") === "Mon,Tue,Wed,Thu,Fri") return "Weekdays";
  if (selected.join(",") === "Sat,Sun") return "Weekends";
  return selected.join(", ") || "No days";
}

function formatMinutes(minutes) {
  const value = Number(minutes) || 0;
  return `${String(Math.floor(value / 60)).padStart(2, "0")}:${String(value % 60).padStart(2, "0")}`;
}

function nameForMac(mac) {
  const device = (state.payload && state.payload.devices ? state.payload.devices : []).find(
    (item) => item.mac === mac
  );
  return device ? nameFor(device) : mac;
}

function renderActivity() {
  if (!refs.activityList) return;
  refs.activityList.replaceChildren();
  const events = state.events || [];
  refs.activityEmpty.classList.toggle("hidden", events.length > 0);
  for (const event of events) {
    const meta = eventMeta[event.kind] || eventMeta.info;
    const item = el("div", "activity-item");
    const kind = el("span", `activity-kind kind-${meta.tone}`, meta.label);
    const body = el("div", "activity-body");
    body.append(el("p", "activity-message", event.message));
    body.append(
      el(
        "span",
        "activity-time",
        `${relativeTime(event.created_at)} \u00b7 ${new Date(event.created_at * 1000).toLocaleTimeString([], {
          hour: "2-digit",
          minute: "2-digit",
        })}`
      )
    );
    item.append(kind, body);
    refs.activityList.append(item);
  }
}

function updateActivityBadge() {
  if (!refs.activityBadge) return;
  const latest = Number((state.payload && state.payload.latest_event_id) || 0);
  let seen = Number(localStorage.getItem("wifi-guard-last-event") || 0);
  if (!seen) {
    localStorage.setItem("wifi-guard-last-event", String(latest));
    seen = latest;
  }
  const count = (state.events || []).filter((event) => event.id > seen).length;
  refs.activityBadge.textContent = String(count);
  refs.activityBadge.classList.toggle("hidden", count === 0);
}

function openActivity() {
  renderActivity();
  refs.activityModal.classList.remove("hidden");
  const latest = Number((state.payload && state.payload.latest_event_id) || 0);
  if (latest) localStorage.setItem("wifi-guard-last-event", String(latest));
  updateActivityBadge();
}

function closeActivity() {
  if (refs.activityModal) refs.activityModal.classList.add("hidden");
}

function fillDeviceSelect(select, devices) {
  if (!select) return;
  const previous = select.value;
  select.replaceChildren();
  const placeholder = el("option", null, "Choose a device");
  placeholder.value = "";
  select.append(placeholder);
  for (const device of devices) {
    if (device.is_gateway || device.is_self || !device.mac) continue;
    const option = el("option", null, `${nameFor(device)} \u2014 ${device.ip}`);
    option.value = device.ip;
    option.dataset.mac = device.mac;
    select.append(option);
  }
  if ([...select.options].some((option) => option.value === previous)) {
    select.value = previous;
  }
}

function refreshDeviceSelects(devices) {
  fillDeviceSelect(refs.scheduleDevice, devices);
  fillDeviceSelect(refs.securityDevice, devices);
}

function renderSchedules() {
  if (!refs.scheduleList) return;
  refs.scheduleList.replaceChildren();
  const schedules = state.schedules || [];
  refs.scheduleEmpty.classList.toggle("hidden", schedules.length > 0);
  for (const schedule of schedules) {
    const item = el("div", `schedule-item${schedule.active ? " active" : ""}${schedule.enabled ? "" : " paused"}`);
    const info = el("div", "schedule-info");
    const title = el("div", "schedule-title");
    title.append(el("span", "schedule-name", schedule.name || nameForMac(schedule.mac)));
    if (schedule.label) title.append(el("span", "schedule-label", schedule.label));
    if (!schedule.enabled) title.append(el("span", "schedule-state", "Paused"));
    else if (schedule.active) title.append(el("span", "schedule-live", "Active now"));
    info.append(title);
    info.append(
      el(
        "span",
        "schedule-meta",
        `${schedule.days_label || formatDays(schedule.days)} \u00b7 ${formatMinutes(schedule.start_minutes)}\u2013${formatMinutes(schedule.end_minutes)}`
      )
    );

    const controls = el("div", "schedule-controls");
    const toggle = el("label", "mini-switch");
    toggle.title = schedule.enabled ? "Pause schedule" : "Resume schedule";
    const checkbox = document.createElement("input");
    checkbox.type = "checkbox";
    checkbox.checked = Boolean(schedule.enabled);
    checkbox.addEventListener("change", () => toggleSchedule(schedule, checkbox.checked, checkbox));
    toggle.append(checkbox, el("span", "mini-switch-track"));

    const remove = el("button", "icon-btn schedule-del");
    remove.type = "button";
    remove.title = "Delete schedule";
    remove.innerHTML = icons.trash;
    remove.addEventListener("click", () => deleteSchedule(schedule, remove));

    controls.append(toggle, remove);
    item.append(info, controls);
    refs.scheduleList.append(item);
  }
}

function openSchedules() {
  refreshDeviceSelects((state.payload && state.payload.devices) || []);
  refs.scheduleError.classList.add("hidden");
  renderSchedules();
  refs.schedulesModal.classList.remove("hidden");
  if (refs.scheduleDevice) refs.scheduleDevice.focus();
}

function closeSchedules() {
  if (refs.schedulesModal) refs.schedulesModal.classList.add("hidden");
}

async function addSchedule() {
  const selected = refs.scheduleDevice ? refs.scheduleDevice.selectedOptions[0] : null;
  const mac = selected ? selected.dataset.mac : "";
  const days = [...refs.scheduleDays.querySelectorAll("input:checked")].reduce(
    (total, input) => total + Number(input.value),
    0
  );
  const start = refs.scheduleStart.value;
  const end = refs.scheduleEnd.value;

  refs.scheduleError.classList.add("hidden");
  if (!mac) {
    refs.scheduleError.textContent = "Choose a device to schedule.";
    refs.scheduleError.classList.remove("hidden");
    return;
  }
  if (!days) {
    refs.scheduleError.textContent = "Pick at least one day.";
    refs.scheduleError.classList.remove("hidden");
    return;
  }
  if (!start || !end || start === end) {
    refs.scheduleError.textContent = "Start and end times must be different.";
    refs.scheduleError.classList.remove("hidden");
    return;
  }

  refs.scheduleAdd.disabled = true;
  try {
    const result = await api("/api/schedules", {
      method: "POST",
      body: JSON.stringify({
        mac,
        label: refs.scheduleLabel.value.trim(),
        days,
        start,
        end,
      }),
    });
    state.schedules = result.schedules || [];
    refs.scheduleLabel.value = "";
    renderSchedules();
    showToast("Schedule added.");
    loadDevices(false);
  } catch (error) {
    refs.scheduleError.textContent = error.message;
    refs.scheduleError.classList.remove("hidden");
  } finally {
    refs.scheduleAdd.disabled = false;
  }
}

async function toggleSchedule(schedule, enabled, checkbox) {
  checkbox.disabled = true;
  try {
    const result = await api(`/api/schedules/${schedule.id}`, {
      method: "PATCH",
      body: JSON.stringify({ enabled }),
    });
    state.schedules = result.schedules || [];
    renderSchedules();
    showToast(enabled ? "Schedule enabled." : "Schedule paused.");
  } catch (error) {
    checkbox.checked = !enabled;
    checkbox.disabled = false;
    showToast(error.message, true);
  }
}

async function deleteSchedule(schedule, button) {
  if (!window.confirm(`Delete the schedule for ${schedule.name || nameForMac(schedule.mac)}?`)) return;
  button.disabled = true;
  try {
    const result = await api(`/api/schedules/${schedule.id}`, { method: "DELETE" });
    state.schedules = result.schedules || [];
    renderSchedules();
    showToast("Schedule deleted.");
    loadDevices(false);
  } catch (error) {
    button.disabled = false;
    showToast(error.message, true);
  }
}

function updateEnforcementNote() {
  if (!refs.enforcementNote) return;
  const router = state.router || {};
  const label = router.label || "Router";
  const base =
    `Router mode uses ${label} Access Control blacklist and survives app restarts. It needs the blacklist mode selected in the router web UI.`;
  if (!router.connected) {
    refs.enforcementNote.textContent = `${base} No router is connected yet.`;
  } else if (!router.blocking) {
    refs.enforcementNote.textContent = `${base} Connected router does not support MAC blacklisting.`;
  } else {
    refs.enforcementNote.textContent = `${base} Connected router supports MAC blacklisting.`;
  }
}

function openSettings() {
  const settings = state.settings || {};
  refs.settingAlerts.checked = settings.alerts === "1";
  refs.settingAutoGuard.checked = settings.auto_guard === "1";
  refs.settingTraffic.checked = settings.traffic_monitor === "1";
  refs.settingEnforcement.value = settings.enforcement || "arp";
  refs.settingsError.classList.add("hidden");
  refs.securityError.classList.add("hidden");
  refs.securityResults.replaceChildren();
  updateEnforcementNote();
  refreshDeviceSelects((state.payload && state.payload.devices) || []);
  refs.settingsModal.classList.remove("hidden");
}

function closeSettings() {
  if (refs.settingsModal) refs.settingsModal.classList.add("hidden");
}

async function saveSettings() {
  const wasAuto = (state.settings || {}).auto_guard === "1";
  const autoGuard = refs.settingAutoGuard.checked;
  if (autoGuard && !wasAuto) {
    const confirmed = window.confirm(
      "Auto-guard will trust every device currently on the network, then block new untrusted devices automatically. Continue?"
    );
    if (!confirmed) return;
  }

  refs.settingsSave.disabled = true;
  refs.settingsError.classList.add("hidden");
  try {
    const result = await api("/api/settings", {
      method: "POST",
      body: JSON.stringify({
        alerts: refs.settingAlerts.checked ? "1" : "0",
        auto_guard: autoGuard ? "1" : "0",
        traffic_monitor: refs.settingTraffic.checked ? "1" : "0",
        enforcement: refs.settingEnforcement.value,
      }),
    });
    state.settings = result.settings || {};
    const warnings = result.warnings || [];
    if (warnings.length) showToast(warnings[0], true);
    else showToast("Settings saved.");
    closeSettings();
    await loadDevices(true);
  } catch (error) {
    refs.settingsError.textContent = error.message;
    refs.settingsError.classList.remove("hidden");
  } finally {
    refs.settingsSave.disabled = false;
  }
}

function renderSecurityResult(result) {
  refs.securityResults.replaceChildren();
  refs.securityResults.append(
    el(
      "p",
      "security-summary",
      `${result.ip} \u2014 probed ${result.scanned} common ports, ${result.open_ports.length} open`
    )
  );
  if (!result.open_ports.length) {
    refs.securityResults.append(el("p", "security-clean", "No common open ports detected."));
    return;
  }
  for (const item of result.open_ports) {
    const row = el("div", "security-port");
    row.append(el("span", "security-port-name", `Port ${item.port} \u00b7 ${item.service}`));
    row.append(el("span", `security-risk${item.risk ? " risky" : ""}`, item.risk ? "Risky" : "Info"));
    refs.securityResults.append(row);
  }
}

async function scanPorts() {
  const ip = refs.securityDevice ? refs.securityDevice.value : "";
  if (!ip) {
    refs.securityError.textContent = "Choose a device to scan.";
    refs.securityError.classList.remove("hidden");
    return;
  }
  refs.securityScanBtn.disabled = true;
  refs.securityScanBtn.textContent = "Scanning\u2026";
  refs.securityError.classList.add("hidden");
  refs.securityResults.replaceChildren();
  try {
    renderSecurityResult(await api("/api/security/scan", { method: "POST", body: JSON.stringify({ ip }) }));
  } catch (error) {
    refs.securityError.textContent = error.message;
    refs.securityError.classList.remove("hidden");
  } finally {
    refs.securityScanBtn.disabled = false;
    refs.securityScanBtn.textContent = "Scan ports";
  }
}

async function toggleTrust(device, button) {
  button.disabled = true;
  try {
    await api("/api/trust", {
      method: "POST",
      body: JSON.stringify({ mac: device.mac, trusted: !device.trusted }),
    });
    showToast(device.trusted ? "Device marked untrusted." : "Device trusted.");
    await loadDevices(false);
  } catch (error) {
    button.disabled = false;
    showToast(error.message, true);
  }
}

function applyAutoRefresh(enabled) {
  if (state.timer) clearInterval(state.timer);
  state.timer = enabled ? setInterval(() => loadDevices(false), 30000) : null;
  localStorage.setItem("wifi-guard-auto-refresh", enabled ? "on" : "off");
}

function bind(element, event, handler) {
  if (element) element.addEventListener(event, handler);
}

bind(refs.scanBtn, "click", () => loadDevices(true));
bind(refs.modalConfirm, "click", confirmBlock);
bind(refs.modalCancel, "click", closeModal);
bind(refs.modal, "click", (event) => {
  if (event.target === refs.modal) closeModal();
});
bind(refs.routerBtn, "click", openRouterModal);
bind(refs.routerHintBtn, "click", openRouterModal);
bind(refs.routerCancel, "click", closeRouterModal);
bind(refs.routerSubmit, "click", connectRouter);
bind(refs.routerVendor, "change", () => {
  if (refs.routerHint) {
    refs.routerHint.textContent = refs.routerVendor.value === "tplink"
      ? "Read names and block via TP-Link Access Control."
      : "This brand is not implemented yet. Add a RouterClient subclass in netguard/router.py.";
  }
});
bind(refs.routerDisconnect, "click", disconnectRouter);
bind(refs.routerModal, "click", (event) => {
  if (event.target === refs.routerModal) closeRouterModal();
});
bind(refs.routerPass, "keydown", (event) => {
  if (event.key === "Enter" && refs.routerSubmit && !refs.routerSubmit.classList.contains("hidden")) {
    connectRouter();
  }
});
bind(refs.renameCancel, "click", closeRenameModal);
bind(refs.renameSave, "click", saveDeviceName);
bind(refs.renameModal, "click", (event) => {
  if (event.target === refs.renameModal) closeRenameModal();
});
bind(refs.renameInput, "keydown", (event) => {
  if (event.key === "Enter") saveDeviceName();
});
bind(refs.blockAllBtn, "click", openBulkConfirm);
bind(refs.unblockAllBtn, "click", unblockAll);
bind(refs.bulkConfirm, "click", confirmBlockAll);
bind(refs.bulkCancel, "click", closeBulkModal);
bind(refs.bulkModal, "click", (event) => {
  if (event.target === refs.bulkModal) closeBulkModal();
});
bind(refs.activityBtn, "click", openActivity);
bind(refs.activityClose, "click", closeActivity);
bind(refs.activityModal, "click", (event) => {
  if (event.target === refs.activityModal) closeActivity();
});
bind(refs.schedulesBtn, "click", openSchedules);
bind(refs.schedulesClose, "click", closeSchedules);
bind(refs.scheduleAdd, "click", addSchedule);
bind(refs.schedulesModal, "click", (event) => {
  if (event.target === refs.schedulesModal) closeSchedules();
});
bind(refs.settingsBtn, "click", openSettings);
bind(refs.settingsClose, "click", closeSettings);
bind(refs.settingsCancel, "click", closeSettings);
bind(refs.settingsSave, "click", saveSettings);
bind(refs.settingsModal, "click", (event) => {
  if (event.target === refs.settingsModal) closeSettings();
});
bind(refs.securityScanBtn, "click", scanPorts);
document.addEventListener("keydown", (event) => {
  if (event.key !== "Escape") return;
  if (refs.renameModal && !refs.renameModal.classList.contains("hidden")) closeRenameModal();
  else if (refs.bulkModal && !refs.bulkModal.classList.contains("hidden")) closeBulkModal();
  else if (refs.routerModal && !refs.routerModal.classList.contains("hidden")) closeRouterModal();
  else if (refs.settingsModal && !refs.settingsModal.classList.contains("hidden")) closeSettings();
  else if (refs.schedulesModal && !refs.schedulesModal.classList.contains("hidden")) closeSchedules();
  else if (refs.activityModal && !refs.activityModal.classList.contains("hidden")) closeActivity();
  else if (refs.modal && !refs.modal.classList.contains("hidden")) closeModal();
});
bind(refs.autoRefresh, "change", () => applyAutoRefresh(refs.autoRefresh.checked));

if (refs.search) {
  refs.search.addEventListener("input", () => {
    state.query = refs.search.value;
    refreshView();
  });
}

if (refs.filters) {
  refs.filters.addEventListener("click", (event) => {
    const button = event.target.closest("button[data-filter]");
    if (!button) return;
    state.filter = button.dataset.filter;
    for (const chip of refs.filters.querySelectorAll("button")) {
      chip.classList.toggle("active", chip === button);
    }
    refreshView();
  });
}

document.addEventListener("keydown", (event) => {
  if (event.key !== "/") return;
  const tag = document.activeElement ? document.activeElement.tagName : "";
  if (/^(INPUT|TEXTAREA|SELECT)$/.test(tag)) return;
  if (!refs.search) return;
  event.preventDefault();
  refs.search.focus();
});

const autoEnabled = localStorage.getItem("wifi-guard-auto-refresh") !== "off";
refs.autoRefresh.checked = autoEnabled;
applyAutoRefresh(autoEnabled);
loadDevices(true);
