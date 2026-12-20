import logging
import threading
import time
from datetime import datetime

logger = logging.getLogger(__name__)

DAY_NAMES = ["Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun"]


def day_bit(weekday):
    return 1 << weekday


def schedule_active(schedule, now=None):
    now = now or datetime.now()
    days = int(schedule.get("days") or 0)
    start = int(schedule.get("start_minutes") or 0)
    end = int(schedule.get("end_minutes") or 0)
    minutes = now.hour * 60 + now.minute
    weekday = now.weekday()

    if start < end:
        return bool(days & day_bit(weekday)) and start <= minutes < end
    if minutes >= start:
        return bool(days & day_bit(weekday))
    if minutes < end:
        return bool(days & day_bit((weekday - 1) % 7))
    return False


def format_days(days):
    days = int(days or 0)
    selected = [DAY_NAMES[index] for index in range(7) if days & day_bit(index)]
    if len(selected) == 7:
        return "Every day"
    if selected == ["Mon", "Tue", "Wed", "Thu", "Fri"]:
        return "Weekdays"
    if selected == ["Sat", "Sun"]:
        return "Weekends"
    return ", ".join(selected)


class ScheduleRunner(threading.Thread):
    def __init__(
        self,
        guard,
        store,
        notifier=None,
        refresh=None,
        interval=15.0,
        scan_interval=30.0,
    ):
        super().__init__(name="wifi-guard-schedules", daemon=True)
        self.guard = guard
        self.store = store
        self.notifier = notifier
        self.refresh = refresh
        self.interval = interval
        self.scan_interval = scan_interval
        self._stop_event = threading.Event()
        self._wake = threading.Event()
        self._active_ids = set()
        self._last_refresh = time.time()
        self._last_error = None
        self._last_error_at = 0.0

    def stop(self):
        self._stop_event.set()
        self._wake.set()
        self.join(timeout=3)

    def kick(self):
        self._wake.set()

    def run(self):
        while not self._stop_event.is_set():
            try:
                if self.refresh and time.time() - self._last_refresh >= self.scan_interval:
                    self._last_refresh = time.time()
                    try:
                        self.refresh()
                    except Exception:
                        logger.exception("Background network refresh failed")
                self.tick()
            except Exception:
                logger.exception("Schedule tick failed")
            self._wake.wait(self.interval)
            self._wake.clear()

    def tick(self, now=None):
        now = now or datetime.now()
        schedules = self.store.list_schedules()
        active = [item for item in schedules if item["enabled"] and schedule_active(item, now)]
        active_macs = {item["mac"] for item in active}

        errors = self.guard.apply_schedules(active_macs)
        if errors:
            message = errors[0]
            if message != self._last_error or time.time() - self._last_error_at > 300:
                logger.warning("Schedule enforcement: %s", message)
                self._last_error = message
                self._last_error_at = time.time()

        current_ids = {item["id"] for item in active}
        for item in schedules:
            if item["enabled"] and item["id"] in current_ids and item["id"] not in self._active_ids:
                self._event("Schedule started", item)
            elif item["id"] in self._active_ids and item["id"] not in current_ids:
                self._event("Schedule ended", item)
        self._active_ids = current_ids
        return active

    def _event(self, prefix, schedule):
        if not self.notifier:
            return
        name = self._device_name(schedule["mac"])
        label = schedule.get("label") or f"{name} · {format_days(schedule['days'])}"
        message = f"{prefix}: {label}."
        self.notifier.emit("schedule", message, mac=schedule["mac"], notify=False)

    def _device_name(self, mac):
        names = self.store.names()
        if names.get(mac):
            return names[mac]
        row = self.store.device(mac)
        if row:
            return row.get("hostname") or row.get("vendor") or mac
        return mac
