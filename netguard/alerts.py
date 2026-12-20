import logging
import shutil
import subprocess
import sys
import threading
import time
from collections import deque

logger = logging.getLogger(__name__)


class Notifier:
    def __init__(self, store):
        self.store = store
        self._guard = threading.Lock()
        self._sent = deque(maxlen=20)
        self._osascript = shutil.which("osascript") if sys.platform == "darwin" else None

    def emit(self, kind, message, mac=None, ip=None, notify=True):
        event_id = self.store.add_event(kind, message, mac=mac, ip=ip)
        settings = self.store.get_settings()
        if notify and settings.get("alerts") == "1":
            self.notify(message)
        return event_id

    def notify(self, message):
        if not self._osascript:
            return
        now = time.monotonic()
        with self._guard:
            while self._sent and now - self._sent[0] > 60:
                self._sent.popleft()
            if len(self._sent) >= 8:
                return
            self._sent.append(now)
        threading.Thread(target=self._run, args=(message,), daemon=True, name="notify").start()

    def _run(self, message):
        text = self._escape(str(message)[:220])
        script = f'display notification "{text}" with title "WiFi Guard" sound name "Glass"'
        try:
            subprocess.run(
                [self._osascript, "-e", script],
                capture_output=True,
                timeout=8,
                check=False,
            )
        except Exception:
            logger.debug("macOS notification failed", exc_info=True)

    @staticmethod
    def _escape(text):
        return text.replace("\\", "\\\\").replace('"', '\\"')
