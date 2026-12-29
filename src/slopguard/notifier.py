"""Zero-dependency desktop notification helper for SlopGuard.

Fires non-blocking native notifications on Windows, macOS, and Linux when
blocking risks are detected, and degrades silently if unsupported.
"""

from __future__ import annotations

import os
import platform
import shutil
import subprocess
from typing import Callable


def _escape_ps(text: str) -> str:
    return text.replace("'", "''").replace("\n", " ").replace("\r", " ")


def _escape_applescript(text: str) -> str:
    return text.replace("\\", "\\\\").replace('"', '\\"').replace("\n", " ")


def send_desktop_notification(
    title: str,
    message: str,
    runner: Callable[[list[str]], object] | None = None,
) -> bool:
    """Send a best-effort native desktop notification.

    Returns True if a notification command was dispatched, False otherwise.
    Set SLOPGUARD_NO_NOTIFY=1 to suppress notifications (e.g., in CI).
    """
    if os.environ.get("SLOPGUARD_NO_NOTIFY", "").strip() in ("1", "true", "TRUE"):
        return False

    system = platform.system()
    cmd: list[str] | None = None

    if system == "Windows":
        ps_title = _escape_ps(title)
        ps_msg = _escape_ps(message)
        script = (
            "[Windows.UI.Notifications.ToastNotificationManager, Windows.UI.Notifications, "
            "ContentType = WindowsRuntime] > $null; "
            "$template = [Windows.UI.Notifications.ToastNotificationManager]::GetTemplateContent("
            "[Windows.UI.Notifications.ToastTemplateType]::ToastText02); "
            "$nodes = $template.GetElementsByTagName('text'); "
            f"$nodes.Item(0).AppendChild($template.CreateTextNode('{ps_title}')) > $null; "
            f"$nodes.Item(1).AppendChild($template.CreateTextNode('{ps_msg}')) > $null; "
            "$toast = [Windows.UI.Notifications.ToastNotification]::new($template); "
            "[Windows.UI.Notifications.ToastNotificationManager]::CreateToastNotifier('SlopGuard')"
            ".Show($toast)"
        )
        cmd = ["powershell", "-NoProfile", "-WindowStyle", "Hidden", "-Command", script]
    elif system == "Darwin":
        if shutil.which("osascript") or runner is not None:
            osa_title = _escape_applescript(title)
            osa_msg = _escape_applescript(message)
            cmd = [
                "osascript",
                "-e",
                f'display notification "{osa_msg}" with title "{osa_title}"',
            ]
    else:
        if shutil.which("notify-send") or runner is not None:
            cmd = ["notify-send", title, message]

    if not cmd:
        return False

    try:
        if runner is not None:
            runner(cmd)
        else:
            subprocess.Popen(
                cmd,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
        return True
    except Exception:
        return False
