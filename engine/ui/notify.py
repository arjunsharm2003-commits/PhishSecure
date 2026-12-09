"""Windows toast notifications through plyer. A failed toast is logged, never a crash."""

import logging

log = logging.getLogger(__name__)

APP_NAME = "PhishSecure"
MAX_MESSAGE_CHARS = 250  # Windows balloon notifications cut off longer text


def notify(title: str, line_en: str, line_hi: str) -> None:
    """Show a toast with the English line and the Hindi line under it.
    plyer shows it on its own short-lived thread, so this returns at once."""
    message = f"{line_en}\n{line_hi}"[:MAX_MESSAGE_CHARS]
    try:
        from plyer import notification

        notification.notify(title=title[:60], message=message, app_name=APP_NAME, timeout=10)
    except Exception as error:  # plyer raises different errors per platform
        log.info("Toast failed (%s)", type(error).__name__)


def notify_file_result(result: dict) -> None:
    """Toast for a checked file. Safe files stay quiet."""
    verdict = result["verdict"]
    if verdict == "safe":
        return
    if result["quarantined"]:
        title = f"Dangerous file quarantined: {result['name']}"
    elif verdict == "dangerous":
        title = f"Dangerous file: {result['name']}"
    else:
        title = f"Suspicious file: {result['name']}"
    top = result["reasons"][0]
    notify(title, top["text_en"], top["text_hi"])
