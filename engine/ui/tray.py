"""Tray icon (pystray). Its menu callbacks run on pystray's own thread, so they never
touch Tk widgets directly: they only call the functions the app gives them, which
forward to the Tk thread through root.after (app.ui_call)."""

from collections.abc import Callable

import pystray
from PIL import Image, ImageDraw

NAVY = "#0A2540"
SKY = "#8FD3FF"


def make_icon_image(size: int = 64) -> Image.Image:
    """A simple flat shield with a check mark, drawn in code (no image file needed)."""
    image = Image.new("RGBA", (size, size), (0, 0, 0, 0))
    draw = ImageDraw.Draw(image)
    s = size / 64
    shield = [(32, 4), (56, 12), (54, 36), (32, 60), (10, 36), (8, 12)]
    draw.polygon([(x * s, y * s) for x, y in shield], fill=NAVY, outline=SKY)
    draw.line([(20 * s, 32 * s), (29 * s, 41 * s), (45 * s, 23 * s)], fill=SKY, width=int(6 * s))
    return image


class TrayIcon:
    """Menu: status · Open PhishSecure · Protect whole PC (tick) · Pause 10 minutes · Quit.

    is_protected() / can_pause() are read by pystray each time the menu opens, so the
    tick and the greyed-out state are always current.
    """

    def __init__(
        self,
        on_open: Callable[[], None],
        on_quit: Callable[[], None],
        on_toggle_protect: Callable[[], None] = lambda: None,
        on_pause: Callable[[], None] = lambda: None,
        is_protected: Callable[[], bool] = lambda: False,
        can_pause: Callable[[], bool] = lambda: False,
    ):
        self._status = "Starting…"
        menu = pystray.Menu(
            pystray.MenuItem(lambda _item: self._status, None, enabled=False),
            pystray.Menu.SEPARATOR,
            pystray.MenuItem("Open PhishSecure", lambda: on_open(), default=True),
            pystray.MenuItem(
                "Protect my whole PC",
                lambda: on_toggle_protect(),
                checked=lambda _item: is_protected(),
            ),
            pystray.MenuItem(
                "Pause protection 10 minutes",
                lambda: on_pause(),
                enabled=lambda _item: can_pause(),
            ),
            pystray.Menu.SEPARATOR,
            pystray.MenuItem("Quit", lambda: on_quit()),
        )
        self._icon = pystray.Icon("PhishSecure", make_icon_image(), "PhishSecure", menu)

    def start(self) -> None:
        """run_detached(): pystray runs its own message loop thread; Tk keeps the main one."""
        self._icon.run_detached()

    def set_status(self, text: str) -> None:
        self._status = text
        self._icon.title = f"PhishSecure: {text}"[:63]  # Windows tooltip limit
        self._icon.update_menu()

    def stop(self) -> None:
        self._icon.stop()
