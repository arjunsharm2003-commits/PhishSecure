"""Make the Chrome extension icons (16/32/48/128 px PNG) from the tray icon drawing.

One drawing (engine/ui/tray.py: make_icon_image) is used for both the tray and the
extension, so they always look the same. We draw once at 256 px and shrink with a
high-quality filter, which looks sharper at 16 px than drawing at 16 px directly.

Run once from the project folder:  python -m tools.make_extension_icons
"""

from pathlib import Path

from PIL import Image

from engine.ui.tray import make_icon_image

ICON_DIR = Path(__file__).resolve().parent.parent / "extension" / "icons"


def main() -> None:
    ICON_DIR.mkdir(parents=True, exist_ok=True)
    big = make_icon_image(256)
    for size in (16, 32, 48, 128):
        big.resize((size, size), Image.Resampling.LANCZOS).save(ICON_DIR / f"icon{size}.png")
        print(f"wrote extension/icons/icon{size}.png")


if __name__ == "__main__":
    main()
