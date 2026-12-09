"""Generate assets/icon.ico and assets/icon.png from the in-app icon drawing.

Run from the repo root:  python assets/make_icon.py
"""

import os
import sys

from PIL import Image

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from atvloader import _icon_image  # noqa: E402

ASSETS = os.path.join(ROOT, "assets")
SIZES = (256, 128, 64, 48, 32, 24, 16)


def main():
    os.makedirs(ASSETS, exist_ok=True)

    master = _icon_image(1024)
    if master is None:
        raise SystemExit("Pillow is required to build the icon")

    master.save(os.path.join(ASSETS, "icon.png"))

    frames = [master.resize((size, size), Image.LANCZOS) for size in SIZES]
    ico = os.path.join(ASSETS, "icon.ico")
    frames[0].save(ico, format="ICO", sizes=[(s, s) for s in SIZES],
                   append_images=frames[1:])
    print(f"wrote {ico} ({', '.join(str(s) for s in SIZES)})")
    print(f"wrote {os.path.join(ASSETS, 'icon.png')} (1024)")


if __name__ == "__main__":
    main()
