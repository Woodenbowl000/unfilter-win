"""Draws Unfilter's icons (res/*.ico): a funnel with a gap, on a rounded square. Run: python tools/make_icons.py"""
from pathlib import Path
from PIL import Image, ImageDraw

RES = Path(__file__).resolve().parent.parent / "res"
SIZES = [16, 20, 24, 32, 40, 48, 64, 128, 256]


def draw(size, bg, fg):
    s = 1024  # draw big, scale down
    img = Image.new("RGBA", (s, s), (0, 0, 0, 0))
    d = ImageDraw.Draw(img)
    pad = 40
    d.rounded_rectangle([pad, pad, s - pad, s - pad], radius=220, fill=bg)
    # funnel: wide top, narrow spout, split by a diagonal gap (the filter that lets things through)
    top, mid, bot = 250, 560, 800
    d.polygon([(230, top), (794, top), (590, mid), (434, mid)], fill=fg)
    d.rectangle([434, mid - 2, 590, bot], fill=fg)
    d.line([(300, 760), (740, 300)], fill=bg, width=70)
    return img.resize((size, size), Image.LANCZOS)


def save(name, bg, fg):
    imgs = [draw(z, bg, fg) for z in SIZES]
    imgs[-1].save(RES / name, sizes=[(z, z) for z in SIZES], append_images=imgs[:-1])


if __name__ == "__main__":
    RES.mkdir(exist_ok=True)
    save("unfilter.ico", (13, 148, 136, 255), (255, 255, 255, 255))  # teal: the app
    save("tray_on.ico", (13, 148, 136, 255), (255, 255, 255, 255))
    save("tray_off.ico", (120, 120, 128, 255), (255, 255, 255, 255))
    draw(256, (13, 148, 136, 255), (255, 255, 255, 255)).save(RES / "icon_preview.png")
    print("icons written to", RES)
