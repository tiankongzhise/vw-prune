#!/usr/bin/env python3
"""Generate vw-prune icon assets (dev-time asset generator only).

Produces:
  - assets/vw-prune.ico                    (Windows shortcut / executable icon)
  - assets/vw-prune.png                    (512x512 master icon for README etc.)
  - internal/webui/static/favicon.ico      (embedded WebUI favicon, same bytes)

Uses Pillow purely for drawing static images; the Go program never depends on it.
"""
from pathlib import Path
from PIL import Image, ImageDraw, ImageFilter, ImageOps

ROOT = Path(__file__).resolve().parent.parent
S = 2048  # supersample canvas


def bezier(p0, p1, p2, steps=48):
    pts = []
    for i in range(steps + 1):
        t = i / steps
        x = (1 - t) ** 2 * p0[0] + 2 * (1 - t) * t * p1[0] + t ** 2 * p2[0]
        y = (1 - t) ** 2 * p0[1] + 2 * (1 - t) * t * p1[1] + t ** 2 * p2[1]
        pts.append((x, y))
    return pts


def draw_shield(draw, offset=(0, 0), fill="#F8FAFC"):
    ox, oy = offset
    # Shield outline: curved top shoulders converging to a rounded point.
    left_top = (470 + ox, 520 + oy)
    apex = (1000 + ox, 360 + oy)
    right_top = (1530 + ox, 520 + oy)
    right_mid = (1480 + ox, 1180 + oy)
    bottom = (1000 + ox, 1600 + oy)
    left_mid = (520 + ox, 1180 + oy)

    pts = []
    pts += bezier(left_top, (650 + ox, 410 + oy), apex)
    pts += bezier(apex, (1350 + ox, 410 + oy), right_top)
    pts += bezier(right_top, (1510 + ox, 840 + oy), right_mid)
    pts += bezier(right_mid, (1360 + ox, 1440 + oy), bottom)
    pts += bezier(bottom, (640 + ox, 1440 + oy), left_mid)
    pts += bezier(left_mid, (490 + ox, 840 + oy), left_top)
    draw.polygon(pts, fill=fill)


def make_icon():
    # Diagonal-looking gradient using linear gradient resized + rotated slightly.
    grad = Image.linear_gradient("L").resize((S, S))
    grad = ImageOps.colorize(grad, black="#13294B", mid="#1D4ED8", white="#0E8A8A")
    grad = grad.convert("RGBA")

    # Rounded-square mask
    mask = Image.new("L", (S, S), 0)
    md = ImageDraw.Draw(mask)
    md.rounded_rectangle([110, 110, S - 110, S - 110], radius=400, fill=255)

    # Subtle inner border highlight
    highlight = Image.new("RGBA", (S, S), (0, 0, 0, 0))
    hd = ImageDraw.Draw(highlight)
    hd.rounded_rectangle([134, 134, S - 134, S - 134], radius=376, outline=(255, 255, 255, 46), width=14)

    # Soft drop shadow for shield
    shadow = Image.new("RGBA", (S, S), (0, 0, 0, 0))
    draw_shield(ImageDraw.Draw(shadow), offset=(-28, 28), fill=(6, 18, 40, 110))
    shadow = shadow.filter(ImageFilter.GaussianBlur(32))

    fg = Image.new("RGBA", (S, S), (0, 0, 0, 0))
    fd = ImageDraw.Draw(fg)
    draw_shield(fd, offset=(-28, 0), fill="#F8FAFC")

    # Keyhole (navy) on the shield
    kx, ky = 972, 870
    fd.ellipse([kx - 135, ky - 135, kx + 135, ky + 135], fill="#173566")
    fd.polygon([(kx - 68, ky + 40), (kx + 68, ky + 40), (kx + 120, ky + 310), (kx - 120, ky + 310)], fill="#173566")

    # Prune badge at bottom-right (amber-orange circle with white border)
    bcx, bcy, br = 1470, 1470, 330
    bshadow = Image.new("RGBA", (S, S), (0, 0, 0, 0))
    ImageDraw.Draw(bshadow).ellipse([bcx - br, bcy - br + 24, bcx + br, bcy + br + 24], fill=(6, 18, 40, 90))
    fg.alpha_composite(bshadow.filter(ImageFilter.GaussianBlur(20)))
    fd = ImageDraw.Draw(fg)
    fd.ellipse([bcx - br - 20, bcy - br - 20, bcx + br + 20, bcy + br + 20], fill="#FFFFFF")
    fd.ellipse([bcx - br, bcy - br, bcx + br, bcy + br], fill="#EA580C")

    # Scissors drawn upright on local layer, then rotated and placed into badge
    ls = 800
    sc = Image.new("RGBA", (ls, ls), (0, 0, 0, 0))
    sd = ImageDraw.Draw(sc)
    orange = "#EA580C"
    w = 36
    # Crossed blades
    sd.line([(290, 520), (530, 200)], fill="white", width=w)
    sd.line([(510, 520), (270, 200)], fill="white", width=w)
    # Pivot dot
    sd.ellipse([392, 348, 424, 380], fill=orange)
    # Handle rings
    for hx in (280, 520):
        sd.ellipse([hx - 88, 520 - 20, hx + 88, 520 + 156], fill="white")
        sd.ellipse([hx - 50, 520 + 18, hx + 50, 520 + 118], fill=orange)
    sc = sc.rotate(-32, resample=Image.BICUBIC, center=(ls // 2, ls // 2))
    fg.alpha_composite(sc, (int(bcx - ls / 2), int(bcy - ls / 2 - 12)))

    base = Image.new("RGBA", (S, S), (0, 0, 0, 0))
    base.paste(grad, (0, 0), mask)
    base.alpha_composite(highlight)
    base.alpha_composite(shadow)
    base.alpha_composite(fg)
    return base


def main():
    master = make_icon()
    png512 = master.resize((512, 512), Image.LANCZOS)
    ico_master = master.resize((1024, 1024), Image.LANCZOS)
    sizes = [(16, 16), (24, 24), (32, 32), (48, 48), (64, 64), (128, 128), (256, 256)]

    assets = ROOT / "assets"
    web_static = ROOT / "internal" / "webui" / "static"
    assets.mkdir(parents=True, exist_ok=True)
    web_static.mkdir(parents=True, exist_ok=True)

    png512.save(assets / "vw-prune.png", format="PNG", optimize=True)
    ico_master.save(assets / "vw-prune.ico", format="ICO", sizes=sizes)
    # Keep byte-identical favicon copy for go:embed (go:embed forbids ../ traversal).
    (web_static / "favicon.ico").write_bytes((assets / "vw-prune.ico").read_bytes())
    print("ICON_GENERATED", assets / "vw-prune.ico")


if __name__ == "__main__":
    main()
