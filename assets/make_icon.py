# /// script
# requires-python = ">=3.10"
# dependencies = ["pillow>=10"]
# ///
"""JARVIS-style app icon generator -> assets/icon.ico (run once, kept for regeneration)."""
import math

from PIL import Image, ImageDraw, ImageFilter

S = 512
BG = (10, 14, 20, 255)          # #0a0e14
BG_CORE = (16, 32, 46, 255)     # center lift
CYAN = (0, 212, 255)            # #00d4ff
WHITE = (220, 245, 255)


def rot(cx, cy, x, y, deg):
    a = math.radians(deg)
    return (cx + (x - cx) * math.cos(a) - (y - cy) * math.sin(a),
            cy + (x - cx) * math.sin(a) + (y - cy) * math.cos(a))


img = Image.new("RGBA", (S, S), (0, 0, 0, 0))
d = ImageDraw.Draw(img)

# --- rounded square base ---
r = int(S * 0.185)
d.rounded_rectangle([0, 0, S - 1, S - 1], radius=r, fill=BG)

# subtle radial lift: big blurred ellipse
glow = Image.new("RGBA", (S, S), (0, 0, 0, 0))
gd = ImageDraw.Draw(glow)
gd.ellipse([S * 0.12, S * 0.12, S * 0.88, S * 0.88], fill=BG_CORE)
glow = glow.filter(ImageFilter.GaussianBlur(70))
base = Image.new("RGBA", (S, S), (0, 0, 0, 0))
bd = ImageDraw.Draw(base)
bd.rounded_rectangle([0, 0, S - 1, S - 1], radius=r, fill=BG)
img = Image.alpha_composite(base, Image.composite(glow, Image.new("RGBA", (S, S), (0, 0, 0, 0)),
                                                  glow.split()[3]))

# cyan core glow (clipped by rounded square)
core_glow = Image.new("RGBA", (S, S), (0, 0, 0, 0))
cg = ImageDraw.Draw(core_glow)
cg.ellipse([S * 0.30, S * 0.30, S * 0.70, S * 0.70], fill=(0, 180, 230, 70))
core_glow = core_glow.filter(ImageFilter.GaussianBlur(48))
mask = Image.new("L", (S, S), 0)
ImageDraw.Draw(mask).rounded_rectangle([0, 0, S - 1, S - 1], radius=r, fill=255)
img.paste(Image.alpha_composite(img, core_glow), (0, 0), mask)

d = ImageDraw.Draw(img)
cx = cy = S / 2

# --- radar sweep sector (soft, behind rings) ---
sweep = Image.new("RGBA", (S, S), (0, 0, 0, 0))
sd = ImageDraw.Draw(sweep)
sd.pieslice([cx - S * 0.42, cy - S * 0.42, cx + S * 0.42, cy + S * 0.42],
            start=-90, end=-32, fill=(0, 212, 255, 42))
sweep = sweep.filter(ImageFilter.GaussianBlur(6))
img = Image.alpha_composite(img, sweep)
d = ImageDraw.Draw(img)

# --- concentric rings ---
for rad, w, alpha in ((S * 0.40, 5, 200), (S * 0.30, 4, 150), (S * 0.20, 3, 110)):
    d.ellipse([cx - rad, cy - rad, cx + rad, cy + rad],
              outline=(*CYAN, alpha), width=w)

# --- outer tick marks (16) ---
tick_r_out, tick_r_in = S * 0.435, S * 0.405
for i in range(16):
    ang = math.radians(i * 22.5 - 90)
    x1, y1 = cx + tick_r_in * math.cos(ang), cy + tick_r_in * math.sin(ang)
    x2, y2 = cx + tick_r_out * math.cos(ang), cy + tick_r_out * math.sin(ang)
    a = 220 if i % 4 == 0 else 120
    d.line([x1, y1, x2, y2], fill=(*CYAN, a), width=5 if i % 4 == 0 else 3)

# --- sweep leading edge line ---
ex = cx + S * 0.40 * math.cos(math.radians(-32))
ey = cy + S * 0.40 * math.sin(math.radians(-32))
d.line([cx, cy, ex, ey], fill=(*CYAN, 235), width=5)

# --- core ---
d.ellipse([cx - S * 0.072, cy - S * 0.072, cx + S * 0.072, cy + S * 0.072],
          fill=(*CYAN, 235))
d.ellipse([cx - S * 0.032, cy - S * 0.032, cx + S * 0.032, cy + S * 0.032],
          fill=(*WHITE, 255))

# --- four corner brackets (echo the floating window chrome) ---
b, arm, lw = S * 0.085, S * 0.085, 6
for sx, sy in ((1, 1), (-1, 1), (1, -1), (-1, -1)):
    px = S / 2 + sx * (S / 2 - b)
    py = S / 2 + sy * (S / 2 - b)
    x1, y1 = rot(px, py, px - sx * arm, py, 0)
    d.line([x1, y1, px, py], fill=(*CYAN, 170), width=lw)
    x2, y2 = rot(px, py, px, py - sy * arm, 0)
    d.line([px, py, x2, y2], fill=(*CYAN, 170), width=lw)

out = "assets/icon.ico"
img.resize((256, 256), Image.LANCZOS).save(
    out, format="ICO",
    sizes=[(16, 16), (24, 24), (32, 32), (48, 48), (64, 64), (128, 128), (256, 256)])
print("saved", out)
