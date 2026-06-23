"""
ROKY Poster Builder - Pure PIL, No Internet Required
Erases existing photo circles first, then places new ones.
"""
import os
from PIL import Image, ImageDraw, ImageFilter, ImageEnhance

PHOTOS_DIR  = os.path.join(os.path.dirname(os.path.abspath(__file__)), "poster_photos")
POSTER_IN   = os.path.join(PHOTOS_DIR, "original_poster.jpg")
POSTER_OUT  = os.path.join(PHOTOS_DIR, "roky_poster_final.png")

CIRCLE_SIZE  = 200
BORDER_WIDTH = 7
BORDER_COLOR = (176, 228, 204)
BG_COLOR     = (5, 14, 12)

PHOTO_POSITIONS = {
    "ahmed_maher.jpg":      (450, 815),
    "hala_degoul.jpg":      (175, 1090),
    "hagar_mahmoud.jpg":    (450, 1090),
    "hagar_abousamra.jpg":  (725, 1090),
    "osama_zaid.jpg":       (295, 1310),
    "karam_byloneh.jpg":    (605, 1310),
}

# Erase radius — LARGE enough to completely wipe original circles
ERASE_RADIUS = 160


def erase_circle(poster, cx, cy, radius, color):
    """Paint a filled circle with the background colour to erase the original photo."""
    draw = ImageDraw.Draw(poster)
    x0, y0 = cx - radius, cy - radius
    x1, y1 = cx + radius, cy + radius
    draw.ellipse((x0, y0, x1, y1), fill=(*color, 255))


def face_crop(img, size):
    img = img.convert("RGBA")
    w, h = img.size
    sq = min(w, h)
    left = (w - sq) // 2
    top  = max(0, int((h - sq) * 0.15))
    top  = min(top, h - sq)
    img  = img.crop((left, top, left + sq, top + sq))
    img  = img.resize((size, size), Image.LANCZOS)
    img  = ImageEnhance.Contrast(img).enhance(1.15)
    img  = ImageEnhance.Color(img).enhance(1.1)
    return img


def make_circle(img, border, color):
    size = img.width

    # Circular mask for the photo
    mask = Image.new("L", (size, size), 0)
    ImageDraw.Draw(mask).ellipse((0, 0, size - 1, size - 1), fill=255)
    photo_layer = Image.new("RGBA", (size, size), (0, 0, 0, 0))
    photo_layer.paste(img, (0, 0))
    photo_layer.putalpha(mask)

    total = size + border * 2
    canvas = Image.new("RGBA", (total, total), (0, 0, 0, 0))

    # Soft outer glow
    glow = Image.new("RGBA", (total, total), (0, 0, 0, 0))
    ImageDraw.Draw(glow).ellipse((0, 0, total - 1, total - 1), fill=(*color, 180))
    glow = glow.filter(ImageFilter.GaussianBlur(radius=border))
    canvas = Image.alpha_composite(canvas, glow)

    # Solid border ring
    ring = Image.new("RGBA", (total, total), (0, 0, 0, 0))
    ImageDraw.Draw(ring).ellipse((0, 0, total - 1, total - 1), fill=(*color, 255))
    canvas = Image.alpha_composite(canvas, ring)

    # Photo on top
    canvas.paste(photo_layer, (border, border), photo_layer)
    return canvas


def build_poster():
    if not os.path.exists(POSTER_IN):
        print(f"[!] original_poster.jpg not found in:\n    {PHOTOS_DIR}")
        return

    print("[*] Loading poster ...")
    poster = Image.open(POSTER_IN).convert("RGBA")
    W, H = poster.size
    print(f"    Size: {W} x {H} px")

    scale_x = W / 900
    scale_y = H / 1600

    # ── Step 1: Erase ALL existing photo circles ──────────────────────────
    print("[*] Erasing original photo circles ...")
    for filename, (cx, cy) in PHOTO_POSITIONS.items():
        sx = int(cx * scale_x)
        sy = int(cy * scale_y)
        erase_circle(poster, sx, sy, int(ERASE_RADIUS * scale_x), BG_COLOR)
        print(f"    Erased circle at ({sx}, {sy})")

    # ── Step 2: Place new photos ──────────────────────────────────────────
    print("[*] Placing new photos ...")
    placed = 0
    for filename, (cx, cy) in PHOTO_POSITIONS.items():
        path = os.path.join(PHOTOS_DIR, filename)
        if not os.path.exists(path):
            print(f"  [!] Missing: {filename} -- skipping")
            continue

        print(f"  -> Processing {filename} ...")
        photo  = Image.open(path).convert("RGBA")
        photo  = face_crop(photo, CIRCLE_SIZE)
        circle = make_circle(photo, BORDER_WIDTH, BORDER_COLOR)

        sx = int(cx * scale_x)
        sy = int(cy * scale_y)
        px = sx - circle.width  // 2
        py = sy - circle.height // 2

        poster.paste(circle, (px, py), circle)
        print(f"     Placed at ({px}, {py})")
        placed += 1

    print(f"\n[*] Saving -> {POSTER_OUT}")
    poster.convert("RGB").save(POSTER_OUT, quality=97)
    print(f"    Done! {placed} photos placed.")
    print(f"    Open: {POSTER_OUT}")


if __name__ == "__main__":
    build_poster()
