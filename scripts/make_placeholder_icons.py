#!/usr/bin/env python3
"""
@file make_placeholder_icons.py
@brief Generates the placeholder SneakyTurtle icon set into src-tauri/icons (stdlib only).

Replace with real artwork later:
    npm run tauri icon path/to/logo-1024.png
which also produces the Android/iOS/macOS variants this script does not.
"""
import math, os, struct, zlib

OUT = os.path.join(os.path.dirname(__file__), "..", "src-tauri", "icons")
SS = 2  # supersampling per axis (anti-aliasing)

def lerp(a, b, t):
    return tuple(int(a[i] + (b[i] - a[i]) * t) for i in range(3))

def hex_dist(x, y):
    """Normalised distance for a pointy-top regular hexagon (1.0 on the outline when radius=1)."""
    ax, ay = abs(x), abs(y)
    return max(ax, 0.5 * ax + 0.8660254 * ay) / 0.8660254

def sample(u, v):
    """Colour at (u, v) in [-1, 1]^2 as (r, g, b, a)."""
    # rounded-square app tile
    q = (abs(u) - 0.6, abs(v) - 0.6)
    d = math.hypot(max(q[0], 0), max(q[1], 0)) + min(max(q[0], q[1]), 0) - 0.34
    if d > 0:
        return (0, 0, 0, 0)
    base = lerp((26, 32, 30), (14, 18, 17), (v + 1) / 2)
    green_top, green_bot = (91, 208, 140), (47, 169, 106)
    green = lerp(green_top, green_bot, (v + 1) / 2)
    limb = lerp(green_top, green_bot, 0.65)

    # head, tail, four feet
    for cx, cy, r in [(0, -0.64, 0.15), (0, 0.72, 0.06), (-0.52, -0.2, 0.12),
                      (0.52, -0.2, 0.12), (-0.52, 0.34, 0.12), (0.52, 0.34, 0.12)]:
        if math.hypot(u - cx, v - cy) <= r:
            return (*limb, 255)

    # shell
    x, y = u, v - 0.06
    h = hex_dist(x, y)
    if h <= 0.56:
        if h <= 0.22:
            return (*lerp(green, (20, 90, 58), 0.7), 255)       # centre plate
        r = math.hypot(x, y)
        ang = math.atan2(y, x)
        da = min(abs((ang - (math.pi / 2 + k * math.pi / 3) + math.pi) % (2 * math.pi) - math.pi) for k in range(6))
        if da * r < 0.022:
            return (*lerp(green, (20, 90, 58), 0.55), 255)      # seams
        if h >= 0.53:
            return (*lerp(green, (20, 90, 58), 0.4), 255)       # rim
        return (*green, 255)
    return (*base, 255)

def render(size):
    out = bytearray(size * size * 4)
    n = SS * SS
    for py in range(size):
        for px in range(size):
            r = g = b = a = 0
            for sy in range(SS):
                for sx in range(SS):
                    u = ((px + (sx + 0.5) / SS) / size) * 2 - 1
                    v = ((py + (sy + 0.5) / SS) / size) * 2 - 1
                    cr, cg, cb, ca = sample(u, v)
                    r += cr * ca; g += cg * ca; b += cb * ca; a += ca
            i = (py * size + px) * 4
            if a:
                out[i:i + 4] = bytes((int(r / a), int(g / a), int(b / a), int(a / n)))
    return bytes(out)

def chunk(tag, data):
    body = tag + data
    return struct.pack(">I", len(data)) + body + struct.pack(">I", zlib.crc32(body) & 0xFFFFFFFF)

def png_bytes(size, rgba):
    raw = b"".join(b"\x00" + rgba[y * size * 4:(y + 1) * size * 4] for y in range(size))
    return (b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", struct.pack(">IIBBBBB", size, size, 8, 6, 0, 0, 0))
            + chunk(b"IDAT", zlib.compress(raw, 9)) + chunk(b"IEND", b""))

def main():
    os.makedirs(OUT, exist_ok=True)
    renders = {s: png_bytes(s, render(s)) for s in (32, 128, 256, 512)}
    files = {"32x32.png": 32, "128x128.png": 128, "128x128@2x.png": 256, "icon.png": 512}
    for name, size in files.items():
        with open(os.path.join(OUT, name), "wb") as f:
            f.write(renders[size])
    # Windows .ico: PNG-compressed entries for 32, 128 and 256 px.
    sizes = [32, 128, 256]
    header = struct.pack("<HHH", 0, 1, len(sizes))
    offset = 6 + 16 * len(sizes)
    entries, blobs = b"", b""
    for s in sizes:
        data = renders[s]
        entries += struct.pack("<BBBBHHII", 0 if s == 256 else s, 0 if s == 256 else s, 0, 0, 1, 32, len(data), offset)
        blobs += data
        offset += len(data)
    with open(os.path.join(OUT, "icon.ico"), "wb") as f:
        f.write(header + entries + blobs)
    print("icons written to", os.path.abspath(OUT))

if __name__ == "__main__":
    main()
