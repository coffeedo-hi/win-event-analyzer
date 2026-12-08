#!/usr/bin/env python3
"""
Generates a crisp multi-resolution Windows .ico (16, 32, 48, 64, 256 px)
featuring a minimalist Windows diagnostic dashboard window + bar/pulse chart + gear badge.
"""
import io
import math
import os
import struct
import sys
from PIL import Image, ImageDraw


def draw_master_icon(size: int = 1024) -> Image.Image:
    img = Image.new("RGBA", (size, size), (0, 0, 0, 0))
    draw = ImageDraw.Draw(img)

    # 1. Rounded square app window background (deep slate-navy gradient look)
    margin = int(size * 0.06)
    win_right = int(size * 0.88)
    win_bottom = int(size * 0.86)
    radius = int(size * 0.14)

    # Subtle shadow
    draw.rounded_rectangle(
        [margin + 12, margin + 20, win_right + 12, win_bottom + 20],
        radius=radius,
        fill=(15, 23, 42, 95),
    )

    # Main window body clipped cleanly via rounded-rectangle mask
    win_layer = Image.new("RGBA", (size, size), (0, 0, 0, 0))
    win_draw = ImageDraw.Draw(win_layer)
    win_draw.rectangle([margin, margin, win_right, win_bottom], fill=(248, 250, 252, 255))

    header_bottom = margin + int(size * 0.20)
    win_draw.rectangle([margin, margin, win_right, header_bottom], fill=(37, 99, 235, 255))

    mask = Image.new("L", (size, size), 0)
    mask_draw = ImageDraw.Draw(mask)
    mask_draw.rounded_rectangle([margin, margin, win_right, win_bottom], radius=radius, fill=255)
    img.paste(win_layer, (0, 0), mask)

    # Crisp outer window border
    draw.rounded_rectangle(
        [margin, margin, win_right, win_bottom],
        radius=radius,
        outline=(29, 78, 216, 255),
        width=int(size * 0.028),
    )

    # Title bar control dots (minimalist window controls)
    dot_y = margin + int((header_bottom - margin) * 0.52)
    dot_r = int(size * 0.024)
    for idx, color in enumerate([(255, 255, 255, 235), (191, 219, 254, 230), (147, 197, 253, 220)]):
        cx = margin + int(size * 0.085) + idx * int(size * 0.072)
        draw.ellipse([cx - dot_r, dot_y - dot_r, cx + dot_r, dot_y + dot_r], fill=color)

    # 2. Diagnostic Analytics Bar Chart inside window
    chart_bottom = win_bottom - int(size * 0.11)
    bar_w = int(size * 0.105)
    gap = int(size * 0.055)
    start_x = margin + int(size * 0.11)

    bars = [
        (0.22, (59, 130, 246, 255)),   # Info Blue
        (0.38, (16, 185, 129, 255)),   # Healthy Emerald
        (0.29, (245, 158, 11, 255)),   # Warning Amber
        (0.45, (239, 68, 68, 255)),    # Alert Coral Red
    ]
    bar_tops = []
    for i, (h_ratio, color) in enumerate(bars):
        bx0 = start_x + i * (bar_w + gap)
        bx1 = bx0 + bar_w
        by0 = chart_bottom - int(size * h_ratio)
        draw.rounded_rectangle(
            [bx0, by0, bx1, chart_bottom],
            radius=int(size * 0.022),
            fill=color,
        )
        bar_tops.append(((bx0 + bx1) // 2, by0 - int(size * 0.035)))

    # Trend diagnostic polyline above bars
    line_w = int(size * 0.026)
    draw.line(bar_tops, fill=(30, 58, 138, 255), width=line_w, joint="curve")
    node_r = int(size * 0.024)
    for px, py in bar_tops:
        draw.ellipse(
            [px - node_r, py - node_r, px + node_r, py + node_r],
            fill=(255, 255, 255, 255),
            outline=(30, 58, 138, 255),
            width=int(size * 0.014),
        )

    # 3. Diagnostic Gear Badge at bottom-right
    gx = int(size * 0.75)
    gy = int(size * 0.75)
    badge_r = int(size * 0.205)

    # White halo + dark slate circular badge
    draw.ellipse(
        [gx - badge_r - 14, gy - badge_r - 14, gx + badge_r + 14, gy + badge_r + 14],
        fill=(255, 255, 255, 255),
    )
    draw.ellipse(
        [gx - badge_r, gy - badge_r, gx + badge_r, gy + badge_r],
        fill=(15, 23, 42, 255),
        outline=(37, 99, 235, 255),
        width=int(size * 0.022),
    )

    # Draw 8-tooth precision gear in crisp cyan/white
    teeth = 8
    outer_r = int(size * 0.145)
    mid_r = int(size * 0.112)
    inner_r = int(size * 0.056)
    gear_color = (56, 189, 248, 255)

    poly = []
    steps = teeth * 4
    for i in range(steps):
        angle = (2 * math.pi * i) / steps - math.pi / (teeth * 2)
        phase = i % 4
        r = outer_r if phase in (1, 2) else mid_r
        poly.append((gx + r * math.cos(angle), gy + r * math.sin(angle)))
    draw.polygon(poly, fill=gear_color)
    draw.ellipse([gx - mid_r, gy - mid_r, gx + mid_r, gy + mid_r], fill=gear_color)
    draw.ellipse(
        [gx - inner_r, gy - inner_r, gx + inner_r, gy + inner_r],
        fill=(15, 23, 42, 255),
        outline=(255, 255, 255, 255),
        width=int(size * 0.016),
    )

    return img


def build_ico(master: Image.Image, ico_path: str) -> None:
    sizes = [16, 32, 48, 64, 256]
    png_blobs = []
    for sz in sizes:
        resized = master.resize((sz, sz), Image.Resampling.LANCZOS)
        buf = io.BytesIO()
        resized.save(buf, format="PNG")
        png_blobs.append((sz, buf.getvalue()))

    # Standard Windows ICONDIR + ICONDIRENTRY table (PNG-compressed entries supported on Win Vista/7/10/11)
    header = struct.pack("<HHH", 0, 1, len(png_blobs))
    offset = 6 + 16 * len(png_blobs)
    entries = []
    for sz, data in png_blobs:
        dim = 0 if sz == 256 else sz
        entry = struct.pack(
            "<BBBBHHII",
            dim,        # width
            dim,        # height
            0,          # color count
            0,          # reserved
            1,          # color planes
            32,         # bits per pixel
            len(data),  # bytes in resource
            offset,     # image offset
        )
        entries.append(entry)
        offset += len(data)

    os.makedirs(os.path.dirname(ico_path), exist_ok=True)
    with open(ico_path, "wb") as f:
        f.write(header)
        for e in entries:
            f.write(e)
        for _, data in png_blobs:
            f.write(data)


def main() -> None:
    repo_root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    ico_out = os.path.join(repo_root, "src", "WinEventAnalyzer.App", "Assets", "app.ico")
    master = draw_master_icon(1024)
    build_ico(master, ico_out)
    print(f"Generated multi-size icon: {ico_out} ({os.path.getsize(ico_out)} bytes)")

    if len(sys.argv) > 1:
        preview_path = sys.argv[1]
        os.makedirs(os.path.dirname(preview_path), exist_ok=True)
        master.resize((256, 256), Image.Resampling.LANCZOS).save(preview_path, format="PNG")
        print(f"Saved preview PNG: {preview_path}")


if __name__ == "__main__":
    main()
