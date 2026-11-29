"""
Script to initialize or reset sample input files in the 'input/' folder.
Sets up:
- 1 Cover image (input/cover.png)
- 10 Progressive photo payloads with sizes from ~100 B to ~32 KB (input/payloads/)
"""

import os
import shutil
import numpy as np
from PIL import Image, ImageDraw


def generate_inputs(base_dir: str = "."):
    input_dir = os.path.join(base_dir, "input")
    payloads_dir = os.path.join(input_dir, "payloads")
    shutil.rmtree(payloads_dir, ignore_errors=True)
    os.makedirs(payloads_dir, exist_ok=True)

    print("=" * 70)
    print("      INITIALIZING GHOSTSHARE SAMPLE INPUTS IN 'input/'")
    print("=" * 70)

    # 1. Setup Cover Image (input/cover.png at 1024x1024 to match app.py preset)
    cover_target = os.path.join(input_dir, "cover.png")
    source_cover = os.path.join(base_dir, "data/covers/lena.png")
    if os.path.exists(source_cover):
        cover_im = Image.open(source_cover).convert("RGB")
        if cover_im.size != (1024, 1024):
            cover_im = cover_im.resize((1024, 1024), Image.Resampling.LANCZOS)
        cover_im.save(cover_target)
    else:
        arr = np.random.randint(60, 200, (1024, 1024, 3), dtype=np.uint8)
        Image.fromarray(arr).save(cover_target)
    print(f"[+] Cover Image setup:     {cover_target} (1024x1024)")

    # 2. Setup 10 Progressive Photo Payloads spanning ~100 B to ~32 KB
    specs = [
        ("photo_payload_01_micro.png", 8, 8, "solid"),
        ("photo_payload_02_tiny.jpg", 16, 16, "texture"),
        ("photo_payload_03_badge.png", 24, 24, "texture"),
        ("photo_payload_04_icon.png", 32, 32, "texture"),
        ("photo_payload_05_stamp.png", 42, 42, "texture"),
        ("photo_payload_06_avatar.png", 52, 52, "texture"),
        ("photo_payload_07_emblem.png", 64, 64, "texture"),
        ("photo_payload_08_seal.png", 78, 78, "texture"),
        ("photo_payload_09_thumbnail.png", 92, 92, "texture"),
        ("photo_payload_10_large_photo.png", 104, 104, "texture"),
    ]

    print("\n--> Generating 10 Progressive Photo Payloads:")
    for idx, (filename, w, h, style) in enumerate(specs, start=1):
        target_path = os.path.join(payloads_dir, filename)
        if style == "texture":
            np.random.seed(idx * 13)
            noise = np.random.randint(0, 255, (h, w, 3), dtype=np.uint8)
            img = Image.fromarray(noise)
        else:
            img = Image.new("RGB", (w, h), color=(idx * 25, 120, 200 - idx * 15))
            draw = ImageDraw.Draw(img)
            draw.rectangle([1, 1, w - 2, h - 2], outline="white")

        if filename.endswith(".jpg"):
            img.save(target_path, "JPEG", quality=85)
        else:
            img.save(target_path, "PNG", compress_level=3)

        file_size = os.path.getsize(target_path)
        print(f"  [{idx:02d}/10] {filename:<34} ({w:>3}x{h:<3}) : {file_size:>6} bytes")

    print(f"\n[+] Successfully prepared 10 photo payloads in '{payloads_dir}'")


if __name__ == "__main__":
    generate_inputs()
