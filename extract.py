"""
Standalone CLI Utility for Extracting Payloads from GhostShare Carrier Images.

Uses the canonical GhostVault engine (AES-256-GCM + PRNG-LSB Matching + Ghost Envelope)
with zero external key files.

Usage Examples:
    # Extract secret or decoy payload using its passphrase:
    python extract.py --image output/carrier.png --passphrase "Aria2026SecureKey!"

    # Specify custom output directory:
    python extract.py --image output/carrier.png --passphrase "Aria2026SecureKey!" --output-dir output/recovered
"""

import argparse
import os
import sys
import numpy as np
from PIL import Image

from core.vault import GhostVault, GhostVaultError


def main():
    parser = argparse.ArgumentParser(
        description="Extract and decrypt a hidden GhostShare payload from a carrier image."
    )
    parser.add_argument(
        "--image", "-i", required=True, help="Path to the GhostShare carrier image file (PNG)."
    )
    parser.add_argument(
        "--passphrase", "-p", required=True, help="Secret or decoy passphrase used to decrypt the payload."
    )
    parser.add_argument(
        "--output-dir", "-o", default="output/extracted", help="Directory where extracted files will be saved."
    )
    parser.add_argument(
        "--channel", type=int, default=None, help="Target color channel index (default: all channels)."
    )

    args = parser.parse_args()

    if not os.path.exists(args.image):
        print(f"[!] Error: Image file not found: {args.image}", file=sys.stderr)
        sys.exit(1)

    os.makedirs(args.output_dir, exist_ok=True)

    pil_img = Image.open(args.image)
    if pil_img.mode != "RGB":
        pil_img = pil_img.convert("RGB")
    img_np = np.array(pil_img)

    print("=" * 70)
    print("      GHOSTSHARE EXTRACTION UTILITY")
    print("=" * 70)
    print(f"[*] Target Carrier : {args.image} ({img_np.shape[1]}x{img_np.shape[0]}, {pil_img.mode})")

    vault = GhostVault(channel=args.channel)
    try:
        extracted = vault.unpack(img_np, args.passphrase)
    except GhostVaultError as e:
        print(f"[-] FAILED: Extraction failed: {e}", file=sys.stderr)
        print("    (Passphrase incorrect, or carrier image was modified/compressed)", file=sys.stderr)
        sys.exit(1)

    out_path = os.path.join(args.output_dir, os.path.basename(extracted.filename))
    with open(out_path, "wb") as f:
        f.write(extracted.payload_bytes)

    print("[+] SUCCESS: GhostShare payload decrypted and authenticated!")
    print(f"    * Filename       : {extracted.filename}")
    print(f"    * MIME Type      : {extracted.mime_type}")
    print(f"    * Size           : {extracted.size_bytes:,} bytes")
    print(f"    * Partition Slot : {extracted.partition_mode}")
    print(f"    * Output Saved   : {out_path}")

    try:
        text_content = extracted.payload_bytes.decode("utf-8")
        preview = text_content[:150] + ("..." if len(text_content) > 150 else "")
        print(f"    * Text Preview   : \"{preview}\"")
    except UnicodeDecodeError:
        pass


if __name__ == "__main__":
    main()
