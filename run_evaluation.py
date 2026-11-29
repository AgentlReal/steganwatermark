"""
Comprehensive CLI Evaluation & Metric Generator for GhostShare.

Processes:
- Cover photo (input/cover.png)
- 10 Payload files (input/payloads/)

Outputs:
- 'output/': Processed GhostShare carrier PNGs
- 'metric_result/': Evaluation metrics (CSV, Markdown) and plots (.png at 300 DPI)
"""

import os
import sys
import time
import argparse
import tempfile
import tracemalloc
import numpy as np
import pandas as pd
from PIL import Image
import matplotlib
os.environ.setdefault("MPLCONFIGDIR", tempfile.gettempdir())
matplotlib.use("Agg")
import matplotlib.pyplot as plt
from tabulate import tabulate

from core.vault import GhostVault, GhostVaultError
from core.anti_steganalysis import compute_amplified_residual
from core.attacks import (
    attack_jpeg_compression,
    attack_gaussian_noise,
    attack_salt_pepper,
    attack_cropping,
    attack_median_filter,
    attack_gaussian_blur,
)
from core.metrics import calculate_psnr, calculate_ssim, calculate_snr


def parse_arguments():
    parser = argparse.ArgumentParser(
        description="Run complete GhostShare Steganography & Cryptography metric evaluation."
    )
    parser.add_argument("--cover", "-c", default="input/cover.png", help="Path to cover photo (default: input/cover.png)")
    parser.add_argument("--payloads-dir", "-p", default="input/payloads", help="Directory containing test payloads")
    parser.add_argument("--output-dir", "-o", default="output", help="Directory for processed carriers (default: output/)")
    parser.add_argument("--metrics-dir", "-m", default="metric_result", help="Directory for metric tables and plots (default: metric_result/)")
    parser.add_argument("--passphrase", default="Aria2026SecureKey!", help="Secret passphrase for AES-256-GCM encryption")
    parser.add_argument("--decoy-passphrase", default="InnocentDecoy2026!", help="Decoy passphrase for Plausible Deniability verification")
    return parser.parse_args()


def run_evaluation():
    args = parse_arguments()

    print("=" * 80)
    print("      GHOSTSHARE STEGANOGRAPHY & CRYPTOGRAPHY METRIC EVALUATION (CLI)")
    print("=" * 80)

    os.makedirs(args.output_dir, exist_ok=True)
    os.makedirs(args.metrics_dir, exist_ok=True)

    if not os.path.exists(args.cover):
        print(f"[!] Cover file '{args.cover}' not found. Generating default inputs...", file=sys.stderr)
        from scripts.generate_sample_inputs import generate_inputs
        generate_inputs()

    if not os.path.exists(args.payloads_dir) or not os.listdir(args.payloads_dir):
        print(f"[!] No payload files found in '{args.payloads_dir}'. Generating samples...", file=sys.stderr)
        from scripts.generate_sample_inputs import generate_inputs
        generate_inputs()

    payload_files = sorted(
        [
            os.path.join(args.payloads_dir, f)
            for f in os.listdir(args.payloads_dir)
            if os.path.isfile(os.path.join(args.payloads_dir, f))
        ],
        key=lambda p: os.path.getsize(p),
    )

    max_payload_bytes = max(os.path.getsize(p) for p in payload_files)
    needed_bits = (max_payload_bytes + 128) * 8

    cover_pil = Image.open(args.cover).convert("RGB")
    w, h = cover_pil.size
    current_bits = w * h * 3

    if needed_bits > current_bits:
        needed_pixels = needed_bits / 3.0
        needed_side = int(np.ceil(np.sqrt(needed_pixels)))
        if needed_side <= 1024:
            target_side = 1024
        elif needed_side <= 1536:
            target_side = 1536
        else:
            target_side = int(np.ceil(needed_side / 64.0) * 64)

        print(f"[*] Auto-scaling cover resolution from {w}x{h} to {target_side}x{target_side}:")
        print(f"    Largest payload is {max_payload_bytes:,} bytes, exceeding {w}x{h} capacity ({current_bits // 8:,} bytes).")
        cover_pil = cover_pil.resize((target_side, target_side), Image.Resampling.LANCZOS)

    cover_np = np.array(cover_pil)

    print(f"[*] Cover Photo       : {args.cover} ({cover_np.shape[1]}x{cover_np.shape[0]}, RGB)")
    print(f"[*] Output Carriers   : {args.output_dir}/")
    print(f"[*] Metric Results    : {args.metrics_dir}/")
    print(f"[*] Loaded {len(payload_files)} payload files from '{args.payloads_dir}'.")

    vault = GhostVault()
    benchmark_rows = []

    last_carrier_img = None
    last_dual_carrier_img = None
    last_payload_bytes = None
    last_filename = None

    print("\n--> [1/3] Processing Payloads Packing, Unpacking & Forensic Audit...")
    for idx, p_path in enumerate(payload_files, start=1):
        filename = os.path.basename(p_path)
        with open(p_path, "rb") as f:
            payload_data = f.read()

        payload_bytes = len(payload_data)
        payload_bits = payload_bytes * 8
        bpp = payload_bits / (cover_np.shape[0] * cover_np.shape[1] * cover_np.shape[2])

        tracemalloc.start()
        t0 = time.perf_counter()
        carrier_img, audit = vault.pack(
            cover_image=cover_np,
            secret_payload=payload_data,
            secret_passphrase=args.passphrase,
            secret_filename=filename,
        )
        pack_ms = (time.perf_counter() - t0) * 1000.0
        _, peak_mem = tracemalloc.get_traced_memory()
        tracemalloc.stop()

        t1 = time.perf_counter()
        extracted = vault.unpack(carrier_img, args.passphrase)
        unpack_ms = (time.perf_counter() - t1) * 1000.0
        verified = (extracted.payload_bytes == payload_data and extracted.filename == filename)

        snr_val = calculate_snr(cover_np, carrier_img)

        out_photo_name = f"ghost_carrier_payload_{idx:02d}.png"
        out_photo_path = os.path.join(args.output_dir, out_photo_name)
        Image.fromarray(carrier_img).save(out_photo_path, format="PNG", optimize=False)

        total_time_ms = pack_ms + unpack_ms

        row = {
            "No": idx,
            "Payload_File": filename,
            "Size_Bytes": payload_bytes,
            "Size_Bits": payload_bits,
            "Capacity_bpp": round(bpp, 5),
            "PSNR_dB": round(audit["psnr_db"], 2),
            "SSIM": round(audit["ssim"], 6),
            "MSE": round(audit["mse"], 4),
            "SNR_dB": round(snr_val, 2),
            "Max_Delta": audit["max_pixel_delta"],
            "Chi2_p_value": round(audit["chi2_p_value"], 4),
            "Stealth_Score_%": audit["stealth_score"],
            "Verified": verified,
            "Pack_Time_ms": round(pack_ms, 2),
            "Unpack_Time_ms": round(unpack_ms, 2),
            "Total_Time_ms": round(total_time_ms, 2),
            "Peak_RAM_KB": round(peak_mem / 1024.0, 1),
        }
        benchmark_rows.append(row)

        print(
            f"  [{idx:02d}/{len(payload_files):02d}] {filename:<34} | {payload_bytes:>6} B | "
            f"PSNR: {row['PSNR_dB']:>5.2f} dB | SSIM: {row['SSIM']:>8.6f} | "
            f"Stealth: {row['Stealth_Score_%']:>5.1f}% | OK: {verified} | "
            f"Time: {total_time_ms:>6.1f} ms"
        )

        if idx == len(payload_files):
            last_carrier_img = carrier_img
            last_payload_bytes = payload_data
            last_filename = filename

            Image.fromarray(last_carrier_img).save(
                os.path.join(args.output_dir, "latest_ghost_carrier.png"),
                format="PNG",
                optimize=False,
            )

            decoy_bytes = b"Innocent field note: weather clear, supply check complete."
            last_dual_carrier_img, dual_audit = vault.pack(
                cover_image=cover_np,
                secret_payload=payload_data,
                secret_passphrase=args.passphrase,
                secret_filename=filename,
                decoy_payload=decoy_bytes,
                decoy_passphrase=args.decoy_passphrase,
                decoy_filename="field_note.txt",
            )
            ext_real = vault.unpack(last_dual_carrier_img, args.passphrase)
            ext_decoy = vault.unpack(last_dual_carrier_img, args.decoy_passphrase)
            assert ext_real.payload_bytes == payload_data
            assert ext_decoy.payload_bytes == decoy_bytes
            Image.fromarray(last_dual_carrier_img).save(
                os.path.join(args.output_dir, "latest_ghost_carrier_dual.png"),
                format="PNG",
                optimize=False,
            )
            print(
                f"\n[+] Dual-Deniable verification passed "
                f"(PSNR: {dual_audit['psnr_db']:.2f} dB, Stealth: {dual_audit['stealth_score']}%)"
            )

    # ---------------------------------------------------------
    # 2. Channel Integrity Evaluation
    # ---------------------------------------------------------
    print("\n--> [2/3] Processing Channel Integrity Evaluations (Lossless vs Lossy Distortions)...")
    attacks = [
        ("No Attack (Lossless PNG)", lambda img: img.copy()),
        ("JPEG Compression (Q=90)", lambda img: attack_jpeg_compression(img, 90)),
        ("JPEG Compression (Q=75)", lambda img: attack_jpeg_compression(img, 75)),
        ("JPEG Compression (Q=50)", lambda img: attack_jpeg_compression(img, 50)),
        ("Gaussian Noise (var=0.005)", lambda img: attack_gaussian_noise(img, 0.0, 0.005)),
        ("Salt & Pepper Noise (p=0.02)", lambda img: attack_salt_pepper(img, 0.02)),
        ("Cropping Attack (Center 20%)", lambda img: attack_cropping(img, 0.20, "center")),
        ("Median Filter (Kernel 3x3)", lambda img: attack_median_filter(img, 3)),
        ("Gaussian Blur (Radius 1.0)", lambda img: attack_gaussian_blur(img, 1.0)),
    ]

    attack_rows = []
    for att_name, att_fn in attacks:
        att_img = att_fn(last_carrier_img)
        att_psnr = calculate_psnr(cover_np, att_img)
        att_ssim = calculate_ssim(cover_np, att_img)

        try:
            ext = vault.unpack(att_img, args.passphrase)
            intact = (ext.payload_bytes == last_payload_bytes and ext.filename == last_filename)
            status = "Verified Intact" if intact else "Corrupted"
        except GhostVaultError:
            intact = False
            status = "Rejected (Tamper/Loss)"

        attack_rows.append({
            "Channel_Condition": att_name,
            "Attacked_PSNR_dB": round(att_psnr, 2) if np.isfinite(att_psnr) else 999.0,
            "Attacked_SSIM": round(att_ssim, 4),
            "Payload_Intact": intact,
            "AES_GCM_Status": status,
        })
        print(f"  * {att_name:<30} | PSNR: {att_psnr:>5.2f} dB | SSIM: {att_ssim:>6.4f} | Status: {status}")

    # ---------------------------------------------------------
    # 3. Save Tables & Plots in metric_result/
    # ---------------------------------------------------------
    print("\n--> [3/3] Generating Metric Tables and High-Resolution Plots (.png)...")
    df_bench = pd.DataFrame(benchmark_rows)
    df_att = pd.DataFrame(attack_rows)

    csv_bench_path = os.path.join(args.metrics_dir, "benchmark_metrics.csv")
    csv_att_path = os.path.join(args.metrics_dir, "channel_integrity_attacks.csv")
    df_bench.to_csv(csv_bench_path, index=False)
    df_att.to_csv(csv_att_path, index=False)

    report_md_path = os.path.join(args.metrics_dir, "summary_report.md")
    with open(report_md_path, "w", encoding="utf-8") as f:
        f.write("# 📊 Laporan Hasil Evaluasi GhostShare (Steganografi + Kriptografi)\n\n")
        f.write(f"- **Cover Photo**: `{args.cover}` ({cover_np.shape[1]}x{cover_np.shape[0]})\n")
        f.write(f"- **Jumlah Payload**: {len(payload_files)} file\n")
        f.write("- **Arsitektur**: PRNG-LSB Matching (±1) + AES-256-GCM + Ghost Envelope + Plausible Deniability\n\n")
        f.write("## 1. Tabel Evaluasi Payload\n\n")
        f.write(df_bench.to_markdown(index=False))
        f.write("\n\n## 2. Tabel Integritas Kanal (Lossless vs Distorsi Lossy)\n\n")
        f.write(df_att.to_markdown(index=False))
        f.write("\n")

    generate_metric_plots(df_bench, cover_np, last_carrier_img, last_dual_carrier_img, args.metrics_dir)

    print("\n" + "=" * 80)
    print("      GHOSTSHARE EVALUATION SUMMARY TABLES")
    print("=" * 80)
    summary_cols = [
        "No", "Payload_File", "Size_Bytes", "PSNR_dB", "SSIM",
        "Chi2_p_value", "Stealth_Score_%", "Verified", "Total_Time_ms"
    ]
    print(tabulate(df_bench[summary_cols], headers="keys", tablefmt="fancy_grid", showindex=False))

    print("\nChannel Integrity Summary:")
    print(tabulate(df_att, headers="keys", tablefmt="fancy_grid", showindex=False))

    print("\n" + "=" * 80)
    print("[+] SUCCESS: Process completed!")
    print(f"    * Processed Carrier PNGs saved in : {args.output_dir}/")
    print(f"    * Metrics, Tables, and Plots saved in : {args.metrics_dir}/")
    print("=" * 80)


def generate_metric_plots(
    df_b: pd.DataFrame,
    cover: np.ndarray,
    carrier_single: np.ndarray,
    carrier_dual: np.ndarray,
    metrics_dir: str,
):
    plt.style.use("seaborn-v0_8-whitegrid" if "seaborn-v0_8-whitegrid" in plt.style.available else "default")

    x_labels = [f"{b} B" if b < 1024 else f"{b // 1024} KB" for b in df_b["Size_Bytes"]]
    x_indices = np.arange(len(x_labels))

    # Plot 1: PSNR & SSIM vs Payload Size
    fig, ax1 = plt.subplots(figsize=(9, 5))
    color1 = "#1f77b4"
    ax1.set_xlabel("Ukuran Payload (Bytes)", fontsize=11, fontweight="bold")
    ax1.set_ylabel("PSNR (dB)", color=color1, fontsize=11, fontweight="bold")
    ax1.plot(x_indices, df_b["PSNR_dB"], color=color1, marker="o", linewidth=2.2)
    ax1.tick_params(axis="y", labelcolor=color1)
    ax1.axhline(45.0, color="#d62728", linestyle="--", alpha=0.7, label="Target Imperceptibility (45 dB)")

    ax2 = ax1.twinx()
    color2 = "#2ca02c"
    ax2.set_ylabel("SSIM", color=color2, fontsize=11, fontweight="bold")
    ax2.plot(x_indices, df_b["SSIM"], color=color2, marker="s", linewidth=2.2, linestyle="-.")
    ax2.tick_params(axis="y", labelcolor=color2)
    ax2.set_ylim(0.99, 1.0005)

    ax1.set_xticks(x_indices)
    ax1.set_xticklabels(x_labels, rotation=30)
    plt.title("Evaluasi Kualitas Citra GhostShare: PSNR & SSIM vs Ukuran Payload", fontsize=12, fontweight="bold", pad=12)
    fig.tight_layout()
    plt.savefig(os.path.join(metrics_dir, "plot1_quality_psnr_ssim.png"), dpi=300)
    plt.close()

    # Plot 2: Stealth Score & Chi-Square p-value
    fig, ax1 = plt.subplots(figsize=(9, 5))
    color1 = "#9467bd"
    ax1.set_xlabel("Ukuran Payload", fontsize=11, fontweight="bold")
    ax1.set_ylabel("Stealth Safety Score (%)", color=color1, fontsize=11, fontweight="bold")
    ax1.plot(x_indices, df_b["Stealth_Score_%"], color=color1, marker="D", linewidth=2.2)
    ax1.tick_params(axis="y", labelcolor=color1)
    ax1.set_ylim(0, 105)

    ax2 = ax1.twinx()
    color2 = "#ff7f0e"
    ax2.set_ylabel("Chi-Square p-value", color=color2, fontsize=11, fontweight="bold")
    ax2.bar(x_indices, df_b["Chi2_p_value"], width=0.4, color=color2, alpha=0.6)
    ax2.tick_params(axis="y", labelcolor=color2)
    ax2.set_ylim(0, 1.05)

    ax1.set_xticks(x_indices)
    ax1.set_xticklabels(x_labels, rotation=30)
    plt.title("Audit Anti-Steganalisis: Stealth Safety & Chi-Square vs Payload", fontsize=12, fontweight="bold", pad=12)
    fig.tight_layout()
    plt.savefig(os.path.join(metrics_dir, "plot2_stealth_audit.png"), dpi=300)
    plt.close()

    # Plot 3: Execution Time & Memory Usage
    fig, ax1 = plt.subplots(figsize=(9, 5))
    color1 = "#17becf"
    ax1.set_xlabel("Ukuran Payload", fontsize=11, fontweight="bold")
    ax1.set_ylabel("Total Waktu Komputasi (ms)", color=color1, fontsize=11, fontweight="bold")
    ax1.plot(x_indices, df_b["Total_Time_ms"], color=color1, marker="^", linewidth=2.2)
    ax1.tick_params(axis="y", labelcolor=color1)

    ax2 = ax1.twinx()
    color2 = "#e377c2"
    ax2.set_ylabel("Penggunaan Memori RAM (KB)", color=color2, fontsize=11, fontweight="bold")
    ax2.plot(x_indices, df_b["Peak_RAM_KB"], color=color2, marker="o", linewidth=2.0, linestyle=":")
    ax2.tick_params(axis="y", labelcolor=color2)

    ax1.set_xticks(x_indices)
    ax1.set_xticklabels(x_labels, rotation=30)
    plt.title("Efisiensi Komputasi GhostShare: Waktu Proses & Peak RAM vs Payload", fontsize=12, fontweight="bold", pad=12)
    fig.tight_layout()
    plt.savefig(os.path.join(metrics_dir, "plot3_efficiency_complexity.png"), dpi=300)
    plt.close()

    # Plot 4: Visual Side-by-Side Comparison
    fig, axs = plt.subplots(1, 4, figsize=(14, 3.8))

    axs[0].imshow(cover)
    axs[0].set_title("Original Cover", fontsize=10, fontweight="bold")
    axs[0].axis("off")

    axs[1].imshow(carrier_single)
    psnr_disp = df_b["PSNR_dB"].iloc[-1]
    ssim_disp = df_b["SSIM"].iloc[-1]
    axs[1].set_title(f"GhostShare Carrier\nPSNR: {psnr_disp:.1f} dB | SSIM: {ssim_disp:.4f}", fontsize=10, fontweight="bold")
    axs[1].axis("off")

    res_single = compute_amplified_residual(cover, carrier_single, factor=25.0)
    axs[2].imshow(res_single)
    axs[2].set_title("Amplified Residual (x25)\nSingle Mode", fontsize=10, fontweight="bold")
    axs[2].axis("off")

    res_dual = compute_amplified_residual(cover, carrier_dual, factor=25.0)
    axs[3].imshow(res_dual)
    axs[3].set_title("Amplified Residual (x25)\nDual Deniable Mode", fontsize=10, fontweight="bold")
    axs[3].axis("off")

    fig.suptitle("GhostShare Visual Comparison and Imperceptibility Verification", fontsize=12, fontweight="bold")
    fig.tight_layout()
    plt.savefig(os.path.join(metrics_dir, "plot4_visual_comparison.png"), dpi=300)
    plt.close()


if __name__ == "__main__":
    run_evaluation()
