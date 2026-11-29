"""
Comprehensive Benchmark Script for GhostShare (Steganography + Cryptography).

Evaluates:
1. 10 progressive payloads (64 B to 32 KB) using GhostVault (single & dual-deniable modes).
2. Imperceptibility metrics (PSNR, SSIM, MSE, SNR, Max Pixel Delta).
3. Extraction & cryptographic authentication fidelity (AES-256-GCM + Ghost Envelope).
4. Computational complexity (Packing time, Unpacking time, Peak RAM).
5. Anti-steganalysis security (Chi-Square p-value, Stealth Safety Score).
6. Channel integrity under 6 distortion attacks (JPEG, Noise, Crop, Filter, Blur).
7. Exports CSV summaries and publication-ready matplotlib figures.
"""

import os
import sys
import glob
import time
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
from core.metrics import calculate_psnr, calculate_ssim, calculate_mse, calculate_snr


def run_benchmark(
    cover_path: str = "data/covers/lena.png",
    passphrase: str = "Aria2026SecureKey!",
    decoy_passphrase: str = "DecoyNotes2026!",
    output_dir: str = "output",
):
    print("=" * 80)
    print("      GHOSTSHARE STEGANOGRAPHY + CRYPTOGRAPHY BENCHMARK SUITE")
    print("=" * 80)

    os.makedirs(os.path.join(output_dir, "images"), exist_ok=True)
    os.makedirs(os.path.join(output_dir, "reports"), exist_ok=True)
    os.makedirs(os.path.join(output_dir, "plots"), exist_ok=True)

    cover_pil = Image.open(cover_path).convert("RGB")
    cover_img = np.array(cover_pil)

    print(f"[*] Cover Image       : {cover_path} ({cover_img.shape[1]}x{cover_img.shape[0]}, RGB)")
    print(f"[*] Secret Passphrase : {passphrase}")
    print(f"[*] Decoy Passphrase  : {decoy_passphrase}")

    payload_files = sorted(glob.glob("data/payloads/*"))
    if len(payload_files) < 10:
        print(f"[!] Warning: Found {len(payload_files)} payloads. Expected at least 10.")
    print(f"[*] Found {len(payload_files)} test payloads.")

    vault = GhostVault()
    decoy_bytes = b"Meeting notes: review quarterly budget and team calendar."

    benchmark_rows = []
    last_carrier_img = None
    last_dual_carrier_img = None
    last_payload = None
    last_filename = None

    print("\n--> Running 10 Payload Evaluations (GhostVault Single & Dual-Deniable)...")
    for idx, p_path in enumerate(payload_files, start=1):
        filename = os.path.basename(p_path)
        with open(p_path, "rb") as f:
            payload_data = f.read()

        payload_bytes = len(payload_data)
        payload_bits = payload_bytes * 8
        bpp = payload_bits / (cover_img.shape[0] * cover_img.shape[1] * cover_img.shape[2])

        # 1. Pack (Single mode)
        tracemalloc.start()
        t0 = time.perf_counter()
        carrier_img, audit = vault.pack(
            cover_image=cover_img,
            secret_payload=payload_data,
            secret_passphrase=passphrase,
            secret_filename=filename,
        )
        pack_ms = (time.perf_counter() - t0) * 1000.0
        _, peak_mem = tracemalloc.get_traced_memory()
        tracemalloc.stop()

        # 2. Unpack & Verify
        t1 = time.perf_counter()
        extracted = vault.unpack(carrier_img, passphrase)
        unpack_ms = (time.perf_counter() - t1) * 1000.0
        verified = (extracted.payload_bytes == payload_data and extracted.filename == filename)

        snr_val = calculate_snr(cover_img, carrier_img)

        row = {
            "No": idx,
            "Payload_File": filename,
            "Size_Bytes": payload_bytes,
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
            "Peak_RAM_KB": round(peak_mem / 1024.0, 1),
        }
        benchmark_rows.append(row)

        print(
            f"  [{idx:02d}/10] {filename:<20} | {payload_bytes:>5} B | "
            f"PSNR: {row['PSNR_dB']:>5.2f} dB | SSIM: {row['SSIM']:>8.6f} | "
            f"Stealth: {row['Stealth_Score_%']:>5.1f}% | OK: {verified} | "
            f"Time: {pack_ms + unpack_ms:>6.1f} ms"
        )

        if idx == len(payload_files):
            last_carrier_img = carrier_img
            last_payload = payload_data
            last_filename = filename

            # Also verify dual-deniable mode on the largest payload
            last_dual_carrier_img, dual_audit = vault.pack(
                cover_image=cover_img,
                secret_payload=payload_data,
                secret_passphrase=passphrase,
                secret_filename=filename,
                decoy_payload=decoy_bytes,
                decoy_passphrase=decoy_passphrase,
                decoy_filename="meeting_notes.txt",
            )
            ext_real = vault.unpack(last_dual_carrier_img, passphrase)
            ext_decoy = vault.unpack(last_dual_carrier_img, decoy_passphrase)
            assert ext_real.payload_bytes == payload_data
            assert ext_decoy.payload_bytes == decoy_bytes

            Image.fromarray(last_carrier_img).save(os.path.join(output_dir, "images", "ghost_carrier_single.png"))
            Image.fromarray(last_dual_carrier_img).save(os.path.join(output_dir, "images", "ghost_carrier_dual.png"))
            print(
                f"\n[+] Dual-Deniable verification passed "
                f"(PSNR: {dual_audit['psnr_db']:.2f} dB, Stealth: {dual_audit['stealth_score']}%)"
            )

    df_benchmark = pd.DataFrame(benchmark_rows)
    csv_benchmark_path = os.path.join(output_dir, "reports", "benchmark_10_payloads.csv")
    df_benchmark.to_csv(csv_benchmark_path, index=False)

    print("\n--> Benchmark Table Summary:")
    summary_cols = [
        "No", "Payload_File", "Size_Bytes", "PSNR_dB", "SSIM",
        "Chi2_p_value", "Stealth_Score_%", "Verified", "Pack_Time_ms"
    ]
    print(tabulate(df_benchmark[summary_cols], headers="keys", tablefmt="fancy_grid", showindex=False))

    # 3. Channel Integrity Evaluation under 6 Distortion Types
    print("\n--> Running Channel Integrity Evaluation (Lossless vs Lossy Attacks)...")
    attacks = [
        ("No Attack (Lossless PNG)", lambda img: img.copy()),
        ("JPEG (Q=90)", lambda img: attack_jpeg_compression(img, 90)),
        ("JPEG (Q=75)", lambda img: attack_jpeg_compression(img, 75)),
        ("JPEG (Q=50)", lambda img: attack_jpeg_compression(img, 50)),
        ("Gaussian Noise (var=0.005)", lambda img: attack_gaussian_noise(img, 0.0, 0.005)),
        ("Salt & Pepper (p=0.02)", lambda img: attack_salt_pepper(img, 0.02)),
        ("Cropping (Center 20%)", lambda img: attack_cropping(img, 0.20, "center")),
        ("Median Filter (3x3)", lambda img: attack_median_filter(img, 3)),
        ("Gaussian Blur (r=1.0)", lambda img: attack_gaussian_blur(img, 1.0)),
    ]

    attack_rows = []
    for att_name, att_fn in attacks:
        attacked_img = att_fn(last_carrier_img)
        psnr_att = calculate_psnr(cover_img, attacked_img)
        ssim_att = calculate_ssim(cover_img, attacked_img)

        try:
            ext = vault.unpack(attacked_img, passphrase)
            intact = (ext.payload_bytes == last_payload and ext.filename == last_filename)
            status = "Verified Intact" if intact else "Corrupted"
        except GhostVaultError:
            intact = False
            status = "Rejected (Tamper/Loss)"

        attack_rows.append({
            "Channel_Condition": att_name,
            "PSNR_dB": round(psnr_att, 2) if np.isfinite(psnr_att) else 999.0,
            "SSIM": round(ssim_att, 4),
            "Payload_Intact": intact,
            "AES_GCM_Status": status,
        })
        print(f"  * {att_name:<28} | PSNR: {psnr_att:>5.2f} dB | SSIM: {ssim_att:>6.4f} | Status: {status}")

    df_attacks = pd.DataFrame(attack_rows)
    csv_attacks_path = os.path.join(output_dir, "reports", "channel_integrity_attacks.csv")
    df_attacks.to_csv(csv_attacks_path, index=False)

    print("\n--> Channel Integrity Table:")
    print(tabulate(df_attacks, headers="keys", tablefmt="fancy_grid", showindex=False))

    # 4. Generate Visualizations
    print("\n--> Generating Publication-Quality Plots...")
    generate_plots(df_benchmark, cover_img, last_carrier_img, last_dual_carrier_img, output_dir)

    print(f"\n[+] Benchmark complete! Results saved in '{output_dir}/'")


def generate_plots(
    df_b: pd.DataFrame,
    cover: np.ndarray,
    carrier_single: np.ndarray,
    carrier_dual: np.ndarray,
    output_dir: str,
):
    plt.style.use("seaborn-v0_8-whitegrid" if "seaborn-v0_8-whitegrid" in plt.style.available else "default")

    x_labels = [f"{b} B" if b < 1024 else f"{b // 1024} KB" for b in df_b["Size_Bytes"]]
    x_indices = np.arange(len(x_labels))

    # Plot 1: PSNR & SSIM vs Payload Size
    fig, ax1 = plt.subplots(figsize=(9, 5))
    color1 = "#1f77b4"
    ax1.set_xlabel("Payload Size (Bytes)", fontsize=11, fontweight="bold")
    ax1.set_ylabel("PSNR (dB)", color=color1, fontsize=11, fontweight="bold")
    ax1.plot(x_indices, df_b["PSNR_dB"], color=color1, marker="o", linewidth=2.2, label="PSNR (dB)")
    ax1.tick_params(axis="y", labelcolor=color1)
    ax1.axhline(45.0, color="#d62728", linestyle="--", alpha=0.7, label="Target Threshold (45 dB)")

    ax2 = ax1.twinx()
    color2 = "#2ca02c"
    ax2.set_ylabel("SSIM", color=color2, fontsize=11, fontweight="bold")
    ax2.plot(x_indices, df_b["SSIM"], color=color2, marker="s", linewidth=2.2, linestyle="-.", label="SSIM")
    ax2.tick_params(axis="y", labelcolor=color2)
    ax2.set_ylim(0.99, 1.0005)

    ax1.set_xticks(x_indices)
    ax1.set_xticklabels(x_labels, rotation=30)
    plt.title("GhostShare Visual Fidelity: PSNR & SSIM vs Payload Size", fontsize=12, fontweight="bold", pad=12)
    fig.tight_layout()
    plt.savefig(os.path.join(output_dir, "plots", "plot1_quality_vs_payload.png"), dpi=300)
    plt.close()

    # Plot 2: Anti-Steganalysis Stealth Score & Chi-Square p-value
    fig, ax1 = plt.subplots(figsize=(9, 5))
    color1 = "#9467bd"
    ax1.set_xlabel("Payload Size", fontsize=11, fontweight="bold")
    ax1.set_ylabel("Stealth Safety Score (%)", color=color1, fontsize=11, fontweight="bold")
    ax1.plot(x_indices, df_b["Stealth_Score_%"], color=color1, marker="D", linewidth=2.2)
    ax1.tick_params(axis="y", labelcolor=color1)
    ax1.set_ylim(0, 105)

    ax2 = ax1.twinx()
    color2 = "#ff7f0e"
    ax2.set_ylabel("Chi-Square p-value (LSB Replacement Risk)", color=color2, fontsize=11, fontweight="bold")
    ax2.bar(x_indices, df_b["Chi2_p_value"], width=0.4, color=color2, alpha=0.6)
    ax2.tick_params(axis="y", labelcolor=color2)
    ax2.set_ylim(0, 1.05)

    ax1.set_xticks(x_indices)
    ax1.set_xticklabels(x_labels, rotation=30)
    plt.title("Anti-Steganalysis Audit: Stealth Safety vs Payload Size", fontsize=12, fontweight="bold", pad=12)
    fig.tight_layout()
    plt.savefig(os.path.join(output_dir, "plots", "plot2_stealth_audit.png"), dpi=300)
    plt.close()

    # Plot 3: Execution Time & Memory Usage
    fig, ax1 = plt.subplots(figsize=(9, 5))
    total_time = df_b["Pack_Time_ms"] + df_b["Unpack_Time_ms"]
    color1 = "#17becf"
    ax1.set_xlabel("Payload Size", fontsize=11, fontweight="bold")
    ax1.set_ylabel("Total Processing Time (ms)", color=color1, fontsize=11, fontweight="bold")
    ax1.plot(x_indices, total_time, color=color1, marker="^", linewidth=2.2)
    ax1.tick_params(axis="y", labelcolor=color1)

    ax2 = ax1.twinx()
    color2 = "#e377c2"
    ax2.set_ylabel("Peak RAM (KB)", color=color2, fontsize=11, fontweight="bold")
    ax2.plot(x_indices, df_b["Peak_RAM_KB"], color=color2, marker="o", linewidth=2.0, linestyle=":")
    ax2.tick_params(axis="y", labelcolor=color2)

    ax1.set_xticks(x_indices)
    ax1.set_xticklabels(x_labels, rotation=30)
    plt.title("GhostShare Efficiency: Processing Time & Peak RAM vs Payload", fontsize=12, fontweight="bold", pad=12)
    fig.tight_layout()
    plt.savefig(os.path.join(output_dir, "plots", "plot3_efficiency_complexity.png"), dpi=300)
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

    residual_single = compute_amplified_residual(cover, carrier_single, factor=25.0)
    axs[2].imshow(residual_single)
    axs[2].set_title("Amplified Residual (x25)\nSingle Partition", fontsize=10, fontweight="bold")
    axs[2].axis("off")

    residual_dual = compute_amplified_residual(cover, carrier_dual, factor=25.0)
    axs[3].imshow(residual_dual)
    axs[3].set_title("Amplified Residual (x25)\nDual Deniable (Real+Decoy)", fontsize=10, fontweight="bold")
    axs[3].axis("off")

    fig.suptitle("GhostShare Visual Imperceptibility & Residual Dispersion", fontsize=12, fontweight="bold")
    fig.tight_layout()
    plt.savefig(os.path.join(output_dir, "plots", "plot4_visual_comparison.png"), dpi=300)
    plt.close()


if __name__ == "__main__":
    cover = sys.argv[1] if len(sys.argv) > 1 else "data/covers/lena.png"
    run_benchmark(cover_path=cover)
