"""
Unified Benchmark & Evaluation Suite for GhostShare (Steganography + Cryptography).

Supports both built-in datasets:
  - 'input' (default): input/cover.png + input/payloads/ (auto-generated if missing)
  - 'data':            data/covers/lena.png + data/payloads/
Or custom paths via --cover and --payloads-dir.

Evaluates:
1. Progressive payloads using GhostVault (single & dual-deniable modes).
2. Imperceptibility metrics (PSNR, SSIM, MSE, SNR, Max Pixel Delta).
3. Cryptographic authentication & integrity (AES-256-GCM + Ghost Envelope).
4. Computational complexity (Packing/Unpacking time, Peak RAM).
5. Anti-steganalysis security (Chi-Square p-value, Stealth Safety Score).
6. Channel integrity under 9 lossless/lossy conditions (JPEG, noise, crop, filter, blur).
7. Exports CSV summaries, Markdown report, carrier PNGs, and 4 publication-ready plots.
"""

import argparse
import os
import sys
import tempfile
import time
import tracemalloc
from typing import Dict, List, Tuple

import matplotlib
os.environ.setdefault("MPLCONFIGDIR", tempfile.gettempdir())
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np
import pandas as pd
from PIL import Image
from tabulate import tabulate

from core.anti_steganalysis import compute_amplified_residual
from core.attacks import (
    attack_cropping,
    attack_gaussian_blur,
    attack_gaussian_noise,
    attack_jpeg_compression,
    attack_median_filter,
    attack_salt_pepper,
)
from core.crypto import PBKDF2_ITERATIONS, derive_key
from core.metrics import calculate_psnr, calculate_snr, calculate_ssim
from core.vault import GhostVault, GhostVaultError

DATASET_DEFAULTS = {
    "input": ("input/cover.png", "input/payloads"),
    "data": ("data/covers/lena.png", "data/payloads"),
}


def parse_arguments() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Unified GhostShare Steganography & Cryptography Benchmark & Evaluation."
    )
    parser.add_argument(
        "--dataset",
        choices=["input", "data"],
        default="input",
        help="Preset dataset to evaluate (default: input).",
    )
    parser.add_argument("--cover", "-c", default=None, help="Custom cover image path (overrides --dataset).")
    parser.add_argument("--payloads-dir", "-p", default=None, help="Custom payloads directory (overrides --dataset).")
    parser.add_argument("--output-dir", "-o", default="output", help="Directory for carrier PNGs (default: output/).")
    parser.add_argument(
        "--metrics-dir", "-m", default="metric_result", help="Directory for CSV, Markdown, and plots (default: metric_result/)."
    )
    parser.add_argument("--passphrase", default="Aria2026SecureKey!", help="Secret passphrase for AES-256-GCM.")
    parser.add_argument("--decoy-passphrase", default="InnocentDecoy2026!", help="Decoy passphrase for dual-deniable check.")
    return parser.parse_args()


def _prepare_cover_and_payloads(
    dataset: str,
    cover_override: str,
    payloads_override: str,
) -> Tuple[str, np.ndarray, List[str]]:
    default_cover, default_payloads = DATASET_DEFAULTS[dataset]
    cover_path = cover_override or default_cover
    payloads_dir = payloads_override or default_payloads

    if dataset == "input" and cover_override is None and payloads_override is None:
        if not os.path.exists(cover_path) or not os.path.exists(payloads_dir) or not os.listdir(payloads_dir):
            print("[*] Generating missing sample inputs in 'input/'...")
            from scripts.generate_sample_inputs import generate_inputs
            generate_inputs()

    if not os.path.exists(cover_path):
        print(f"[-] Error: Cover image not found: {cover_path}", file=sys.stderr)
        sys.exit(1)
    if not os.path.isdir(payloads_dir):
        print(f"[-] Error: Payloads directory not found: {payloads_dir}", file=sys.stderr)
        sys.exit(1)

    payload_files = sorted(
        [
            os.path.join(payloads_dir, f)
            for f in os.listdir(payloads_dir)
            if os.path.isfile(os.path.join(payloads_dir, f))
        ],
        key=lambda p: os.path.getsize(p),
    )
    if not payload_files:
        print(f"[-] Error: No payload files found in {payloads_dir}", file=sys.stderr)
        sys.exit(1)

    max_payload_bytes = max(os.path.getsize(p) for p in payload_files)
    needed_bits = (max_payload_bytes + 128) * 8

    cover_pil = Image.open(cover_path).convert("RGB")
    w, h = cover_pil.size
    if needed_bits > w * h * 3:
        needed_side = int(np.ceil(np.sqrt(needed_bits / 3.0)))
        target_side = 1024 if needed_side <= 1024 else int(np.ceil(needed_side / 64.0) * 64)
        print(f"[*] Auto-scaling cover resolution from {w}x{h} to {target_side}x{target_side} for payload capacity...")
        cover_pil = cover_pil.resize((target_side, target_side), Image.Resampling.LANCZOS)

    return cover_path, np.array(cover_pil), payload_files


def _evaluate_payloads(
    vault: GhostVault,
    cover_np: np.ndarray,
    payload_files: List[str],
    passphrase: str,
    decoy_passphrase: str,
    output_dir: str,
) -> Tuple[List[Dict], np.ndarray, np.ndarray, bytes, str]:
    rows = []
    last_carrier = None
    last_dual = None
    last_bytes = b""
    last_name = ""
    total_elements = cover_np.shape[0] * cover_np.shape[1] * cover_np.shape[2]
    max_single_bytes = max(1, vault.get_capacity_info(cover_np.shape)["single_payload_max_bytes"])

    for idx, p_path in enumerate(payload_files, start=1):
        filename = os.path.basename(p_path)
        with open(p_path, "rb") as f:
            payload_data = f.read()

        payload_bytes = len(payload_data)
        payload_bits = payload_bytes * 8
        bpp = payload_bits / total_elements
        cap_usage_pct = (payload_bytes / max_single_bytes) * 100.0

        tracemalloc.start()
        t0 = time.perf_counter()
        carrier_img, audit = vault.pack(
            cover_image=cover_np,
            secret_payload=payload_data,
            secret_passphrase=passphrase,
            secret_filename=filename,
        )
        pack_ms = (time.perf_counter() - t0) * 1000.0
        _, peak_mem = tracemalloc.get_traced_memory()
        tracemalloc.stop()

        t1 = time.perf_counter()
        extracted = vault.unpack(carrier_img, passphrase)
        unpack_ms = (time.perf_counter() - t1) * 1000.0
        verified = (extracted.payload_bytes == payload_data and extracted.filename == filename)

        snr_val = calculate_snr(cover_np, carrier_img)

        out_photo_path = os.path.join(output_dir, f"ghost_carrier_payload_{idx:02d}.png")
        Image.fromarray(carrier_img).save(out_photo_path, format="PNG", optimize=False)

        total_time_ms = pack_ms + unpack_ms
        rows.append({
            "No": idx,
            "Payload_File": filename,
            "Size_Bytes": payload_bytes,
            "Size_Bits": payload_bits,
            "Capacity_bpp": round(bpp, 5),
            "Capacity_Usage_%": round(cap_usage_pct, 2),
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
        })

        print(
            f"  [{idx:02d}/{len(payload_files):02d}] {filename:<34} | {payload_bytes:>6} B | "
            f"PSNR: {rows[-1]['PSNR_dB']:>5.2f} dB | SSIM: {rows[-1]['SSIM']:>8.6f} | "
            f"Stealth: {rows[-1]['Stealth_Score_%']:>5.1f}% | OK: {verified} | "
            f"Time: {total_time_ms:>6.1f} ms"
        )

        if idx == len(payload_files):
            last_carrier = carrier_img
            last_bytes = payload_data
            last_name = filename

            Image.fromarray(last_carrier).save(
                os.path.join(output_dir, "latest_ghost_carrier.png"), format="PNG", optimize=False
            )

            decoy_bytes = b"Innocent field note: weather clear, supply check complete."
            last_dual, dual_audit = vault.pack(
                cover_image=cover_np,
                secret_payload=payload_data,
                secret_passphrase=passphrase,
                secret_filename=filename,
                decoy_payload=decoy_bytes,
                decoy_passphrase=decoy_passphrase,
                decoy_filename="field_note.txt",
            )
            ext_real = vault.unpack(last_dual, passphrase)
            ext_decoy = vault.unpack(last_dual, decoy_passphrase)
            assert ext_real.payload_bytes == payload_data
            assert ext_decoy.payload_bytes == decoy_bytes
            Image.fromarray(last_dual).save(
                os.path.join(output_dir, "latest_ghost_carrier_dual.png"), format="PNG", optimize=False
            )
            print(
                f"\n[+] Dual-Deniable verification passed "
                f"(PSNR: {dual_audit['psnr_db']:.2f} dB, Stealth: {dual_audit['stealth_score']}%)"
            )

    return rows, last_carrier, last_dual, last_bytes, last_name


def _evaluate_channel_integrity(
    vault: GhostVault,
    cover_np: np.ndarray,
    carrier_np: np.ndarray,
    expected_bytes: bytes,
    expected_filename: str,
    passphrase: str,
) -> List[Dict]:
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
        att_img = att_fn(carrier_np)
        att_psnr = calculate_psnr(cover_np, att_img)
        att_ssim = calculate_ssim(cover_np, att_img)

        try:
            ext = vault.unpack(att_img, passphrase)
            intact = (ext.payload_bytes == expected_bytes and ext.filename == expected_filename)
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

    return attack_rows


def _evaluate_bruteforce_resistance(
    vault: GhostVault,
    carrier_np: np.ndarray,
    num_guesses: int = 10,
) -> Tuple[List[Dict], Dict[str, float]]:
    """
    Measures resistance against online/offline passphrase brute-force attacks:
    1. Verifies rejection of wrong passphrases via GhostVault.unpack().
    2. Measures PBKDF2-HMAC-SHA256 (100,000 iterations) throughput and projects keyspace effort.
    """
    wrong_passwords = [f"WrongGuess_{i:02d}!" for i in range(1, num_guesses + 1)]
    rejected_count = 0

    t0 = time.perf_counter()
    for guess in wrong_passwords:
        try:
            vault.unpack(carrier_np, guess)
        except GhostVaultError:
            rejected_count += 1
    unpack_elapsed_s = time.perf_counter() - t0

    # Measure raw PBKDF2 KDF cost (100,000 iterations per candidate)
    salt = b"\x00" * 16
    t1 = time.perf_counter()
    for guess in wrong_passwords:
        derive_key(guess, salt)
    kdf_elapsed_s = time.perf_counter() - t1

    avg_unpack_ms = (unpack_elapsed_s / num_guesses) * 1000.0
    avg_kdf_ms = (kdf_elapsed_s / num_guesses) * 1000.0
    kdf_rate_per_sec = num_guesses / kdf_elapsed_s if kdf_elapsed_s > 0 else 0.0

    def _format_duration(seconds: float) -> str:
        if seconds < 60:
            return f"{seconds:.1f} sec"
        if seconds < 3600:
            return f"{seconds / 60:.1f} min"
        if seconds < 86400:
            return f"{seconds / 3600:.1f} hours"
        days = seconds / 86400
        if days < 365.25:
            return f"{days:.1f} days"
        years = days / 365.25
        return f"{years:.2e} years" if years > 1e6 else f"{years:,.1f} years"

    keyspaces = [
        ("6-char lowercase (26^6)", 26 ** 6),
        ("8-char alphanumeric (62^8)", 62 ** 8),
        ("12-char mixed ASCII (94^12)", 94 ** 12),
    ]

    rows = []
    for label, space in keyspaces:
        # Average brute-force search checks half the keyspace
        est_seconds = (0.5 * space) / kdf_rate_per_sec if kdf_rate_per_sec > 0 else float("inf")
        rows.append({
            "Keyspace_Profile": label,
            "Total_Combinations": f"{space:.2e}",
            "KDF_Iterations": PBKDF2_ITERATIONS,
            "KDF_Rate_Guesses_per_Sec": round(kdf_rate_per_sec, 2),
            "Avg_Unpack_Reject_ms": round(avg_unpack_ms, 2),
            "Est_50pct_Search_Time_SingleCore": _format_duration(est_seconds),
        })

    stats = {
        "tested_wrong_guesses": num_guesses,
        "rejected_count": rejected_count,
        "avg_unpack_reject_ms": round(avg_unpack_ms, 2),
        "avg_kdf_ms": round(avg_kdf_ms, 2),
        "kdf_rate_per_sec": round(kdf_rate_per_sec, 2),
    }
    print(
        f"  * Tested {num_guesses} wrong passphrases -> Rejected: {rejected_count}/{num_guesses} "
        f"| Avg Unpack Reject: {stats['avg_unpack_reject_ms']:.2f} ms "
        f"| PBKDF2 Rate: {stats['kdf_rate_per_sec']:.2f} guesses/sec"
    )
    return rows, stats


def _generate_plots(
    df_b: pd.DataFrame,
    cover: np.ndarray,
    carrier_single: np.ndarray,
    carrier_dual: np.ndarray,
    metrics_dir: str,
) -> None:
    plt.style.use("seaborn-v0_8-whitegrid" if "seaborn-v0_8-whitegrid" in plt.style.available else "default")

    x_labels = [f"{b} B" if b < 1024 else f"{b // 1024} KB" for b in df_b["Size_Bytes"]]
    x_indices = np.arange(len(x_labels))

    # Plot 1: PSNR & SSIM vs Payload Size
    fig, ax1 = plt.subplots(figsize=(9, 5))
    color1 = "#1f77b4"
    ax1.set_xlabel("Payload Size (Bytes)", fontsize=11, fontweight="bold")
    ax1.set_ylabel("PSNR (dB)", color=color1, fontsize=11, fontweight="bold")
    ax1.plot(x_indices, df_b["PSNR_dB"], color=color1, marker="o", linewidth=2.2)
    ax1.tick_params(axis="y", labelcolor=color1)
    ax1.axhline(45.0, color="#d62728", linestyle="--", alpha=0.7, label="Target Threshold (45 dB)")

    ax2 = ax1.twinx()
    color2 = "#2ca02c"
    ax2.set_ylabel("SSIM", color=color2, fontsize=11, fontweight="bold")
    ax2.plot(x_indices, df_b["SSIM"], color=color2, marker="s", linewidth=2.2, linestyle="-.")
    ax2.tick_params(axis="y", labelcolor=color2)
    ax2.set_ylim(0.99, 1.0005)

    ax1.set_xticks(x_indices)
    ax1.set_xticklabels(x_labels, rotation=30)
    plt.title("GhostShare Visual Fidelity: PSNR & SSIM vs Payload Size", fontsize=12, fontweight="bold", pad=12)
    fig.tight_layout()
    plt.savefig(os.path.join(metrics_dir, "plot1_quality_psnr_ssim.png"), dpi=300)
    plt.close()

    # Plot 2: Stealth Score & Chi-Square p-value
    fig, ax1 = plt.subplots(figsize=(9, 5))
    color1 = "#9467bd"
    ax1.set_xlabel("Payload Size", fontsize=11, fontweight="bold")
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
    plt.title("Anti-Steganalysis Audit: Stealth Safety & Chi-Square vs Payload", fontsize=12, fontweight="bold", pad=12)
    fig.tight_layout()
    plt.savefig(os.path.join(metrics_dir, "plot2_stealth_audit.png"), dpi=300)
    plt.close()

    # Plot 3: Execution Time & Memory Usage
    fig, ax1 = plt.subplots(figsize=(9, 5))
    color1 = "#17becf"
    ax1.set_xlabel("Payload Size", fontsize=11, fontweight="bold")
    ax1.set_ylabel("Total Processing Time (ms)", color=color1, fontsize=11, fontweight="bold")
    ax1.plot(x_indices, df_b["Total_Time_ms"], color=color1, marker="^", linewidth=2.2)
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

    axs[2].imshow(compute_amplified_residual(cover, carrier_single, factor=25.0))
    axs[2].set_title("Amplified Residual (x25)\nSingle Mode", fontsize=10, fontweight="bold")
    axs[2].axis("off")

    axs[3].imshow(compute_amplified_residual(cover, carrier_dual, factor=25.0))
    axs[3].set_title("Amplified Residual (x25)\nDual Deniable Mode", fontsize=10, fontweight="bold")
    axs[3].axis("off")

    fig.suptitle("GhostShare Visual Comparison and Imperceptibility Verification", fontsize=12, fontweight="bold")
    fig.tight_layout()
    plt.savefig(os.path.join(metrics_dir, "plot4_visual_comparison.png"), dpi=300)
    plt.close()


def run_benchmark() -> None:
    args = parse_arguments()

    os.makedirs(args.output_dir, exist_ok=True)
    os.makedirs(args.metrics_dir, exist_ok=True)

    cover_path, cover_np, payload_files = _prepare_cover_and_payloads(
        args.dataset, args.cover, args.payloads_dir
    )

    print("=" * 80)
    print("      GHOSTSHARE BENCHMARK & METRIC EVALUATION SUITE")
    print("=" * 80)
    print(f"[*] Dataset Mode      : {args.dataset}")
    print(f"[*] Cover Image       : {cover_path} ({cover_np.shape[1]}x{cover_np.shape[0]}, RGB)")
    print(f"[*] Payloads Count    : {len(payload_files)}")
    print(f"[*] Output Carriers   : {args.output_dir}/")
    print(f"[*] Metric Results    : {args.metrics_dir}/")

    vault = GhostVault()
    cap_info = vault.get_capacity_info(cover_np.shape)
    print(
        f"[*] Max Usable Capacity: Single = {cap_info['single_payload_max_bytes']:,} B "
        f"({cap_info['single_payload_max_bytes'] / 1024:.1f} KB) | "
        f"Dual = {cap_info['dual_payload_max_bytes_each']:,} B each "
        f"({cap_info['dual_payload_max_bytes_each'] / 1024:.1f} KB)"
    )

    print("\n--> [1/4] Running Payload Packing, Unpacking & Forensic Audit...")
    benchmark_rows, last_carrier, last_dual, last_bytes, last_name = _evaluate_payloads(
        vault, cover_np, payload_files, args.passphrase, args.decoy_passphrase, args.output_dir
    )

    print("\n--> [2/4] Running Channel Integrity Evaluations (Lossless vs Lossy Distortions)...")
    attack_rows = _evaluate_channel_integrity(
        vault, cover_np, last_carrier, last_bytes, last_name, args.passphrase
    )

    print("\n--> [3/4] Running Brute-Force & PBKDF2 Key-Derivation Security Benchmark...")
    bf_rows, bf_stats = _evaluate_bruteforce_resistance(vault, last_carrier, num_guesses=10)

    print("\n--> [4/4] Exporting Tables (CSV/Markdown) and Plots (.png)...")
    df_bench = pd.DataFrame(benchmark_rows)
    df_att = pd.DataFrame(attack_rows)
    df_bf = pd.DataFrame(bf_rows)

    df_bench.to_csv(os.path.join(args.metrics_dir, "benchmark_metrics.csv"), index=False)
    df_att.to_csv(os.path.join(args.metrics_dir, "channel_integrity_attacks.csv"), index=False)
    df_bf.to_csv(os.path.join(args.metrics_dir, "security_bruteforce.csv"), index=False)

    report_md_path = os.path.join(args.metrics_dir, "summary_report.md")
    with open(report_md_path, "w", encoding="utf-8") as f:
        f.write("# 📊 Laporan Evaluasi GhostShare (Steganografi + Kriptografi)\n\n")
        f.write(f"- **Cover Photo**: `{cover_path}` ({cover_np.shape[1]}x{cover_np.shape[0]})\n")
        f.write(f"- **Jumlah Payload**: {len(payload_files)} file\n")
        f.write(
            f"- **Kapasitas Maksimum Media**: Single Mode = `{cap_info['single_payload_max_bytes']:,}` bytes "
            f"(`{cap_info['single_payload_max_bytes'] / 1024:.1f} KB`) | "
            f"Dual Deniable Mode = `{cap_info['dual_payload_max_bytes_each']:,}` bytes/slot "
            f"(`{cap_info['dual_payload_max_bytes_each'] / 1024:.1f} KB`)\n"
        )
        f.write("- **Arsitektur**: PRNG-LSB Matching (±1) + AES-256-GCM + Ghost Envelope + Plausible Deniability\n\n")
        f.write("## 1. Tabel Evaluasi Payload\n\n")
        f.write(df_bench.to_markdown(index=False))
        f.write("\n\n## 2. Tabel Integritas Kanal (Lossless vs Distorsi Lossy)\n\n")
        f.write(df_att.to_markdown(index=False))
        f.write("\n\n## 3. Uji Keamanan Brute-Force & Biaya KDF (PBKDF2-HMAC-SHA256 100.000 Iterasi)\n\n")
        f.write(
            f"- **Penolakan Sandi Salah (`GhostVault.unpack`)**: `{bf_stats['rejected_count']}/{bf_stats['tested_wrong_guesses']}` ditolak "
            f"(rata-rata `{bf_stats['avg_unpack_reject_ms']:.2f} ms/percobaan`)\n"
        )
        f.write(f"- **Throughput KDF Single-Core**: `{bf_stats['kdf_rate_per_sec']:.2f}` tebakan/detik (`{bf_stats['avg_kdf_ms']:.2f} ms/tebakan`)\n\n")
        f.write(df_bf.to_markdown(index=False))
        f.write("\n")

    _generate_plots(df_bench, cover_np, last_carrier, last_dual, args.metrics_dir)

    summary_cols = [
        "No", "Payload_File", "Size_Bytes", "Capacity_Usage_%", "PSNR_dB", "SSIM",
        "Chi2_p_value", "Stealth_Score_%", "Verified", "Total_Time_ms",
    ]
    print("\n--> Benchmark Summary:")
    print(tabulate(df_bench[summary_cols], headers="keys", tablefmt="fancy_grid", showindex=False))
    print("\n--> Channel Integrity Summary:")
    print(tabulate(df_att, headers="keys", tablefmt="fancy_grid", showindex=False))
    print("\n--> Brute-Force Resistance Summary:")
    print(tabulate(df_bf, headers="keys", tablefmt="fancy_grid", showindex=False))
    print(f"\n[+] Done! Carriers saved in '{args.output_dir}/' and reports/plots in '{args.metrics_dir}/'.")


if __name__ == "__main__":
    run_benchmark()
