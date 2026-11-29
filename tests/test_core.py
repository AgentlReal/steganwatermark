"""
Unit and Integration Tests for GhostShare Core Modules (Steganography + Cryptography).
"""

import unittest
import numpy as np

from core.crypto import encrypt_payload, decrypt_payload
from core.metrics import (
    calculate_psnr,
    calculate_ssim,
    calculate_mse,
    calculate_snr,
    calculate_ber,
    calculate_capacity,
)
from core.attacks import (
    attack_jpeg_compression,
    attack_gaussian_noise,
    attack_salt_pepper,
    attack_cropping,
    attack_median_filter,
    attack_gaussian_blur,
)
from core.steganalysis import chi_square_steganalysis
from core.vault import GhostVault, GhostVaultError


class TestGhostShareCore(unittest.TestCase):

    def setUp(self):
        # Deterministic natural-gradient synthetic cover image (256x256 RGB)
        x = np.linspace(0, 12, 256)
        y = np.linspace(0, 12, 256)
        xx, yy = np.meshgrid(x, y)
        base = (120 + 45 * np.sin(xx) * np.cos(yy)).astype(np.uint8)
        self.cover_img = np.stack([base, base, base], axis=-1)

        self.passphrase = "SecretP@ssw0rd2026!"
        self.test_payload = b"Testing GhostShare payload with AES-256-GCM encryption."

    def test_crypto_roundtrip(self):
        encrypted = encrypt_payload(self.test_payload, self.passphrase)
        self.assertNotEqual(encrypted, self.test_payload)
        decrypted = decrypt_payload(encrypted, self.passphrase)
        self.assertEqual(decrypted, self.test_payload)

    def test_crypto_tamper_detection(self):
        encrypted = bytearray(encrypt_payload(self.test_payload, self.passphrase))
        encrypted[-1] ^= 0xFF
        with self.assertRaises(ValueError):
            decrypt_payload(bytes(encrypted), self.passphrase)

    def test_crypto_wrong_passphrase(self):
        encrypted = encrypt_payload(self.test_payload, self.passphrase)
        with self.assertRaises(ValueError):
            decrypt_payload(encrypted, "WrongPassword!")

    def test_metrics_computations(self):
        self.assertEqual(calculate_mse(self.cover_img, self.cover_img), 0.0)
        self.assertEqual(calculate_psnr(self.cover_img, self.cover_img), float("inf"))
        self.assertEqual(calculate_snr(self.cover_img, self.cover_img), float("inf"))
        self.assertAlmostEqual(calculate_ssim(self.cover_img, self.cover_img), 1.0, places=4)
        self.assertEqual(calculate_ber(self.test_payload, self.test_payload), 0.0)

        cap = calculate_capacity(self.cover_img.shape)
        self.assertEqual(cap["total_pixels"], 256 * 256)
        self.assertEqual(cap["channels"], 3)

    def test_attack_functions_stability(self):
        self.assertEqual(attack_jpeg_compression(self.cover_img, quality=50).shape, self.cover_img.shape)
        self.assertEqual(attack_gaussian_noise(self.cover_img, variance=0.01).shape, self.cover_img.shape)
        self.assertEqual(attack_salt_pepper(self.cover_img, prob=0.02).shape, self.cover_img.shape)
        self.assertEqual(attack_cropping(self.cover_img, crop_ratio=0.2).shape, self.cover_img.shape)
        self.assertEqual(attack_median_filter(self.cover_img, kernel_size=3).shape, self.cover_img.shape)
        self.assertEqual(attack_gaussian_blur(self.cover_img, radius=1.0).shape, self.cover_img.shape)

    def test_steganalysis_chi_square(self):
        res = chi_square_steganalysis(self.cover_img)
        self.assertIn("chi2_stat", res)
        self.assertIn("p_value", res)
        self.assertIn("detection_confidence", res)

    def test_odd_dimensions_handling(self):
        # Verify GhostVault handles arbitrary odd image dimensions cleanly (no DWT even restriction)
        x = np.linspace(0, 10, 129)
        y = np.linspace(0, 10, 127)
        xx, yy = np.meshgrid(x, y)
        pattern = (110 + 40 * np.sin(xx) * np.cos(yy)).astype(np.uint8)
        odd_img = np.stack([pattern, pattern, pattern], axis=-1)

        vault = GhostVault()
        carrier, audit = vault.pack(
            cover_image=odd_img,
            secret_payload=self.test_payload,
            secret_passphrase=self.passphrase,
            secret_filename="odd_test.txt",
        )
        self.assertEqual(carrier.shape, odd_img.shape)
        self.assertGreater(audit["psnr_db"], 45.0)
        self.assertEqual(audit["max_pixel_delta"], 1)

        extracted = vault.unpack(carrier, self.passphrase)
        self.assertEqual(extracted.filename, "odd_test.txt")
        self.assertEqual(extracted.payload_bytes, self.test_payload)

    def test_lossy_jpeg_rejected_by_auth(self):
        vault = GhostVault()
        carrier, _ = vault.pack(
            cover_image=self.cover_img,
            secret_payload=self.test_payload,
            secret_passphrase=self.passphrase,
            secret_filename="secret.txt",
        )
        corrupted = attack_jpeg_compression(carrier, quality=75)
        with self.assertRaises(GhostVaultError):
            vault.unpack(corrupted, self.passphrase)


if __name__ == "__main__":
    unittest.main()
