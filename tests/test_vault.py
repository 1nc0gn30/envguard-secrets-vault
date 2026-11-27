"""Comprehensive unit tests for EncryptedVault and Canonical Cryptography Engine (vault.py)."""

import base64
from pathlib import Path

import pytest

from envguard_secrets_vault.mcp_server import (
    PBKDF2_ITERATIONS,
    PBKDF2_MAX_ITERATIONS,
    PBKDF2_MIN_ITERATIONS,
    vault_decrypt,
    vault_encrypt,
)
from envguard_secrets_vault.vault import (
    ARMOR_FOOTER,
    ARMOR_HEADER,
    AuthenticationError,
    EncryptedVault,
    InvalidPayloadError,
)


class TestVaultEncryptionDecryption:
    @pytest.fixture
    def vault(self):
        # Minimum allowed secure bound (100,000) for fast unit test execution
        return EncryptedVault(iterations=PBKDF2_MIN_ITERATIONS)

    def test_default_iterations_is_owasp_600k(self):
        default_vault = EncryptedVault()
        assert default_vault.iterations == 600_000 == PBKDF2_ITERATIONS

    def test_roundtrip_basic_env(self, vault: EncryptedVault):
        sample_env = (
            "OPENAI_API_KEY=sk-proj-supersecretkey1234567890\n"
            "DATABASE_URL=postgresql://user:pass@localhost:5432/production\n"
            "PORT=8080\n"
        )
        password = "CorrectHorseBatteryStaple#2026!"

        armored = vault.encrypt_env(sample_env, password)
        assert ARMOR_HEADER in armored
        assert ARMOR_FOOTER in armored
        assert "cipher: AES-256-CTR-HMAC-SHA256" in armored

        decrypted = vault.decrypt_env(armored, password)
        assert decrypted == sample_env

        # Cross-compatibility with canonical mcp_server.vault_decrypt
        mcp_dec = vault_decrypt(armored, password)
        assert mcp_dec["decrypted_content"] == sample_env

    def test_cross_compat_from_mcp_vault_encrypt(self, vault: EncryptedVault):
        sample_env = "REDIS_URL=redis://localhost:6379/0\n"
        password = "CrossCompatPassword!99"
        mcp_enc = vault_encrypt(sample_env, password, iterations=PBKDF2_MIN_ITERATIONS)
        assert vault.decrypt_env(mcp_enc["vault_armor"], password) == sample_env

    def test_roundtrip_unicode_and_emojis(self, vault: EncryptedVault):
        complex_text = "APP_NAME=EnvGuard\nWELCOME_MSG=Bonjour le monde!\nCJK_KEY=秘密鍵\n"
        password = "Pä$$wörd_2026"

        armored = vault.encrypt_env(complex_text, password)
        decrypted = vault.decrypt_env(armored, password)
        assert decrypted == complex_text

    def test_roundtrip_empty_string(self, vault: EncryptedVault):
        armored = vault.encrypt_env("", "pass123")
        decrypted = vault.decrypt_env(armored, "pass123")
        assert decrypted == ""

    def test_empty_password_raises_value_error(self, vault: EncryptedVault):
        with pytest.raises(ValueError):
            vault.encrypt_env("KEY=VAL", "")
        with pytest.raises(ValueError):
            vault.decrypt_env("some_payload", "")

    def test_iteration_bounds_guard(self):
        with pytest.raises(ValueError):
            EncryptedVault(iterations=500)
        with pytest.raises(ValueError):
            EncryptedVault(iterations=PBKDF2_MIN_ITERATIONS - 1)
        with pytest.raises(ValueError):
            EncryptedVault(iterations=PBKDF2_MAX_ITERATIONS + 1)

    def test_randomized_nonces_and_salts(self, vault: EncryptedVault):
        plain = "SECRET=identical_value"
        passw = "my_password"

        armored1 = vault.encrypt_env(plain, passw)
        armored2 = vault.encrypt_env(plain, passw)
        assert armored1 != armored2


class TestVaultAuthenticationAndTamperResistance:
    @pytest.fixture
    def vault(self):
        return EncryptedVault(iterations=PBKDF2_MIN_ITERATIONS)

    def test_wrong_password_raises_authentication_error(self, vault: EncryptedVault):
        armored = vault.encrypt_env("SECRET=val", "correct_pass")
        with pytest.raises(AuthenticationError):
            vault.decrypt_env(armored, "wrong_pass")

    def test_tampered_ciphertext_raises_authentication_error(self, vault: EncryptedVault):
        armored = vault.encrypt_env("SECRET=val", "my_pass")
        lines = armored.splitlines()
        payload_idx = lines.index("payload:") + 1
        b64_ct = "".join(lines[payload_idx:-1])
        ct = bytearray(base64.b64decode(b64_ct))
        ct[0] ^= 0xFF
        tampered_b64 = base64.b64encode(bytes(ct)).decode("ascii")
        tampered = "\n".join(lines[:payload_idx] + [tampered_b64, lines[-1]]) + "\n"

        with pytest.raises(AuthenticationError):
            vault.decrypt_env(tampered, "my_pass")

    def test_tampered_hmac_raises_authentication_error(self, vault: EncryptedVault):
        armored = vault.encrypt_env("SECRET=val", "my_pass")
        lines = armored.splitlines()
        for i, ln in enumerate(lines):
            if ln.startswith("hmac: "):
                h = ln.split(": ", 1)[1]
                flipped = ("0" if h[0] != "0" else "1") + h[1:]
                lines[i] = f"hmac: {flipped}"
                break
        with pytest.raises(AuthenticationError):
            vault.decrypt_env("\n".join(lines) + "\n", "my_pass")

    def test_invalid_envelope_raises_invalid_payload_error(self, vault: EncryptedVault):
        with pytest.raises(InvalidPayloadError):
            vault.decrypt_env("random garbage that is not armored", "pass")

    def test_tampered_iterations_raises_authentication_error(self, vault: EncryptedVault):
        armored = vault.encrypt_env("SECRET=val", "my_pass")
        tampered = armored.replace(f"iterations: {PBKDF2_MIN_ITERATIONS}", "iterations: 150000")
        with pytest.raises(AuthenticationError):
            vault.decrypt_env(tampered, "my_pass")

    def test_out_of_bounds_iterations_raises_invalid_payload_error(self, vault: EncryptedVault):
        armored = vault.encrypt_env("SECRET=val", "my_pass")
        tampered_low = armored.replace(f"iterations: {PBKDF2_MIN_ITERATIONS}", "iterations: 100")
        with pytest.raises(InvalidPayloadError):
            vault.decrypt_env(tampered_low, "my_pass")

        tampered_high = armored.replace(f"iterations: {PBKDF2_MIN_ITERATIONS}", "iterations: 99999999")
        with pytest.raises(InvalidPayloadError):
            vault.decrypt_env(tampered_high, "my_pass")


class TestVaultFileOperations:
    def test_encrypt_and_decrypt_file(self, tmp_path: Path):
        vault = EncryptedVault(iterations=PBKDF2_MIN_ITERATIONS)

        src_file = tmp_path / ".env"
        enc_file = tmp_path / ".env.vault"
        dec_file = tmp_path / ".env.decrypted"

        original_content = "API_KEY=sk-proj-filetest123456\nPORT=3000\n"
        src_file.write_text(original_content, encoding="utf-8")

        vault.encrypt_file(src_file, enc_file, "file_password_123")
        assert enc_file.is_file()
        assert ARMOR_HEADER in enc_file.read_text(encoding="utf-8")

        decrypted = vault.decrypt_file(enc_file, dec_file, "file_password_123")
        assert decrypted == original_content
        assert dec_file.read_text(encoding="utf-8") == original_content

        decrypted_only = vault.decrypt_file(enc_file, None, "file_password_123")
        assert decrypted_only == original_content

    def test_large_payload_roundtrip(self):
        vault = EncryptedVault(iterations=PBKDF2_MIN_ITERATIONS)
        lines = [f"KEY_{i}={'a' * 50}_{i}" for i in range(400)]
        large_env = "\n".join(lines) + "\n"

        armored = vault.encrypt_env(large_env, "strong_password_2026")
        decrypted = vault.decrypt_env(armored, "strong_password_2026")
        assert decrypted == large_env
