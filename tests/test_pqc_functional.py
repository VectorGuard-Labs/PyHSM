# Copyright (c) 2026 VectorGuard Labs (Pavon Dunbar)
# SPDX-License-Identifier: AGPL-3.0-or-later

"""Functional tests for PQC provider integration.

Tests that require liboqs-python are skipped unless the optional provider
is installed. Provider-independent tests always run.
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

from hsm import PyHSM
from hsm.pqc_provider import (
    ALL_PQC_IDENTIFIERS,
    ML_DSA_IDENTIFIERS,
    ML_KEM_IDENTIFIERS,
    SLH_DSA_IDENTIFIERS,
    PQCError,
    PQCProviderNotFoundError,
    PQCUnsupportedError,
    ProviderRegistry,
    get_registry,
)

PASSWORD = "test-password-secure-123"

try:
    import oqs  # noqa: F401
    HAS_LIBOQS = True
except ImportError:
    HAS_LIBOQS = False

requires_liboqs = pytest.mark.skipif(
    not HAS_LIBOQS,
    reason="liboqs-python is not installed (optional PQC dependency)",
)


@pytest.fixture()
def hsm(tmp_path: Path):
    with PyHSM(
        storage_path=str(tmp_path / "pqc-keystore.enc"),
        master_password=PASSWORD,
        session_timeout_s=0,
    ) as instance:
        yield instance


@pytest.fixture(scope="module")
def initialized_provider():
    """Initialize liboqs once per module; avoid repeated native setup."""
    from hsm.pqc_provider import initialize_pqc_providers
    return initialize_pqc_providers()


# ---------------------------------------------------------------------------
# Provider-independent tests
# ---------------------------------------------------------------------------

class TestPQCProviderLoading:
    def test_all_18_identifiers_present(self):
        assert len(ALL_PQC_IDENTIFIERS) == 18
        assert len(ML_KEM_IDENTIFIERS) == 3
        assert len(ML_DSA_IDENTIFIERS) == 3
        assert len(SLH_DSA_IDENTIFIERS) == 12

    def test_liboqs_absent_returns_empty(self, monkeypatch):
        import importlib.util
        from hsm.pqc_provider import initialize_pqc_providers

        monkeypatch.setattr(importlib.util, "find_spec", lambda name: None)
        assert initialize_pqc_providers() == {}

    def test_manual_registry_roundtrip(self):
        from hsm.pqc_provider import PQCKEMProvider

        class DummyKEM(PQCKEMProvider):
            @property
            def capabilities(self):
                return frozenset({"pqc-ml-kem-512"})

            def generate_keypair(self, parameter_set):
                return b"public", b"private"

            def encapsulate(self, parameter_set, public_key):
                return b"ciphertext", b"shared"

            def decapsulate(self, parameter_set, private_key, ciphertext):
                return b"shared"

            def validate_keypair(self, parameter_set, public_key, private_key):
                return True

        registry = ProviderRegistry()
        registry.register_kem_provider("pqc-ml-kem-512", DummyKEM())
        assert registry.get_kem_provider("pqc-ml-kem-512").decapsulate(
            "pqc-ml-kem-512", b"private", b"ciphertext"
        ) == b"shared"
        with pytest.raises(PQCProviderNotFoundError):
            registry.get_signature_provider("pqc-ml-dsa-44")

    def test_no_auto_install_without_opt_in(self, monkeypatch):
        from hsm import pqc_liboqs

        monkeypatch.delenv("PYHSM_ALLOW_LIBOQS_AUTO_INSTALL", raising=False)
        monkeypatch.setattr(pqc_liboqs, "_liboqs_present_without_auto_install", lambda: False)
        with pytest.raises(PQCUnsupportedError, match="AUTO_INSTALL"):
            pqc_liboqs._load_oqs()

    def test_pqc_public_key_roundtrip_without_provider(self, hsm):
        # Manually create a PQC-looking entry to test public-key storage without
        # requiring liboqs.
        from hsm.core import _pqc_b64encode

        entry = {
            "key_id": "pqc-public",
            "key_type": "pqc-ml-kem-768",
            "current_version": 1,
            "versions": [{"version": 1, "key_data": hsm._wrap_key_data(b"private"),
                          "created_at": "2026-01-01T00:00:00+00:00", "archived": False}],
            "public_key_pem": None,
            "public_key_b64": _pqc_b64encode(b"public-key-bytes"),
            "policy": {"allow_encrypt": True, "allow_decrypt": True, "allow_sign": True},
            "operation_count": 0,
            "created_at": "2026-01-01T00:00:00+00:00",
            "metadata": {},
        }
        hsm._store.save_key("pqc-public", entry)
        assert hsm.get_pqc_public_key("pqc-public") == b"public-key-bytes"


# ---------------------------------------------------------------------------
# Functional tests (require liboqs)
# ---------------------------------------------------------------------------

@requires_liboqs
class TestMLKEMFunctional:
    @pytest.mark.parametrize("parameter_set", ML_KEM_IDENTIFIERS)
    def test_generate_encapsulate_decapsulate(self, hsm, initialized_provider, parameter_set):
        hsm.generate_key("kem", parameter_set)
        assert hsm.get_pqc_public_key("kem")
        result = hsm.pqc_encapsulate("kem")
        assert result["kem"] == parameter_set
        assert len(result["kem_ciphertext"]) > 0
        assert len(result["shared_secret"]) == 32
        assert hsm.pqc_decapsulate("kem", result["kem_ciphertext"]) == result["shared_secret"]

    @pytest.mark.parametrize("parameter_set", ML_KEM_IDENTIFIERS)
    def test_hybrid_encrypt_decrypt(self, hsm, initialized_provider, parameter_set):
        hsm.generate_key("kem", parameter_set)
        envelope = hsm.pqc_encrypt("kem", "secret payload", aad=b"context")
        assert envelope["version"] == "pyhsm-pqc-hybrid-v1"
        assert envelope["kem"] == parameter_set
        assert "shared_secret" not in envelope
        assert hsm.pqc_decrypt("kem", envelope) == b"secret payload"

    def test_tampered_ciphertext_fails_decapsulation(self, hsm, initialized_provider):
        hsm.generate_key("kem", "pqc-ml-kem-768")
        result = hsm.pqc_encapsulate("kem")
        ciphertext = bytearray(result["kem_ciphertext"])
        ciphertext[0] ^= 1
        # ML-KEM uses implicit rejection: decapsulation returns a different
        # pseudorandom shared secret rather than raising an exception.
        recovered = hsm.pqc_decapsulate("kem", bytes(ciphertext))
        assert recovered != result["shared_secret"]
        assert len(recovered) == len(result["shared_secret"])

    def test_hybrid_tamper_detection(self, hsm, initialized_provider):
        hsm.generate_key("kem", "pqc-ml-kem-768")
        envelope = hsm.pqc_encrypt("kem", "secret")
        envelope["ciphertext"] = envelope["ciphertext"][:-2] + "00"
        with pytest.raises(Exception):
            hsm.pqc_decrypt("kem", envelope)

    def test_hybrid_wrong_key_fails(self, hsm, initialized_provider):
        hsm.generate_key("kem-a", "pqc-ml-kem-768")
        hsm.generate_key("kem-b", "pqc-ml-kem-768")
        envelope = hsm.pqc_encrypt("kem-a", "secret")
        with pytest.raises(Exception):
            hsm.pqc_decrypt("kem-b", envelope)

    def test_signature_operation_rejects_kem_key(self, hsm, initialized_provider):
        hsm.generate_key("kem", "pqc-ml-kem-768")
        with pytest.raises(ValueError, match="not a PQC signature key"):
            hsm.pqc_sign("kem", "message")

    def test_kem_operation_rejects_signature_key(self, hsm, initialized_provider):
        hsm.generate_key("sig", "pqc-ml-dsa-44")
        with pytest.raises(ValueError, match="not an ML-KEM key"):
            hsm.pqc_encapsulate("sig")


@requires_liboqs
class TestMLDSASLHDSAFunctional:
    @pytest.mark.parametrize("parameter_set", ML_DSA_IDENTIFIERS)
    def test_mldsa_sign_verify(self, hsm, initialized_provider, parameter_set):
        hsm.generate_key("sig", parameter_set)
        sig = hsm.pqc_sign("sig", "message to sign")
        assert len(bytes.fromhex(sig)) > 0
        assert hsm.pqc_verify("sig", "message to sign", sig) is True
        assert hsm.pqc_verify("sig", "different message", sig) is False

    @pytest.mark.parametrize("parameter_set", SLH_DSA_IDENTIFIERS)
    def test_slhdsa_sign_verify(self, hsm, initialized_provider, parameter_set):
        hsm.generate_key("sig", parameter_set)
        sig = hsm.pqc_sign("sig", "message to sign")
        assert hsm.pqc_verify("sig", "message to sign", sig) is True
        assert hsm.pqc_verify("sig", "different message", sig) is False

    def test_signature_tamper_rejected(self, hsm, initialized_provider):
        hsm.generate_key("sig", "pqc-ml-dsa-44")
        sig = bytearray.fromhex(hsm.pqc_sign("sig", "message"))
        sig[0] ^= 1
        assert hsm.pqc_verify("sig", "message", sig.hex()) is False

    def test_invalid_signature_length_rejected(self, hsm, initialized_provider):
        hsm.generate_key("sig", "pqc-ml-dsa-44")
        assert hsm.pqc_verify("sig", "message", "00") is False

    def test_classical_sign_rejects_pqc_key(self, hsm, initialized_provider):
        hsm.generate_key("sig", "pqc-ml-dsa-44")
        with pytest.raises(ValueError, match="Signing requires"):
            hsm.sign("sig", "message")


@requires_liboqs
class TestPQCPersistenceAndPolicy:
    def test_reload_preserves_pqc_keys(self, tmp_path, initialized_provider):
        path = str(tmp_path / "persist.enc")
        with PyHSM(storage_path=path, master_password=PASSWORD, session_timeout_s=0) as hsm:
            hsm.generate_key("kem", "pqc-ml-kem-768")
            hsm.generate_key("sig", "pqc-ml-dsa-44")
            envelope = hsm.pqc_encrypt("kem", "persistent")
            sig = hsm.pqc_sign("sig", "persistent")

        with PyHSM(storage_path=path, master_password=PASSWORD, session_timeout_s=0) as hsm:
            assert hsm.pqc_decrypt("kem", envelope) == b"persistent"
            assert hsm.pqc_verify("sig", "persistent", sig) is True

    def test_no_plaintext_private_key_in_keystore(self, tmp_path, initialized_provider):
        path = tmp_path / "plaintext-check.enc"
        with PyHSM(storage_path=str(path), master_password=PASSWORD, session_timeout_s=0) as hsm:
            hsm.generate_key("kem", "pqc-ml-kem-768")
            entry = hsm._store.load_key("kem")
            stored_ciphertext = bytes(entry["versions"][0]["key_data"])
            assert entry["public_key_b64"] is not None
            assert "public_key_pem" in entry and entry["public_key_pem"] is None
        raw_keystore = path.read_bytes()
        # The private key must be stored through the encrypted envelope, not
        # as raw or base64-encoded provider bytes.
        assert stored_ciphertext not in raw_keystore
        assert b"pqc-ml-kem-768" not in raw_keystore

    def test_policy_denies_pqc_sign(self, hsm, initialized_provider):
        hsm.generate_key(
            "sig", "pqc-ml-dsa-44",
            policy={"allow_sign": False, "allow_encrypt": True, "allow_decrypt": True},
        )
        with pytest.raises(ValueError, match="policy denies sign"):
            hsm.pqc_sign("sig", "message")

    def test_policy_denies_pqc_encrypt(self, hsm, initialized_provider):
        hsm.generate_key(
            "kem", "pqc-ml-kem-768",
            policy={"allow_sign": True, "allow_encrypt": False, "allow_decrypt": True},
        )
        with pytest.raises(ValueError, match="policy denies encrypt"):
            hsm.pqc_encrypt("kem", "message")

    def test_pqc_public_key_exported(self, hsm, initialized_provider):
        hsm.generate_key("sig", "pqc-ml-dsa-44")
        pub_b64 = hsm.get_public_key("sig")
        assert pub_b64.startswith("base64:")
        assert len(hsm.get_pqc_public_key("sig")) == 1312

    def test_destroy_pqc_key(self, hsm, initialized_provider):
        hsm.generate_key("kem", "pqc-ml-kem-768")
        hsm.destroy_key("kem")
        assert not hsm.has_key("kem")


# ---------------------------------------------------------------------------
# CLI tests (require liboqs)
# ---------------------------------------------------------------------------

@requires_liboqs
class TestPQCCLI:
    def _env(self, tmp_path):
        env = os.environ.copy()
        env["PYHSM_MASTER_PASSWORD"] = PASSWORD
        env["PYHSM_ALLOW_ENV_PASSWORD"] = "1"
        repo_root = str(Path(__file__).resolve().parents[1])
        existing_path = env.get("PYTHONPATH", "")
        env["PYTHONPATH"] = os.pathsep.join(
            [repo_root] + ([existing_path] if existing_path else [])
        )
        return env

    def _run(self, args, tmp_path, env):
        result = subprocess.run(
            [sys.executable, "-m", "cli", "--store", str(tmp_path / "cli.enc"), *args],
            capture_output=True,
            text=True,
            env=env,
            timeout=120,
        )
        if result.returncode != 0:
            raise AssertionError(
                f"CLI failed: {args}\nstdout={result.stdout}\nstderr={result.stderr}"
            )
        return result

    def test_cli_pqc_lifecycle(self, tmp_path):
        env = self._env(tmp_path)
        self._run(["generate", "kem", "--type", "pqc-ml-kem-768"], tmp_path, env)
        self._run(["generate", "sig", "--type", "pqc-ml-dsa-44"], tmp_path, env)

        encap = json.loads(
            self._run(["pqc-encapsulate", "kem"], tmp_path, env).stdout
        )
        assert encap["kem"] == "pqc-ml-kem-768"
        decap = self._run(
            ["pqc-decapsulate", "kem", "--ciphertext", encap["kem_ciphertext"]],
            tmp_path, env,
        )
        assert decap.stdout.strip() == encap["shared_secret"]

        sig = self._run(["pqc-sign", "sig", "-d", "hello"], tmp_path, env).stdout.strip()
        verify = self._run(["pqc-verify", "sig", "hello", sig], tmp_path, env)
        assert "VALID" in verify.stdout

        envelope = json.loads(
            self._run(["pqc-encrypt", "kem", "-d", "secret"], tmp_path, env).stdout
        )
        decrypt = self._run(
            ["pqc-decrypt", "kem", "-d", json.dumps(envelope)], tmp_path, env
        )
        assert decrypt.stdout == "secret"

    def test_cli_generate_pqc_choices(self, tmp_path):
        env = self._env(tmp_path)
        result = self._run(
            ["generate", "sig", "--type", "pqc-slh-dsa-sha2-128s"], tmp_path, env
        )
        assert "Generated pqc-slh-dsa-sha2-128s key: sig" in result.stdout

    def test_cli_invalid_parameter_set(self, tmp_path):
        env = self._env(tmp_path)
        result = subprocess.run(
            [sys.executable, "-m", "cli", "--store", str(tmp_path / "bad.enc"),
             "generate", "bad", "--type", "pqc-ml-kem-2048"],
            capture_output=True,
            text=True,
            env=env,
            timeout=120,
        )
        assert result.returncode != 0
        assert "invalid choice" in result.stderr.lower() or "error" in result.stderr.lower()