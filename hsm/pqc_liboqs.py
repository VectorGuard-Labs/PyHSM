# Copyright (c) 2026 VectorGuard Labs (Pavon Dunbar)
# SPDX-License-Identifier: AGPL-3.0-or-later
#
# This file is part of PyHSM. For commercial licensing (use in proprietary
# products or services without AGPL obligations), contact:
# pavon@vectorguardlabs.com

"""Optional liboqs-backed PQC providers.

This module is imported lazily by :func:`hsm.pqc_provider.initialize_pqc_providers`.
It is deliberately **not** imported at PyHSM startup, because importing
``liboqs-python`` performs native library discovery and may attempt a network
install when liboqs is absent. Applications must opt in by installing
``liboqs-python`` and calling ``initialize_pqc_providers()``.

Security posture
----------------
liboqs is a prototyping library and is not a FIPS 140-3 validated module.
This provider makes PyHSM's PQC framework functional for development,
testing, and evaluation. It does not by itself provide a certified
production assurance boundary.
"""

from __future__ import annotations

import logging
from typing import Any, Dict, FrozenSet, Tuple

from .pqc_provider import (
    ML_DSA_IDENTIFIERS,
    ML_KEM_IDENTIFIERS,
    SLH_DSA_IDENTIFIERS,
    PQCKEMProvider,
    PQCError,
    PQCUnsupportedError,
    PQCSignatureProvider,
)

_logger = logging.getLogger("hsm.pqc.liboqs")

# FIPS identifiers use hyphens; liboqs uses underscores and uppercase.
_KEM_NAME_MAP: Dict[str, str] = {
    "pqc-ml-kem-512": "ML-KEM-512",
    "pqc-ml-kem-768": "ML-KEM-768",
    "pqc-ml-kem-1024": "ML-KEM-1024",
}

_ML_DSA_NAME_MAP: Dict[str, str] = {
    "pqc-ml-dsa-44": "ML-DSA-44",
    "pqc-ml-dsa-65": "ML-DSA-65",
    "pqc-ml-dsa-87": "ML-DSA-87",
}

_SLH_DSA_NAME_MAP: Dict[str, str] = {
    identifier: "SLH_DSA_PURE_" + identifier.removeprefix("pqc-slh-dsa-").replace("-", "_").upper()
    for identifier in SLH_DSA_IDENTIFIERS
}


def _liboqs_present_without_auto_install() -> bool:
    """Return True if liboqs is already discoverable without network access.

    liboqs-python auto-downloads and builds liboqs at import time when the
    native library is absent. That behavior is undesirable for a security
    boundary, so PyHSM blocks it unless the operator opts in with
    ``PYHSM_ALLOW_LIBOQS_AUTO_INSTALL=1``.
    """
    import ctypes.util
    import os
    from pathlib import Path

    if ctypes.util.find_library("oqs"):
        return True

    search_roots = []
    if os.environ.get("OQS_INSTALL_PATH"):
        search_roots.append(Path(os.environ["OQS_INSTALL_PATH"]))
    search_roots.append(Path.home() / "_oqs")

    for root in search_roots:
        for lib_dir in ("lib", "lib64", "bin"):
            directory = root / lib_dir
            if not directory.is_dir():
                continue
            for pattern in ("liboqs.so*", "liboqs.dylib", "oqs.dll", "liboqs.dll"):
                if any(directory.glob(pattern)):
                    return True
    return False


def _load_oqs() -> Any:
    """Import liboqs lazily, raising a clear error if unavailable."""
    import os

    if (
        os.environ.get("PYHSM_ALLOW_LIBOQS_AUTO_INSTALL", "0") != "1"
        and not _liboqs_present_without_auto_install()
    ):
        raise PQCUnsupportedError(
            "PQC provider unavailable: liboqs native library was not found. "
            "Install liboqs and liboqs-python before using PQC. To permit "
            "liboqs-python's automatic download/build (development only), set "
            "PYHSM_ALLOW_LIBOQS_AUTO_INSTALL=1."
        )

    try:
        import oqs
    except ImportError as exc:
        raise PQCUnsupportedError(
            "PQC provider unavailable: install the optional dependency "
            "with 'pip install vectorguard-pyhsm[pqc]' (liboqs-python)."
        ) from exc
    return oqs


class LibOQSKEMProvider(PQCKEMProvider):
    """ML-KEM provider backed by liboqs-python."""

    def __init__(self) -> None:
        self._oqs = _load_oqs()

    @property
    def capabilities(self) -> FrozenSet[str]:
        return frozenset(ML_KEM_IDENTIFIERS)

    def _kem_name(self, parameter_set: str) -> str:
        try:
            return _KEM_NAME_MAP[parameter_set]
        except KeyError as exc:
            raise PQCUnsupportedError(
                f"Unsupported ML-KEM parameter set: {parameter_set}"
            ) from exc

    def generate_keypair(self, parameter_set: str) -> Tuple[bytes, bytes]:
        name = self._kem_name(parameter_set)
        with self._oqs.KeyEncapsulation(name) as kem:
            public_key = kem.generate_keypair()
            secret_key = kem.export_secret_key()
        _logger.info("generated ML-KEM key pair", extra={"parameter_set": parameter_set})
        return bytes(public_key), bytes(secret_key)

    def encapsulate(self, parameter_set: str, public_key: bytes) -> Tuple[bytes, bytes]:
        name = self._kem_name(parameter_set)
        with self._oqs.KeyEncapsulation(name) as kem:
            if len(public_key) != kem.length_public_key:
                raise PQCError(
                    f"Invalid ML-KEM public key length: expected {kem.length_public_key}, "
                    f"got {len(public_key)}"
                )
            ciphertext, shared_secret = kem.encap_secret(public_key)
        return bytes(ciphertext), bytes(shared_secret)

    def decapsulate(self, parameter_set: str, private_key: bytes, ciphertext: bytes) -> bytes:
        name = self._kem_name(parameter_set)
        with self._oqs.KeyEncapsulation(name, secret_key=private_key) as kem:
            if len(ciphertext) != kem.length_ciphertext:
                raise PQCError(
                    f"Invalid ML-KEM ciphertext length: expected {kem.length_ciphertext}, "
                    f"got {len(ciphertext)}"
                )
            return bytes(kem.decap_secret(ciphertext))

    def validate_keypair(self, parameter_set: str, public_key: bytes, private_key: bytes) -> bool:
        name = self._kem_name(parameter_set)
        with self._oqs.KeyEncapsulation(name, secret_key=private_key) as kem:
            ciphertext, shared_secret = kem.encap_secret(public_key)
            return bool(kem.decap_secret(ciphertext) == shared_secret)


class LibOQSSignatureProvider(PQCSignatureProvider):
    """ML-DSA and SLH-DSA provider backed by liboqs-python."""

    def __init__(self) -> None:
        self._oqs = _load_oqs()

    @property
    def capabilities(self) -> FrozenSet[str]:
        return frozenset(ML_DSA_IDENTIFIERS + SLH_DSA_IDENTIFIERS)

    def _signature_name(self, parameter_set: str) -> str:
        if parameter_set in _ML_DSA_NAME_MAP:
            return _ML_DSA_NAME_MAP[parameter_set]
        if parameter_set in _SLH_DSA_NAME_MAP:
            return _SLH_DSA_NAME_MAP[parameter_set]
        raise PQCUnsupportedError(f"Unsupported PQC signature parameter set: {parameter_set}")

    def generate_keypair(self, parameter_set: str) -> Tuple[bytes, bytes]:
        name = self._signature_name(parameter_set)
        with self._oqs.Signature(name) as signer:
            public_key = signer.generate_keypair()
            secret_key = signer.export_secret_key()
        _logger.info("generated PQC signature key pair", extra={"parameter_set": parameter_set})
        return bytes(public_key), bytes(secret_key)

    def sign(self, parameter_set: str, private_key: bytes, message: bytes) -> bytes:
        name = self._signature_name(parameter_set)
        with self._oqs.Signature(name, secret_key=private_key) as signer:
            return bytes(signer.sign(message))

    def verify(
        self,
        parameter_set: str,
        public_key: bytes,
        message: bytes,
        signature: bytes,
    ) -> bool:
        name = self._signature_name(parameter_set)
        with self._oqs.Signature(name) as verifier:
            if len(public_key) != verifier.length_public_key:
                return False
            if len(signature) != verifier.length_signature:
                return False
            return bool(verifier.verify(message, signature, public_key))

    def validate_keypair(self, parameter_set: str, public_key: bytes, private_key: bytes) -> bool:
        name = self._signature_name(parameter_set)
        with self._oqs.Signature(name, secret_key=private_key) as signer:
            if len(public_key) != signer.length_public_key:
                return False
            signature = signer.sign(b"pyhsm-keypair-validation")
        return self.verify(parameter_set, public_key, b"pyhsm-keypair-validation", signature)


def register_liboqs_providers() -> Dict[str, object]:
    """Register all liboqs-backed providers in the global registry.

    Returns a mapping of family names to provider instances.

    Raises
    ------
    PQCUnsupportedError
        If liboqs-python is not installed or a required mechanism is disabled.
    """
    from .pqc_provider import get_registry

    oqs = _load_oqs()
    enabled_kems = set(oqs.get_enabled_kem_mechanisms())
    enabled_sigs = set(oqs.get_enabled_sig_mechanisms())

    missing_kems = [name for name in _KEM_NAME_MAP.values() if name not in enabled_kems]
    missing_sigs = [
        name
        for name in list(_ML_DSA_NAME_MAP.values()) + list(_SLH_DSA_NAME_MAP.values())
        if name not in enabled_sigs
    ]
    if missing_kems or missing_sigs:
        raise PQCUnsupportedError(
            "liboqs is missing required FIPS 203/204/205 mechanisms: "
            f"KEM={missing_kems}, signatures={missing_sigs}"
        )

    registry = get_registry()
    kem_provider = LibOQSKEMProvider()
    signature_provider = LibOQSSignatureProvider()

    for parameter_set in ML_KEM_IDENTIFIERS:
        if not registry.has_kem_provider(parameter_set):
            registry.register_kem_provider(parameter_set, kem_provider)
    for parameter_set in ML_DSA_IDENTIFIERS + SLH_DSA_IDENTIFIERS:
        if not registry.has_signature_provider(parameter_set):
            registry.register_signature_provider(parameter_set, signature_provider)

    loaded: Dict[str, object] = {
        "ML-KEM": kem_provider,
        "ML-DSA": signature_provider,
        "SLH-DSA": signature_provider,
    }
    _logger.info(
        "liboqs PQC providers registered",
        extra={
            "kem_count": len(registry.list_kem_capabilities()),
            "signature_count": len(registry.list_signature_capabilities()),
        },
    )
    return loaded