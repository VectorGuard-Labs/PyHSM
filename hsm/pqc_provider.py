# PyHSM PQC Provider Abstraction
#
# Defines the interface contract between PyHSM core and cryptographic
# library implementations. This abstraction enables algorithm agility
# and provider isolation without coupling the codebase to a specific
# library version or vendor.
#
# IMPORTANT: This module defines the ABSTRACT INTERFACE only.
# Concrete implementations must be provided by maintained cryptographic
# libraries that implement the standardized FIPS 203/204/205 algorithms.
# Do not instantiate these classes directly; use the ProviderRegistry
# to discover available providers.

from __future__ import annotations

import abc
from typing import Any, Dict, FrozenSet, Optional, Protocol, Tuple

# ---------------------------------------------------------------------------
# Base Exceptions
# ---------------------------------------------------------------------------

class PQCError(RuntimeError):
    """Base exception for all PQC-related errors."""
    pass


class PQCConfigurationError(PQCError):
    """Raised when provider configuration is invalid or incomplete."""
    pass


class PQCUnsupportedError(PQCError):
    """Raised when an algorithm or parameter set is not supported by the provider."""
    pass


class PQCProviderNotFoundError(PQCError):
    """Raised when no provider supports the requested algorithm."""
    pass


class PQCKeyTypeError(PQCError):
    """Raised when a key type is invalid or incompatible with the provider."""
    pass


# ---------------------------------------------------------------------------
# Structural typing protocols for callers that do not need the ABCs
# ---------------------------------------------------------------------------

class KEMProviderProtocol(Protocol):
    def generate_keypair(self, parameter_set: str) -> Tuple[bytes, bytes]: ...
    def encapsulate(self, parameter_set: str, public_key: bytes) -> Tuple[bytes, bytes]: ...
    def decapsulate(self, parameter_set: str, private_key: bytes, ciphertext: bytes) -> bytes: ...


class SignatureProviderProtocol(Protocol):
    def generate_keypair(self, parameter_set: str) -> Tuple[bytes, bytes]: ...
    def sign(self, parameter_set: str, private_key: bytes, message: bytes) -> bytes: ...
    def verify(
        self,
        parameter_set: str,
        public_key: bytes,
        message: bytes,
        signature: bytes,
    ) -> bool: ...


# ---------------------------------------------------------------------------
# KEM (Key Encapsulation) Interfaces
# ---------------------------------------------------------------------------

class PQCKEMProvider(abc.ABC):
    """
    Abstract base class for PQC Key Encapsulation providers.

    ML-KEM (FIPS 203) provides key encapsulation mechanisms based on
    lattice problems (Kyber). A provider must implement the following
    interface for each supported parameter set.

    The encapsulation process establishes a shared secret between two
    parties without directly transmitting the secret. The ciphertext
    and shared secret are suitable for use with an approved KDF (e.g.
    HKDF) to derive symmetric keys.
    """

    @property
    @abc.abstractmethod
    def capabilities(self) -> FrozenSet[str]:
        """Return the frozen set of supported ML-KEM parameter-set identifiers."""
        raise NotImplementedError

    @abc.abstractmethod
    def generate_keypair(self, parameter_set: str) -> Tuple[bytes, bytes]:
        """
        Generate an ML-KEM key pair.

        Parameters
        ----------
        parameter_set : str
            Identifier string (e.g. "pqc-ml-kem-512").

        Returns
        -------
        Tuple[bytes, bytes]
            (public_key, secret_key) — opaque byte strings for
            use with encapsulate/decapsulate. The secret key must
            not be exposed outside the provider boundary.
        """
        raise NotImplementedError

    @abc.abstractmethod
    def encapsulate(self, parameter_set: str, public_key: bytes) -> Tuple[bytes, bytes]:
        """
        Encapsulate a session key using the given public key.

        Parameters
        ----------
        parameter_set : str
            Identifier string (e.g. "pqc-ml-kem-512").
        public_key : bytes
            Public key bytes from generate_keypair.

        Returns
        -------
        Tuple[bytes, bytes]
            (ciphertext, shared_secret) — ciphertext can be stored
            for later decapsulate; shared_secret is suitable for
            use with HKDF or other KDF to derive symmetric keys.
        """
        raise NotImplementedError

    @abc.abstractmethod
    def decapsulate(self, parameter_set: str, private_key: bytes, ciphertext: bytes) -> bytes:
        """
        Decapsulate a shared secret from a ciphertext.

        Parameters
        ----------
        parameter_set : str
            Identifier string (e.g. "pqc-ml-kem-512").
        private_key : bytes
            Private key bytes from generate_keypair.
        ciphertext : bytes
            Ciphertext from encapsulate.

        Returns
        -------
        bytes
            shared_secret — matching the shared_secret from encapsulate.
        """
        raise NotImplementedError

    @abc.abstractmethod
    def validate_keypair(self, parameter_set: str, public_key: bytes, private_key: bytes) -> bool:
        """
        Validate that a key pair was generated by this provider
        and is consistent for the given parameter set.
        """
        raise NotImplementedError


# ---------------------------------------------------------------------------
# Signature (Digital Signature) Interfaces
# ---------------------------------------------------------------------------

class PQCSignatureProvider(abc.ABC):
    """
    Abstract base class for PQC Digital Signature providers.

    Supports FIPS 204 (ML-DSA) and FIPS 205 (SLH-DSA) parameter sets.
    A provider must implement the following interface for each supported
    parameter set.

    Signatures provide message authentication and identity verification.
    They are suitable for signing digests, messages, or hash outputs.
    """

    @property
    @abc.abstractmethod
    def capabilities(self) -> FrozenSet[str]:
        """Return the frozen set of supported signature parameter-set identifiers."""
        raise NotImplementedError

    @abc.abstractmethod
    def sign(self, parameter_set: str, private_key: bytes, message: bytes) -> bytes:
        """
        Sign a message using the given private key.

        Parameters
        ----------
        parameter_set : str
            Identifier string (e.g. "pqc-ml-dsa-44" or
            "pqc-slh-dsa-sha2-128s").
        private_key : bytes
            Private key bytes from generate_keypair (or equivalent).
        message : bytes
            The message to sign.

        Returns
        -------
        bytes
            The signature — opaque byte string suitable for
            verification with verify(). Size and format are
            parameter-set-dependent.
        """
        raise NotImplementedError

    @abc.abstractmethod
    def verify(
        self,
        parameter_set: str,
        public_key: bytes,
        message: bytes,
        signature: bytes,
    ) -> bool:
        """
        Verify a signature.

        Parameters
        ----------
        parameter_set : str
            Identifier string.
        public_key : bytes
            Public key bytes (from generate_keypair or equivalent).
        message : bytes
            The original message that was signed.
        signature : bytes
            The signature returned by sign().

        Returns
        -------
        bool
            True if the signature is valid, False otherwise.
        """
        raise NotImplementedError

    @abc.abstractmethod
    def validate_keypair(self, parameter_set: str, public_key: bytes, private_key: bytes) -> bool:
        """
        Validate that a key pair is consistent for the given parameter set.
        """
        raise NotImplementedError


# ---------------------------------------------------------------------------
# Provider Registry and Discovery
# ---------------------------------------------------------------------------

class ProviderRegistry:
    """
    Central registry for discovering and managing PQC providers.

    Responsibilities:
    - Track registered providers by algorithm family (KEM / signature).
    - Enable capability discovery (what parameter sets each provider supports).
    - Provide fallback logic with strict validation (no silent fallbacks).
    - Raise descriptive errors when providers or parameter sets are unavailable.
    """

    def __init__(self) -> None:
        self._kem_providers: Dict[str, PQCKEMProvider] = {}  # parameter_set -> provider
        self._signature_providers: Dict[str, PQCSignatureProvider] = {}
        self._registered: bool = False

    def register_kem_provider(self, parameter_set: str, provider: PQCKEMProvider) -> None:
        """Register a KEM provider for the given parameter set."""
        if parameter_set in self._kem_providers:
            raise PQCConfigurationError(
                f"KEM provider already registered for parameter set: {parameter_set}"
            )
        self._kem_providers[parameter_set] = provider

    def register_signature_provider(
        self, parameter_set: str, provider: PQCSignatureProvider
    ) -> None:
        """Register a signature provider for the given parameter set."""
        if parameter_set in self._signature_providers:
            raise PQCConfigurationError(
                f"Signature provider already registered for parameter set: {parameter_set}"
            )
        self._signature_providers[parameter_set] = provider

    def get_kem_provider(self, parameter_set: str) -> PQCKEMProvider:
        """Return the KEM provider for the given parameter set, or raise."""
        if parameter_set not in self._kem_providers:
            raise PQCProviderNotFoundError(
                f"No KEM provider registered for parameter set: {parameter_set}. "
                f"Available: {list(self._kem_providers.keys())}"
            )
        return self._kem_providers[parameter_set]

    def get_signature_provider(self, parameter_set: str) -> PQCSignatureProvider:
        """Return the signature provider for the given parameter set, or raise."""
        if parameter_set not in self._signature_providers:
            raise PQCProviderNotFoundError(
                f"No signature provider registered for parameter set: {parameter_set}. "
                f"Available: {list(self._signature_providers.keys())}"
            )
        return self._signature_providers[parameter_set]

    def list_kem_capabilities(self) -> FrozenSet[str]:
        """Return the set of all registered ML-KEM parameter sets."""
        return frozenset(self._kem_providers.keys())

    def list_signature_capabilities(self) -> FrozenSet[str]:
        """Return the set of all registered signature parameter sets."""
        return frozenset(self._signature_providers.keys())

    def has_kem_provider(self, parameter_set: str) -> bool:
        return parameter_set in self._kem_providers

    def has_signature_provider(self, parameter_set: str) -> bool:
        return parameter_set in self._signature_providers


# Global registry instance — initialized lazily
_registry: Optional[ProviderRegistry] = None


def get_registry() -> ProviderRegistry:
    """Return the global provider registry, initializing it if needed."""
    global _registry
    if _registry is None:
        _registry = ProviderRegistry()
    return _registry


# ---------------------------------------------------------------------------
# Algorithm Identification and Validation
# ---------------------------------------------------------------------------

# Canonical identifier strings for FIPS 203/204/205 parameter sets.
# These are the authoritative strings that PyHSM core will accept;
# providers must support these exact identifiers or raise PQCUnsupportedError.

# ML-KEM (FIPS 203)
ML_KEM_IDENTIFIERS: Tuple[str, ...] = (
    "pqc-ml-kem-512",
    "pqc-ml-kem-768",
    "pqc-ml-kem-1024",
)

# ML-DSA (FIPS 204)
ML_DSA_IDENTIFIERS: Tuple[str, ...] = (
    "pqc-ml-dsa-44",
    "pqc-ml-dsa-65",
    "pqc-ml-dsa-87",
)

# SLH-DSA (FIPS 205)
SLH_DSA_IDENTIFIERS: Tuple[str, ...] = (
    # SHA-2 based parameter sets
    "pqc-slh-dsa-sha2-128s",
    "pqc-slh-dsa-sha2-128f",
    "pqc-slh-dsa-sha2-192s",
    "pqc-slh-dsa-sha2-192f",
    "pqc-slh-dsa-sha2-256s",
    "pqc-slh-dsa-sha2-256f",
    # SHAKE based parameter sets
    "pqc-slh-dsa-shake-128s",
    "pqc-slh-dsa-shake-128f",
    "pqc-slh-dsa-shake-192s",
    "pqc-slh-dsa-shake-192f",
    "pqc-slh-dsa-shake-256s",
    "pqc-slh-dsa-shake-256f",
)

# All PQC algorithm identifiers (union of KEM, ML-DSA, SLH-DSA)
ALL_PQC_IDENTIFIERS: Tuple[str, ...] = ML_KEM_IDENTIFIERS + ML_DSA_IDENTIFIERS + SLH_DSA_IDENTIFIERS

# Validation helper: verify that an identifier is a known PQC type
def validate_pqc_identifier(identifier: str) -> None:
    """
    Validate that *identifier* is a recognized PQC parameter-set string.

    Raises
    ------
    PQCUnsupportedError
        If *identifier* is not in ALL_PQC_IDENTIFIERS.
    """
    if identifier not in ALL_PQC_IDENTIFIERS:
        raise PQCUnsupportedError(
            f"Unsupported PQC identifier: {identifier}. "
            f"Valid identifiers are: {sorted(ALL_PQC_IDENTIFIERS)}"
        )


# Validation helper: verify that an identifier is a known ML-KEM type
def validate_ml_kem_identifier(identifier: str) -> None:
    if identifier not in ML_KEM_IDENTIFIERS:
        raise PQCUnsupportedError(
            f"Unsupported ML-KEM identifier: {identifier}. "
            f"Valid identifiers are: {ML_KEM_IDENTIFIERS}"
        )


# Validation helper: verify that an identifier is a known ML-DSA type
def validate_ml_dsa_identifier(identifier: str) -> None:
    if identifier not in ML_DSA_IDENTIFIERS:
        raise PQCUnsupportedError(
            f"Unsupported ML-DSA identifier: {identifier}. "
            f"Valid identifiers are: {ML_DSA_IDENTIFIERS}"
        )


# Validation helper: verify that an identifier is a known SLH-DSA type
def validate_slh_dsa_identifier(identifier: str) -> None:
    if identifier not in SLH_DSA_IDENTIFIERS:
        raise PQCUnsupportedError(
            f"Unsupported SLH-DSA identifier: {identifier}. "
            f"Valid identifiers are: {SLH_DSA_IDENTIFIERS}"
        )


# ---------------------------------------------------------------------------
# Provider Initialization
# ---------------------------------------------------------------------------
# Concrete providers live in hsm.pqc_liboqs. initialize_pqc_providers()
# is defined below to keep the abstract interface independent of optional
# third-party libraries.

# ---------------------------------------------------------------------------
# Library Initialization Helper
# ---------------------------------------------------------------------------


def initialize_pqc_providers() -> Dict[str, Any]:
    """Initialize PQC providers from maintained cryptographic libraries.

    Currently attempts the optional ``liboqs-python`` backend. If it is not
    installed, returns an empty dict and leaves the registry unchanged so
    PyHSM continues in classical-only mode.

    Importing ``oqs`` may perform native library discovery. Callers should
    invoke this explicitly at application startup when PQC is required, not
    during unrelated classical operations.

    Returns
    -------
    Dict[str, Any]
        Map of algorithm family -> provider instance. Empty if no provider
        library is installed.
    """
    import importlib
    import importlib.util
    import logging

    logger = logging.getLogger("hsm.pqc")

    if importlib.util.find_spec("oqs") is None:
        logger.info(
            "Optional liboqs-python is not installed; PyHSM running in classical-only mode."
        )
        return {}

    try:
        module = importlib.import_module("hsm.pqc_liboqs")
        loaded = module.register_liboqs_providers()
    except ImportError as exc:
        logger.info(
            "PQC provider library not installed; PyHSM running in classical-only mode: %s",
            exc,
        )
        return {}
    except PQCError as exc:
        logger.warning("PQC provider initialization failed: %s", exc)
        raise
    except Exception as exc:
        logger.warning("Unexpected PQC provider initialization error: %s", exc)
        raise PQCConfigurationError(
            f"Failed to initialize PQC providers: {exc}"
        ) from exc

    logger.info(
        "PQC providers initialized",
        extra={"families": sorted(loaded.keys())},
    )
    return dict(loaded)
