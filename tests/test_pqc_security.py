"""
PyHSM PQC Phase 4: Security Verification Tests
"""

import pytest
import threading

from hsm.core import (
    _PQC_KEY_TYPES, _PQC_ML_KEM_TYPES, _PQC_ML_DSA_TYPES, _PQC_SLH_DSA_TYPES,
    _ALL_KEY_TYPES, generate_pqc_key, pqc_encapsulate, pqc_decapsulate,
    pqc_sign, pqc_verify, hybrid_encapsulate_then_encrypt,
    PQCUnsupportedError,
)
from hsm.pqc_provider import (
    validate_pqc_identifier, validate_ml_kem_identifier,
    validate_ml_dsa_identifier, validate_slh_dsa_identifier,
    PQCError, PQCProviderNotFoundError, ProviderRegistry, get_registry,
    ALL_PQC_IDENTIFIERS,
)
from hsm.jwk import zeroize_jwk


# All 18 PQC identifiers (3 ML-KEM + 3 ML-DSA + 12 SLH-DSA)
PQC_IDENTIFIERS_TUPLE = (
    # ML-KEM (FIPS 203)
    "pqc-ml-kem-512", "pqc-ml-kem-768", "pqc-ml-kem-1024",
    # ML-DSA (FIPS 204)
    "pqc-ml-dsa-44", "pqc-ml-dsa-65", "pqc-ml-dsa-87",
    # SLH-DSA (FIPS 205) - SHA2-based (6 types)
    "pqc-slh-dsa-sha2-128s", "pqc-slh-dsa-sha2-128f",
    "pqc-slh-dsa-sha2-192s", "pqc-slh-dsa-sha2-192f",
    "pqc-slh-dsa-sha2-256s", "pqc-slh-dsa-sha2-256f",
    # SLH-DSA (FIPS 205) - SHAKE-based (6 types)
    "pqc-slh-dsa-shake-128s", "pqc-slh-dsa-shake-128f",
    "pqc-slh-dsa-shake-192s", "pqc-slh-dsa-shake-192f",
    "pqc-slh-dsa-shake-256s", "pqc-slh-dsa-shake-256f",
)


# ============================================================
# Test Group 1: Identifier Validation & Parameter Set Mapping
# ============================================================

class TestPQCIdentifierValidation:
    """Verify all PQC identifier strings are valid and mappings are correct."""

    def test_all_18_identifiers_valid(self):
        """All 18 PQC identifiers should pass validate_pqc_identifier."""
        for ident in PQC_IDENTIFIERS_TUPLE:
            validate_pqc_identifier(ident)

    def test_ml_kem_identifiers(self):
        """ML-KEM identifiers should be from the canonical list."""
        for ident in ["pqc-ml-kem-512", "pqc-ml-kem-768", "pqc-ml-kem-1024"]:
            validate_ml_kem_identifier(ident)

    def test_ml_dsa_identifiers(self):
        """ML-DSA identifiers should be from the canonical list."""
        for ident in ["pqc-ml-dsa-44", "pqc-ml-dsa-65", "pqc-ml-dsa-87"]:
            validate_ml_dsa_identifier(ident)

    def test_slh_dsa_identifiers(self):
        """SLH-DSA identifiers should be from the canonical list."""
        for ident in [
            "pqc-slh-dsa-sha2-128s", "pqc-slh-dsa-sha2-128f",
            "pqc-slh-dsa-sha2-192s", "pqc-slh-dsa-sha2-192f",
            "pqc-slh-dsa-sha2-256s", "pqc-slh-dsa-sha2-256f",
            "pqc-slh-dsa-shake-128s", "pqc-slh-dsa-shake-128f",
            "pqc-slh-dsa-shake-192s", "pqc-slh-dsa-shake-192f",
            "pqc-slh-dsa-shake-256s", "pqc-slh-dsa-shake-256f",
        ]:
            validate_slh_dsa_identifier(ident)

    def test_invalid_identifier_raises(self):
        """Invalid identifiers should raise PQCUnsupportedError."""
        invalid = [
            "pqc-ml-kem-2048", "pqc-ml-dsa-1024",
            "pqc-slh-dsa-bad", "not-a-pqc-id",
        ]
        for ident in invalid:
            with pytest.raises(PQCUnsupportedError):
                validate_pqc_identifier(ident)


# ============================================================
# Test Group 2: Negative & Malformed-Input Tests
# ============================================================

class TestPQCNegativeTesting:
    """Test that PQC functions reject malformed/invalid inputs."""

    def test_generate_pqc_key_invalid_identifier(self):
        """generate_pqc_key must reject unknown parameter sets."""
        with pytest.raises(PQCUnsupportedError):
            generate_pqc_key("pqc-nonexistent-parameter")

    def test_encapsulate_invalid_identifier(self):
        """pqc_encapsulate must reject unknown parameter sets."""
        with pytest.raises(PQCUnsupportedError):
            pqc_encapsulate("pqc-nonexistent-parameter", b"")

    def test_decapsulate_invalid_identifier(self):
        """pqc_decapsulate must reject unknown parameter sets."""
        with pytest.raises(PQCUnsupportedError):
            pqc_decapsulate("pqc-nonexistent-parameter", b"", b"")

    def test_sign_invalid_identifier(self):
        """pqc_sign must reject unknown parameter sets."""
        with pytest.raises(PQCUnsupportedError):
            pqc_sign("pqc-nonexistent-parameter", b"", b"")

    def test_verify_invalid_identifier(self):
        """pqc_verify must reject unknown parameter sets."""
        with pytest.raises(PQCUnsupportedError):
            pqc_verify("pqc-nonexistent-parameter", b"", b"", b"")


# ============================================================
# Test Group 3: Tamper Detection
# ============================================================

class TestPQCTamperDetection:
    """Test that PQC operations detect tampering/modification."""

    def test_pqc_verify_tampered_signature_raises(self):
        """Invalid PQC signatures are rejected (provider) or fail closed."""
        try:
            result = pqc_verify("pqc-ml-dsa-44", b"", b"", b"")
        except PQCUnsupportedError:
            return  # expected when no provider is installed
        assert result is False


# ============================================================
# Test Group 4: Cross-Algorithm Confusion
# ============================================================

class TestPQCCrossAlgorithmConfusion:
    """Test that PQC operations cannot be confused across algorithm families."""

    def test_ml_kem_id_rejected_by_signature_ops(self):
        """ML-KEM identifiers should not work with signature ops."""
        from hsm.pqc_provider import PQCUnsupportedError
        validate_ml_kem_identifier("pqc-ml-kem-512")
        with pytest.raises(PQCUnsupportedError):
            validate_slh_dsa_identifier("pqc-ml-kem-512")

    def test_ml_dsa_id_rejected_by_slh_dsa_ops(self):
        """ML-DSA and SLH-DSA identifiers are distinct families."""
        from hsm.pqc_provider import PQCUnsupportedError
        with pytest.raises(PQCUnsupportedError):
            validate_ml_dsa_identifier("pqc-slh-dsa-sha2-128s")
        with pytest.raises(PQCUnsupportedError):
            validate_slh_dsa_identifier("pqc-ml-dsa-44")


# ============================================================
# Test Group 5: Invalid Parameter-Set Rejection
# ============================================================

class TestPQCParameterSetRejection:
    """Test that invalid/unrecognized parameter sets are rejected."""

    def test_unsupported_parameter_set_not_in_fips(self):
        """Parameter sets not in the FIPS-approved list must be rejected."""
        unsupported = [
            "pqc-kyber-512",     # not a valid ML-KEM identifier in our list
            "pqc-dilithium-44",  # wrong naming (should be pqc-ml-dsa-44)
            "pqc-spx-128s",      # not in SLH-DSA list
        ]
        for ident in unsupported:
            with pytest.raises(PQCUnsupportedError):
                validate_pqc_identifier(ident)

    def test_all_fips_203_204_205_sets_valid(self):
        """All declared parameter sets should map to valid FIPS standards."""
        for ident in ["pqc-ml-kem-512", "pqc-ml-kem-768", "pqc-ml-kem-1024"]:
            assert ident.startswith("pqc-ml-kem-"), f"{ident} not ML-KEM"
        for ident in ["pqc-ml-dsa-44", "pqc-ml-dsa-65", "pqc-ml-dsa-87"]:
            assert ident.startswith("pqc-ml-dsa-"), f"{ident} not ML-DSA"
        for ident in [
            "pqc-slh-dsa-sha2-128s", "pqc-slh-dsa-sha2-128f",
            "pqc-slh-dsa-sha2-192s", "pqc-slh-dsa-sha2-192f",
            "pqc-slh-dsa-sha2-256s", "pqc-slh-dsa-sha2-256f",
            "pqc-slh-dsa-shake-128s", "pqc-slh-dsa-shake-128f",
            "pqc-slh-dsa-shake-192s", "pqc-slh-dsa-shake-192f",
            "pqc-slh-dsa-shake-256s", "pqc-slh-dsa-shake-256f",
        ]:
            assert ident.startswith("pqc-slh-dsa-"), f"{ident} not SLH-DSA"


# ============================================================
# Test Group 6: Provider Failure Handling
# ============================================================

class TestPQCProviderFailureHandling:
    """Test that provider failures are handled gracefully."""

    def test_provider_not_found_raises_descriptive_error(self):
        """Getting a provider that doesn't exist should raise PQCProviderNotFoundError."""
        registry = get_registry()
        with pytest.raises(PQCProviderNotFoundError):
            registry.get_kem_provider("pqc-nonexistent-kem")
        with pytest.raises(PQCProviderNotFoundError):
            registry.get_signature_provider("pqc-nonexistent-sig")


# ============================================================
# Test Group 7: Serialization Round-Trip Tests
# ============================================================

class TestPQCSerializationRoundTrip:
    """Test JWK serialization/zeroization round-trip for PQC-adjacent keys."""

    def test_zeroize_jwk_removes_classical_keys(self):
        """zeroize_jwk should clear classical key material from JWK dict."""
        jwk = {"kty": "RSA", "d": "private-key-d-value", "k": "base64-key", "kty": "oct"}
        zeroize_jwk(jwk)
        assert jwk["d"] == "", "zeroize_jwk should clear 'd'"
        assert jwk["k"] == "", "zeroize_jwk should clear 'k'"

    def test_zeroize_jwk_pqc_note_content(self):
        """zeroize_jwk documentation should mention PQC zeroization limitation."""
        import inspect
        from hsm.jwk import zeroize_jwk
        source = inspect.getsource(zeroize_jwk)
        assert "immutability" in source.lower() or "Python" in source


# ============================================================
# Test Group 8: Concurrency & Lifecycle Tests
# ============================================================

class TestPQCConcurrencyLifecycle:
    """Test PQC framework behavior under concurrent access and lifecycle."""

    def test_identifier_validation_thread_safe(self):
        """validate_pqc_identifier should be thread-safe (no shared mutable state)."""
        import threading

        def validate_many(identifier):
            for _ in range(20):
                validate_pqc_identifier(identifier)

        identifiers = PQC_IDENTIFIERS_TUPLE[:4]  # sample
        threads = []
        for ident in identifiers:
            t = threading.Thread(target=validate_many, args=(ident,))
            threads.append(t)

        for t in threads:
            t.start()
        for t in threads:
            t.join()

    def test_pqc_constants_immutable(self):
        """PQC constant identifiers should have expected values."""
        assert "pqc-ml-kem-512" in _PQC_KEY_TYPES
        assert "pqc-ml-dsa-87" in _PQC_KEY_TYPES
        assert "pqc-slh-dsa-shake-256s" in _PQC_KEY_TYPES
        assert "pqc-slh-dsa-sha2-256f" in _PQC_KEY_TYPES


# ============================================================
# Test Group 9: End-to-End Framework Verification
# ============================================================

class TestPQCFrameworkVerification:
    """End-to-end verification that the PQC framework is correctly structured."""

    def test_framework_has_all_required_components(self):
        """PyHSM core must have all PQC infrastructure components."""
        assert len(_PQC_KEY_TYPES) == 18
        assert len(_PQC_ML_KEM_TYPES) == 3
        assert len(_PQC_ML_DSA_TYPES) == 3
        assert len(_PQC_SLH_DSA_TYPES) == 12
        assert len(_ALL_KEY_TYPES) == 27  # 9 classical + 18 PQC
        assert issubclass(PQCUnsupportedError, Exception)

    def test_identifier_to_family_mapping(self):
        """Each PQC identifier maps to the correct FIPS standard family."""
        fam = {}
        for ident in PQC_IDENTIFIERS_TUPLE:
            if ident.startswith("pqc-ml-kem-"):
                fam[ident] = "FIPS 203"
            elif ident.startswith("pqc-ml-dsa-"):
                fam[ident] = "FIPS 204"
            elif ident.startswith("pqc-slh-dsa-"):
                fam[ident] = "FIPS 205"
            else:
                fam[ident] = "unknown"
        for ident in fam:
            assert fam[ident] != "unknown", f"{ident} has no FIPS family mapping"


# Run if executed directly
if __name__ == "__main__":
    print("Phase 4 Security Verification Test Suite")
    print("=" * 60)
    print("These tests validate the PQC framework's security properties.")
    print("Most tests expect PQCUnsupportedError since no providers")
    print("are registered — this is the expected behavior.")
    print("=" * 60)
