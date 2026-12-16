# PyHSM Post-Quantum Cryptography (PQC) Guide

**Applies to:** PyHSM v2.6.0 and later
**Provider:** Optional [liboqs-python](https://github.com/open-quantum-safe/liboqs-python) backend
**Algorithms:** ML-KEM (FIPS 203), ML-DSA (FIPS 204), SLH-DSA (FIPS 205)

## Security status — read first

PyHSM v2.6.0 makes the PQC framework functional through an optional
liboqs provider. This is **not a FIPS 140-3 validated cryptographic module**.
liboqs describes itself as a library for prototyping and experimentation.
Use this integration for development, testing, interoperability evaluation,
and migration planning. Do not represent it as certified or validated
production cryptography.

The integration:

- Uses maintained liboqs implementations, not PyHSM-authored primitives.
- Keeps PQC private keys inside the existing encrypted keystore, wrapped
  with the same AES-KWP envelope used for classical keys.
- Enforces existing key policies, caller ACLs, operation limits, expiry,
  audit logging, and metrics for PQC operations.
- Fails closed when a provider or parameter set is unavailable.
- Does not silently substitute a classical algorithm for a requested PQC
  algorithm.

For a production assurance claim, replace the liboqs provider with a
validated provider behind the same `PQCKEMProvider` /
`PQCSignatureProvider` interfaces and obtain an independent security review.

## Install the optional provider

```bash
python -m pip install --upgrade vectorguard-pyhsm
python -m pip install 'vectorguard-pyhsm[pqc]'
```

The `pqc` extra installs `liboqs-python==0.17.0`. PyHSM's classical
functionality has no dependency on liboqs and continues to work without it.

### Native library discovery

`liboqs-python` can download and build liboqs automatically when the native
library is missing. PyHSM blocks that behavior by default so a normal CLI
invocation does not unexpectedly download source or execute a compiler.

For development only, either install liboqs yourself, or explicitly permit
liboqs-python's automatic installation:

```bash
export PYHSM_ALLOW_LIBOQS_AUTO_INSTALL=1
```

Do not enable that variable in production. Install and verify liboqs
through your normal software supply-chain process instead. You can also set
`OQS_INSTALL_PATH` to a prebuilt liboqs installation.

## Supported parameter sets

| Family | Standard | PyHSM identifiers |
|---|---|---|
| ML-KEM | FIPS 203 | `pqc-ml-kem-512`, `pqc-ml-kem-768`, `pqc-ml-kem-1024` |
| ML-DSA | FIPS 204 | `pqc-ml-dsa-44`, `pqc-ml-dsa-65`, `pqc-ml-dsa-87` |
| SLH-DSA | FIPS 205 | `pqc-slh-dsa-sha2-128s`, `pqc-slh-dsa-sha2-128f`, `pqc-slh-dsa-sha2-192s`, `pqc-slh-dsa-sha2-192f`, `pqc-slh-dsa-sha2-256s`, `pqc-slh-dsa-sha2-256f` |
| SLH-DSA | FIPS 205 | `pqc-slh-dsa-shake-128s`, `pqc-slh-dsa-shake-128f`, `pqc-slh-dsa-shake-192s`, `pqc-slh-dsa-shake-192f`, `pqc-slh-dsa-shake-256s`, `pqc-slh-dsa-shake-256f` |

The provider maps these identifiers to liboqs' native ML-KEM, ML-DSA, and
SLH-DSA names. PyHSM rejects missing or disabled mechanisms instead of
silently changing algorithms.

## Quick start: CLI

All PQC commands use the same `--store` and master-password handling as
existing commands. Use `--password-file` in production rather than an
environment variable.

### 1. Generate an ML-KEM key

```bash
vectorguard-pyhsm --store keystore.enc generate kem-key --type pqc-ml-kem-768
```

### 2. Export the public key (base64)

```bash
vectorguard-pyhsm --store keystore.enc pqc-pubkey kem-key
```

### 3. Encapsulate a shared secret

```bash
vectorguard-pyhsm --store keystore.enc pqc-encapsulate kem-key > encapsulation.json
```

The JSON contains:

- `kem`: the parameter-set identifier
- `kem_ciphertext`: base64-encoded ML-KEM ciphertext
- `shared_secret`: base64-encoded 32-byte shared secret

The shared secret is sensitive. Pass it directly to an approved KDF and
zeroize it; do not log or persist it.

### 4. Decapsulate the same shared secret

```bash
CIPHERTEXT=$(python -c 'import json; print(json.load(open("encapsulation.json"))["kem_ciphertext"]))'

vectorguard-pyhsm --store keystore.enc pqc-decapsulate kem-key \
  --ciphertext "$CIPHERTEXT"
```

The base64 output must equal the `shared_secret` from step 3.

### 5. Encrypt and decrypt with the hybrid construction

This is the recommended high-level API for data protection. It uses
ML-KEM to establish a shared secret, HKDF-SHA256 to derive a 32-byte
wrapping key, and AES-256-GCM for authenticated encryption. ML-KEM is
not treated as a direct replacement for AES-KWP.

```bash
vectorguard-pyhsm --store keystore.enc pqc-encrypt kem-key \
  --data "secret message" > envelope.json

vectorguard-pyhsm --store keystore.enc pqc-decrypt kem-key \
  --data "$(cat envelope.json)"
```

The envelope is JSON and contains `kem_ciphertext`, `nonce`, `ciphertext`,
`kdf_info`, and `aad`; it never contains the shared secret or derived key.

### 6. Generate an ML-DSA signing key

```bash
vectorguard-pyhsm --store keystore.enc generate signing-key --type pqc-ml-dsa-65
```

### 7. Sign and verify

```bash
SIGNATURE=$(vectorguard-pyhsm --store keystore.enc pqc-sign signing-key \
  --data "message to sign")

vectorguard-pyhsm --store keystore.enc pqc-verify signing-key \
  "message to sign" "$SIGNATURE"
# VALID

vectorguard-pyhsm --store keystore.enc pqc-verify signing-key \
  "tampered message" "$SIGNATURE"
# INVALID (exit status 1)
```

### 8. Use SLH-DSA

```bash
vectorguard-pyhsm --store keystore.enc generate hash-signing-key \
  --type pqc-slh-dsa-sha2-128s

SIGNATURE=$(vectorguard-pyhsm --store keystore.enc pqc-sign hash-signing-key \
  --data "message to sign")

vectorguard-pyhsm --store keystore.enc pqc-verify hash-signing-key \
  "message to sign" "$SIGNATURE"
# VALID
```

SLH-DSA signatures are much larger than ML-DSA signatures. The `s`
parameter sets favor smaller signatures; `f` sets favor faster signing.

## Library usage

### Initialize the provider

The provider loads lazily on the first PQC operation. For applications that
want to validate provider availability at startup, call:

```python
from hsm.pqc_provider import initialize_pqc_providers

providers = initialize_pqc_providers()
if not providers:
    raise RuntimeError("PQC provider not installed; running classical-only")
```

### Generate keys and use hybrid encryption

```python
from hsm import PyHSM

with PyHSM(
    storage_path="keystore.enc",
    master_password="your-master-password",
) as hsm:
    hsm.generate_key("kem-key", "pqc-ml-kem-768")

    envelope = hsm.pqc_encrypt(
        "kem-key",
        b"secret message",
        kdf_info=b"application-context",
        aad=b"authenticated-metadata",
    )
    plaintext = hsm.pqc_decrypt("kem-key", envelope)
    assert plaintext == b"secret message"
```

### Raw KEM operations

```python
from hsm import PyHSM

with PyHSM(storage_path="keystore.enc", master_password="your-master-password") as hsm:
    hsm.generate_key("kem-key", "pqc-ml-kem-768")

    encapsulation = hsm.pqc_encapsulate("kem-key")
    # encapsulation["shared_secret"] is sensitive; use it immediately in a KDF.
    shared_secret = hsm.pqc_decapsulate("kem-key", encapsulation["kem_ciphertext"])
    assert shared_secret == encapsulation["shared_secret"]
```

### ML-DSA and SLH-DSA signatures

```python
from hsm import PyHSM

with PyHSM(storage_path="keystore.enc", master_password="your-master-password") as hsm:
    hsm.generate_key("signing-key", "pqc-ml-dsa-65")
    signature_hex = hsm.pqc_sign("signing-key", "message to sign")
    assert hsm.pqc_verify("signing-key", "message to sign", signature_hex)
```

### Public keys

```python
with PyHSM(storage_path="keystore.enc", master_password="your-master-password") as hsm:
    hsm.generate_key("signing-key", "pqc-ml-dsa-65")

    raw_public_key = hsm.get_pqc_public_key("signing-key")
    printable = hsm.get_public_key("signing-key")  # "base64:<...>"
```

PQC public keys are raw provider-native bytes encoded as base64. PyHSM does
not claim a universal PEM/JWK encoding for PQC. Evaluate COSE (RFC 9053)
and PKCS#8 (RFC 5958) for external interoperability.

### Provider-backed module helpers

For integrations that already hold raw key material:

```python
from hsm.core import (
    generate_pqc_key,
    pqc_encapsulate,
    pqc_decapsulate,
    pqc_sign,
    pqc_verify,
    hybrid_encapsulate_then_encrypt,
)
from hsm.pqc_provider import initialize_pqc_providers

initialize_pqc_providers()

public_key, private_key = generate_pqc_key("pqc-ml-kem-768")
ciphertext, shared_secret = pqc_encapsulate("pqc-ml-kem-768", public_key)
assert pqc_decapsulate("pqc-ml-kem-768", private_key, ciphertext) == shared_secret
```

The instance methods are preferred for normal use because they keep private
keys encrypted at rest and enforce policies and audit logging.

## Audit and policy behavior

- `generateKey`, `encrypt`, `decrypt`, `sign`, and `verify` audit events are
  written with the PQC key ID and caller ID.
- `allowed_callers`, `max_operations`, `expires_at`, `allow_encrypt`,
  `allow_decrypt`, and `allow_sign` are enforced for PQC operations.
- `rotate_key()` remains AES-only. PQC key rotation currently requires
  generating a new key and re-encrypting or re-signing data.
- `destroy_key()` removes PQC keys and zeroizes stored private-key buffers.
- `get_public_key()` returns `base64:<public key>` for PQC keys. Use
  `get_pqc_public_key()` when raw bytes are required.

## Limitations

- liboqs is not FIPS-validated; the provider is not a certified production
  assurance boundary.
- liboqs-python may need to build liboqs on platforms without a prebuilt
  native library. Automatic installation is blocked unless explicitly
  enabled.
- Python `bytes` and `str` values returned by a provider cannot be
  deterministically zeroized. PyHSM zeroizes mutable private-key buffers,
  but provider-native copies may remain in memory until garbage collection.
- PQC private keys are stored in the existing encrypted keystore envelope.
  Backups and keystores containing PQC keys require liboqs to use those keys.
- PQC key rotation and standardized COSE/PKCS#8 import/export are not yet
  implemented.
- The TypeScript layer has no PQC implementation in v2.6.0.

## Verify the installation

```bash
python -m pytest tests/test_pqc_security.py tests/test_pqc_functional.py -q --no-cov
```

With liboqs installed, the functional suite exercises all 3 ML-KEM sets,
all 3 ML-DSA sets, all 12 SLH-DSA sets, persistence, tamper detection,
policy enforcement, and CLI round-trips. Without liboqs, provider-dependent
tests are skipped and the framework tests still run.