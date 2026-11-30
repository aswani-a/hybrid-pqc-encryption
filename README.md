# Hybrid Classical + Post-Quantum Encryption (`X25519 + ML-KEM-768` & `Ed25519 + ML-DSA-65`)

[![Hybrid PQC Encryption CI](https://github.com)](https://github.com)
[![License: MIT](https://shields.io)](LICENSE)

A defense-in-depth cryptographic library and CLI utility combining classical elliptic-curve primitives (**X25519**, **Ed25519**) with NIST-standardized Post-Quantum Cryptography (**FIPS 203 ML-KEM-768**, **FIPS 204 ML-DSA-65**) and **AES-256-GCM**.

---

## 1. Security Architecture
* **Hybrid Key Encapsulation (`src/hybrid_kem.py`):** Combines classical **X25519** ECDH and post-quantum **ML-KEM-768** shared secrets via `HKDF-SHA256` bound to both ephemeral public keys and ciphertexts (`ikm = ss_x25519 || ss_mlkem || eph_pk || pq_ct`) to prevent downgrade attacks.
* **Composite Dual Signatures (`src/hybrid_sign.py`):** Signs payloads with both **Ed25519** and **ML-DSA-65**; verification succeeds if and only if **both** signatures are valid.
* **CLI File Encryption Tool (`hybrid_cli.py`):** End-to-end Sign-then-Encrypt (`Ed25519 + ML-DSA-65` -> `X25519 + ML-KEM-768 + AES-256-GCM`) command-line utility.

---

## 2. Performance Benchmark (50-Run Average)

| KEM Scheme | Avg Handshake (ms) | Wire Payload Size | Security Guarantee |
| :--- | :---: | :---: | :--- |
| **Classical (`X25519`)** | `0.1044 ms` | `32 B` | Classical ECDLP only |
| **Post-Quantum (`ML-KEM-768`)** | `11.1304 ms` | `1,088 B` | Module-LWE lattice only |
| **Hybrid (`X25519 + ML-KEM-768`)** | `11.3257 ms` | `1,120 B` | **Secure if EITHER holds** |

| Signature Scheme | Sign + Verify (ms) | Signature Size | Security Guarantee |
| :--- | :---: | :---: | :--- |
| **Classical (`Ed25519`)** | `0.2366 ms` | `64 B` | Classical EdDSA only |
| **Post-Quantum (`ML-DSA-65`)** | `79.6673 ms` | `3,309 B` | Module-LWE lattice only |
| **Hybrid (`Ed25519 + ML-DSA-65`)** | `74.6097 ms` | `3,373 B` | **Secure if EITHER holds** |

---

## 3. CLI Quickstart & Usage

```bash
git clone https://github.com/aswani-a/hybrid-pqc-encryption.git
cd hybrid-pqc-encryption

python3 -m venv venv
source venv/bin/activate
pip install -r requirements.txt

# 1. Generate hybrid keypairs for Alice (sender) and Bob (recipient)
python3 hybrid_cli.py keygen --name alice --out-dir keys
python3 hybrid_cli.py keygen --name bob --out-dir keys

# 2. Sign & encrypt a file
echo "Top-secret quantum-safe message" > message.txt
python3 hybrid_cli.py encrypt -i message.txt -o message.hpqc \
  --recipient-pub keys/bob.pub.json --sender-priv keys/alice.priv.json

# 3. Verify dual signature & decrypt the file
python3 hybrid_cli.py decrypt -i message.hpqc -o decrypted.txt \
  --recipient-priv keys/bob.priv.json --sender-pub keys/alice.pub.json

# 4. Run unit & CLI test suite
PYTHONPATH=. python3 -m unittest discover -s tests -v
```
