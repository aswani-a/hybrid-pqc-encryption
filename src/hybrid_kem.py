import os
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import x25519
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from kyber_py.ml_kem import ML_KEM_768

class HybridKEM:
    """
    Hybrid X25519 + ML-KEM-768 Key Encapsulation Mechanism.
    Combines classical ECDH and NIST FIPS 203 shared secrets via HKDF-SHA256
    bound to both ciphertexts/public keys to prevent downgrade attacks.
    """

    @staticmethod
    def generate_keypair() -> dict:
        x_sk = x25519.X25519PrivateKey.generate()
        x_pk = x_sk.public_key().public_bytes(
            serialization.Encoding.Raw, serialization.PublicFormat.Raw
        )
        pq_ek, pq_dk = ML_KEM_768.keygen()
        return {
            "x25519_sk": x_sk,
            "x25519_pk": x_pk,
            "mlkem_ek": pq_ek,
            "mlkem_dk": pq_dk,
        }

    @staticmethod
    def _combine_secrets(ss_x25519: bytes, ss_mlkem: bytes, x_ephemeral_pk: bytes, pq_ct: bytes) -> bytes:
        ikm = ss_x25519 + ss_mlkem + x_ephemeral_pk + pq_ct
        return HKDF(
            algorithm=hashes.SHA256(),
            length=32,
            salt=None,
            info=b"HYBRID-X25519-MLKEM768-AES256GCM-v1",
        ).derive(ikm)

    @classmethod
    def encapsulate(cls, recipient_x25519_pk: bytes, recipient_mlkem_ek: bytes) -> tuple[bytes, dict]:
        # 1. Classical X25519 ephemeral key exchange
        eph_sk = x25519.X25519PrivateKey.generate()
        eph_pk = eph_sk.public_key().public_bytes(
            serialization.Encoding.Raw, serialization.PublicFormat.Raw
        )
        peer_x_pub = x25519.X25519PublicKey.from_public_bytes(recipient_x25519_pk)
        ss_classical = eph_sk.exchange(peer_x_pub)

        # 2. Post-Quantum ML-KEM-768 encapsulation
        ss_pqc, pq_ct = ML_KEM_768.encaps(recipient_mlkem_ek)

        # 3. Cryptographic combiner (HKDF-SHA256)
        hybrid_key = cls._combine_secrets(ss_classical, ss_pqc, eph_pk, pq_ct)
        bundle = {"x25519_ephemeral_pk": eph_pk, "mlkem_ciphertext": pq_ct}
        return hybrid_key, bundle

    @classmethod
    def decapsulate(cls, recipient_keys: dict, bundle: dict) -> bytes:
        eph_pk = bundle["x25519_ephemeral_pk"]
        pq_ct = bundle["mlkem_ciphertext"]

        peer_eph_pub = x25519.X25519PublicKey.from_public_bytes(eph_pk)
        ss_classical = recipient_keys["x25519_sk"].exchange(peer_eph_pub)
        ss_pqc = ML_KEM_768.decaps(recipient_keys["mlkem_dk"], pq_ct)

        return cls._combine_secrets(ss_classical, ss_pqc, eph_pk, pq_ct)

    @classmethod
    def encrypt_message(cls, recipient_x25519_pk: bytes, recipient_mlkem_ek: bytes, plaintext: bytes) -> dict:
        session_key, kem_bundle = cls.encapsulate(recipient_x25519_pk, recipient_mlkem_ek)
        iv = os.urandom(12)
        ciphertext = AESGCM(session_key).encrypt(iv, plaintext, None)
        return {**kem_bundle, "iv": iv, "ciphertext": ciphertext}

    @classmethod
    def decrypt_message(cls, recipient_keys: dict, encrypted_bundle: dict) -> bytes:
        session_key = cls.decapsulate(recipient_keys, encrypted_bundle)
        return AESGCM(session_key).decrypt(
            encrypted_bundle["iv"], encrypted_bundle["ciphertext"], None
        )
