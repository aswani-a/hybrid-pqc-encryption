from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ed25519
from dilithium_py.ml_dsa import ML_DSA_65

class HybridSigner:
    """
    Composite Dual-Signature Scheme: Ed25519 + ML-DSA-65 (FIPS 204).
    Both signatures are generated over the message and BOTH must verify,
    guaranteeing security against both quantum attackers and classical/lattice breaks.
    """

    @staticmethod
    def generate_keypair() -> dict:
        ed_sk = ed25519.Ed25519PrivateKey.generate()
        ed_pk = ed_sk.public_key().public_bytes(
            serialization.Encoding.Raw, serialization.PublicFormat.Raw
        )
        pq_pk, pq_sk = ML_DSA_65.keygen()
        return {
            "ed25519_sk": ed_sk,
            "ed25519_pk": ed_pk,
            "mldsa_pk": pq_pk,
            "mldsa_sk": pq_sk,
        }

    @staticmethod
    def sign(signer_keys: dict, message: bytes) -> dict:
        sig_classical = signer_keys["ed25519_sk"].sign(message)
        sig_pqc = ML_DSA_65.sign(signer_keys["mldsa_sk"], message)
        return {"ed25519_sig": sig_classical, "mldsa_sig": sig_pqc}

    @staticmethod
    def verify(ed25519_pk: bytes, mldsa_pk: bytes, message: bytes, sig_bundle: dict) -> bool:
        try:
            pub_ed = ed25519.Ed25519PublicKey.from_public_bytes(ed25519_pk)
            pub_ed.verify(sig_bundle["ed25519_sig"], message)
        except (InvalidSignature, ValueError):
            return False

        return ML_DSA_65.verify(mldsa_pk, message, sig_bundle["mldsa_sig"])
