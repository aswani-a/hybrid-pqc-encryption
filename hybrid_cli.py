#!/usr/bin/env python3
import argparse
import base64
import json
from pathlib import Path
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ed25519, x25519
from src.hybrid_kem import HybridKEM
from src.hybrid_sign import HybridSigner

def _b64e(b: bytes) -> str:
    return base64.b64encode(b).decode("ascii")

def _b64d(s: str) -> bytes:
    return base64.b64decode(s.encode("ascii"))

def cmd_keygen(args):
    out_dir = Path(args.out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)

    kem_keys = HybridKEM.generate_keypair()
    sig_keys = HybridSigner.generate_keypair()

    pub_bundle = {
        "scheme": "HYBRID-X25519-MLKEM768-ED25519-MLDSA65",
        "x25519_pk": _b64e(kem_keys["x25519_pk"]),
        "mlkem_ek": _b64e(kem_keys["mlkem_ek"]),
        "ed25519_pk": _b64e(sig_keys["ed25519_pk"]),
        "mldsa_pk": _b64e(sig_keys["mldsa_pk"]),
    }

    priv_bundle = {
        "scheme": "HYBRID-X25519-MLKEM768-ED25519-MLDSA65",
        "x25519_sk": _b64e(kem_keys["x25519_sk"].private_bytes(
            serialization.Encoding.Raw,
            serialization.PrivateFormat.Raw,
            serialization.NoEncryption(),
        )),
        "mlkem_dk": _b64e(kem_keys["mlkem_dk"]),
        "ed25519_sk": _b64e(sig_keys["ed25519_sk"].private_bytes(
            serialization.Encoding.Raw,
            serialization.PrivateFormat.Raw,
            serialization.NoEncryption(),
        )),
        "mldsa_sk": _b64e(sig_keys["mldsa_sk"]),
    }

    pub_path = out_dir / f"{args.name}.pub.json"
    priv_path = out_dir / f"{args.name}.priv.json"
    pub_path.write_text(json.dumps(pub_bundle, indent=2))
    priv_path.write_text(json.dumps(priv_bundle, indent=2))
    print(f"[+] Generated hybrid keypair:\n    Public:  {pub_path}\n    Private: {priv_path}")

def cmd_encrypt(args):
    plaintext = Path(args.input).read_bytes()
    recipient_pub = json.loads(Path(args.recipient_pub).read_text())
    sender_priv = json.loads(Path(args.sender_priv).read_text())

    sender_keys = {
        "ed25519_sk": ed25519.Ed25519PrivateKey.from_private_bytes(_b64d(sender_priv["ed25519_sk"])),
        "mldsa_sk": _b64d(sender_priv["mldsa_sk"]),
    }

    # Sign-then-Encrypt with Composite Ed25519 + ML-DSA-65 and Hybrid X25519 + ML-KEM-768
    sigs = HybridSigner.sign(sender_keys, plaintext)
    inner_payload = json.dumps({
        "filename": Path(args.input).name,
        "plaintext_b64": _b64e(plaintext),
        "ed25519_sig_b64": _b64e(sigs["ed25519_sig"]),
        "mldsa_sig_b64": _b64e(sigs["mldsa_sig"]),
    }).encode("utf-8")

    enc_bundle = HybridKEM.encrypt_message(
        _b64d(recipient_pub["x25519_pk"]),
        _b64d(recipient_pub["mlkem_ek"]),
        inner_payload,
    )

    envelope = {
        "version": "1.0",
        "cipher": "HYBRID-X25519-MLKEM768-AES256GCM+ED25519-MLDSA65",
        "x25519_ephemeral_pk": _b64e(enc_bundle["x25519_ephemeral_pk"]),
        "mlkem_ciphertext": _b64e(enc_bundle["mlkem_ciphertext"]),
        "iv": _b64e(enc_bundle["iv"]),
        "ciphertext": _b64e(enc_bundle["ciphertext"]),
    }
    Path(args.output).write_text(json.dumps(envelope, indent=2))
    print(f"[+] Encrypted & signed '{args.input}' -> '{args.output}' ({Path(args.output).stat().st_size} bytes)")

def cmd_decrypt(args):
    envelope = json.loads(Path(args.input).read_text())
    recipient_priv = json.loads(Path(args.recipient_priv).read_text())
    sender_pub = json.loads(Path(args.sender_pub).read_text())

    recipient_keys = {
        "x25519_sk": x25519.X25519PrivateKey.from_private_bytes(_b64d(recipient_priv["x25519_sk"])),
        "mlkem_dk": _b64d(recipient_priv["mlkem_dk"]),
    }

    decrypted_inner = HybridKEM.decrypt_message(
        recipient_keys,
        {
            "x25519_ephemeral_pk": _b64d(envelope["x25519_ephemeral_pk"]),
            "mlkem_ciphertext": _b64d(envelope["mlkem_ciphertext"]),
            "iv": _b64d(envelope["iv"]),
            "ciphertext": _b64d(envelope["ciphertext"]),
        },
    )
    inner = json.loads(decrypted_inner.decode("utf-8"))
    plaintext = _b64d(inner["plaintext_b64"])

    is_authentic = HybridSigner.verify(
        _b64d(sender_pub["ed25519_pk"]),
        _b64d(sender_pub["mldsa_pk"]),
        plaintext,
        {
            "ed25519_sig": _b64d(inner["ed25519_sig_b64"]),
            "mldsa_sig": _b64d(inner["mldsa_sig_b64"]),
        },
    )
    if not is_authentic:
        raise SystemExit("[-] ERROR: Composite Ed25519 + ML-DSA-65 signature verification FAILED!")

    Path(args.output).write_bytes(plaintext)
    print(f"[+] Verified dual signature & decrypted '{args.input}' -> '{args.output}'")

def main():
    parser = argparse.ArgumentParser(description="Hybrid Classical + Post-Quantum File Encryption CLI")
    sub = parser.add_subparsers(dest="command", required=True)

    p_gen = sub.add_parser("keygen", help="Generate hybrid X25519+ML-KEM-768 and Ed25519+ML-DSA-65 keypair")
    p_gen.add_argument("--name", required=True, help="Keypair prefix (e.g., alice or bob)")
    p_gen.add_argument("--out-dir", default="keys", help="Output directory for key files")
    p_gen.set_defaults(func=cmd_keygen)

    p_enc = sub.add_parser("encrypt", help="Sign and encrypt a file with hybrid PQC")
    p_enc.add_argument("-i", "--input", required=True, help="Input plaintext file")
    p_enc.add_argument("-o", "--output", required=True, help="Output encrypted .hpqc file")
    p_enc.add_argument("--recipient-pub", required=True, help="Recipient .pub.json key file")
    p_enc.add_argument("--sender-priv", required=True, help="Sender .priv.json key file")
    p_enc.set_defaults(func=cmd_encrypt)

    p_dec = sub.add_parser("decrypt", help="Decrypt and verify a hybrid-encrypted file")
    p_dec.add_argument("-i", "--input", required=True, help="Input encrypted .hpqc file")
    p_dec.add_argument("-o", "--output", required=True, help="Output decrypted file")
    p_dec.add_argument("--recipient-priv", required=True, help="Recipient .priv.json key file")
    p_dec.add_argument("--sender-pub", required=True, help="Sender .pub.json key file")
    p_dec.set_defaults(func=cmd_decrypt)

    args = parser.parse_args()
    args.func(args)

if __name__ == "__main__":
    main()
