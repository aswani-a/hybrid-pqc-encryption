import unittest, tempfile, subprocess, sys
from pathlib import Path
from src.hybrid_kem import HybridKEM
from src.hybrid_sign import HybridSigner

class TestHybridCrypto(unittest.TestCase):
    def test_hybrid_kem_roundtrip(self):
        bob = HybridKEM.generate_keypair()
        msg = b"Zero-trust hybrid quantum-safe payload"
        bundle = HybridKEM.encrypt_message(bob["x25519_pk"], bob["mlkem_ek"], msg)
        self.assertEqual(HybridKEM.decrypt_message(bob, bundle), msg)

    def test_hybrid_kem_tamper_rejected(self):
        bob = HybridKEM.generate_keypair()
        bundle = HybridKEM.encrypt_message(bob["x25519_pk"], bob["mlkem_ek"], b"authentic")
        bundle["ciphertext"] = bytes([bundle["ciphertext"][0] ^ 0xFF]) + bundle["ciphertext"][1:]
        with self.assertRaises(Exception):
            HybridKEM.decrypt_message(bob, bundle)

    def test_hybrid_dual_signature(self):
        alice = HybridSigner.generate_keypair()
        msg = b"Authorize BGP route update"
        sigs = HybridSigner.sign(alice, msg)
        self.assertTrue(HybridSigner.verify(alice["ed25519_pk"], alice["mldsa_pk"], msg, sigs))
        self.assertFalse(HybridSigner.verify(alice["ed25519_pk"], alice["mldsa_pk"], b"tampered", sigs))

    def test_cli_end_to_end(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            keys_dir, plain_file, enc_file, dec_file = tmp_path / "keys", tmp_path / "secret.txt", tmp_path / "secret.hpqc", tmp_path / "decrypted.txt"
            plain_file.write_bytes(b"Confidential hybrid-encrypted file content")
            for name in ["alice", "bob"]:
                subprocess.run([sys.executable, "hybrid_cli.py", "keygen", "--name", name, "--out-dir", str(keys_dir)], check=True)
            subprocess.run([sys.executable, "hybrid_cli.py", "encrypt", "-i", str(plain_file), "-o", str(enc_file), "--recipient-pub", str(keys_dir / "bob.pub.json"), "--sender-priv", str(keys_dir / "alice.priv.json")], check=True)
            subprocess.run([sys.executable, "hybrid_cli.py", "decrypt", "-i", str(enc_file), "-o", str(dec_file), "--recipient-priv", str(keys_dir / "bob.priv.json"), "--sender-pub", str(keys_dir / "alice.pub.json")], check=True)
            self.assertEqual(dec_file.read_bytes(), b"Confidential hybrid-encrypted file content")

if __name__ == "__main__":
    unittest.main()
