import time, statistics
from cryptography.hazmat.primitives.asymmetric import ed25519, x25519
from dilithium_py.ml_dsa import ML_DSA_65
from kyber_py.ml_kem import ML_KEM_768
from src.hybrid_kem import HybridKEM
from src.hybrid_sign import HybridSigner

MSG = b"Benchmark payload for Classical vs PQC vs Hybrid evaluation"

def run_benchmarks(iterations: int = 50):
    print(f"=== Classical vs. Post-Quantum vs. Hybrid Benchmark ({iterations}-Run Avg) ===\n")
    x_t, pq_t, hyb_t = [], [], []
    x_sk = x25519.X25519PrivateKey.generate()
    x_pk = x_sk.public_key()
    ek, dk = ML_KEM_768.keygen()
    bob_hyb = HybridKEM.generate_keypair()

    for _ in range(iterations):
        t0 = time.perf_counter(); eph = x25519.X25519PrivateKey.generate(); eph.exchange(x_pk); x_t.append((time.perf_counter() - t0) * 1000)
        t0 = time.perf_counter(); _, ct = ML_KEM_768.encaps(ek); ML_KEM_768.decaps(dk, ct); pq_t.append((time.perf_counter() - t0) * 1000)
        t0 = time.perf_counter(); _, bundle = HybridKEM.encapsulate(bob_hyb["x25519_pk"], bob_hyb["mlkem_ek"]); HybridKEM.decapsulate(bob_hyb, bundle); hyb_t.append((time.perf_counter() - t0) * 1000)

    print(f"{'KEM Scheme':<28} | {'Avg Handshake (ms)':<20} | {'Wire Payload Size'}")
    print("-" * 72)
    print(f"{'Classical (X25519)':<28} | {statistics.mean(x_t):<20.4f} | 32 B")
    print(f"{'Post-Quantum (ML-KEM-768)':<28} | {statistics.mean(pq_t):<20.4f} | 1,088 B")
    print(f"{'Hybrid (X25519+ML-KEM-768)':<28} | {statistics.mean(hyb_t):<20.4f} | 1,120 B\n")

    ed_t, dsa_t, hyb_sig_t = [], [], []
    ed_sk = ed25519.Ed25519PrivateKey.generate(); ed_pk = ed_sk.public_key()
    dsa_pk, dsa_sk = ML_DSA_65.keygen(); alice_hyb = HybridSigner.generate_keypair()

    for _ in range(iterations):
        t0 = time.perf_counter(); s = ed_sk.sign(MSG); ed_pk.verify(s, MSG); ed_t.append((time.perf_counter() - t0) * 1000)
        t0 = time.perf_counter(); s_pq = ML_DSA_65.sign(dsa_sk, MSG); ML_DSA_65.verify(dsa_pk, MSG, s_pq); dsa_t.append((time.perf_counter() - t0) * 1000)
        t0 = time.perf_counter(); s_hyb = HybridSigner.sign(alice_hyb, MSG); HybridSigner.verify(alice_hyb["ed25519_pk"], alice_hyb["mldsa_pk"], MSG, s_hyb); hyb_sig_t.append((time.perf_counter() - t0) * 1000)

    print(f"{'Signature Scheme':<28} | {'Sign+Verify (ms)':<20} | {'Signature Size'}")
    print("-" * 72)
    print(f"{'Classical (Ed25519)':<28} | {statistics.mean(ed_t):<20.4f} | 64 B")
    print(f"{'Post-Quantum (ML-DSA-65)':<28} | {statistics.mean(dsa_t):<20.4f} | 3,309 B")
    print(f"{'Hybrid (Ed25519+ML-DSA-65)':<28} | {statistics.mean(hyb_sig_t):<20.4f} | 3,373 B")

if __name__ == "__main__":
    run_benchmarks(50)
