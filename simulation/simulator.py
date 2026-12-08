"""
simulator.py -- CV-QKD (GG02) slice reconciliation simulator

Inputs (only):  V_a, T, eta, v_el, xi, beta
Outputs:        Mutual information, Holevo bound, secret key rate,
                BER before error correction (per slice),
                BER after error correction (per slice),
                SNR,
                secret key bits [1:100]

Usage:
    python simulator.py
    python simulator.py --V_a 11 --T 0.95 --eta 0.8 --v_el 0.1 --xi 0.01 --beta 0.92

Requires `functions.py` (your existing helper module) on the import path.
"""

from pathlib import Path
import sys

REPO_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT / "common"))


import argparse
import math

import numpy as np
from scipy import sparse

import functions

# ----------------------------------------------------------------------
# Fixed setup (NOT user inputs)
# ----------------------------------------------------------------------
H_PATH = REPO_ROOT / "data" / "H_irregular_rate_half_eq5_6_n10000.npz"
N_SLICES = 4                    # m in the original code (2**4 = 16 quantisation levels)
MAX_ITER = 200
RNG_SEED = 0

# Symmetric boundaries from Fig. 2 of the paper (Sigma=1, sigma=1/sqrt(3))
TAU_POS = [0.0, 0.254, 0.514, 0.768, 1.081, 1.411, 1.808, 2.347]
TAU = np.array([-np.inf] + [-x for x in TAU_POS[::-1]] + TAU_POS + [np.inf])


def load_ldpc(path=H_PATH):
    """Load the LDPC parity-check matrix and its canonical edge lists."""
    H = sparse.load_npz(path).tocsr()
    H.data = (H.data % 2).astype(np.uint8)
    m_checks, n_vars = H.shape
    H_coo = H.tocoo()
    chk_idx = H_coo.row.astype(np.int64)
    var_idx = H_coo.col.astype(np.int64)
    return H, chk_idx, var_idx, m_checks, n_vars


def binary_entropy(p):
    if p <= 0.0 or p >= 1.0:
        return 0.0
    return -(p * math.log2(p) + (1 - p) * math.log2(1 - p))


def simulate(V_a, T, eta, v_el, xi, beta, verbose=True):
    # ------------------------------------------------------------------
    # Channel / noise parameters
    # ------------------------------------------------------------------
    V_n = 1 + v_el + eta * T * xi
    SNR = ((V_a - 1) * T * eta) / V_n

    Sigma = V_a      # as in the original code
    sigma = V_n

    # ------------------------------------------------------------------
    # LDPC code
    # ------------------------------------------------------------------
    H, chk_idx, var_idx, m_checks, n = load_ldpc()
    if verbose:
        print(f"Loaded H: {m_checks} checks x {n} variables (rate = {1 - m_checks / n:.3f})")
        print(f"Edges E = {len(chk_idx)}")

    # ------------------------------------------------------------------
    # Alice & Bob's correlated Gaussian data, sliced into 4 bit-streams
    # ------------------------------------------------------------------
    N = n
    rng = np.random.default_rng(RNG_SEED)
    x = rng.normal(0, Sigma, N)
    eps = rng.normal(0, sigma, N)
    xprime = x + eps

    A = [[] for _ in range(N_SLICES)]
    B = [[] for _ in range(N_SLICES)]

    for k in range(N):
        s_alice = functions.alice_slices(x[k], TAU, N_SLICES)
        s_bob = functions.bob_slice_estimates(xprime[k], TAU, Sigma, sigma, N_SLICES)
        for i in range(N_SLICES):
            A[i].append(s_alice[i])
            B[i].append(s_bob[i])

    # ------------------------------------------------------------------
    # Per-slice syndrome-based LDPC reconciliation
    # ------------------------------------------------------------------
    ber_before = []
    ber_after = []
    converged_flags = []
    iters_used = []
    secret_key_parts = []

    for i in range(N_SLICES):
        Alice_array = np.array(A[i])
        Bob_array = np.array(B[i])

        errors_before = int(np.sum(Alice_array != Bob_array))
        p_emp = errors_before / n
        ber_before.append(p_emp)

        # keep the crossover estimate inside (0, 0.5) so decoder LLRs stay finite
        p_dec = min(max(p_emp, 1e-6), 0.5 - 1e-6)

        Z1 = functions.ldpc_syndrome_encode(H, Alice_array)

        if verbose:
            print(f"\n[Slice {i + 1}] Compression: n={n} -> {len(Z1)} syndrome bits "
                  f"(R1={len(Z1) / n:.3f} vs H(p)={binary_entropy(p_emp):.3f})")

        X_hat, converged, iters = functions.ldpc_syndrome_decode(
            H, chk_idx, var_idx, Z1, Bob_array, p_dec, max_iter=MAX_ITER
        )

        errors_after = int(np.sum(Alice_array != X_hat))
        ber_after.append(errors_after / n)
        converged_flags.append(bool(converged))
        iters_used.append(int(iters))
        secret_key_parts.append(X_hat)

    secret_key = np.concatenate(secret_key_parts)

    # ------------------------------------------------------------------
    # Information-theoretic quantities
    # ------------------------------------------------------------------
    mutual_info, holevo_bound, key_rate = functions.key_rate_calculation(
        V_a, T, eta, v_el, xi, beta
    )

    results = {
        "mutual_information": mutual_info,
        "holevo_bound": holevo_bound,
        "secret_key_rate": key_rate,
        "SNR": SNR,
        "ber_before": ber_before,
        "ber_after": ber_after,
        "converged": converged_flags,
        "iterations": iters_used,
        "secret_key": secret_key,
    }
    return results


def print_report(r):
    line = "=" * 60
    print("\n" + line)
    print(" CV-QKD SIMULATION RESULTS")
    print(line)

    print(f"\nSNR                     : {r['SNR']:.6f}")
    print(f"Mutual information I_AB : {r['mutual_information']}")
    print(f"Holevo bound chi_BE     : {r['holevo_bound']}")
    print(f"Secret key rate         : {r['secret_key_rate']}")

    print("\nBER before error correction:")
    for i, b in enumerate(r["ber_before"], 1):
        print(f"  Slice {i}: {b:.5f}")

    print("\nBER after error correction:")
    for i, (b, c, it) in enumerate(zip(r["ber_after"], r["converged"], r["iterations"]), 1):
        status = "converged" if c else "FAILED to converge"
        print(f"  Slice {i}: {b:.2e}   ({it} iters, {status})")

    print("\nSecret key bits [1:100]:")
    print(r["secret_key"][1:100])
    print(line)


def main():
    parser = argparse.ArgumentParser(description="CV-QKD slice-reconciliation simulator")
    parser.add_argument("--V_a", type=float, default=11)
    parser.add_argument("--T", type=float, default=0.95)
    parser.add_argument("--eta", type=float, default=0.8)
    parser.add_argument("--v_el", type=float, default=0.1)
    parser.add_argument("--xi", type=float, default=0.01)
    parser.add_argument("--beta", type=float, default=0.92)
    args = parser.parse_args()

    results = simulate(args.V_a, args.T, args.eta, args.v_el, args.xi, args.beta)
    print_report(results)


if __name__ == "__main__":
    main()