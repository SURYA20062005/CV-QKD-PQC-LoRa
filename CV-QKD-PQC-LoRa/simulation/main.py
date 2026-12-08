
from pathlib import Path
import sys

REPO_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT / "common"))

import numpy as np 
import functions 
import maths
import scipy
from scipy.stats import norm
import numpy as np
from scipy import sparse
import math





# ----------------------------------------------------------------------
# 0. Load the LDPC H matrix (rate-1/2 irregular code, Eq. 5-6, n=10000)
#    built previously from the paper's degree distributions.
# ----------------------------------------------------------------------
H = sparse.load_npz(REPO_ROOT / "data" / "H_irregular_rate_half_eq5_6_n10000.npz").tocsr()
H.data = (H.data % 2).astype(np.uint8)
m, n = H.shape
print(f"Loaded H: {m} checks x {n} variables (rate = {1 - m/n:.3f})")

H_coo = H.tocoo()
chk_idx = H_coo.row.astype(np.int64)   # check node index for each edge (canonical edge order)
var_idx = H_coo.col.astype(np.int64)   # variable node index for each edge (same order)
E = len(chk_idx)
print(f"Edges E = {E}")

LLR_CLIP = 25.0   # numerical clipping to avoid overflow in tanh/atanh
EPS = 1e-12

# ----------------------------------------------------------------------
# 1. Alice & Bob's data: X (source), Y (side info) correlated via BSC(p)
# ----------------------------------------------------------------------

n_bits = n
Secret_Key = []

V_a = 11
T = 0.95
eta = 0.8
v_el = 0.1
xi = 0.01
beta = 0.92

V_n = 1 + v_el + eta*T*xi

SNR = ((V_a-1)*T*eta)/V_n

Sigma = V_a
sigma = V_n
m = 4
t = 2 ** m

# Symmetric boundaries from Fig. 2 of the paper (Sigma=1, sigma=1/sqrt(3))

tau_pos = [0.0, 0.254, 0.514, 0.768, 1.081, 1.411, 1.808, 2.347]
tau = np.array([-np.inf] + [-x for x in tau_pos[::-1]] + tau_pos + [np.inf])
print("this is tau",tau)
for i in range (18):
    y = math.erf(tau[i])
    print(y)



# tau now has length 17 = t+1, symmetric around 0

rng = np.random.default_rng(0)
N = 10000
x = rng.normal(0, Sigma, N)
eps = rng.normal(0, sigma, N)
xprime = x + eps

A =[[],[],[],[]]
B =[[],[],[],[]]

error = 0 
errors = np.zeros(m)
for k in range(N):
    s_alice = functions.alice_slices(x[k], tau, m)
    # print("alice",k,s_alice)
    s_bob = functions.bob_slice_estimates(xprime[k], tau, Sigma, sigma, m)
    # print("bob",k,s_bob)

    
    

        

    for i in range(m):
        A[i].append(s_alice[i])
        B[i].append(s_bob[i])
        
        errors[i] += (s_alice[i] != s_bob[i])
        
# print("these are alice bits:", s_alice)
# print("these are bob bits:",s_bob)
# print("Empirical error rates e1..e4:", errors / N)
for i in range(4):
    error += errors[i]  # this is the total error
# print("total ber:",error/(4*N)  )

# print(A[3])
# print(B[3])

for i in range(4):
    count = sum(x != y for x, y in zip(A[i], B[i]))

    p = count/n
    # print(count)
    # print("BER:", count/N)
        

    # print("this is A[0]",A[i])
    Alice_array = np.array(A[i])
    Bob_array = np.array(B[i])
    print(len(Alice_array),type(Alice_array),Alice_array.shape)

    Z1 = functions.ldpc_syndrome_encode(H, Alice_array)

    print(f"\nCompression: n={n_bits} source bits -> {len(Z1)} syndrome bits "
            f"(ratio {n_bits/len(Z1):.3f}:1, R1={len(Z1)/n_bits:.3f} vs H(p)={-(p*np.log2(p)+(1-p)*np.log2(1-p)):.3f})")

    # --- Error BEFORE correction: Bob's naive guess is just Y itself ---
    errors_before = np.sum(Alice_array != Bob_array)
    ber_before = errors_before / n_bits
    print(f"\nErrors BEFORE decoding (X vs Y, i.e. side info alone): "
            f"{errors_before} / {n_bits}  (BER = {ber_before:.5f})")

    # --- Bob: decode using Z1 and Y ---
    # we have a relationship between snr and p, so parameter estimation can provide p , on top of that the code is not very susceptible to p.
    X_hat, converged, iters = functions.ldpc_syndrome_decode(H, chk_idx, var_idx, Z1, Bob_array, p, max_iter=200)

    errors_after = np.sum(Alice_array != X_hat)
    ber_after = errors_after / n_bits
    print(f"\nDecoder ran {iters} iteration(s); syndrome check "
            f"{'PASSED (H x_hat = Z1)' if converged else 'FAILED to converge (residual/trapping set)'}")
    print(f"Errors AFTER decoding (X vs X_hat): {errors_after} / {n_bits}  (BER = {ber_after:.2e})")
    print(f"\nSummary: BER dropped from {ber_before:.5f} (side info alone) "
            f"to {ber_after:.2e} after syndrome-based LDPC decoding.")

    Secret_Key.append(X_hat)


Secret_Key = np.concatenate(Secret_Key)

a,b,c = functions.key_rate_calculation(V_a,T,eta,v_el,xi,beta)
print(a,b,c)


print(SNR)

print(Secret_Key[1:100])