import numpy as np
import maths
from scipy import sparse
from scipy.stats import norm



# The LDPC matrix is loaded by the Alice/Bob application, not at import time.
# Decoder uses the matrix passed in, including its own edge count.

LLR_CLIP = 25.0   # numerical clipping to avoid overflow in tanh/atanh
EPS = 1e-12



def mutual_information (eta,T,V_A,V_N ):

    I = 0.5*np.log2(1 + eta*T*V_A/V_N)

    return I


def key_rate_calculation(m, t, h, e, v, bt):
    """
    Calculates the secret key rate, after computing the mutual information and Holevo bound. The analysis follows the
    entanglement-based representation of the protocol.
    :param m: Alice's modulation variance.
    :param t: The channel transmissivity.
    :param h: The setup efficiency.
    :param e: The excess noise.
    :param v: The electronic noise.
    :param bt: The reconciliation efficiency.
    :return i: The mutual information.
    :return x: The Holevo bound, which is the maximum amount of information that Eve can steal in a collective attack.
    :return r: The secret key rate.
    """

    # Calculate the thermal noise
    omega = (t * e - t + 1) / (1 - t)

    # Calculate the mutual information
    s_y = t * h * (m - 1 + e) + v + 1  # Variance of Gaussian variable y
    s_xy = h * t * e + v + 1  # Conditional variance between x and y
    i = 0.5 * np.log2(s_y / s_xy)

    # Define the global output state parameters
    # c = np.sqrt(t * hd * (vA ** 2 - 1))
    b = t * h * (m + e) + 1 - (t * h) + v
    gamma = np.sqrt(h * (1 - t) * (omega ** 2 - 1))
    # delta = -np.sqrt((1 - t) * (vA ** 2 - 1))
    theta = np.sqrt(h * t * (1 - t)) * (omega - m)
    psi = np.sqrt(t * (omega ** 2 - 1))
    phi = t * omega + (1 - t) * m

    # The global output state ρA′BeE′ of Alice, Bob and Eve is zero-mean Gaussian with CM V_A'BeE'
    # To compute the Holevo bound, we need to derive the von Neumann entropies S(ρeE′) and S(ρeE′|y) which can be
    # computed from the symplectic spectra of the reduced CM VeE′ and the conditional CM VeE′|y
    v_eE = np.array([[omega, 0,     psi,    0],
                     [0,     omega, 0,      -psi],
                     [psi,   0,     phi,    0],
                     [0,    -psi,   0,      phi]])
    v_eEy = v_eE - (b ** -1) * np.array([[gamma ** 2,    0,     gamma * theta, 0],
                                             [0,             0,     0,             0],
                                             [gamma * theta, 0,     theta ** 2,    0],
                                             [0,             0,     0,             0]])

    v_1, v_2 = maths.symplectic_eigenvalue_calculation(v_eE)
    v_3, v_4 = maths.symplectic_eigenvalue_calculation(v_eEy)

    x = maths.von_neumann_entropy(v_1) + maths.von_neumann_entropy(v_2) - maths.von_neumann_entropy(v_3) - maths.von_neumann_entropy(v_4)  # Holevo bound
    r = bt * i - x  # Secret key rate

    return i, x, r


def ldpc_syndrome_decode(H, chk_idx, var_idx, Z1, Y, p, max_iter=100):
    m, n = H.shape
    s = Z1.astype(np.int8)                     # s_j, j = 1..n-k   (syndrome bits)

    # Eq. (1): q_i,0 = (1 - 2 y_i) * log((1-p)/p),  i = 1..n
    q0 = (1.0 - 2.0 * Y.astype(np.float64)) * np.log((1.0 - p) / p)

    # q^out_{i,m}: variable-to-check message per edge, initialized to q_i,0 (Sec. III-B, eq. below (2))
    q_v2c = q0[var_idx].copy()
    q_c2v = np.zeros(len(chk_idx), dtype=np.float64)       # t^out_{j,m}: check-to-variable message per edge

    x_hat = np.zeros(n, dtype=np.uint8)
    converged = False
    n_iters_run = 0

    for it in range(1, max_iter + 1):
        n_iters_run = it

        # ---- Check node update, Eq. (3): tanh(t_out_jm/2) = (1-2 s_j) * prod_{i != m} tanh(t_in_im/2)
        tanh_in = np.tanh(np.clip(q_v2c, -LLR_CLIP, LLR_CLIP) / 2.0)
        sign_e = np.sign(tanh_in)
        sign_e[sign_e == 0] = 1.0
        logmag_e = np.log(np.clip(np.abs(tanh_in), EPS, 1.0))

        neg_count = np.zeros(m, dtype=np.int64)
        np.add.at(neg_count, chk_idx, (sign_e < 0).astype(np.int64))
        total_sign_chk = 1.0 - 2.0 * (neg_count % 2)          # product of signs at each check

        total_logmag_chk = np.zeros(m, dtype=np.float64)
        np.add.at(total_logmag_chk, chk_idx, logmag_e)

        excl_sign = total_sign_chk[chk_idx] * sign_e           # exclude own edge (sign_e^2 = 1)
        excl_logmag = total_logmag_chk[chk_idx] - logmag_e
        excl_prod = excl_sign * np.exp(excl_logmag)

        s_factor = (1.0 - 2.0 * s[chk_idx]).astype(np.float64)  # (1 - 2 s_j) syndrome sign
        arg = np.clip(s_factor * excl_prod, -1 + EPS, 1 - EPS)
        q_c2v = 2.0 * np.arctanh(arg)                            # t^out_{j,m}, Eq. (3)

        # ---- Variable node update, Eq. (2): q_out_im = q_i,0 + sum_{j != m} q_in_jm
        sum_per_var = np.zeros(n, dtype=np.float64)
        np.add.at(sum_per_var, var_idx, q_c2v)
        q_v2c = q0[var_idx] + sum_per_var[var_idx] - q_c2v       # exclude own incoming edge

        # ---- Hard decision, Eq. (4): use total LLR (q_i,0 + sum over ALL incoming edges)
        total_llr = q0 + sum_per_var
        x_hat = (total_llr < 0).astype(np.uint8)

        # Early stop once the estimate satisfies the syndrome (Sec. III-B decoding goal)
        if np.array_equal(H.dot(x_hat) % 2, s.astype(np.uint8)):
            converged = True
            break

    return x_hat, converged, n_iters_run



def bit_pattern(a, m):
    """
    Given 1-indexed interval number a (1..2^m), return the m bits
    (S1,...,Sm) assigned to it, per the paper's Eq. (15) rule:
    take (a-1) in binary and assign LSB->S1, ..., MSB->Sm.
    """
    code = a - 1
    return [(code >> (i - 1)) & 1 for i in range(1, m + 1)]


def alice_slices(x, tau, m):
    """
    Alice's side: given raw value x and interval boundaries tau
    (length t+1, tau[0]=-inf, tau[t]=+inf), return her slice string
    S1...Sm as a list of ints.
    """
    t = 2 ** m
    # locate interval index a (1-indexed) such that tau[a-1] <= x < tau[a]
    a = np.searchsorted(tau, x, side='right')
    a = int(np.clip(a, 1, t))
    return bit_pattern(a, m)


def bob_slice_estimates(x_prime, tau, Sigma, sigma, m):
    """
    Bob's side: given his noisy value x_prime, interval boundaries tau,
    and the channel parameters, return his ML slice estimates
    Shat_1, ..., Shat_m as a list of ints.

    At each step i, Bob only considers intervals consistent with his
    OWN previously estimated bits (this mirrors the real protocol: after
    BCP correction, Bob's corrected bits equal Alice's; here, for a
    standalone estimator demo, we condition on Bob's running estimate).
    """
    t = 2 ** m

    # Conditional distribution of X given X' = x_prime
    mu = x_prime * (Sigma ** 2) / (Sigma ** 2 + sigma ** 2)
    var = (Sigma ** 2 * sigma ** 2) / (Sigma ** 2 + sigma ** 2)
    std = np.sqrt(var)

    # Weight (posterior mass) of each interval a = 1..t
    weights = np.zeros(t + 1)  # 1-indexed, weights[0] unused
    for a in range(1, t + 1):
        lo, hi = tau[a - 1], tau[a]
        cdf_hi = 1.0 if np.isinf(hi) and hi > 0 else norm.cdf((hi - mu) / std)
        cdf_lo = 0.0 if np.isinf(lo) and lo < 0 else norm.cdf((lo - mu) / std)
        weights[a] = cdf_hi - cdf_lo

    # Precompute bit patterns for all intervals once
    patterns = {a: bit_pattern(a, m) for a in range(1, t + 1)}

    estimated_bits = []
    for i in range(1, m + 1):  # slice index, 1-indexed
        w0, w1 = 0.0, 0.0
        for a in range(1, t + 1):
            bits = patterns[a]
            # must match all previously ESTIMATED bits (indices 0..i-2)
            if bits[:i - 1] != estimated_bits:
                continue
            if bits[i - 1] == 0:
                w0 += weights[a]
            else:
                w1 += weights[a]
        estimated_bits.append(0 if w0 > w1 else 1)

    return estimated_bits



def generate_source_and_side_info(n, p, seed=0):
    rng = np.random.default_rng(seed)
    X = rng.integers(0, 2, size=n).astype(np.uint8)          # i.i.d. equiprobable
    noise = (rng.random(n) < p).astype(np.uint8)              # Pr[X_i != Y_i] = p
    Y = X ^ noise
    return X, Y

# ----------------------------------------------------------------------
# 2. Encoding (Sec. III-A): Alice compresses X to its syndrome Z1 = H X
# ----------------------------------------------------------------------
def ldpc_syndrome_encode(H, X):
    Z1 = H.dot(X) % 2
    return Z1.astype(np.uint8)



