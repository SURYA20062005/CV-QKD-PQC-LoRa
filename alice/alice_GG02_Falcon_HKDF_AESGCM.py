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

# ==============================================================
# ADDITION: 915 MHz LoRa
# ==============================================================

import sys
import time
import struct

# ==============================================================
# ADDITION: PQC (Falcon-512) authentication
# ==============================================================

import os
import hashlib
import secrets
import oqs          # liboqs-python
import hmac
from Crypto.Cipher import AES
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives import hashes
from Crypto.Hash import KMAC256

# Add Waveshare SX126X driver path

import sx126x

FREQ = 915
ADDR = 0
POWER = 22
RSSI = True
AIR_SPEED = 2400
RELAY = False

CHUNK_SIZE = 180  # application ciphertext is fragmented after AES-GCM
MAX_RETRIES = 5
ACK_TIMEOUT = 5
PAYLOAD_TIMEOUT = 5          # ADDITION: max wait for the payload after a header

FREQ_OFFSET = 915 - 850   # 65

node = sx126x.sx126x(
    serial_num="/dev/ttyAMA0",
    freq=FREQ,
    addr=ADDR,
    power=POWER,
    rssi=RSSI,
    air_speed=AIR_SPEED,
    relay=RELAY
)

LORA_HEADER = bytes([
    (ADDR >> 8) & 255,
    ADDR & 255,
    FREQ_OFFSET,
    (ADDR >> 8) & 255,
    ADDR & 255,
    FREQ_OFFSET
])


# ==============================================================
# ADDITION: Falcon-512 key handling
# ==============================================================
# Trust anchor: each side must hold the OTHER side's public key,
# copied beforehand over a trusted path (USB stick / scp / in person).
#
# First run : keys are generated, program stops and tells you what to copy.
# Next runs : keys are loaded and the protocol runs.

SIG_ALG = "Falcon-512"           # paper: Falcon-512 (FN-DSA), 897-B pk, <=666-B signature
                                 # (must be identical on BOTH sides)

KEY_DIR = os.environ.get("QKD_KEY_DIR", str(REPO_ROOT / "runtime" / "alice"))
OWN_SK_PATH  = os.path.join(KEY_DIR, "alice_falcon_secret.key")
OWN_PK_PATH  = os.path.join(KEY_DIR, "alice_falcon_public.key")
PEER_PK_PATH = os.path.join(KEY_DIR, "bob_falcon_public.key")   # copied from Bob

ROLE_A2B = b"ALICE->BOB"
ROLE_B2A = b"BOB->ALICE"

if SIG_ALG not in oqs.get_enabled_sig_mechanisms():
    raise RuntimeError(f"{SIG_ALG} is not enabled in your liboqs build")


def load_or_create_own_keys():
    if os.path.exists(OWN_SK_PATH) and os.path.exists(OWN_PK_PATH):
        with open(OWN_SK_PATH, "rb") as f:
            sk = f.read()
        with open(OWN_PK_PATH, "rb") as f:
            pk = f.read()
        print("Loaded own Falcon keys")
        return sk, pk

    gen = oqs.Signature(SIG_ALG)
    pk = gen.generate_keypair()
    sk = gen.export_secret_key()

    with open(OWN_PK_PATH, "wb") as f:
        f.write(pk)
    with open(OWN_SK_PATH, "wb") as f:
        f.write(sk)
    os.chmod(OWN_SK_PATH, 0o600)

    print("Generated NEW Falcon keypair")
    print(f"  public key : {OWN_PK_PATH}")
    print(f"  secret key : {OWN_SK_PATH}  (never share this)")
    return sk, pk


os.makedirs(KEY_DIR, exist_ok=True)

OWN_SK, OWN_PK = load_or_create_own_keys()

signer   = oqs.Signature(SIG_ALG, secret_key=OWN_SK)
verifier = oqs.Signature(SIG_ALG)
SIG_LEN  = signer.details["length_signature"]
SIG_FIELD_LEN = 2 + SIG_LEN     # on-air signature field (see pack_sig below)
PK_LEN   = signer.details["length_public_key"]

if not os.path.exists(PEER_PK_PATH):
    print()
    print("Bob's Falcon public key not found:")
    print(f"  {PEER_PK_PATH}")
    print("Copy Bob's 'bob_falcon_public.key' to that path (trusted channel)")
    print(f"and copy '{OWN_PK_PATH}' to Bob, then run again.")
    sys.exit(1)

with open(PEER_PK_PATH, "rb") as f:
    PEER_PK = f.read()

if len(PEER_PK) != PK_LEN:
    raise RuntimeError(
        f"Bob public key has {len(PEER_PK)} bytes, expected {PK_LEN} "
        f"for {SIG_ALG}"
    )

print(f"Falcon ready: {SIG_ALG}, max signature = {SIG_LEN} bytes, on-air field = {SIG_FIELD_LEN} bytes")


# Falcon-512 signatures are variable length (<= SIG_LEN, ~655 B on average).
# The receiver needs an exact message size, so every signature is sent as a
# fixed field: 2-byte length || signature || zero padding  (SIG_FIELD_LEN bytes).


def pack_sig(sig):
    if len(sig) > SIG_LEN:
        raise RuntimeError("Falcon signature longer than maximum")
    return struct.pack(">H", len(sig)) + sig + bytes(SIG_LEN - len(sig))


def unpack_sig(field):
    (n,) = struct.unpack(">H", field[:2])
    if n == 0 or n > SIG_LEN:
        return b""
    return field[2:2 + n]


def falcon_verify(message, sig_field, public_key):
    try:
        return bool(verifier.verify(message, unpack_sig(sig_field), public_key))
    except Exception:
        return False


# Paper-style per-frame authentication state. Disabled only during the signed KEM handshake.
AUTH_ACTIVE = False
TAG_LEN = 8  # legacy transport setting; no longer used for active messages
TX_KEY = None
RX_KEY = None
KEM_ALG = "ML-KEM-512"

# AEAD protects complete application messages, not individual LoRa fragments.
# Keep AUTH_ACTIVE False in the legacy transport; the application wrappers below
# encrypt BEFORE fragmentation and verify AFTER reassembly.
SESSION_READY = False
TX_COUNTER = 0
RX_COUNTER = 0
CONFIRM_KEY = None
AEAD_OVERHEAD = 28  # 12-byte nonce + 16-byte tag

def derive_directional_keys(shared_secret, transcript_hash, nonce_a):
    material = HKDF(algorithm=hashes.SHA256(), length=96,
                    salt=nonce_a, info=b"GG02-PP-v2|" + transcript_hash).derive(shared_secret)
    return material[:32], material[32:64], material[64:96]

def encrypt_application(data, message_id):
    global TX_COUNTER
    if TX_COUNTER >= (1 << 64):
        raise RuntimeError("AEAD counter exhausted")
    # Directional key separation and deterministic, never-repeated 96-bit nonce.
    nonce = b"\x00" * 4 + TX_COUNTER.to_bytes(8, "big")
    aad = b"GG02-PP-v2|" + struct.pack(">IQ", message_id, TX_COUNTER)
    cipher = AES.new(TX_KEY, AES.MODE_GCM, nonce=nonce, mac_len=16)
    cipher.update(aad)
    ciphertext, tag = cipher.encrypt_and_digest(data)
    TX_COUNTER += 1
    return nonce + ciphertext + tag

def decrypt_application(wire, message_id):
    global RX_COUNTER
    if len(wire) < AEAD_OVERHEAD:
        raise ValueError("Truncated AES-GCM message")
    nonce, ciphertext, tag = wire[:12], wire[12:-16], wire[-16:]
    expected_nonce = b"\x00" * 4 + RX_COUNTER.to_bytes(8, "big")
    if not hmac.compare_digest(nonce, expected_nonce):
        raise ValueError("Unexpected/replayed AES-GCM nonce")
    aad = b"GG02-PP-v2|" + struct.pack(">IQ", message_id, RX_COUNTER)
    cipher = AES.new(RX_KEY, AES.MODE_GCM, nonce=nonce, mac_len=16)
    cipher.update(aad)
    plaintext = cipher.decrypt_and_verify(ciphertext, tag)
    RX_COUNTER += 1
    return plaintext

# ==============================================================
# LoRa reliable transport (stop-and-wait with ACK)
# ==============================================================

def flush_rx():
    try:
        node.ser.reset_input_buffer()
    except AttributeError:
        node.ser.flushInput()


def send_z1_chunk(data, message_id, index, total):
    """
    Send one chunk using the existing Waveshare LoRa format.
    Wait for ACK before sending the next chunk.
    """

    frame_header = struct.pack(">IHH", message_id, index, total)
    wire_data = data
    if False:  # legacy KMAC per-frame protection disabled; AES-GCM is message-level
        wire_data = data + kmac_tag(TX_KEY, b"GG02-FRAME-v1|" + frame_header + data)
    packet = LORA_HEADER + frame_header + wire_data

    for attempt in range(1, MAX_RETRIES + 1):

        print(
            f"Sending chunk "
            f"{index + 1}/{total}, attempt {attempt}"
        )

        flush_rx()          # drop stale/duplicate ACKs
        node.send(packet)

        start = time.time()

        while time.time() - start < ACK_TIMEOUT:

            if node.ser.inWaiting() >= 13:

                raw = node.ser.read(13)

                if len(raw) == 13 and raw[3:6] == b"ACK":

                    mid = struct.unpack(">I", raw[6:10])[0]
                    idx = struct.unpack(">H", raw[10:12])[0]

                    if mid == message_id and idx == index:

                        print("ACK received")
                        return True

            time.sleep(0.05)

        METRICS_COUNTS['ack_timeouts'] += 1
        METRICS_COUNTS['retransmission_attempts'] += int(attempt < MAX_RETRIES)
        print("ACK timeout")

    return False


def send_message(data_bytes, message_id, label):
    """
    Send any byte string (Z1, nonce, Falcon signature, ...)
    split into LoRa chunks.
    """

    chunks = [
        data_bytes[i:i + CHUNK_SIZE]
        for i in range(0, len(data_bytes), CHUNK_SIZE)
    ]

    total = len(chunks)

    print()
    print("==========================================")
    print(f"TRANSMITTING {label}")
    print("==========================================")
    print(f"Bytes           : {len(data_bytes)}")
    print(f"LoRa chunks     : {total}")
    print(f"Message ID      : {message_id}")
    print()

    for index, chunk in enumerate(chunks):

        if not send_z1_chunk(chunk, message_id, index, total):
            raise RuntimeError(
                f"{label} transmission failed at chunk {index + 1}"
            )

    print()
    print(f"{label} transmission COMPLETE")
    print("==========================================")
    print()


def send_z1(z1, z1_number):
    """
    Send one complete Z1 syndrome.

    z1_number:
        0 = Z1 for slice 1
        1 = Z1 for slice 2
        2 = Z1 for slice 3
        3 = Z1 for slice 4
    """

    # Convert numpy array to bytes
    z1_bytes = np.asarray(z1, dtype=np.uint8).tobytes()

    print(f"Z1 length       : {len(z1)} bits")

    # Unique message ID for each Z1
    send_message(z1_bytes, 1000 + z1_number, f"Z1 {z1_number + 1}")


# ---- receiving side (needed by Alice for Bob's nonce and signed receipt) ----

_completed = {}      # message_id -> (total, expected_size), used to re-ACK duplicates


def _wait_bytes(count, timeout=None):
    start = time.time()
    while node.ser.inWaiting() < count:
        if timeout is not None and time.time() - start > timeout:
            return False
        time.sleep(0.01)
    return True


def _send_ack(message_id, index):
    ack = b"ACK" + struct.pack(">IH", message_id, index)

    ack_data = bytes([
        0,
        0,
        FREQ_OFFSET,
        (node.addr >> 8) & 255,
        node.addr & 255,
        node.offset_freq
    ]) + ack

    node.send(ack_data)


def receive_message(expected_size, expected_id, label, idle_timeout=None):
    """
    Receive one complete message of known size and known message id.
    Returns bytes.
    """

    chunks = {}
    total_expected = -(-expected_size // CHUNK_SIZE)     # ceil
    announced = False

    print()
    print("==========================================")
    print(f"WAITING FOR {label}")
    print("==========================================")

    while True:

        if not _wait_bytes(11, idle_timeout):
            raise TimeoutError(f"Timeout while waiting for {label}")

        header = node.ser.read(11)

        if len(header) != 11:
            continue

        message_id, index, total = struct.unpack(">IHH", header[3:11])

        # Duplicate of an already completed message (our ACK was lost): re-ACK
        if message_id in _completed:
            c_total, c_size = _completed[message_id]
            if index < c_total:
                size = (CHUNK_SIZE if index < c_total - 1
                        else c_size - CHUNK_SIZE * (c_total - 1))
                extra = 0
                if _wait_bytes(size + extra + 1, PAYLOAD_TIMEOUT):
                    node.ser.read(size + extra + 1)
                    _send_ack(message_id, index)
                else:
                    flush_rx()
            continue

        # Ignore packets belonging to another message
        if (message_id != expected_id
                or total != total_expected
                or index >= total):
            flush_rx()      # payload length unknown -> resync
            continue

        if not announced:
            announced = True
            print(f"Message ID    : {expected_id}")
            print(f"Total chunks  : {total_expected}")
            print(f"Expected size : {expected_size} bytes")
            print()

        if index < total - 1:
            size = CHUNK_SIZE
        else:
            size = expected_size - CHUNK_SIZE * (total - 1)

        extra = 0
        if not _wait_bytes(size + extra + 1, PAYLOAD_TIMEOUT):
            flush_rx()
            continue

        raw = node.ser.read(size + extra + 1)
        if len(raw) != size + extra + 1:
            continue

        wire_payload = raw[:-1]
        rssi_value = raw[-1]
        if False:  # legacy KMAC per-frame protection disabled; AES-GCM is message-level
            payload, received_tag = wire_payload[:-TAG_LEN], wire_payload[-TAG_LEN:]
            frame_header = struct.pack(">IHH", message_id, index, total)
            expected_tag = kmac_tag(RX_KEY, b"GG02-FRAME-v1|" + frame_header + payload)
            if not hmac.compare_digest(received_tag, expected_tag):
                print(f"REJECTED frame {message_id}:{index}: KMAC verification failed")
                flush_rx()
                continue  # do not ACK or pass unauthenticated data to LDPC
        else:
            payload = wire_payload

        chunks[index] = payload

        print(
            f"Received chunk "
            f"{index + 1}/{total}, "
            f"{size} bytes, RSSI {rssi_value}"
        )

        _send_ack(message_id, index)

        if len(chunks) == total:
            break

    _completed[expected_id] = (total_expected, expected_size)

    data = b"".join(chunks[i] for i in range(total_expected))

    if len(data) != expected_size:
        raise RuntimeError(
            f"{label} size error: received {len(data)} bytes, "
            f"expected {expected_size} bytes"
        )

    print()
    print(f"{label} reception COMPLETE ({len(data)} bytes)")
    print("==========================================")
    print()

    return data


# ==============================================================
# ADDITION: verification hash + privacy amplification (paper Sec. II, step 4)
# Nothing above this block was changed.
# ==============================================================
from scipy.signal import fftconvolve

MSG_VERPA = 6000     # Alice -> Bob : 16 B hash + 32 B PA seed + 4 B key length = 52 B
MSG_FIN   = 6001     # Bob -> Alice : 1 B verdict (1 = accept)


def nominal_key_length(n_sym=10000):
    """Key length L = floor(n * K), K = beta*I_AB - chi_BE (homodyne, reverse
    reconciliation, Laudenbach 2018).  Uses your V_a, T, eta, v_el, xi, beta.
    (Your program has no PE step yet, so nominal T and xi are used.)"""
    def G(x):
        if x <= 1.0 + 1e-12:
            return 0.0
        a, b = (x + 1) / 2, (x - 1) / 2
        return a * math.log2(a) - (b * math.log2(b) if b > 0 else 0.0)
    V = V_a + 1.0
    chi_line = 1.0 / T - 1.0 + xi
    chi_hom = (1.0 + v_el) / eta - 1.0
    chi_tot = chi_line + chi_hom / T
    A = V * V * (1 - 2 * T) + 2 * T + T * T * (V + chi_line) ** 2
    B = T * T * (V * chi_line + 1.0) ** 2
    r = math.sqrt(max(A * A - 4 * B, 0))
    l1, l2 = math.sqrt(max((A + r) / 2, 0)), math.sqrt(max((A - r) / 2, 0))
    C = (V * math.sqrt(B) + T * (V + chi_line) + A * chi_hom) / (T * (V + chi_tot))
    D = math.sqrt(B) * (V + math.sqrt(B) * chi_hom) / (T * (V + chi_tot))
    r2 = math.sqrt(max(C * C - 4 * D, 0))
    l3, l4 = math.sqrt(max((C + r2) / 2, 0)), math.sqrt(max((C - r2) / 2, 0))
    chi_BE = G(l1) + G(l2) - G(l3) - G(l4)
    I_AB = 0.5 * math.log2((V + chi_tot) / (1.0 + chi_tot))
    K = beta * I_AB - chi_BE
    return max(int(math.floor(n_sym * K)), 0) if K > 0 else 0


def verification_hash(bits):
    return hashlib.sha3_256(b"GG02-VER" + np.packbits(bits).tobytes()).digest()[:16]


def privacy_amplification(bits, seed, L):
    """Toeplitz hashing; matrix expanded from the public 32-byte seed with SHAKE-256,
    computed by FFT convolution (exact for these sizes). Returns packed key bytes."""
    n_in = len(bits)
    nb = L + n_in - 1
    t = np.unpackbits(np.frombuffer(hashlib.shake_256(b"GG02-PA" + seed).digest((nb + 7) // 8),
                                    dtype=np.uint8))[:nb].astype(np.float64)
    out = fftconvolve(t, bits.astype(np.float64)[::-1], mode="valid")
    out = np.rint(out).astype(np.int64) & 1
    return np.packbits(out.astype(np.uint8)).tobytes()


def linger_reack(seconds, message_ids):
    """After our last message keep re-ACKing duplicates of the peer's final frames
    (in case our last ACK was lost) so the peer does not time out."""
    end = time.time() + seconds
    while time.time() < end:
        if node.ser.inWaiting() >= 11:
            header = node.ser.read(11)
            mid, index, total = struct.unpack(">IHH", header[3:11])
            if mid in _completed and mid in message_ids:
                c_total, c_size = _completed[mid]
                size = CHUNK_SIZE if index < c_total - 1 else c_size - CHUNK_SIZE * (c_total - 1)
                extra = 0
                if _wait_bytes(size + extra + 1, PAYLOAD_TIMEOUT):
                    node.ser.read(size + extra + 1)
                    _send_ack(mid, index)
                else:
                    flush_rx()
            else:
                flush_rx()
        time.sleep(0.05)


def save_final_key(role, key_bytes):
    path = os.path.join(KEY_DIR, f"final_key_{role}.bin")
    with open(path, "wb") as f:
        f.write(key_bytes)
    print(f"EXPERIMENTAL key (NOT SECRET QKD) saved to {path}")


METRICS_ROLE = "alice"

# ==============================================================
# EXPERIMENTAL METRICS (ADDED; no change to LoRa protocol)
# ==============================================================
import csv
from datetime import datetime, timezone
from collections import defaultdict

METRICS = defaultdict(float)
METRICS_COUNTS = defaultdict(int)
METRICS_RUN_ID = datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%S%fZ')
METRICS_STARTED = time.perf_counter()
METRICS_CSV = os.path.join(KEY_DIR, 'measurements_' + METRICS_ROLE + '.csv')

def metric_timed(name, fn, *args, **kwargs):
    start = time.perf_counter_ns()
    result = fn(*args, **kwargs)
    elapsed_ms = (time.perf_counter_ns() - start) / 1e6
    METRICS[name + '_ms'] += elapsed_ms
    METRICS_COUNTS[name] += 1
    print('[METRIC] {} = {:.4f} ms'.format(name, elapsed_ms))
    return result

def metric_benchmarks(repetitions=100):
    import statistics
    samples = []
    key = secrets.token_bytes(32)
    for _ in range(repetitions):
        cipher = AES.new(key, AES.MODE_GCM, nonce=secrets.token_bytes(12), mac_len=16)
        start = time.perf_counter_ns()
        cipher.encrypt_and_digest(secrets.token_bytes(255))
        samples.append((time.perf_counter_ns() - start) / 1000)
    METRICS['aesgcm255_mean_us'] = statistics.mean(samples)
    METRICS['aesgcm255_stdev_us'] = statistics.stdev(samples) if len(samples)>1 else 0.0
    print('[METRIC] AES-GCM 255-byte encrypt+tag mean {:.2f} us'.format(METRICS['aesgcm255_mean_us']))

def metric_save():
    METRICS['elapsed_total_s'] = time.perf_counter() - METRICS_STARTED
    METRICS['lora_air_speed_setting'] = AIR_SPEED
    METRICS['lora_freq_mhz'] = FREQ
    METRICS['symbol_count'] = N
    METRICS['run_id'] = METRICS_RUN_ID
    METRICS['role'] = METRICS_ROLE
    METRICS['transport'] = 'stop_and_wait'
    METRICS['frames_attempted'] = METRICS_COUNTS['frames_attempted']
    METRICS['frames_acknowledged'] = METRICS_COUNTS['frames_acknowledged']
    METRICS['ack_timeouts'] = METRICS_COUNTS['ack_timeouts']
    METRICS['kmac_invalid_frames'] = METRICS_COUNTS['kmac_invalid_frames']
    METRICS['retransmission_attempts'] = METRICS_COUNTS['retransmission_attempts']
    METRICS['frames_final_failure'] = METRICS_COUNTS['frames_final_failure']
    METRICS['fer_measured'] = 'NO - retransmissions are not a true radio FER measurement'
    METRICS['sf_measured'] = 'NO - AIR_SPEED alone does not establish SF7/SF9'
    METRICS['replay_rejection_measured'] = 'NO - replay detector not implemented'
    os.makedirs(KEY_DIR, exist_ok=True)
    row = dict(METRICS)
    existing = []
    if os.path.exists(METRICS_CSV):
        with open(METRICS_CSV, newline='') as f:
            existing = list(csv.DictReader(f))
    fields = list(dict.fromkeys([k for r in existing for k in r] + list(row)))
    tmp = METRICS_CSV + '.tmp'
    with open(tmp, 'w', newline='') as f:
        w = csv.DictWriter(f, fieldnames=fields)
        w.writeheader()
        w.writerows(existing)
        w.writerow(row)
    os.replace(tmp, METRICS_CSV)
    print('\n[METRICS] Saved:', METRICS_CSV)
    for k, v in row.items():
        if k.endswith(('_ms', '_s', '_us')) or k in ('key_length_bits', 'frames_attempted', 'ack_timeouts'):
            print('  {}: {}'.format(k, v))

# Wrap transport functions without changing their payload, ACK or retry logic.
_original_send_z1_chunk = send_z1_chunk
def send_z1_chunk(data, message_id, index, total):
    start = time.perf_counter()
    METRICS_COUNTS['frames_attempted'] += 1
    result = _original_send_z1_chunk(data, message_id, index, total)
    METRICS['send_chunk_wall_s'] += time.perf_counter() - start
    if result:
        METRICS_COUNTS['frames_acknowledged'] += 1
    else:
        METRICS_COUNTS['frames_final_failure'] += 1
    return result

_original_send_message = send_message
def send_message(data_bytes, message_id, label):
    start = time.perf_counter()
    try:
        return _original_send_message(encrypt_application(data_bytes, message_id) if SESSION_READY else data_bytes, message_id, label)
    finally:
        elapsed = time.perf_counter() - start
        METRICS['send_message_wall_s'] += elapsed
        METRICS[f'message_{message_id}_send_s'] += elapsed
        if 1000 <= message_id <= 1003:
            METRICS['syndrome_only_send_s'] += elapsed
            METRICS_COUNTS['syndrome_messages_sent'] += 1
        if message_id in (3000, 3001, 3002):
            METRICS[f'handshake_M{message_id-2999}_send_s'] += elapsed
        METRICS['tx_payload_bytes'] += len(data_bytes)
        METRICS_COUNTS['messages_sent'] += 1

_original_receive_message = receive_message
def receive_message(expected_size, expected_id, label, idle_timeout=None):
    start = time.perf_counter()
    try:
        wire_size = expected_size + AEAD_OVERHEAD if SESSION_READY else expected_size
        wire = _original_receive_message(wire_size, expected_id, label, idle_timeout=idle_timeout)
        return decrypt_application(wire, expected_id) if SESSION_READY else wire
    finally:
        elapsed = time.perf_counter() - start
        METRICS['receive_message_wall_s'] += elapsed
        METRICS[f'message_{expected_id}_receive_s'] += elapsed
        if 1000 <= expected_id <= 1003:
            METRICS['syndrome_only_receive_s'] += elapsed
            METRICS_COUNTS['syndrome_messages_received'] += 1
        if expected_id in (3000, 3001, 3002):
            METRICS[f'handshake_M{expected_id-2999}_receive_s'] += elapsed
        METRICS['rx_expected_payload_bytes'] += expected_size
        METRICS_COUNTS['messages_received_attempted'] += 1

_original_ldpc_encode = functions.ldpc_syndrome_encode
def _timed_ldpc_encode(*args, **kwargs):
    return metric_timed('ldpc_encode', _original_ldpc_encode, *args, **kwargs)
functions.ldpc_syndrome_encode = _timed_ldpc_encode
_original_ldpc_decode = functions.ldpc_syndrome_decode
def _timed_ldpc_decode(*args, **kwargs):
    return metric_timed('ldpc_decode', _original_ldpc_decode, *args, **kwargs)
functions.ldpc_syndrome_decode = _timed_ldpc_decode
_original_pa = privacy_amplification
def privacy_amplification(*args, **kwargs):
    return metric_timed('privacy_amplification', _original_pa, *args, **kwargs)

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

# ======================================================================
# Paper-style handshake: ML-KEM-512 + pre-installed Falcon-512 signatures
# M1 Alice->Bob: nonceA || ek || Sign_A("A|B|" || nonceA || ek)
# M2 Bob->Alice: nonceB || ct || Sign_B("B|A|" || nonceA || nonceB || ek || ct)
# M3 Alice->Bob: truncated HMAC-SHA256 confirmation over transcript
# ======================================================================
if KEM_ALG not in oqs.get_enabled_kem_mechanisms():
    raise RuntimeError(f"{KEM_ALG} is not enabled in liboqs")
METRICS['handshake_full_start_offset_s'] = time.perf_counter() - METRICS_STARTED
METRICS_HANDSHAKE_FULL_START = time.perf_counter()
kem_alice = oqs.KeyEncapsulation(KEM_ALG)
ek = metric_timed('mlkem512_keygen', kem_alice.generate_keypair)
nonce_a = secrets.token_bytes(16)
m1_signed = b"A|B|" + nonce_a + ek
sig_a = pack_sig(metric_timed('falcon512_sign', signer.sign, m1_signed))
m1 = nonce_a + ek + sig_a
kem_pk_len = kem_alice.details["length_public_key"]
kem_ct_len = kem_alice.details["length_ciphertext"]
print("Sending signed ML-KEM-512 M1")
METRICS_HANDSHAKE_START = time.perf_counter()
send_message(m1, 3000, "M1: Alice nonce + ephemeral ML-KEM public key + signature")

m2_size = 16 + kem_ct_len + SIG_FIELD_LEN
m2 = receive_message(m2_size, 3001, "M2: Bob nonce + ML-KEM ciphertext + signature", idle_timeout=900)
nonce_b = m2[:16]
ct = m2[16:16 + kem_ct_len]
sig_b = m2[16 + kem_ct_len:]
m2_signed = b"B|A|" + nonce_a + nonce_b + ek + ct
peer_ok = metric_timed('falcon512_verify', falcon_verify, m2_signed, sig_b, PEER_PK)
if not peer_ok:
    raise RuntimeError("M2 signature invalid: Bob is not authenticated")
shared_secret = metric_timed('mlkem512_decaps', kem_alice.decap_secret, ct)
transcript_hash = hashlib.sha3_256(m1 + m2).digest()
k_ab, k_ba, CONFIRM_KEY = derive_directional_keys(shared_secret, transcript_hash, nonce_a)
m3 = hmac.new(CONFIRM_KEY, b"GG02-PP-v2|fin|" + transcript_hash, hashlib.sha256).digest()[:16]
send_message(m3, 3002, "M3: HMAC-SHA256 key confirmation")
TX_KEY, RX_KEY = k_ab, k_ba
SESSION_READY = True
METRICS['handshake_alice_local_s'] = time.perf_counter() - METRICS_HANDSHAKE_START
METRICS['handshake_alice_full_s'] = time.perf_counter() - METRICS_HANDSHAKE_FULL_START
print('[METRIC] Alice full handshake including KeyGen/signing: {:.3f} s'.format(METRICS['handshake_alice_full_s']))
print('[METRIC] Alice handshake M1 start to M3 sent: {:.3f} s'.format(METRICS['handshake_alice_local_s']))
print("Handshake complete: ML-KEM-512 + Falcon-512 + HKDF-SHA256 + AES-256-GCM messages")
METRICS_POSTPROC_START = time.perf_counter()

# ---------------------------------------------------------------
# Authenticated GG02 control-plane traffic, using existing Stop-and-Wait.
# NOTE: This is an emulator demonstration. The fixed-seed Gaussian
# source above is NOT an independent quantum channel and is NOT secure QKD.
# The PE results below are diagnostic, not a security proof.
# ---------------------------------------------------------------
import json
PE_FRACTION = 0.10
PE_COUNT = max(1, int(N * PE_FRACTION))
PE_SEED_LEN = 32

# Bob announces simulated quadrature choices (N bits packed).
choices_packed = receive_message((N + 7)//8, 5000, "sifting quadrature choices", idle_timeout=900)
choices = np.unpackbits(np.frombuffer(choices_packed, dtype=np.uint8))[:N]
print("Authenticated sifting choices received:", len(choices))
# PE seed selects a reproducible random sample subset.
pe_seed = secrets.token_bytes(PE_SEED_LEN)
pe_indices = np.random.default_rng(int.from_bytes(pe_seed, "big")).choice(N, size=PE_COUNT, replace=False)
# Transmit Alice's values quantized as signed int16, with scale 1000.
pe_values = np.clip(np.rint(x[pe_indices] * 1000), -32768, 32767).astype('>i2')
send_message(pe_seed + pe_values.tobytes(), 5001, "PE seed + disclosed samples")
pe_estimates = receive_message(12, 5002, "PE estimates", idle_timeout=900)
t_hat, xi_hat, v_el_hat = struct.unpack('>fff', pe_estimates)
print(f"PE diagnostic: T_hat={t_hat:.5f}, xi_hat={xi_hat:.5f}, v_el_hat={v_el_hat:.5f}")
# This existing LDPC example uses all N samples; it does NOT remove
# disclosed PE samples. Thus its output is NOT a secure distilled key.

# Paper direction: Bob sends his syndrome; Alice performs reconciliation.
p = 0.05  # crossover/noise estimate used by the existing LDPC decoder
decoded_slices = []      # ADDITION: keep Alice's decoded copy of Bob's slices
all_converged = True     # ADDITION
for i in range(4):
    Alice_array = np.asarray(A[i], dtype=np.uint8)
    z1_bytes = receive_message(5000, 1000 + i, f"Bob syndrome for slice {i+1}", idle_timeout=900)
    Z1 = np.frombuffer(z1_bytes, dtype=np.uint8)
    print(f"Authenticated Bob syndrome {i+1}: {len(z1_bytes)} bytes")
    X_hat, converged, iters = functions.ldpc_syndrome_decode(
        H, chk_idx, var_idx, Z1, Alice_array, p, max_iter=200
    )
    print(f"Alice LDPC slice {i+1}: converged={converged}, iterations={iters}")
    decoded_slices.append((np.asarray(X_hat).astype(np.int64) & 1).astype(np.uint8))  # ADDITION
    all_converged = all_converged and bool(converged)                                  # ADDITION
    send_message(bytes([1 if converged else 0]), 4000 + i, f"Alice LDPC receipt for slice {i+1}")

# ======================================================================
# ADDITION: verification hash + PA seed + key length (A->B), verdict (B->A),
#           then privacy amplification -> final secret key
# ======================================================================
L_KEY = nominal_key_length(n)
if all_converged:
    alice_bits = np.concatenate(decoded_slices)              # Alice's copy of Bob's 4 x n bits
    ver = verification_hash(alice_bits)
    pa_seed = secrets.token_bytes(32)
    L = L_KEY
else:
    ver, pa_seed, L = bytes(16), bytes(32), 0                # Bob will reject
send_message(ver + pa_seed + struct.pack(">I", L), MSG_VERPA,
             "verification hash + PA seed + key length")
verdict = receive_message(1, MSG_FIN, "Bob's verdict", idle_timeout=900)

METRICS['ldpc_all_converged'] = int(all_converged)
METRICS['key_length_bits'] = L if (all_converged and verdict == b'\x01') else 0
if all_converged and verdict == b"\x01":
    final_key = privacy_amplification(alice_bits, pa_seed, L)
    print(f"\nALICE: verification OK. Final secret key = {L} bits, "
          f"fingerprint {hashlib.sha3_256(final_key).hexdigest()[:16]}")
    save_final_key("alice", final_key)
else:
    print("\nALICE: verification FAILED - key discarded")
linger_reack(20, {MSG_FIN})
print("\nALICE COMPLETE: KEM handshake established; classical messages AES-256-GCM protected.")

METRICS['postprocessing_wall_s'] = time.perf_counter() - METRICS_POSTPROC_START
METRICS['postprocessing_wall_min'] = METRICS['postprocessing_wall_s'] / 60.0
# Metrics only: benchmarks do not transmit any LoRa packets.
metric_benchmarks(repetitions=100)
metric_save()
