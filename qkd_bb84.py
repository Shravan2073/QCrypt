# qkd_bb84.py
import os
import json
import secrets
import hmac
import hashlib
from hashlib import sha256
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives import hashes

try:
    # pip install pqcrypto
    from pqcrypto.kem.kyber512 import generate_keypair as kyber_keygen
    from pqcrypto.kem.kyber512 import encapsulate as kyber_encaps
    from pqcrypto.kem.kyber512 import decapsulate as kyber_decaps
    _HAVE_PQCRYPTO = True
except Exception as e:
    # print("pqcrypto import error:", e)
    _HAVE_PQCRYPTO = False

# print(_HAVE_PQCRYPTO)

from cryptography.hazmat.primitives.asymmetric import x25519
from cryptography.hazmat.primitives import serialization

def random_bits(n):
    return [secrets.randbelow(2) for _ in range(n)]

def random_bases(n):
    # 0 = rectilinear (+), 1 = diagonal (x)
    return [secrets.randbelow(2) for _ in range(n)]

def measure(prepared_bit, prepared_basis, measuring_basis):
    """
    If measuring_basis == prepared_basis -> result == prepared_bit
    else -> random result (simulates measurement in wrong basis)
    """
    if measuring_basis == prepared_basis:
        return prepared_bit
    else:
        return secrets.randbelow(2)

def sift_key(alice_bases, bob_bases, alice_bits, bob_results):
    """
    Keep positions where bases match.
    Returns (sifted_alice_bits, sifted_bob_bits, indices_kept)
    """
    kept = []
    a_bits = []
    b_bits = []
    for i, (ab, bb) in enumerate(zip(alice_bases, bob_bases)):
        if ab == bb:
            kept.append(i)
            a_bits.append(alice_bits[i])
            b_bits.append(bob_results[i])
    return a_bits, b_bits, kept

def sample_check(a_sifted, b_sifted, sample_size):
    """
    Randomly pick sample_size indices to compare publicly.
    Returns (sample_indices, mismatches_count)
    """
    if sample_size <= 0:
        return [], 0
    n = len(a_sifted)
    if n == 0:
        return [], 0
    sample_size = min(sample_size, n)
    indices = list(range(n))
    # Use secrets for unpredictability
    secrets.SystemRandom().shuffle(indices)
    chosen = indices[:sample_size]
    mismatches = sum(1 for i in chosen if a_sifted[i] != b_sifted[i])
    return chosen, mismatches

def derive_key_from_bits(bits, length_bytes=32, salt=None, info=b"bb84 session"):
    """
    Derive a symmetric key using HKDF(SHA256) from the shared bits list.
    bits: list of 0/1
    returns: key bytes of length length_bytes
    """
    # Convert bits to bytes (simple packing, MSB-first)
    out = bytearray()
    b = 0
    for i, bit in enumerate(bits):
        b = (b << 1) | (bit & 1)
        if (i % 8) == 7:
            out.append(b)
            b = 0
    rem = len(bits) % 8
    if rem != 0:
        b = b << (8 - rem)
        out.append(b)
    if len(out) == 0:
        out = os.urandom(length_bytes)
    hkdf = HKDF(
        algorithm=hashes.SHA256(),
        length=length_bytes,
        salt=salt,
        info=info,
    )
    return hkdf.derive(bytes(out))

# --- New helpers for handshake & transcript binding ---

def h(x: bytes) -> bytes:
    return sha256(x).digest()

def pack_bases_to_bytes(bases_bits: list[int]) -> bytes:
    """Pack bits to bytes (LSB per position like earlier example)"""
    bb = bytearray()
    b = 0
    for i, bit in enumerate(bases_bits):
        # pack bit i into a byte stream, MSB-style for simplicity
        b = (b << 1) | (bit & 1)
        if (i % 8) == 7:
            bb.append(b)
            b = 0
    rem = len(bases_bits) % 8
    if rem != 0:
        b = b << (8 - rem)
        bb.append(b)
    return bytes(bb)

def commit_bases(salt: bytes, bases_bits: list[int]) -> bytes:
    return h(salt + pack_bases_to_bytes(bases_bits))

def hmac_tag(key: bytes, *parts: bytes) -> bytes:
    m = hmac.new(key, digestmod=hashlib.sha256)
    for p in parts:
        m.update(p)
    return m.digest()

def hkdf_combine(qkd_key: bytes, other_key: bytes | None, transcript_hash: bytes, label: bytes) -> bytes:
    ikm = qkd_key if other_key is None else qkd_key + other_key
    hkdf = HKDF(algorithm=hashes.SHA256(), length=32, salt=transcript_hash, info=label)
    return hkdf.derive(ikm)

def pqc_keygen():
    """
    Returns (alg, pk_bytes, sk_bytes).
    alg is 'kyber512' when pqcrypto is available, else 'x25519-fallback' (NOT PQC).
    """
    if _HAVE_PQCRYPTO:
        pk, sk = kyber_keygen()
        return "kyber512", bytes(pk), bytes(sk)
    # Fallback (NOT PQC): X25519 keypair
    sk = x25519.X25519PrivateKey.generate()
    pk = sk.public_key()
    pk_bytes = pk.public_bytes(encoding=serialization.Encoding.Raw,
                               format=serialization.PublicFormat.Raw)
    sk_bytes = sk.private_bytes(encoding=serialization.Encoding.Raw,
                                format=serialization.PrivateFormat.Raw,
                                encryption_algorithm=serialization.NoEncryption())
    return "x25519-fallback", pk_bytes, sk_bytes

def pqc_encapsulate(alg: str, pk_bytes: bytes):
    """
    Returns (ct_bytes, ss_bytes)
    """
    if alg == "kyber512" and _HAVE_PQCRYPTO:
        ct, ss = kyber_encaps(pk_bytes)
        return bytes(ct), bytes(ss)
    # Fallback: X25519 "encapsulation"
    peer_pk = x25519.X25519PublicKey.from_public_bytes(pk_bytes)
    eph_sk = x25519.X25519PrivateKey.generate()
    eph_pk = eph_sk.public_key().public_bytes(encoding=serialization.Encoding.Raw,
                                             format=serialization.PublicFormat.Raw)
    ss = eph_sk.exchange(peer_pk)  # 32 bytes
    # ciphertext is eph_pk we send to the other side
    return eph_pk, ss

def pqc_decapsulate(alg: str, ct_bytes: bytes, sk_bytes: bytes):
    """
    Returns ss_bytes.
    """
    if alg == "kyber512" and _HAVE_PQCRYPTO:
        return bytes(kyber_decaps(ct_bytes, sk_bytes))
    # Fallback: X25519 decapsulation
    sk = x25519.X25519PrivateKey.from_private_bytes(sk_bytes)
    peer_pk = x25519.X25519PublicKey.from_public_bytes(ct_bytes)
    return sk.exchange(peer_pk)  # 32 bytes

# transcript helpers (rolling)
def th_init():
    return sha256()

def th_add(th, msg_bytes: bytes):
    th.update(msg_bytes)
    return th

def th_digest(th):
    return th.digest()

# small JSON socket wrapper (for simple message passing)
import socket

def msg_serialize(obj) -> bytes:
    # deterministic-ish serialization used for both transcript and send
    return json.dumps(obj, separators=(',', ':'), sort_keys=True).encode('utf-8')

def send_msg(sock: socket.socket, obj):
    data = msg_serialize(obj)
    # prefix with length
    sock.sendall(len(data).to_bytes(4, 'big') + data)
    return data  # return raw serialized bytes for transcript bookkeeping

def recv_msg(sock: socket.socket):
    # read 4 bytes length
    ldata = recvall(sock, 4)
    if not ldata:
        return None
    length = int.from_bytes(ldata, 'big')
    data = recvall(sock, length)
    if not data:
        return None
    return json.loads(data.decode('utf-8'))

def recvall(sock, n):
    data = bytearray()
    while len(data) < n:
        packet = sock.recv(n - len(data))
        if not packet:
            return None
        data.extend(packet)
    return bytes(data)


def parity_of(bits: list[int], start: int, end: int) -> int:
    """
    Compute parity (XOR sum) of bits[start:end].
    Returns 0 if even number of 1s, 1 if odd.
    """
    s = 0
    for i in range(start, end):
        s ^= bits[i]
    return s
