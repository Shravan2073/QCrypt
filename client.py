# client.py
import socket
import hmac
import hashlib
import sys
import time
import os
import secrets
from qkd_bb84 import (
    send_msg, recv_msg, random_bits, random_bases,
    sift_key, sample_check, derive_key_from_bits,
    commit_bases, hmac_tag, th_init, th_add, th_digest, msg_serialize, pack_bases_to_bytes, h,
    pqc_encapsulate, parity_of, hkdf_combine
)
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

SERVER_HOST = '127.0.0.1'
SERVER_PORT = 9000  # connect to Eve or server depending on your topology
N = 1024

# small pre-shared key for classical channel authentication (for demo)
PSK = b"supersecretpsk1234"  # in real use, load from env or secure store

def run(alice_message="Hello from Alice via QKD-secured session"):
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.connect((SERVER_HOST, SERVER_PORT))
    th = th_init()  # transcript hasher

    try:
        # Phase 0: HELLO (bind identities, nonce + HMAC(PSK))
        nonceA = os.urandom(16)
        hello = {"type": "HELLO", "role": "alice", "nonceA": nonceA.hex()}
        hello_bytes = msg_serialize(hello)
        tag = hmac_tag(PSK, b"HELLO", nonceA)
        hello["auth"] = tag.hex()
        # send and add to transcript
        raw = send_msg(s, hello)
        th_add(th, raw)

        # receive HELLO_ACK
        msg = recv_msg(s)
        if msg is None or msg.get("type") != "HELLO_ACK":
            print("Protocol error: expected HELLO_ACK from Bob")
            s.close()
            return
        # add to transcript
        th_add(th, msg_serialize(msg))
        # verify HMAC
        received_tag = bytes.fromhex(msg.get("auth", ""))
        expected = hmac_tag(PSK, b"HELLO_ACK", bytes.fromhex(msg.get("nonceA","")), bytes.fromhex(msg.get("nonceB","")))
        if not hmac.compare_digest(received_tag, expected):
            print("HELLO_ACK auth failed")
            s.close()
            return
        nonceB = bytes.fromhex(msg.get("nonceB"))

        # === Receive Server PQC public key, send encapsulated secret ===
        msg = recv_msg(s)
        if msg is None or msg.get("type") != "PQC_PK":
            print("Protocol error: expected PQC_PK")
            s.close()
            return
        th_add(th, msg_serialize(msg))
        pqc_alg = msg["alg"]
        pqc_pk = bytes.fromhex(msg["pk"])
        pqc_ct, pqc_ss = pqc_encapsulate(pqc_alg, pqc_pk)  # client's PQC shared secret
        raw = send_msg(s, {"type": "PQC_CT", "ct": pqc_ct.hex()}); th_add(th, raw)

        # 1) Tell Bob we will prepare N states
        prepare_msg = {"type": "PREPARE", "n": N}
        raw = send_msg(s, prepare_msg); th_add(th, raw)

        # 2) Prepare states
        alice_bits = random_bits(N)
        alice_bases = random_bases(N)
        states = [{"pos": i, "bit": alice_bits[i], "basis": alice_bases[i]} for i in range(N)]
        raw = send_msg(s, {"type": "STATES", "states": states}); th_add(th, raw)

        # New: send BASIS_COMMIT (saltA + commitA) authenticated with PSK
        saltA = os.urandom(16)
        commitA = commit_bases(saltA, alice_bases)
        bc_msg = {"type": "BASIS_COMMIT", "salt": saltA.hex(), "commit": commitA.hex()}
        bc_tag = hmac_tag(PSK, bc_msg['salt'].encode('utf-8'), bc_msg['commit'].encode('utf-8'))
        bc_msg['auth'] = bc_tag.hex()
        raw = send_msg(s, bc_msg); th_add(th, raw)

        # Wait for Bob's BASIS_COMMIT
        msg = recv_msg(s)
        if msg is None or msg.get("type") != "BASIS_COMMIT":
            print("Protocol error: expected BASIS_COMMIT from Bob")
            s.close()
            return
        th_add(th, msg_serialize(msg))
        # Verify Bob's auth
        recv_auth = bytes.fromhex(msg.get("auth", ""))
        expected_auth = hmac_tag(PSK, msg['salt'].encode('utf-8'), msg['commit'].encode('utf-8'))
        if not hmac.compare_digest(recv_auth, expected_auth):
            print("Bob BASIS_COMMIT auth failed")
            s.close()
            return
        saltB = bytes.fromhex(msg['salt'])
        commitB = bytes.fromhex(msg['commit'])

        # Now reveal bases (BASIS_REVEAL)
        reveal_msg = {"type": "BASIS_REVEAL", "bases": alice_bases}
        # add auth so Bob can trust this message on classical channel
        reveal_auth = hmac_tag(PSK, msg_serialize(reveal_msg))
        reveal_msg['auth'] = reveal_auth.hex()
        raw = send_msg(s, reveal_msg); th_add(th, raw)

        # Wait for Bob's BASIS_REVEAL
        msg2 = recv_msg(s)
        if msg2 is None or msg2.get("type") != "BASIS_REVEAL":
            print("Protocol error: expected BASIS_REVEAL from Bob")
            s.close()
            return
        th_add(th, msg_serialize(msg2))
        bob_bases = msg2.get("bases")

        # Verify Bob commit == hash(saltB || bob_bases)
        recomputed = h(saltB + pack_bases_to_bytes(bob_bases))
        if recomputed != commitB:
            print("Bob commit mismatch -> abort")
            s.close()
            return

        # Proceed with sample check as before: receive SAMPLE_POS
        msg3 = recv_msg(s)
        if msg3 is None or msg3.get("type") != "SAMPLE_POS":
            print("Protocol error: expected SAMPLE_POS")
            s.close()
            return
        th_add(th, msg_serialize(msg3))
        sample_indices = msg3.get("indices")

        # Send Alice's bits at those sample positions (indices index into sifted list)
        # Recompute sifted list locally
        alice_sifted, _, kept_indices = sift_key(alice_bases, bob_bases, alice_bits, [0]*N)
        alice_sample_bits = [alice_sifted[i] for i in sample_indices]
        print(f"[Alice] Sifted sample bits ({len(alice_sample_bits)}): {''.join(map(str, alice_sample_bits))}")
        raw = send_msg(s, {"type": "SAMPLE_BITS", "bits": alice_sample_bits}); th_add(th, raw)

        # Wait for OK/ABORT
        msg4 = recv_msg(s)
        if msg4 is None:
            print("No response from Bob")
            s.close()
            return
        th_add(th, msg_serialize(msg4))
        if msg4.get("type") == "ABORT":
            print("Bob aborted:", msg4.get("reason"))
            s.close()
            return
        if msg4.get("type") != "OK":
            print("Unexpected:", msg4)
            s.close()
            return

        # Build final key bits (remove sample positions)
        sample_set = set(sample_indices)
        final_alice = [b for i, b in enumerate(alice_sifted) if i not in sample_set]

        # === Reconciliation (answer Bob's queries) ===
        msgR = recv_msg(s)
        if msgR is None or msgR.get("type") != "RECON_START":
            print("Protocol error: expected RECON_START")
            s.close()
            return
        th_add(th, msg_serialize(msgR))
        BLOCK = msgR["block_size"]

        # Send block parities to Bob
        parities = []
        for i in range(0, len(final_alice), BLOCK):
            parities.append(parity_of(final_alice, i, min(len(final_alice), i+BLOCK)))
        raw = send_msg(s, {"type": "RECON_PARITIES", "parities": parities}); th_add(th, raw)

        # Serve sub-parity queries until RECON_DONE
        leakage_bits = 0
        while True:
            m = recv_msg(s)
            if m is None:
                print("Disconnected during reconciliation")
                s.close()
                return
            th_add(th, msg_serialize(m))
            if m.get("type") == "RECON_QUERY":
                lo, hi = m["start"], m["end"]
                p = parity_of(final_alice, lo, hi)
                leakage_bits += 1
                raw = send_msg(s, {"type": "RECON_ANSWER", "parity": p}); th_add(th, raw)
            elif m.get("type") == "RECON_DONE":
                leakage_bits = m.get("leakage_bits", leakage_bits)
                break
            else:
                print("Unexpected recon message:", m)
                s.close()
                return

        # Derive key, with transcript binding (salt = transcript_hash) and hybrid with PQC
        transcript_hash = th_digest(th)
        qkd_key = derive_key_from_bits(final_alice, length_bytes=32, salt=transcript_hash, info=b"bb84 post-recon")
        key = hkdf_combine(qkd_key, pqc_ss, transcript_hash, b"hybrid kdf v1")
        print(f"[Alice] Derived HYBRID symmetric key len={len(key)} bytes (QKD+PQC)")

        # Key confirmation: send KC_A2B
        kc_a2b = hmac_tag(key, b"KC_A2B", transcript_hash)
        raw = send_msg(s, {"type": "KC_A2B", "tag": kc_a2b.hex()}); th_add(th, raw)

        # Wait for KC_B2A
        msg5 = recv_msg(s)
        if msg5 is None or msg5.get("type") != "KC_B2A":
            print("Protocol error: expected KC_B2A")
            s.close()
            return
        th_add(th, msg_serialize(msg5))
        recv_tag = bytes.fromhex(msg5.get("tag"))
        expected_tag = hmac_tag(key, b"KC_B2A", transcript_hash)
        if not hmac.compare_digest(recv_tag, expected_tag):
            print("Key confirmation failed -> abort")
            s.close()
            return
        print("[Alice] Key confirmation OK")

        # 8) Encrypt message with AES-GCM and send (AAD = transcript_hash)
        aesgcm = AESGCM(key)
        nonce = os.urandom(12)
        ciphertext = aesgcm.encrypt(nonce, alice_message.encode('utf-8'), transcript_hash)
        raw = send_msg(s, {"type": "ENC", "nonce": nonce.hex(), "ciphertext": ciphertext.hex(), "aad": transcript_hash.hex()}); th_add(th, raw)

        # 9) receive server reply
        rep = recv_msg(s)
        if rep and rep.get("type") == "ENC_REPLY":
            th_add(th, msg_serialize(rep))
            rnonce = bytes.fromhex(rep['nonce'])
            rct = bytes.fromhex(rep['ciphertext'])
            try:
                pt = AESGCM(key).decrypt(rnonce, rct, transcript_hash)
                print("Reply from Bob (decrypted):", pt.decode('utf-8'))
            except Exception as e:
                print("Failed to decrypt Bob reply:", e)
        else:
            print("No encrypted reply or protocol issue:", rep)

    finally:
        s.close()

if __name__ == "__main__":
    msg = "Hello from Alice via QKD-secured session"
    if len(sys.argv) > 1:
        msg = sys.argv[1]
    run(msg)
