# server.py
import socket
import threading
import hmac
import hashlib
import os
from qkd_bb84 import (
    recv_msg, send_msg, random_bases, measure,
    sift_key, sample_check, derive_key_from_bits,
    commit_bases, hmac_tag, th_init, th_add, th_digest, msg_serialize,
    pack_bases_to_bytes, h, pqc_keygen, pqc_decapsulate, parity_of, hkdf_combine
)
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

HOST = '0.0.0.0'
PORT = 9000
N = 1024                # number of quantum states to prepare/measure (choose >= 256)
SAMPLE_SIZE = 64        # bits to sacrifice for eavesdrop check
ERROR_THRESHOLD = 0.10  # abort if error rate > 10%

# same PSK used by Alice for HMAC authentication (demo only)
PSK = b"supersecretpsk1234"

def handle_client(conn, addr):
    print("Client connected", addr)
    th = th_init()
    try:
        # Expect HELLO from Alice
        msg = recv_msg(conn)
        if msg is None or msg.get("type") != "HELLO":
            print("Protocol error: expected HELLO")
            conn.close()
            return
        th_add(th, msg_serialize(msg))
        # verify HELLO auth
        recv_auth = bytes.fromhex(msg.get("auth",""))
        nonceA = bytes.fromhex(msg.get("nonceA",""))
        expected = hmac_tag(PSK, b"HELLO", nonceA)
        if not hmac.compare_digest(recv_auth, expected):
            print("HELLO auth failed")
            conn.close()
            return
        # send HELLO_ACK
        nonceB = os.urandom(16)
        ack = {"type": "HELLO_ACK", "nonceA": nonceA.hex(), "nonceB": nonceB.hex()}
        ack_tag = hmac_tag(PSK, b"HELLO_ACK", nonceA, nonceB)
        ack['auth'] = ack_tag.hex()
        raw = send_msg(conn, ack); th_add(th, raw)

        # --- PQC: send public key and receive encapsulation ---
        alg, pqc_pk, pqc_sk = pqc_keygen()
        msg_pk = {"type": "PQC_PK", "alg": alg, "pk": pqc_pk.hex()}
        raw = send_msg(conn, msg_pk); th_add(th, raw)

        msg_ct = recv_msg(conn)
        if msg_ct is None or msg_ct.get("type") != "PQC_CT":
            print("Protocol error: expected PQC_CT")
            conn.close()
            return
        th_add(th, msg_serialize(msg_ct))
        pqc_ct = bytes.fromhex(msg_ct["ct"])
        pqc_ss = pqc_decapsulate(alg, pqc_ct, pqc_sk)  # server's PQC shared secret

        # 1) receive PREPARE
        msg = recv_msg(conn)
        if msg is None or msg.get("type") != "PREPARE":
            print("Protocol error: expected PREPARE")
            conn.close()
            return
        th_add(th, msg_serialize(msg))
        n = msg.get("n")
        if not isinstance(n, int) or n <= 0:
            print("Invalid n")
            conn.close()
            return
        print(f"Preparing to measure {n} quantum states")

        # Bob chooses random bases
        bob_bases = random_bases(n)

        # 2) receive STATES
        msg2 = recv_msg(conn)
        if msg2 is None or msg2.get("type") != "STATES":
            print("Protocol error: expected STATES")
            conn.close()
            return
        th_add(th, msg_serialize(msg2))
        states = msg2.get("states")
        if len(states) != n:
            print("Wrong number of states")
            conn.close()
            return

        # Bob measures
        bob_results = []
        for i, st in enumerate(states):
            bit = st['bit']
            basis = st['basis']
            r = measure(bit, basis, bob_bases[i])
            bob_results.append(r)

        # Now expect Alice's BASIS_COMMIT (since Alice sends commit first)
        alice_commit_msg = recv_msg(conn)
        if alice_commit_msg is None or alice_commit_msg.get("type") != "BASIS_COMMIT":
            print("Protocol error: expected BASIS_COMMIT from Alice")
            conn.close()
            return
        th_add(th, msg_serialize(alice_commit_msg))
        # verify its auth
        alice_recv_auth = bytes.fromhex(alice_commit_msg.get("auth",""))
        expected_auth = hmac_tag(PSK, alice_commit_msg['salt'].encode('utf-8'), alice_commit_msg['commit'].encode('utf-8'))
        if not hmac.compare_digest(alice_recv_auth, expected_auth):
            print("Alice BASIS_COMMIT auth failed")
            conn.close()
            return
        saltA = bytes.fromhex(alice_commit_msg['salt'])
        commitA = bytes.fromhex(alice_commit_msg['commit'])

        # Bob sends his BASIS_COMMIT
        saltB = os.urandom(16)
        commitB = h(saltB + pack_bases_to_bytes(bob_bases))
        bc_msg = {"type": "BASIS_COMMIT", "salt": saltB.hex(), "commit": commitB.hex()}
        bc_tag = hmac_tag(PSK, bc_msg['salt'].encode('utf-8'), bc_msg['commit'].encode('utf-8'))
        bc_msg['auth'] = bc_tag.hex()
        raw = send_msg(conn, bc_msg); th_add(th, raw)

        # Now exchange BASIS_REVEAL: receive Alice's reveal (if she hasn't revealed yet)
        msg_reveal = recv_msg(conn)
        if msg_reveal is None or msg_reveal.get("type") != "BASIS_REVEAL":
            print("Protocol error: expected BASIS_REVEAL from Alice")
            conn.close()
            return
        th_add(th, msg_serialize(msg_reveal))
        # verify alice reveal auth (HMAC over the reveal message with PSK)
        recv_auth = bytes.fromhex(msg_reveal.get("auth",""))
        expected = hmac_tag(PSK, msg_serialize({"type":"BASIS_REVEAL","bases": msg_reveal['bases']}))
        if not hmac.compare_digest(recv_auth, expected):
            print("Alice BASIS_REVEAL auth failed")
            conn.close()
            return
        alice_bases = msg_reveal.get("bases")

        # send Bob's BASIS_REVEAL
        reveal_msg = {"type": "BASIS_REVEAL", "bases": bob_bases}
        reveal_auth = hmac_tag(PSK, msg_serialize(reveal_msg))
        reveal_msg['auth'] = reveal_auth.hex()
        raw = send_msg(conn, reveal_msg); th_add(th, raw)

        # Verify Alice commit == hash(saltA || alice_bases)
        recomputed = h(saltA + pack_bases_to_bytes(alice_bases))
        if recomputed != commitA:
            print("Alice commit mismatch -> abort")
            conn.close()
            return

        # 5) Sift
        alice_bits = [st['bit'] for st in states]
        a_sifted, b_sifted, kept_indices = sift_key(alice_bases, bob_bases, alice_bits, bob_results)
        print(f"Sifted length: {len(a_sifted)} (kept indices: {len(kept_indices)})")

        # 6) Sample check - choose positions to reveal
        sample_size = min(len(a_sifted)//4, SAMPLE_SIZE)
        sample_indices, mismatches = sample_check(a_sifted, b_sifted, sample_size)
        # send sample indices to Alice
        raw = send_msg(conn, {"type": "SAMPLE_POS", "indices": sample_indices}); th_add(th, raw)

        # receive Alice's sample bits
        msg4 = recv_msg(conn)
        if msg4 is None or msg4.get("type") != "SAMPLE_BITS":
            print("Protocol error: expected SAMPLE_BITS")
            conn.close()
            return
        th_add(th, msg_serialize(msg4))
        alice_sample_bits = msg4.get("bits")
        bob_sample_bits = [b_sifted[i] for i in sample_indices]
        print(f"[Bob] Sifted sample bits ({len(bob_sample_bits)}): {''.join(map(str, bob_sample_bits))}")
        mismatches = sum(1 for x, y in zip(alice_sample_bits, bob_sample_bits) if x != y)
        rate = (mismatches / sample_size) if sample_size > 0 else 0.0
        print(f"Sample mismatch count: {mismatches}/{sample_size} -> rate {rate:.3f}")

        if rate > ERROR_THRESHOLD:
            raw = send_msg(conn, {"type": "ABORT", "reason": "High QBER detected"}); th_add(th, raw)
            print("Aborting due to high QBER (possible eavesdropping).")
            conn.close()
            return
        else:
            raw = send_msg(conn, {"type": "OK", "kept": len(a_sifted), "sample_size": sample_size}); th_add(th, raw)

        # 7) Remove sample bits from the key (sacrifice them)
        sample_set = set(sample_indices)
        final_a = [b for i, b in enumerate(a_sifted) if i not in sample_set]
        final_b = [b for i, b in enumerate(b_sifted) if i not in sample_set]

        # === Reconciliation (one-pass block parity + binary search) ===
        # Bob will correct his bits to match Alice's, without learning her key.
        if len(final_b) == 0:
            print("No key bits remain after sampling -> abort")
            conn.close()
            return

        BLOCK = 32 if len(final_b) >= 64 else max(8, len(final_b)//2 or 1)

        raw = send_msg(conn, {"type": "RECON_START", "block_size": BLOCK, "length": len(final_b)}); th_add(th, raw)

        msg_rp = recv_msg(conn)
        if msg_rp is None or msg_rp.get("type") != "RECON_PARITIES":
            print("Protocol error: expected RECON_PARITIES")
            conn.close()
            return
        th_add(th, msg_serialize(msg_rp))
        a_parities = msg_rp["parities"]
        expected_len = (len(final_b) + BLOCK - 1) // BLOCK
        if len(a_parities) != expected_len:
            print("Parity vector length mismatch")
            conn.close()
            return

        leakage = len(a_parities)  # parity bits leaked per block
        for bi, a_par in enumerate(a_parities):
            start = bi*BLOCK
            end = min(len(final_b), start+BLOCK)
            if start >= end:
                continue
            b_par = parity_of(final_b, start, end)
            if a_par != b_par:
                # binary search:
                lo, hi = start, end
                while hi - lo > 1:
                    mid = (lo + hi) // 2
                    qry = {"type": "RECON_QUERY", "start": lo, "end": mid}
                    raw = send_msg(conn, qry); th_add(th, raw)
                    ans = recv_msg(conn); 
                    if ans is None:
                        print("Protocol error during RECON")
                        conn.close()
                        return
                    th_add(th, msg_serialize(ans))
                    if ans.get("type") != "RECON_ANSWER":
                        print("Protocol error during RECON (bad answer)")
                        conn.close()
                        return
                    a_left = ans["parity"]
                    leakage += 1
                    b_left = parity_of(final_b, lo, mid)
                    if a_left != b_left:
                        hi = mid
                    else:
                        lo = mid
                # flip Bob's bit at lo
                final_b[lo] ^= 1

        raw = send_msg(conn, {"type": "RECON_DONE", "leakage_bits": leakage}); th_add(th, raw)

        # Derive AES key (salted with transcript hash) and combine with PQC shared secret
        transcript_hash = th_digest(th)
        qkd_key = derive_key_from_bits(final_b, length_bytes=32, salt=transcript_hash, info=b"bb84 post-recon")
        key = hkdf_combine(qkd_key, pqc_ss, transcript_hash, b"hybrid kdf v1")
        print(f"Derived HYBRID symmetric key (server) len={len(key)} bytes (QKD+PQC)")

        # Wait for KC_A2B
        msg_kc = recv_msg(conn)
        if msg_kc is None or msg_kc.get("type") != "KC_A2B":
            print("Protocol error: expected KC_A2B")
            conn.close()
            return
        th_add(th, msg_serialize(msg_kc))
        recv_tag = bytes.fromhex(msg_kc.get("tag"))
        expected_tag = hmac_tag(key, b"KC_A2B", transcript_hash)
        if not hmac.compare_digest(recv_tag, expected_tag):
            print("KC_A2B verification failed -> abort")
            conn.close()
            return

        # Reply with KC_B2A
        kc_b2a = hmac_tag(key, b"KC_B2A", transcript_hash)
        raw = send_msg(conn, {"type": "KC_B2A", "tag": kc_b2a.hex()}); th_add(th, raw)
        print("[Bob] Key confirmation OK")

        # 8) receive encrypted payload
        enc_msg = recv_msg(conn)
        if enc_msg is None or enc_msg.get("type") != "ENC":
            print("Protocol error: expected ENC")
            conn.close()
            return
        th_add(th, msg_serialize(enc_msg))

        nonce = bytes.fromhex(enc_msg['nonce'])
        ct = bytes.fromhex(enc_msg['ciphertext'])
        aad = None
        if 'aad' in enc_msg:
            aad = bytes.fromhex(enc_msg['aad'])

        aesgcm = AESGCM(key)
        try:
            pt = aesgcm.decrypt(nonce, ct, aad)
        except Exception as e:
            print("Decryption failed:", e)
            raw = send_msg(conn, {"type": "ERROR", "msg": "decryption failed"}); th_add(th, raw)
            conn.close()
            return

        print("Received secure message from Alice:")
        print(pt.decode('utf-8'))

        # Reply with an acknowledgment encrypted (AAD = transcript_hash)
        reply = b"Message received securely by Bob."
        rnonce = os.urandom(12)
        rct = AESGCM(key).encrypt(rnonce, reply, transcript_hash)
        raw = send_msg(conn, {"type": "ENC_REPLY", "nonce": rnonce.hex(), "ciphertext": rct.hex()}); th_add(th, raw)
        conn.close()
        print("Session finished.")

    except Exception as e:
        print("Exception in handler:", e)
        conn.close()

def main():
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.bind((HOST, PORT))
    s.listen(1)
    print(f"Bob (server) listening on {HOST}:{PORT}")
    while True:
        conn, addr = s.accept()
        t = threading.Thread(target=handle_client, args=(conn, addr), daemon=True)
        t.start()

if __name__ == "__main__":
    main()
