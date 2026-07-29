# eve_tamper.py
"""
Tampering-enabled Eve (intercept-and-resend).
Listens on EVE_LISTEN and forwards to REAL_SERVER.
For each 'STATES' message from Alice, Eve will with probability ATTACK_PROB
measure a state's bit in a random basis and re-prepare the state she measured,
introducing errors. With probability (1 - ATTACK_PROB) she forwards the original state.
"""

import socket
import threading
import secrets
import json
from qkd_bb84 import recvall, recv_msg, send_msg, random_bases, measure

# Configuration
EVE_LISTEN = ('0.0.0.0', 9001)
REAL_SERVER = ('127.0.0.1', 9000)
ATTACK_PROB = 0.25   # 1.0 = Eve measures every qubit (strong attack)
                    # 0.5 = Eve measures half qubits on average
                    # 0.0 = Eve never measures (pure forwarder)

def handle_conn_from_alice(c_from_alice, real_server_sock):
    try:
        while True:
            msg = recv_msg(c_from_alice)
            if msg is None:
                break
            # Intercept and tamper STATES messages
            if msg.get("type") == "STATES":
                states = msg.get("states")
                n = len(states)
                # Eve chooses random bases FOR MEASUREMENT when she decides to attack.
                eve_bases = random_bases(n)
                new_states = []
                for i, st in enumerate(states):
                    # Decide whether to tamper this qubit
                    if secrets.randbelow(100) < int(ATTACK_PROB * 100):
                        # Eve measures in her basis, causing disturbance if wrong basis
                        measured = measure(st['bit'], st['basis'], eve_bases[i])
                        # Eve re-prepares the state with her measurement result and basis
                        new_states.append({"pos": st['pos'], "bit": measured, "basis": eve_bases[i]})
                    else:
                        # Eve forwards the original state untouched
                        new_states.append(st)
                # forward tampered (or partially tampered) states to the real server
                send_msg(real_server_sock, {"type": "STATES", "states": new_states})
            else:
                # All other messages: forward unchanged
                send_msg(real_server_sock, msg)
    except Exception as e:
        print("Eve (handler) exception:", e)
    finally:
        try:
            c_from_alice.close()
        except:
            pass

def relay_server_to_alice(rsock, aconn):
    try:
        while True:
            m = recv_msg(rsock)
            if m is None:
                break
            send_msg(aconn, m)
    except Exception as e:
        print("Eve relay server->alice error:", e)
    finally:
        try:
            rsock.close()
        except:
            pass

def main():
    lsock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    lsock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    lsock.bind(EVE_LISTEN)
    lsock.listen(1)
    print(f"Eve listening on {EVE_LISTEN} and forwarding to {REAL_SERVER}")
    while True:
        c, a = lsock.accept()
        print("Alice connected to Eve", a)
        # connect to real server (Bob)
        rs = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        rs.connect(REAL_SERVER)
        # start thread to handle Alice -> Server (with tampering)
        t = threading.Thread(target=handle_conn_from_alice, args=(c, rs), daemon=True)
        t.start()
        # server -> alice relay (no tampering)
        t2 = threading.Thread(target=relay_server_to_alice, args=(rs, c), daemon=True)
        t2.start()

if __name__ == "__main__":
    main()
