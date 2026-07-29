# eve.py
"""
Simple MITM that listens on a port and forwards everything to the real server,
but for the 'STATES' message it 'measures' each state with a random basis,
re-creates a new state and forwards to server. This will introduce errors
that Alice and Bob can detect during sample checking.

Start server (Bob) on PORT 9000.
Start Eve which listens on 9001 and forwards to 9000.
Start Alice pointed at Eve (localhost:9001) instead of Bob.
"""
import socket
import threading
import sys
from qkd_bb84 import recv_msg, send_msg, random_bases, measure
import json

EVE_LISTEN = ('0.0.0.0', 9001)
REAL_SERVER = ('127.0.0.1', 9000)

def handle_conn_from_alice(c_from_alice, real_server_sock):
    try:
        while True:
            msg = recv_msg(c_from_alice)
            if msg is None:
                break
            # Intercept STATES: measure each state with a random basis and create new 'measured' states
            if msg.get("type") == "STATES":
                states = msg.get("states")
                n = len(states)
                # Eve chooses random bases for measurement
                eve_bases = random_bases(n)
                new_states = []
                for i, st in enumerate(states):
                    b = st['bit']
                    prep_basis = st['basis']
                    # Eve measures
                    m = measure(b, prep_basis, eve_bases[i])
                    # After measurement, Eve re-prepares the state with her measurement result and her basis
                    new_states.append({"pos": st['pos'], "bit": m, "basis": eve_bases[i]})
                # forward modified states to server
                send_msg(real_server_sock, {"type": "STATES", "states": new_states})
            else:
                # forward everything else unchanged
                send_msg(real_server_sock, msg)
    except Exception as e:
        print("Eve connection handler error:", e)

def main():
    lsock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    lsock.bind(EVE_LISTEN)
    lsock.listen(1)
    print("Eve listening on", EVE_LISTEN, "and forwarding to", REAL_SERVER)
    while True:
        c, a = lsock.accept()
        print("Alice connected to Eve", a)
        # open connection to real server
        rs = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        rs.connect(REAL_SERVER)
        # now start relay threads: one for Alice->Server (interceptable), one for Server->Alice (pass-through)
        t1 = threading.Thread(target=handle_conn_from_alice, args=(c, rs), daemon=True)
        t1.start()
        # server -> alice relay
        def relay_server_to_alice(rsock, aconn):
            try:
                while True:
                    m = recv_msg(rsock)
                    if m is None:
                        break
                    send_msg(aconn, m)
            except Exception as e:
                print("Eve server->alice relay error:", e)
        t2 = threading.Thread(target=relay_server_to_alice, args=(rs, c), daemon=True)
        t2.start()

if __name__ == "__main__":
    main()
