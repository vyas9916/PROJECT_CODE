"""
main.py - SDPMS Demo Runner
EGEN 5202 - Carleton University
"""

import threading
import time
import os
import sys
import argparse
import socket
import ssl
import logging

ROOT = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, ROOT)

from node import Node
from failure_injection import FailureInjector

CERTS = os.path.join(ROOT, "certs")


def cert(n, f):
    return os.path.join(CERTS, f"node{n}_{f}.pem")


def ca():
    return os.path.join(CERTS, "ca_cert.pem")


def make_nodes():
    peers = {
        1: [{"node_id": 2, "host": "127.0.0.1", "port": 10002},
            {"node_id": 3, "host": "127.0.0.1", "port": 10003}],
        2: [{"node_id": 1, "host": "127.0.0.1", "port": 10001},
            {"node_id": 3, "host": "127.0.0.1", "port": 10003}],
        3: [{"node_id": 1, "host": "127.0.0.1", "port": 10001},
            {"node_id": 2, "host": "127.0.0.1", "port": 10002}],
    }
    nodes = {}
    for nid in (1, 2, 3):
        def cb(peer_id, frame, n=nid):
            print(f"  [Node{n}] <- DATA from Node{peer_id}: {frame['data']}")
        nodes[nid] = Node(
            node_id=nid,
            host="127.0.0.1",
            port=10000 + nid,
            certfile=cert(nid, "cert"),
            keyfile=cert(nid, "key"),
            ca_certfile=ca(),
            peers_config=peers[nid],
            on_message=cb,
        )
    return nodes


def start_all(nodes):
    for node in nodes.values():
        threading.Thread(target=node.start_server, daemon=True).start()
    time.sleep(0.4)


def connect_all(nodes):
    def conn(src, dst):
        threading.Thread(
            target=nodes[src].connect_to_peer,
            args=(dst, "127.0.0.1", 10000 + dst),
            daemon=True,
        ).start()
    conn(1, 2)
    conn(2, 3)
    conn(3, 1)
    time.sleep(2.0)


def print_status(nodes):
    print("\n-- Node Status -------------------------------------------")
    for nid, node in sorted(nodes.items()):
        s = node.get_status()
        print(
            f"  Node{nid}: raft={s['raft']:10s}  term={s['term']}  "
            f"leader={s['leader']}  peers={s['peers']}  log={s['log_size']}"
        )
    print("----------------------------------------------------------\n")


def shutdown_all(nodes):
    for node in nodes.values():
        node.shutdown()


def demo_basic(nodes):
    print("\n=== SDPMS Demo: Basic 3-Node Communication ===\n")
    start_all(nodes)
    connect_all(nodes)
    print_status(nodes)

    print("Sending pacemaker telemetry from Node1 -> broadcast ...")
    nodes[1].send_data("HR=72 Impedance=512 Battery=87%")
    time.sleep(0.5)

    print("Sending alert from Node2 -> Node3 (direct) ...")
    nodes[2].send_data("ALERT: lead impedance high", target_id=3)
    time.sleep(0.5)

    print("\nWaiting 3s for Raft election ...")
    time.sleep(3)
    print_status(nodes)

    print("Replicating therapy log entry ...")
    nodes[1].send_data("Therapy log: 1 shock delivered at 08:42:15")
    time.sleep(0.5)
    print_status(nodes)


def demo_packet_loss(nodes):
    print("\n=== SDPMS Demo: Packet Loss Injection (25%) ===\n")
    fi = FailureInjector()
    start_all(nodes)
    connect_all(nodes)

    print("Installing 25% packet loss on Node1 ...")
    fi.inject_loss(nodes[1], loss_rate=0.25)

    for i in range(8):
        nodes[1].send_data(f"Telemetry packet #{i}")
        time.sleep(0.1)

    time.sleep(1)
    fi.remove_loss(nodes[1])
    print("Loss removed. Final status:")
    print_status(nodes)


def demo_partition(nodes):
    print("\n=== SDPMS Demo: Network Partition ===\n")
    fi = FailureInjector()
    start_all(nodes)
    connect_all(nodes)
    time.sleep(3)
    print_status(nodes)

    print("Partitioning Node3 from [Node1, Node2] for 5 seconds ...")
    fi.partition([nodes[3]], [nodes[1], nodes[2]], duration_s=5.0)

    nodes[1].send_data("Data during partition")
    nodes[3].send_data("Node3 write during partition")
    time.sleep(1)
    print_status(nodes)

    print("Waiting for auto-heal ...")
    time.sleep(5)
    print_status(nodes)


def demo_crash(nodes):
    print("\n=== SDPMS Demo: Node Crash & Recovery ===\n")
    fi = FailureInjector()
    start_all(nodes)
    connect_all(nodes)
    time.sleep(3)
    print_status(nodes)

    print("Crashing Node3 in 1 second ...")
    fi.crash_node(nodes[3], after_s=1.0)
    time.sleep(2)

    print("Node3 crashed. Remaining nodes re-electing ...")
    nodes[1].send_data("Telemetry after Node3 crash")
    time.sleep(4)
    print_status(nodes)

def demo_security_rejection(nodes):
    """
    Security Test: verify the system actively rejects unauthorized access.

    Test 1 — Replay attack
      Uses failure_injection.setup_replay_test() to capture live packets from
      Node1, then re-send them after a short delay.  The anti-replay sequence
      counter in node.py (_message_loop, seq <= last_seq check) must drop them.
      PASS criterion: log shows "Replay detected" and log_size does NOT grow
      beyond what was already replicated.

    Test 2 — Bad certificate (unauthorized node)
      Opens a raw TLS connection to Node1 WITHOUT a valid CA-signed certificate.
      The SSL handshake must fail with a certificate-verification error.
      PASS criterion: ssl.SSLError or ConnectionResetError is raised immediately.
    """
    print("\n=== SDPMS Security Test: Rejection of Unauthorized Access ===\n")
    fi = FailureInjector()
    start_all(nodes)
    connect_all(nodes)
    time.sleep(1)
    # ── Test 1: Replay attack ─────────────────────────────────────────────
    print("[ Test 1 ] Replay attack — capturing packets from Node1 ...")
    ic = fi.setup_replay_test(nodes[1], delay_s=2.0)

    # send a few legitimate messages so the interceptor has something to capture
    for i in range(3):
        nodes[1].send_data(f"Legit telemetry #{i}")
        time.sleep(0.15)

    baseline_log = {nid: nodes[nid].get_status()["log_size"]
                    for nid in nodes}

    print("  Waiting 3s for stale packets to be replayed ...")
    time.sleep(3.5)

    grew = False
    for nid in nodes:
        new_size = nodes[nid].get_status()["log_size"]
        if new_size > baseline_log[nid]:
            grew = True
            print(f"  [FAIL] Node{nid} log grew from {baseline_log[nid]} "
                  f"to {new_size} — replay NOT blocked!")
    if not grew:
        print("  [PASS] Replay attack blocked — log unchanged after stale "
              "packet re-injection (anti-replay seq counter working)")

    # ── Test 2: Bad certificate ───────────────────────────────────────────
    print("\n[ Test 2 ] Unauthorized connection — no valid certificate ...")
    rejected = False
    try:
        # Create a client SSL context with NO certificate loaded
        bad_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        bad_ctx.check_hostname = False
        bad_ctx.verify_mode    = ssl.CERT_NONE   # skip server cert check
        # but we provide no client cert — server requires CERT_REQUIRED
        raw = socket.create_connection(("127.0.0.1", 10001), timeout=3.0)
        conn = bad_ctx.wrap_socket(raw)
        # If we reach here the handshake somehow succeeded (unexpected)
        conn.close()
        print("  [FAIL] Connection accepted without a valid certificate!")
    except (ssl.SSLError, ConnectionResetError, OSError) as e:
        rejected = True
        print(f"  [PASS] Connection rejected at TLS handshake: {type(e).__name__}")

    # ── Summary ───────────────────────────────────────────────────────────
    print("\n── Security Test Summary ──────────────────────────────────────")
    print(f"  Replay attack blocked : {'YES' if not grew   else 'NO'}")
    print(f"  Bad cert rejected     : {'YES' if rejected   else 'NO'}")
    print("───────────────────────────────────────────────────────────────\n")

def main():
    parser = argparse.ArgumentParser(description="SDPMS Demo Runner")
    group = parser.add_mutually_exclusive_group()
    group.add_argument("--demo",             action="store_true")
    group.add_argument("--test-loss",        action="store_true")
    group.add_argument("--test-partition",   action="store_true")
    group.add_argument("--test-crash",       action="store_true")
    group.add_argument("--test-security",    action="store_true")   # ← new
    args = parser.parse_args()

    nodes = make_nodes()
    try:
        if args.test_loss:
            demo_packet_loss(nodes)
        elif args.test_partition:
            demo_partition(nodes)
        elif args.test_crash:
            demo_crash(nodes)
        elif args.test_security:                                      # ← new
            demo_security_rejection(nodes)
        else:
            demo_basic(nodes)
    finally:
        print("\nShutting down all nodes ...")
        shutdown_all(nodes)

if __name__ == "__main__":
    main()