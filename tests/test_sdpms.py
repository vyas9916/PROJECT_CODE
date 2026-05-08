import unittest
import threading
import time
import os
import sys
import hashlib
import json

ROOT = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, ROOT)

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from node import Node, SessionContext
from failure_injection import MessageInterceptor

CERTS = os.path.join(ROOT, "certs")

def cert(n, f):
    return os.path.join(CERTS, f"node{n}_{f}.pem")

def ca():
    return os.path.join(CERTS, "ca_cert.pem")

CERTS_AVAILABLE = all(
    os.path.isfile(p) for p in [
        cert(1, "cert"), cert(1, "key"),
        cert(2, "cert"), cert(2, "key"),
        ca(),
    ]
)

def make_node(nid, port, peers=None):
    return Node(
        node_id=nid,
        host="127.0.0.1",
        port=port,
        certfile=cert(nid, "cert"),
        keyfile=cert(nid, "key"),
        ca_certfile=ca(),
        peers_config=peers or [],
        on_message=None,
    )


# ══════════════════════════════════════════════════════════════════════════════
#  1. Crypto — SessionContext
# ══════════════════════════════════════════════════════════════════════════════
class TestSessionContextCrypto(unittest.TestCase):

    def _make_session(self):
        key  = os.urandom(32)
        priv = Ed25519PrivateKey.generate()
        return SessionContext(key, priv.public_key()), priv

    def test_encrypt_decrypt_roundtrip(self):
        """Encrypt then decrypt must return the original plaintext."""
        s, _ = self._make_session()
        msg  = b"pacemaker telemetry HR=72"
        self.assertEqual(s.decrypt(s.encrypt(msg)), msg)

    def test_nonce_unique(self):
        """Two encryptions of the same plaintext must produce different ciphertext."""
        s, _ = self._make_session()
        msg  = b"same message"
        self.assertNotEqual(s.encrypt(msg), s.encrypt(msg))

    def test_tampered_ciphertext_rejected(self):
        """Flipping a byte in ciphertext must raise an exception on decrypt."""
        s, _ = self._make_session()
        ct   = bytearray(s.encrypt(b"hello"))
        ct[-1] ^= 0xFF
        with self.assertRaises(Exception):
            s.decrypt(bytes(ct))


# ══════════════════════════════════════════════════════════════════════════════
#  2. Ed25519 signatures
# ══════════════════════════════════════════════════════════════════════════════
class TestSignatureVerification(unittest.TestCase):

    def _make_session(self):
        key  = os.urandom(32)
        priv = Ed25519PrivateKey.generate()
        return SessionContext(key, priv.public_key()), priv

    def test_valid_signature_accepted(self):
        """A message signed with the correct key must be accepted."""
        s, priv = self._make_session()
        msg = b"therapy log entry"
        self.assertTrue(s.verify_signature(msg, priv.sign(msg)))

    def test_invalid_signature_rejected(self):
        """An all-zero signature must be rejected."""
        s, _ = self._make_session()
        self.assertFalse(s.verify_signature(b"msg", bytes(64)))

    def test_wrong_key_rejected(self):
        """A message signed with a different key must be rejected."""
        s, _     = self._make_session()
        _, other = self._make_session()
        msg = b"therapy log entry"
        self.assertFalse(s.verify_signature(msg, other.sign(msg)))


# ══════════════════════════════════════════════════════════════════════════════
#  3. MessageInterceptor — packet loss and delay
# ══════════════════════════════════════════════════════════════════════════════
class _FakeNode:
    def __init__(self, nid):
        self.node_id  = nid
        self.received = []
        def _send(peer_id, payload):
            self.received.append((peer_id, payload))
        self._send_to = _send


class TestMessageInterceptor(unittest.TestCase):

    def test_100_percent_loss(self):
        """With 100% loss, no messages should reach the original send."""
        node = _FakeNode(99)
        ic   = MessageInterceptor(loss_rate=1.0)
        ic.install(node)
        for _ in range(10):
            node._send_to(1, {"type": "DATA"})
        ic.uninstall()
        self.assertEqual(len(node.received), 0)

    def test_zero_percent_loss(self):
        """With 0% loss, all messages should be delivered."""
        node = _FakeNode(98)
        ic   = MessageInterceptor(loss_rate=0.0)
        ic.install(node)
        for _ in range(10):
            node._send_to(1, {"type": "DATA"})
        ic.uninstall()
        self.assertEqual(len(node.received), 10)

    def test_delay_applied(self):
        """A 200 ms delay interceptor should add at least 150 ms."""
        node = _FakeNode(97)
        ic   = MessageInterceptor(delay_ms=200)
        ic.install(node)
        t0 = time.time()
        node._send_to(1, {"type": "DATA"})
        elapsed = time.time() - t0
        ic.uninstall()
        self.assertGreater(elapsed, 0.15)


# ══════════════════════════════════════════════════════════════════════════════
#  4. Log integrity  (requires certs)
# ══════════════════════════════════════════════════════════════════════════════
@unittest.skipUnless(CERTS_AVAILABLE, "certs/ not found — skipping")
class TestLogIntegrity(unittest.TestCase):

    def test_log_chaining(self):
        """Each entry prev hash must equal hash of preceding entry."""
        node = make_node(1, 19001)
        node._append_log("entry-A")
        node._append_log("entry-B")
        node._append_log("entry-C")
        log = node._log
        self.assertEqual(log[0]["prev"], "0" * 64)
        self.assertEqual(log[1]["prev"], log[0]["hash"])
        self.assertEqual(log[2]["prev"], log[1]["hash"])

    def test_log_hash_deterministic(self):
        """Re-hashing an entry must reproduce the stored hash."""
        node   = make_node(1, 19002)
        node._append_log("deterministic-test")
        entry  = dict(node._log[0])
        stored = entry.pop("hash")
        recomputed = hashlib.sha256(
            json.dumps(entry, sort_keys=True).encode()
        ).hexdigest()
        self.assertEqual(stored, recomputed)


# ══════════════════════════════════════════════════════════════════════════════
#  5. Node status and replay rejection  (requires certs)
# ══════════════════════════════════════════════════════════════════════════════
@unittest.skipUnless(CERTS_AVAILABLE, "certs/ not found — skipping")
class TestNodeStatus(unittest.TestCase):

    def test_initial_status(self):
        """Fresh node must be FOLLOWER, term 0, no leader, empty log."""
        node = make_node(1, 19010)
        s    = node.get_status()
        self.assertEqual(s["raft"],     "FOLLOWER")
        self.assertEqual(s["term"],     0)
        self.assertIsNone(s["leader"])
        self.assertEqual(s["log_size"], 0)
        self.assertEqual(s["peers"],    [])

    def test_replay_rejected(self):
        """Dispatch an old seq frame — log must stay empty."""
        node = make_node(1, 19011)
        with node._peer_lock:
            node._peer_seq[2] = 5
        frame = {
            "type": "DATA", "from": 2,
            "data": "stale", "seq": 3, "ts": time.time(),
        }
        node._dispatch(2, frame)
        self.assertEqual(node.get_status()["log_size"], 0)


# ══════════════════════════════════════════════════════════════════════════════
#  6. Integration — two nodes connect and exchange data  (requires certs)
# ══════════════════════════════════════════════════════════════════════════════
@unittest.skipUnless(CERTS_AVAILABLE, "certs/ not found — skipping")
class TestIntegration(unittest.TestCase):

    PORT_A = 19020
    PORT_B = 19021

    def setUp(self):
        self.received_by_b = []

        def on_msg_b(peer_id, frame):
            self.received_by_b.append(frame.get("data"))

        self.node_a = make_node(
            1, self.PORT_A,
            peers=[{"node_id": 2, "host": "127.0.0.1", "port": self.PORT_B}],
        )
        self.node_b = Node(
            node_id=2,
            host="127.0.0.1",
            port=self.PORT_B,
            certfile=cert(2, "cert"),
            keyfile=cert(2, "key"),
            ca_certfile=ca(),
            peers_config=[{"node_id": 1, "host": "127.0.0.1", "port": self.PORT_A}],
            on_message=on_msg_b,
        )
        threading.Thread(target=self.node_a.start_server, daemon=True).start()
        threading.Thread(target=self.node_b.start_server, daemon=True).start()
        time.sleep(0.4)
        threading.Thread(
            target=self.node_a.connect_to_peer,
            args=(2, "127.0.0.1", self.PORT_B),
            daemon=True,
        ).start()
        time.sleep(2.5)

    def tearDown(self):
        self.node_a.shutdown()
        self.node_b.shutdown()
        time.sleep(0.3)

    def test_node_a_connects_and_sends(self):
        """Node A must send a DATA message that Node B receives."""
        self.node_a.send_data("pacemaker-HR=72")
        time.sleep(0.5)
        self.assertIn("pacemaker-HR=72", self.received_by_b)

    def test_replay_rejected(self):
        """Stale seq frame dispatched to node_b must not grow the log."""
        baseline = self.node_b.get_status()["log_size"]
        with self.node_b._peer_lock:
            self.node_b._peer_seq[1] = 9999
        stale = {
            "type": "DATA", "from": 1,
            "data": "stale-replay", "seq": 5, "ts": time.time(),
        }
        self.node_b._dispatch(1, stale)
        time.sleep(0.1)
        self.assertEqual(self.node_b.get_status()["log_size"], baseline)


# ══════════════════════════════════════════════════════════════════════════════
if __name__ == "__main__":
    unittest.main(verbosity=2)