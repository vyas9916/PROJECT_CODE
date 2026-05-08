import unittest, threading, time, os, sys, hashlib, json
ROOT = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, ROOT)
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from node import Node, SessionContext
from failure_injection import MessageInterceptor

CERTS = os.path.join(ROOT, "certs")
def cert(n, f): return os.path.join(CERTS, f"node{n}_{f}.pem")
def ca(): return os.path.join(CERTS, "ca_cert.pem")
CERTS_AVAILABLE = all(os.path.isfile(p) for p in [
    cert(1,"cert"), cert(1,"key"), cert(2,"cert"), cert(2,"key"), ca()])

def make_node(nid, port, peers=None):
    return Node(node_id=nid, host="127.0.0.1", port=port,
        certfile=cert(nid,"cert"), keyfile=cert(nid,"key"),
        ca_certfile=ca(), peers_config=peers or [], on_message=None)

class _FakeNode:
    def __init__(self, nid):
        self.node_id=nid; self.received=[]
        def _send(p, payload): self.received.append((p, payload))
        self._send_to = _send

class TestSessionContextCrypto(unittest.TestCase):
    def _s(self):
        k=os.urandom(32); p=Ed25519PrivateKey.generate()
        return SessionContext(k, p.public_key()), p
    def test_encrypt_decrypt_roundtrip(self):
        s,_=self._s(); m=b"HR=72"
        self.assertEqual(s.decrypt(s.encrypt(m)), m)
    def test_nonce_unique(self):
        s,_=self._s(); m=b"x"
        self.assertNotEqual(s.encrypt(m), s.encrypt(m))
    def test_tampered_ciphertext_rejected(self):
        s,_=self._s(); ct=bytearray(s.encrypt(b"hi")); ct[-1]^=0xFF
        with self.assertRaises(Exception): s.decrypt(bytes(ct))

class TestSignatureVerification(unittest.TestCase):
    def _s(self):
        k=os.urandom(32); p=Ed25519PrivateKey.generate()
        return SessionContext(k, p.public_key()), p
    def test_valid_signature_accepted(self):
        s,p=self._s(); m=b"ok"
        self.assertTrue(s.verify_signature(m, p.sign(m)))
    def test_invalid_signature_rejected(self):
        s,_=self._s()
        self.assertFalse(s.verify_signature(b"x", bytes(64)))
    def test_wrong_key_rejected(self):
        s,_=self._s(); _,o=self._s(); m=b"x"
        self.assertFalse(s.verify_signature(m, o.sign(m)))

class TestMessageInterceptor(unittest.TestCase):
    def test_100_percent_loss(self):
        """With 100% loss, no messages should reach the original send."""
        n=_FakeNode(99); ic=MessageInterceptor(loss_rate=1.0); ic.install(n)
        for _ in range(10): n._send_to(1, {"type":"DATA"})
        ic.uninstall(); self.assertEqual(len(n.received), 0)
    def test_zero_percent_loss(self):
        """With 0% loss, all messages should be delivered."""
        n=_FakeNode(98); ic=MessageInterceptor(loss_rate=0.0); ic.install(n)
        for _ in range(10): n._send_to(1, {"type":"DATA"})
        ic.uninstall(); self.assertEqual(len(n.received), 10)
    def test_delay_applied(self):
        """A 200ms delay interceptor should add at least 150ms."""
        n=_FakeNode(97); ic=MessageInterceptor(delay_ms=200); ic.install(n)
        t=time.time(); n._send_to(1, {"type":"DATA"}); e=time.time()-t
        ic.uninstall(); self.assertGreater(e, 0.15)

@unittest.skipUnless(CERTS_AVAILABLE, "certs not found")
class TestLogIntegrity(unittest.TestCase):
    def test_log_chaining(self):
        """Each entry prev hash must equal hash of preceding entry."""
        n=make_node(1,19001); n._append_log("A"); n._append_log("B"); n._append_log("C")
        self.assertEqual(n._log[0]["prev"], "0"*64)
        self.assertEqual(n._log[1]["prev"], n._log[0]["hash"])
        self.assertEqual(n._log[2]["prev"], n._log[1]["hash"])
    def test_log_hash_deterministic(self):
        """Re-hashing an entry must reproduce the stored hash."""
        n=make_node(1,19002); n._append_log("test")
        e=dict(n._log[0]); s=e.pop("hash")
        self.assertEqual(s, hashlib.sha256(json.dumps(e,sort_keys=True).encode()).hexdigest())

@unittest.skipUnless(CERTS_AVAILABLE, "certs not found")
class TestNodeStatus(unittest.TestCase):
    def test_initial_status(self):
        """Fresh node must be FOLLOWER, term 0, no leader, empty log."""
        n=make_node(1,19010); s=n.get_status()
        self.assertEqual(s["raft"], "FOLLOWER")
        self.assertEqual(s["term"], 0)
        self.assertIsNone(s["leader"])
        self.assertEqual(s["log_size"], 0)
    def test_replay_rejected(self):
        """Dispatch an old seq frame — log must stay empty."""
        n=make_node(1,19011)
        with n._peer_lock: n._peer_seq[2]=5
        n._dispatch(2, {"type":"DATA","from":2,"data":"stale","seq":3,"ts":time.time()})
        self.assertEqual(n.get_status()["log_size"], 0)

@unittest.skipUnless(CERTS_AVAILABLE, "certs not found")
class TestIntegration(unittest.TestCase):
    PORT_A=19020; PORT_B=19021
    def setUp(self):
        self.received=[]
        def cb(p,f): self.received.append(f.get("data"))
        self.na=make_node(1, self.PORT_A,
            peers=[{"node_id":2,"host":"127.0.0.1","port":self.PORT_B}])
        self.nb=Node(node_id=2, host="127.0.0.1", port=self.PORT_B,
            certfile=cert(2,"cert"), keyfile=cert(2,"key"), ca_certfile=ca(),
            peers_config=[{"node_id":1,"host":"127.0.0.1","port":self.PORT_A}],
            on_message=cb)
        threading.Thread(target=self.na.start_server, daemon=True).start()
        threading.Thread(target=self.nb.start_server, daemon=True).start()
        time.sleep(0.4)
        threading.Thread(target=self.na.connect_to_peer,
            args=(2,"127.0.0.1",self.PORT_B), daemon=True).start()
        time.sleep(2.5)
    def tearDown(self):
        self.na.shutdown(); self.nb.shutdown(); time.sleep(0.3)
    def test_node_a_connects_and_sends(self):
        """Node A must send a DATA message that Node B receives."""
        self.na.send_data("pacemaker-HR=72"); time.sleep(0.5)
        self.assertIn("pacemaker-HR=72", self.received)
    def test_replay_rejected(self):
        """Stale seq frame must not grow the log."""
        base=self.nb.get_status()["log_size"]
        with self.nb._peer_lock: self.nb._peer_seq[1]=9999
        self.nb._dispatch(1, {"type":"DATA","from":1,"data":"stale","seq":5,"ts":time.time()})
        time.sleep(0.1); self.assertEqual(self.nb.get_status()["log_size"], base)

if __name__ == "__main__": unittest.main(verbosity=2)
