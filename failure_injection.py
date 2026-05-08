"""
failure_injection.py
"""
import time
import random
import logging
import threading
from typing import List, Optional

logger = logging.getLogger("FailureInjector")
if not logger.handlers:
    h = logging.StreamHandler()
    h.setFormatter(logging.Formatter("%(asctime)s [FI] %(message)s"))
    logger.addHandler(h)
logger.setLevel(logging.INFO)


class MessageInterceptor:
    def __init__(self, loss_rate: float = 0.0, delay_ms: float = 0.0):
        self.loss_rate = loss_rate
        self.delay_ms  = delay_ms
        self._original_send = None
        self._node = None
        self._captured: list = []

    def install(self, node):
        self._node = node
        self._original_send = node._send_to

        def intercepted_send(peer_id, payload):
            if random.random() < self.loss_rate:
                logger.info("[DROP] Node%d → Node%d  msg_type=%s",
                    node.node_id, peer_id, payload.get("type"))
                return
            if self.delay_ms > 0:
                time.sleep(self.delay_ms / 1000.0)
            self._captured.append((peer_id, payload.copy()))
            self._original_send(peer_id, payload)

        node._send_to = intercepted_send
        logger.info("Interceptor installed on Node%d (loss=%.0f%%, delay=%.0fms)",
            node.node_id, self.loss_rate * 100, self.delay_ms)

    def uninstall(self):
        if self._node and self._original_send:
            self._node._send_to = self._original_send
            logger.info("Interceptor removed from Node%d", self._node.node_id)

    def replay_captured(self, delay_s: float = 36.0):
        logger.info("Scheduling replay of %d captured packets in %.0fs",
            len(self._captured), delay_s)

        def _do_replay():
            time.sleep(delay_s)
            if self._original_send is None:
                return
            for peer_id, payload in self._captured:
                logger.info("[REPLAY] Sending stale packet to Node%d (seq=%s)",
                    peer_id, payload.get("seq"))
                try:
                    self._original_send(peer_id, payload)
                except Exception as exc:
                    logger.debug("Replay send error: %s", exc)

        threading.Thread(target=_do_replay, daemon=True).start()


class PartitionManager:
    def __init__(self):
        self._rules: List[tuple] = []
        self._patched_nodes = []

    def partition(self, group_a: list, group_b: list):
        for node_a in group_a:
            for node_b in group_b:
                self._block(node_a, node_b.node_id)
                self._block(node_b, node_a.node_id)
        logger.info("Partition: %s ⟺ %s",
            [n.node_id for n in group_a],
            [n.node_id for n in group_b])

    def _block(self, node, blocked_peer_id: int):
        original_send = node._send_to
        self._patched_nodes.append((node, original_send))
        self._rules.append((node.node_id, blocked_peer_id))

        def blocked_send(peer_id, payload,
                         _orig=original_send, _bid=blocked_peer_id):
            if peer_id == _bid:
                logger.info("[PARTITION] Node%d → Node%d blocked",
                    node.node_id, peer_id)
                return
            _orig(peer_id, payload)

        node._send_to = blocked_send

    def heal(self):
        for node, original_send in self._patched_nodes:
            node._send_to = original_send
        self._patched_nodes.clear()
        self._rules.clear()
        logger.info("Network partition healed")


class FailureInjector:
    def __init__(self):
        self._interceptors: dict = {}
        self._partition_mgr = PartitionManager()

    def crash_node(self, node, after_s: float = 0.0):
        def _crash():
            if after_s > 0:
                time.sleep(after_s)
            logger.info("[CRASH] Shutting down Node%d", node.node_id)
            node.shutdown()
        threading.Thread(target=_crash, daemon=True).start()

    def inject_loss(self, node, loss_rate: float):
        ic = MessageInterceptor(loss_rate=loss_rate)
        ic.install(node)
        self._interceptors[node.node_id] = ic
        return ic

    def remove_loss(self, node):
        ic = self._interceptors.pop(node.node_id, None)
        if ic:
            ic.uninstall()

    def inject_delay(self, node, delay_ms: float):
        ic = MessageInterceptor(delay_ms=delay_ms)
        ic.install(node)
        self._interceptors[node.node_id] = ic
        return ic

    def partition(self, group_a: list, group_b: list,
                  duration_s: Optional[float] = None):
        self._partition_mgr.partition(group_a, group_b)
        if duration_s is not None:
            def _auto_heal():
                time.sleep(duration_s)
                self._partition_mgr.heal()
                logger.info("Auto-heal after %.0fs", duration_s)
            threading.Thread(target=_auto_heal, daemon=True).start()

    def heal_partition(self):
        self._partition_mgr.heal()

    def setup_replay_test(self, node, delay_s: float = 36.0):
        ic = MessageInterceptor(loss_rate=0.0, delay_ms=0.0)
        ic.install(node)
        self._interceptors[node.node_id] = ic
        ic.replay_captured(delay_s)
        return ic
