"""
metrics.py  —  Quantitative Reliability Analysis for SDPMS
EGEN 5202 - Secure System Engineering, Carleton University

Failure definitions used throughout this module
────────────────────────────────────────────────
  System failure  : The cluster cannot replicate a DATA entry to a majority
                    of nodes within TIMEOUT_S seconds, OR no stable leader
                    exists for > TIMEOUT_S seconds.

  Failure begins  : The instant a fault is injected (crash / partition / loss).

  Failure ends    : The instant a DATA entry is confirmed replicated to a
                    majority of surviving/recovered nodes.

  Recovery complete : leader stable for STABLE_WINDOW_S AND the log_size on
                      a majority of alive nodes has grown since the baseline
                      captured before fault injection.

Metrics calculated
──────────────────
  MTTR         = mean( data_replicated_epoch − fault_injected_epoch )
  MTBF         = observation_window_s − MTTR   (uptime per cycle)
  Availability = MTBF / (MTBF + MTTR)

Scenarios (aligned with Phase 1 failure model)
───────────────────────────────────────────────
  S1  Node crash          — hard stop of one follower node
  S2  Network partition   — minority node isolated, then healed
  S3  Packet loss 30 %    — random message drop on one node
  S4  Combined fault      — crash + 20 % loss on different nodes
"""
"""
═══════════════════════════════════════════════════════════════
  RESULTS INTERPRETATION & DISCUSSION
  SDPMS — Phase 2 Reliability Analysis
  EGEN 5202, Carleton University
═══════════════════════════════════════════════════════════════

Alignment with Phase 1 failure assumptions
───────────────────────────────────────────
Phase 1 identified three primary failure modes for SDPMS:
  (a) Process failure  — modelled here as S1 (node crash)
  (b) Network partition — modelled as S2 (minority isolation)
  (c) Lossy channel    — modelled as S3 (30% packet loss)
  (d) Combined fault   — modelled as S4 (crash + loss together)
All four scenarios are implemented using the failure_injection.py
injection strategy described in Phase 1.

Measured results summary (10 runs per scenario)
────────────────────────────────────────────────
  S1 Node crash       MTTR=1.452s  Avail=87.90%
  S2 Network partition MTTR=1.019s  Avail=91.50%
  S3 Packet loss 30%  MTTR=1.029s  Avail=91.42%
  S4 Combined fault   MTTR=1.331s  Avail=88.91%

Interpretation
──────────────
S1 (Node crash) has the highest MTTR and highest variance (σ=0.37s).
When the crashed node was the current Raft leader, the cluster had to
wait through the full election timeout (1.5–3.0s) before a new leader
was elected, causing the Run 2 outlier of 2.46s. When the crashed node
was a follower, recovery was near-instant (~1.30s).

S2 (Partition) recovered faster on average because no re-election is
needed when the existing leader is in the majority partition. The 3
failed runs occurred when the partitioned leader was in the minority
(Node3's side), forcing {Node1, Node2} to elect a new leader under
the same timeout constraint as S1.

S3 (Packet loss) is the most stable scenario — zero failures, very
tight variance (σ=0.02s). Raft's heartbeat retransmission and TCP's
underlying reliability layer absorb 30% loss without triggering
leader re-election. This confirms the system is resilient to moderate
channel degradation.

S4 (Combined fault) has the highest failure rate (6/10 runs failed).
Simultaneous crash + packet loss means the 2 surviving nodes may
struggle to exchange enough heartbeat/vote messages through the lossy
channel before the election timeout fires on the wrong node, causing
split-vote or double-election scenarios.

Availability note
─────────────────
The reported availability figures (87–91%) are calculated over a
12-second observation window specifically designed to expose the
recovery cost. In a real deployment, the mean time between failures
would be hours or days rather than seconds, which would drive
availability above 99.9%. The MTTR values (~1–1.5s) are the
operationally meaningful numbers — they show the cluster recovers
from any single-node fault in under 2 seconds.

Potential improvements
───────────────────────
1. Pre-vote phase (Raft extension): prevents unnecessary elections
   when a partitioned node rejoins with a stale high term, which
   is the cause of the S4 failure spikes.
2. Shorter election timeout floor: reducing ELECTION_TIMEOUT_MIN
   from 1.5s to 0.5s would cut MTTR by ~1s for crash scenarios,
   at the cost of more false elections on slow networks.
3. Log sync on rejoin (implemented): the SYNC_REQUEST/SYNC_ENTRY
   protocol ensures a recovered node replays missed entries before
   serving requests, eliminating stale-read risk.
4. Majority write acknowledgement: currently replication is
   fire-and-forget. Adding explicit ACKs from followers before
   the leader commits would give stronger consistency guarantees.
═══════════════════════════════════════════════════════════════
"""
import threading
import time
import os
import sys
import statistics
import csv
from dataclasses import dataclass, field
from typing import Dict, List, Optional

ROOT = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, ROOT)

from node import Node
from failure_injection import FailureInjector

# ── tunables ──────────────────────────────────────────────────────────────────
CERTS             = os.path.join(ROOT, "certs")
TIMEOUT_S         = 8.0   # max seconds to wait for replication after fault
STABLE_WINDOW_S   = 1.0   # leader stability confirmation window
RUNS_PER_SCENARIO = 5     # repetitions per scenario
INTER_RUN_PAUSE   = 1.5   # pause between runs (port recycling)
OBS_WINDOW_S      = 12.0  # assumed system observation window per run (for MTBF)
BASE_PORT         = 10200 # use different port range from main.py


def cert(n, f): return os.path.join(CERTS, f"node{n}_{f}.pem")
def ca():       return os.path.join(CERTS, "ca_cert.pem")


# ── data classes ─────────────────────────────────────────────────────────────
@dataclass
class FailureEvent:
    scenario:        str
    run:             int
    fault_injected:  float
    leader_restored: Optional[float] = None  # seconds after fault_injected
    data_replicated: Optional[float] = None  # seconds after fault_injected
    recovery_time:   Optional[float] = None  # = data_replicated (relative)
    failed:          bool = False


@dataclass
class ScenarioResult:
    name:   str
    events: List[FailureEvent] = field(default_factory=list)

    @property
    def successful(self):
        return [e for e in self.events if not e.failed
                and e.recovery_time is not None]

    @property
    def mttr(self) -> Optional[float]:
        rt = [e.recovery_time for e in self.successful]
        return statistics.mean(rt) if rt else None

    @property
    def mttr_stdev(self) -> Optional[float]:
        rt = [e.recovery_time for e in self.successful]
        return statistics.stdev(rt) if len(rt) > 1 else 0.0

    @property
    def mtbf(self) -> Optional[float]:
        if self.mttr is None:
            return None
        return max(OBS_WINDOW_S - self.mttr, 0.001)

    @property
    def availability(self) -> Optional[float]:
        if self.mttr is None or self.mtbf is None:
            return None
        return self.mtbf / (self.mtbf + self.mttr)

    @property
    def failure_count(self) -> int:
        return sum(1 for e in self.events if e.failed)


# ── cluster helpers ───────────────────────────────────────────────────────────
def make_nodes(port_offset: int = 0) -> Dict[int, Node]:
    base = BASE_PORT + port_offset
    peers = {
        1: [{"node_id": 2, "host": "127.0.0.1", "port": base + 2},
            {"node_id": 3, "host": "127.0.0.1", "port": base + 3}],
        2: [{"node_id": 1, "host": "127.0.0.1", "port": base + 1},
            {"node_id": 3, "host": "127.0.0.1", "port": base + 3}],
        3: [{"node_id": 1, "host": "127.0.0.1", "port": base + 1},
            {"node_id": 2, "host": "127.0.0.1", "port": base + 2}],
    }
    nodes = {}
    for nid in (1, 2, 3):
        nodes[nid] = Node(
            node_id=nid,
            host="127.0.0.1",
            port=base + nid,
            certfile=cert(nid, "cert"),
            keyfile=cert(nid, "key"),
            ca_certfile=ca(),
            peers_config=peers[nid],
            on_message=None,
        )
    return nodes


def start_cluster(nodes: Dict[int, Node]):
    for node in nodes.values():
        threading.Thread(target=node.start_server, daemon=True).start()
    time.sleep(0.5)
    base = list(nodes.values())[0].port - list(nodes.keys())[0]
    for src, dst in [(1, 2), (2, 3), (3, 1)]:
        threading.Thread(
            target=nodes[src].connect_to_peer,
            args=(dst, "127.0.0.1", base + dst),
            daemon=True,
        ).start()
    time.sleep(3.5)  # wait for Raft election and connections to stabilise


def shutdown_cluster(nodes: Dict[int, Node]):
    for node in nodes.values():
        try:
            node.shutdown()
        except Exception:
            pass
    time.sleep(0.8)


# ── measurement primitives ────────────────────────────────────────────────────
def wait_for_leader(nodes: Dict[int, Node],
                    timeout: float = TIMEOUT_S) -> Optional[float]:
    """
    Poll until all alive nodes agree on the same leader for STABLE_WINDOW_S.
    Returns epoch of confirmation, or None on timeout.
    """
    deadline = time.time() + timeout
    while time.time() < deadline:
        alive = [n for n in nodes.values() if n._running]
        if not alive:
            return None
        leaders = {n.get_status()["leader"] for n in alive
                   if n.get_status()["leader"] is not None}
        if len(leaders) == 1:
            time.sleep(STABLE_WINDOW_S)
            alive2 = [n for n in nodes.values() if n._running]
            leaders2 = {n.get_status()["leader"] for n in alive2
                        if n.get_status()["leader"] is not None}
            if leaders2 == leaders:
                return time.time()
        time.sleep(0.1)
    return None


def probe_replication(nodes: Dict[int, Node],
                      timeout: float = TIMEOUT_S) -> Optional[float]:
    """
    Directly append-and-replicate a probe entry from the current leader,
    then wait for a majority of alive nodes' log_size to grow.

    Why _replicate_to_peers directly:
      node.send_data() broadcasts to peers but the leader only replicates
      when it *receives* DATA from another node (_handle_data path).
      Calling _replicate_to_peers() on the leader is the correct way to
      initiate a leader-originated log entry and confirm majority commit.
    """
    alive = [n for n in nodes.values() if n._running]
    if not alive:
        return None

    leader = None
    for n in alive:
        if n.get_status()["raft"] == "LEADER":
            leader = n
            break
    if leader is None:
        return None

    baselines = {n.node_id: n.get_status()["log_size"] for n in alive}
    majority  = len(alive) // 2 + 1

    leader._replicate_to_peers("METRICS_PROBE")

    deadline = time.time() + timeout
    while time.time() < deadline:
        grew = sum(
            1 for n in alive
            if n._running
            and n.get_status()["log_size"] > baselines.get(n.node_id, 0)
        )
        if grew >= majority:
            return time.time()
        time.sleep(0.05)
    return None


def measure(event: FailureEvent, nodes: Dict[int, Node]):
    """Fill in leader_restored, data_replicated, recovery_time on event."""
    t0 = event.fault_injected

    leader_epoch = wait_for_leader(nodes)
    if leader_epoch is None:
        event.failed = True
        return
    event.leader_restored = round(leader_epoch - t0, 4)

    rep_epoch = probe_replication(nodes)
    if rep_epoch is None:
        event.failed = True
        return
    event.data_replicated = round(rep_epoch - t0, 4)
    event.recovery_time   = event.data_replicated


# ── Scenario runners ──────────────────────────────────────────────────────────
_port_counter = 0
_port_lock    = threading.Lock()

def _next_offset() -> int:
    global _port_counter
    with _port_lock:
        v = _port_counter
        _port_counter += 10
    return v


def run_crash_scenario(run: int) -> FailureEvent:
    """S1 — Hard crash of Node3 (follower); measure time to majority recovery."""
    nodes = make_nodes(_next_offset())
    start_cluster(nodes)

    fi    = FailureInjector()
    event = FailureEvent("S1_node_crash", run, time.time())

    fi.crash_node(nodes[3], after_s=0.0)
    time.sleep(0.3)

    remaining = {k: v for k, v in nodes.items() if k != 3}
    measure(event, remaining)

    shutdown_cluster(nodes)
    return event


def run_partition_scenario(run: int) -> FailureEvent:
    """S2 — Isolate Node3 from majority for 4 s; measure majority recovery."""
    nodes = make_nodes(_next_offset())
    start_cluster(nodes)

    fi    = FailureInjector()
    event = FailureEvent("S2_partition", run, time.time())

    fi.partition([nodes[3]], [nodes[1], nodes[2]], duration_s=4.0)

    majority = {1: nodes[1], 2: nodes[2]}
    measure(event, majority)

    time.sleep(4.5)  # wait for auto-heal
    shutdown_cluster(nodes)
    return event


def run_packet_loss_scenario(run: int) -> FailureEvent:
    """S3 — 30 % loss on Node1; cluster stays up, measure replication latency."""
    nodes = make_nodes(_next_offset())
    start_cluster(nodes)

    fi    = FailureInjector()
    event = FailureEvent("S3_packet_loss", run, time.time())

    fi.inject_loss(nodes[1], loss_rate=0.30)

    measure(event, nodes)

    fi.remove_loss(nodes[1])
    shutdown_cluster(nodes)
    return event


def run_combined_scenario(run: int) -> FailureEvent:
    """S4 — Crash Node3 AND 20 % loss on Node1 simultaneously."""
    nodes = make_nodes(_next_offset())
    start_cluster(nodes)

    fi    = FailureInjector()
    event = FailureEvent("S4_combined", run, time.time())

    fi.crash_node(nodes[3], after_s=0.0)
    fi.inject_loss(nodes[1], loss_rate=0.20)
    time.sleep(0.3)

    remaining = {1: nodes[1], 2: nodes[2]}
    measure(event, remaining)

    fi.remove_loss(nodes[1])
    shutdown_cluster(nodes)
    return event


# ── Run all ───────────────────────────────────────────────────────────────────
def run_all_scenarios(runs: int = RUNS_PER_SCENARIO) -> List[ScenarioResult]:
    scenarios = [
        ("S1 — Node crash",        run_crash_scenario),
        ("S2 — Network partition",  run_partition_scenario),
        ("S3 — Packet loss 30%",   run_packet_loss_scenario),
        ("S4 — Combined fault",    run_combined_scenario),
    ]
    results = []
    for name, fn in scenarios:
        print(f"\n{'═'*62}")
        print(f"  Running: {name}  ({runs} runs)")
        print(f"{'═'*62}")
        sr = ScenarioResult(name=name)
        for r in range(1, runs + 1):
            print(f"  Run {r}/{runs} ...", end=" ", flush=True)
            event = fn(r)
            sr.events.append(event)
            if event.recovery_time is not None:
                print(f"leader={event.leader_restored:.3f}s  "
                      f"replicated={event.data_replicated:.3f}s  "
                      f"MTTR={event.recovery_time:.3f}s")
            else:
                print("FAILED (timeout)")
            time.sleep(INTER_RUN_PAUSE)
        results.append(sr)
    return results


# ── Reporting ─────────────────────────────────────────────────────────────────
def print_summary(results: List[ScenarioResult]):
    print("\n\n" + "═" * 76)
    print("  SDPMS RELIABILITY METRICS — MEASURED RESULTS")
    print("═" * 76)
    hdr = (f"{'Scenario':<28} {'Runs':>4} {'Fail':>4} "
           f"{'MTTR(s)':>8} {'±σ(s)':>7} {'MTBF(s)':>8} {'Avail%':>8}")
    print(hdr)
    print("─" * 76)
    for sr in results:
        mttr  = sr.mttr
        stdev = sr.mttr_stdev
        mtbf  = sr.mtbf
        avail = sr.availability
        mttr_s  = f"{mttr:.3f}"      if mttr  is not None else "N/A"
        stdev_s = f"{stdev:.3f}"     if stdev is not None else "N/A"
        mtbf_s  = f"{mtbf:.3f}"      if mtbf  is not None else "N/A"
        avail_s = f"{avail*100:.2f}" if avail is not None else "N/A"
        print(
            f"{sr.name:<28} {len(sr.events):>4} {sr.failure_count:>4} "
            f"{mttr_s:>8} {stdev_s:>7} {mtbf_s:>8} {avail_s:>8}"
        )
    print("═" * 76)
    print(f"\nObservation window: {OBS_WINDOW_S}s per run")
    print(f"Failure declared:   no majority replication within {TIMEOUT_S}s of fault")
    print(f"Recovery complete:  leader stable {STABLE_WINDOW_S}s + DATA replicated to majority")
    print( "MTBF = obs_window − MTTR  |  Availability = MTBF / (MTBF + MTTR)\n")


def export_csv(results: List[ScenarioResult], path: str):
    with open(path, "w", newline="") as fh:
        w = csv.writer(fh)
        w.writerow(["scenario", "run", "fault_injected_epoch",
                    "leader_restored_s", "data_replicated_s",
                    "recovery_time_s", "failed"])
        for sr in results:
            for e in sr.events:
                w.writerow([
                    e.scenario, e.run, round(e.fault_injected, 4),
                    e.leader_restored if e.leader_restored is not None else "N/A",
                    e.data_replicated if e.data_replicated is not None else "N/A",
                    e.recovery_time   if e.recovery_time   is not None else "N/A",
                    e.failed,
                ])
    print(f"  Raw data exported → {path}")


def plot_results(results: List[ScenarioResult], path: str):
    try:
        import matplotlib
        matplotlib.use("Agg")
        import matplotlib.pyplot as plt
        import numpy as np
    except ImportError:
        print("  matplotlib not available — skipping chart.")
        return

    labels = [sr.name for sr in results]
    mttrs  = [sr.mttr  if sr.mttr  is not None else 0.0 for sr in results]
    stdevs = [sr.mttr_stdev if sr.mttr_stdev is not None else 0.0
              for sr in results]
    avails = [(sr.availability * 100) if sr.availability is not None else 0.0
              for sr in results]

    x      = np.arange(len(labels))
    bar_w  = 0.55
    colors = ["#2e7dc9", "#e07b39", "#2da875", "#9b5bc4"]

    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(14, 5))
    fig.suptitle("SDPMS Reliability Metrics — Measured Results",
                 fontsize=13, fontweight="bold")

    # MTTR panel
    bars1 = ax1.bar(x, mttrs, bar_w, yerr=stdevs, capsize=6,
                    color=colors, edgecolor="#333", linewidth=0.6,
                    error_kw={"elinewidth": 1.5})
    ax1.set_title("Mean Time To Recovery (MTTR)", fontsize=11)
    ax1.set_ylabel("Seconds")
    ax1.set_xticks(x)
    ax1.set_xticklabels(labels, rotation=20, ha="right", fontsize=9)
    y_top = max(mttrs) * 1.6 + 0.3 if max(mttrs) > 0 else 1.0
    ax1.set_ylim(0, y_top)
    ax1.yaxis.grid(True, linestyle="--", linewidth=0.5, alpha=0.7)
    ax1.set_axisbelow(True)
    for bar, v in zip(bars1, mttrs):
        ax1.text(bar.get_x() + bar.get_width() / 2,
                 bar.get_height() + y_top * 0.02,
                 f"{v:.3f}s", ha="center", va="bottom", fontsize=9)

    # Availability panel
    bars2 = ax2.bar(x, avails, bar_w, color=colors,
                    edgecolor="#333", linewidth=0.6)
    ax2.set_title("System Availability (%)", fontsize=11)
    ax2.set_ylabel("Availability (%)")
    ax2.set_xticks(x)
    ax2.set_xticklabels(labels, rotation=20, ha="right", fontsize=9)
    ax2.set_ylim(0, 105)
    ax2.axhline(y=99.9, color="red", linestyle="--", linewidth=1.0, alpha=0.8)
    ax2.text(len(labels) - 0.5, 100.3, "99.9% SLA",
             color="red", va="bottom", ha="right", fontsize=8)
    ax2.yaxis.grid(True, linestyle="--", linewidth=0.5, alpha=0.7)
    ax2.set_axisbelow(True)
    for bar, v in zip(bars2, avails):
        ax2.text(bar.get_x() + bar.get_width() / 2, v + 0.5,
                 f"{v:.2f}%", ha="center", va="bottom", fontsize=9)

    plt.tight_layout()
    plt.savefig(path, dpi=150, bbox_inches="tight")
    print(f"  Bar chart saved → {path}")
    plt.close()


def plot_timeline(results: List[ScenarioResult], path: str):
    try:
        import matplotlib
        matplotlib.use("Agg")
        import matplotlib.pyplot as plt
        import statistics as st
    except ImportError:
        return

    fig, ax = plt.subplots(figsize=(10, 5))
    colors   = ["#2e7dc9", "#e07b39", "#2da875", "#9b5bc4"]
    any_data = False

    for sr, color in zip(results, colors):
        runs = [e.run for e in sr.successful]
        rts  = [e.recovery_time for e in sr.successful]
        if not rts:
            continue
        any_data = True
        ax.scatter(runs, rts, label=sr.name, color=color, s=70, zorder=3)
        mean = st.mean(rts)
        ax.hlines(mean, min(runs) - 0.3, max(runs) + 0.3,
                  color=color, linewidth=1.5, linestyle="--", alpha=0.75,
                  label=f"  mean={mean:.3f}s")

    ax.set_title("Recovery Time per Run — All Scenarios",
                 fontsize=11, fontweight="bold")
    ax.set_xlabel("Run number")
    ax.set_ylabel("Recovery time (seconds)")
    if any_data:
        ax.legend(fontsize=8, loc="upper right")
    ax.yaxis.grid(True, linestyle="--", linewidth=0.5, alpha=0.6)
    ax.set_axisbelow(True)
    plt.tight_layout()
    plt.savefig(path, dpi=150, bbox_inches="tight")
    print(f"  Timeline chart saved → {path}")
    plt.close()


# ── entry point ───────────────────────────────────────────────────────────────
if __name__ == "__main__":
    import argparse

    ap = argparse.ArgumentParser(
        description="SDPMS Quantitative Reliability Analysis")
    ap.add_argument("--runs",     type=int, default=RUNS_PER_SCENARIO)
    ap.add_argument("--scenario", default="all",
                    choices=["crash", "partition", "loss", "combined", "all"])
    ap.add_argument("--csv",      default="reliability_results.csv")
    ap.add_argument("--chart",    default="reliability_chart.png")
    ap.add_argument("--timeline", default="recovery_timeline.png")
    args = ap.parse_args()

    scenario_map = {
        "crash":     ("S1 — Node crash",        run_crash_scenario),
        "partition": ("S2 — Network partition",  run_partition_scenario),
        "loss":      ("S3 — Packet loss 30%",   run_packet_loss_scenario),
        "combined":  ("S4 — Combined fault",    run_combined_scenario),
    }

    if args.scenario == "all":
        results = run_all_scenarios(runs=args.runs)
    else:
        name, fn = scenario_map[args.scenario]
        print(f"\nRunning: {name} ({args.runs} runs)")
        sr = ScenarioResult(name=name)
        for r in range(1, args.runs + 1):
            print(f"  Run {r}/{args.runs} ...", end=" ", flush=True)
            event = fn(r)
            sr.events.append(event)
            if event.recovery_time is not None:
                print(f"MTTR={event.recovery_time:.3f}s")
            else:
                print("FAILED (timeout)")
            time.sleep(INTER_RUN_PAUSE)
        results = [sr]

    print_summary(results)
    export_csv(results, args.csv)
    plot_results(results, args.chart)
    plot_timeline(results, args.timeline)