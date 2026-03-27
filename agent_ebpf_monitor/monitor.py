#!/usr/bin/env python3
import argparse
import ctypes as ct
import datetime as dt
import json
import os
import math
import socket
import sys
import time
from collections import defaultdict, deque
from pathlib import Path

from bcc import BPF
from adaptive_policy import ForgetfulBandit, clamp
from baseline_profile import BaselineProfiler


EVT_EXECVE = 1
EVT_FORK = 2
EVT_OPEN = 3
EVT_UNLINK = 4
EVT_CONNECT = 5
EVT_SSL_WRITE = 6
EVT_SSL_READ = 7

EVENT_NAMES = {
    EVT_EXECVE: "execve",
    EVT_FORK: "fork",
    EVT_OPEN: "openat",
    EVT_UNLINK: "unlinkat",
    EVT_CONNECT: "connect",
    EVT_SSL_WRITE: "ssl_write",
    EVT_SSL_READ: "ssl_read",
}


class Event(ct.Structure):
    _fields_ = [
        ("ts_ns", ct.c_uint64),
        ("event_type", ct.c_uint32),
        ("pid", ct.c_uint32),
        ("tid", ct.c_uint32),
        ("ppid", ct.c_uint32),
        ("comm", ct.c_char * 16),
        ("obj", ct.c_char * 256),
        ("fd", ct.c_int32),
        ("net_family", ct.c_uint32),
        ("net_ip4", ct.c_uint32),
        ("net_port", ct.c_uint16),
        ("net_ip6", ct.c_ubyte * 16),
        ("cgroup_id", ct.c_uint64),
        ("pid_ns", ct.c_uint32),
        ("mnt_ns", ct.c_uint32),
        ("payload_len", ct.c_int32),
        ("payload", ct.c_char * 128),
    ]


class KernelTsConverter:
    def __init__(self):
        # bpf_ktime_get_ns() is monotonic (since boot), not Unix epoch.
        self.offset_ns = time.time_ns() - time.monotonic_ns()

    def to_iso(self, ktime_ns):
        epoch_ns = self.offset_ns + int(ktime_ns)
        if epoch_ns < 0:
            epoch_ns = 0
        return dt.datetime.fromtimestamp(
            epoch_ns / 1_000_000_000, tz=dt.timezone.utc
        ).isoformat()


def parse_args():
    parser = argparse.ArgumentParser(
        description="eBPF multi-agent syscall monitor (exec/fork/open/unlink/connect)"
    )
    parser.add_argument(
        "--comm-contains",
        default="",
        help="Only show events whose process name contains this substring",
    )
    parser.add_argument(
        "--exclude-comm",
        default="",
        help="Comma-separated process names to exclude, e.g. systemd-oomd,irqbalance",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="Print events in JSON lines format",
    )
    parser.add_argument(
        "--only-alert",
        action="store_true",
        help="Suppress normal events and print alerts only",
    )
    parser.add_argument(
        "--ebpf",
        default=str(Path(__file__).with_name("ebpf_program.c")),
        help="Path to eBPF C source file",
    )
    parser.add_argument(
        "--workspace-root",
        default="",
        help="Workspace root used to detect out-of-workspace file deletion",
    )
    parser.add_argument(
        "--detect-anomaly",
        action="store_true",
        help="Enable user-space anomaly detection and alert output",
    )
    parser.add_argument(
        "--connect-threshold",
        type=int,
        default=30,
        help="Alert when connect count in window reaches this threshold",
    )
    parser.add_argument(
        "--loop-threshold",
        type=int,
        default=40,
        help="Alert when repeated file loop pattern in window reaches this threshold",
    )
    parser.add_argument(
        "--window-seconds",
        type=int,
        default=10,
        help="Detection time window in seconds",
    )
    parser.add_argument(
        "--alert-cooldown-seconds",
        type=int,
        default=15,
        help="Cooldown between same alert type for same pid",
    )
    parser.add_argument(
        "--alerts-file",
        default="",
        help="Write structured alerts to this JSONL file",
    )
    parser.add_argument(
        "--events-file",
        default="",
        help="Write raw events to this JSONL file",
    )
    parser.add_argument(
        "--evidence-limit",
        type=int,
        default=6,
        help="Maximum related evidence events included in each alert",
    )
    parser.add_argument(
        "--enable-ssl-uprobes",
        action="store_true",
        help="Capture plaintext snippets from OpenSSL SSL_read/SSL_write via uprobes",
    )
    parser.add_argument(
        "--ssl-lib",
        default="",
        help="Explicit libssl path for uprobes, e.g. /usr/lib/x86_64-linux-gnu/libssl.so.3",
    )
    parser.add_argument(
        "--adaptive-enable",
        action="store_true",
        help="Enable RL+forgetting adaptive threshold tuning",
    )
    parser.add_argument(
        "--adaptive-state-file",
        default="",
        help="Path to persist adaptive policy state (JSON)",
    )
    parser.add_argument(
        "--adaptive-interval-seconds",
        type=int,
        default=60,
        help="Adaptive tuning interval in seconds",
    )
    parser.add_argument(
        "--adaptive-learning-rate",
        type=float,
        default=0.08,
        help="Bandit learning rate",
    )
    parser.add_argument(
        "--adaptive-forgetting",
        type=float,
        default=0.995,
        help="Bandit forgetting factor (0..1, higher keeps longer memory)",
    )
    parser.add_argument(
        "--adaptive-exploration",
        type=float,
        default=0.10,
        help="Bandit exploration rate (epsilon-greedy)",
    )
    parser.add_argument(
        "--adaptive-ucb-alpha",
        type=float,
        default=0.35,
        help="Bandit uncertainty bonus factor",
    )
    parser.add_argument(
        "--baseline-enable",
        action="store_true",
        help="Enable per-agent baseline profiling (mean/std/p50/p95 + Top-K novelty)",
    )
    parser.add_argument(
        "--baseline-state-file",
        default="",
        help="Path to persist baseline profile state (JSON)",
    )
    parser.add_argument(
        "--baseline-interval-seconds",
        type=int,
        default=60,
        help="Baseline aggregation interval in seconds",
    )
    parser.add_argument(
        "--baseline-alpha",
        type=float,
        default=0.2,
        help="EW baseline update factor",
    )
    parser.add_argument(
        "--baseline-hist-size",
        type=int,
        default=50,
        help="History size for percentile baseline estimation",
    )
    parser.add_argument(
        "--baseline-topk",
        type=int,
        default=10,
        help="Top-K path/ip entries kept per agent profile",
    )
    parser.add_argument(
        "--baseline-decay",
        type=float,
        default=0.995,
        help="Decay factor for target distribution counters",
    )
    return parser.parse_args()


def decode_comm(raw):
    return raw.split(b"\x00", 1)[0].decode("utf-8", errors="replace")


def decode_obj(raw):
    return raw.split(b"\x00", 1)[0].decode("utf-8", errors="replace")


def decode_payload(raw, payload_len):
    if payload_len <= 0:
        return ""
    size = min(int(payload_len), len(raw))
    return bytes(raw[:size]).decode("utf-8", errors="replace")


def decode_endpoint(evt):
    if evt.event_type != EVT_CONNECT:
        return None

    if evt.net_family == socket.AF_INET:
        ip = socket.inet_ntop(socket.AF_INET, evt.net_ip4.to_bytes(4, byteorder="little"))
        port = socket.ntohs(evt.net_port)
        return {"family": "ipv4", "ip": ip, "port": int(port)}
    if evt.net_family == socket.AF_INET6:
        ip = socket.inet_ntop(socket.AF_INET6, bytes(evt.net_ip6))
        port = socket.ntohs(evt.net_port)
        return {"family": "ipv6", "ip": ip, "port": int(port)}
    return {"family": str(evt.net_family), "ip": "", "port": 0}


def to_record(evt, ts_converter):
    ts = ts_converter.to_iso(evt.ts_ns)
    payload = decode_payload(evt.payload, evt.payload_len)
    record = {
        "ts": ts,
        "event": EVENT_NAMES.get(evt.event_type, f"unknown({evt.event_type})"),
        "pid": int(evt.pid),
        "tid": int(evt.tid),
        "ppid": int(evt.ppid),
        "comm": decode_comm(evt.comm),
        "object": decode_obj(evt.obj),
        "fd": int(evt.fd),
        "cgroup_id": int(evt.cgroup_id),
        "namespace": {
            "pid_ns": int(evt.pid_ns),
            "mnt_ns": int(evt.mnt_ns),
        },
        "correlation": {
            "process_key": f"{int(evt.pid)}:{int(evt.tid)}",
            "socket_fd": int(evt.fd),
            "time_bucket_s": int(evt.ts_ns // 1_000_000_000),
            "cgroup_id": int(evt.cgroup_id),
        },
    }
    endpoint = decode_endpoint(evt)
    if endpoint:
        record["endpoint"] = endpoint
    if evt.event_type in (EVT_SSL_WRITE, EVT_SSL_READ):
        role = "prompt_candidate" if evt.event_type == EVT_SSL_WRITE else "response_candidate"
        record["app_data"] = {
            "role": role,
            "payload_len": int(evt.payload_len),
            "text": payload,
        }
    return record


def normalize_path(p):
    if not p:
        return ""
    try:
        return str(Path(p).resolve())
    except OSError:
        return str(Path(p))


def parse_exclude_comm(value):
    if not value:
        return set()
    return {item.strip() for item in value.split(",") if item.strip()}


def resolve_ssl_library(explicit_path):
    if explicit_path:
        p = Path(explicit_path)
        return str(p) if p.exists() else ""

    candidates = [
        "/usr/lib/x86_64-linux-gnu/libssl.so.3",
        "/usr/lib/x86_64-linux-gnu/libssl.so.1.1",
        "/lib/x86_64-linux-gnu/libssl.so.3",
        "/lib/x86_64-linux-gnu/libssl.so.1.1",
        "/usr/lib64/libssl.so.3",
        "/usr/lib64/libssl.so.1.1",
    ]
    for lib in candidates:
        if Path(lib).exists():
            return lib
    return ""


def attach_ssl_uprobes(bpf, args):
    if not args.enable_ssl_uprobes:
        return "", False

    libssl = resolve_ssl_library(args.ssl_lib)
    if not libssl:
        print("warning: ssl uprobes requested but libssl not found", file=sys.stderr)
        return "", False

    attached = False
    # Keep base mode available even if one symbol is unavailable in this OpenSSL build.
    try:
        bpf.attach_uprobe(name=libssl, sym="SSL_write", fn_name="probe_ssl_write")
        attached = True
    except Exception as exc:  # pragma: no cover - environment specific
        print(f"warning: failed to attach SSL_write uprobe: {exc}", file=sys.stderr)
    try:
        bpf.attach_uprobe(name=libssl, sym="SSL_read", fn_name="probe_ssl_read_entry")
        bpf.attach_uretprobe(name=libssl, sym="SSL_read", fn_name="probe_ssl_read_return")
        attached = True
    except Exception as exc:  # pragma: no cover - environment specific
        print(f"warning: failed to attach SSL_read probes: {exc}", file=sys.stderr)
    # OpenSSL 3.x often routes traffic through *_ex APIs.
    try:
        bpf.attach_uprobe(name=libssl, sym="SSL_write_ex", fn_name="probe_ssl_write_ex")
        attached = True
    except Exception as exc:  # pragma: no cover - environment specific
        print(f"warning: failed to attach SSL_write_ex uprobe: {exc}", file=sys.stderr)
    try:
        bpf.attach_uprobe(name=libssl, sym="SSL_read_ex", fn_name="probe_ssl_read_ex_entry")
        bpf.attach_uretprobe(name=libssl, sym="SSL_read_ex", fn_name="probe_ssl_read_ex_return")
        attached = True
    except Exception as exc:  # pragma: no cover - environment specific
        print(f"warning: failed to attach SSL_read_ex probes: {exc}", file=sys.stderr)
    return libssl, attached


class JsonlWriter:
    def __init__(self, path):
        self.path = path
        self.fp = None
        if path:
            target = Path(path)
            target.parent.mkdir(parents=True, exist_ok=True)
            self.fp = target.open("a", encoding="utf-8")

    def write(self, payload):
        if not self.fp:
            return
        self.fp.write(json.dumps(payload, ensure_ascii=True) + "\n")
        self.fp.flush()

    def close(self):
        if self.fp:
            self.fp.close()
            self.fp = None


def print_alert(args, alert, alert_writer=None):
    if args.json:
        print(json.dumps({"type": "alert", **alert}, ensure_ascii=True))
    else:
        print(
            f"{alert['ts']} ALERT id={alert['alert_id']} rule={alert['rule']} "
            f"severity={alert['severity']} pid={alert['pid']} tid={alert['tid']} "
            f"ppid={alert['ppid']} comm={alert['comm']} object={alert.get('object', '')} "
            f"detail={alert.get('detail', '')}"
        )
    if alert_writer:
        alert_writer.write({"type": "alert", **alert})


def print_policy_update(args, telemetry):
    if args.json:
        print(json.dumps({"type": "policy_update", **telemetry}, ensure_ascii=True))
        return
    before = telemetry.get("thresholds_before", {})
    after = telemetry.get("thresholds_after", {})
    action = telemetry.get("action", {})
    print(
        "policy update: reward={reward} connect {cb}->{ca} loop {lb}->{la} "
        "delta=({dc},{dl})".format(
            reward=telemetry.get("reward", 0),
            cb=before.get("connect_threshold", "-"),
            ca=after.get("connect_threshold", "-"),
            lb=before.get("loop_threshold", "-"),
            la=after.get("loop_threshold", "-"),
            dc=action.get("connect_delta", 0),
            dl=action.get("loop_delta", 0),
        )
    )


def print_baseline_update(args, payload):
    if args.json:
        print(json.dumps(payload, ensure_ascii=True))
        return
    agents = payload.get("agents", [])
    print(f"baseline update: agents={len(agents)}")


class AnomalyDetector:
    SENSITIVE_PATHS = (
        "/etc/shadow",
        "/etc/passwd",
        "/etc/sudoers",
        "/root/.ssh",
        "/etc/ssh/sshd_config",
        "/var/lib/kubelet",
    )
    SHELL_BINARIES = (
        "/bin/sh",
        "/bin/bash",
        "/usr/bin/bash",
        "/usr/bin/sh",
        "/bin/zsh",
        "/usr/bin/zsh",
        "/bin/dash",
        "/usr/bin/dash",
    )
    EXPECTED_SHELL_CALLERS = (
        "bash",
        "sh",
        "zsh",
        "fish",
        "tmux",
        "screen",
        "sshd",
        "login",
        "sudo",
        "su",
    )

    def __init__(self, args):
        self.window_seconds = max(1, args.window_seconds)
        self.connect_threshold = max(1, args.connect_threshold)
        self.loop_threshold = max(1, args.loop_threshold)
        self.cooldown = max(1, args.alert_cooldown_seconds)
        self.evidence_limit = max(1, args.evidence_limit)
        self.workspace_root = normalize_path(args.workspace_root) if args.workspace_root else ""
        self.events = defaultdict(deque)
        self.last_alert = {}
        self.pid_parent = {}
        self.alert_seq = 0

    @staticmethod
    def _key(rec):
        return (rec["pid"], rec["tid"], rec["comm"])

    def _trim(self, key, now_ts):
        q = self.events[key]
        while q and now_ts - q[0]["_monotonic"] > self.window_seconds:
            q.popleft()

    def _can_alert(self, pid, rule, now_ts):
        marker = (pid, rule)
        prev = self.last_alert.get(marker)
        if prev is not None and now_ts - prev < self.cooldown:
            return False
        self.last_alert[marker] = now_ts
        return True

    def enrich_process_context(self, rec):
        # Build parent context from observed fork events to improve attribution.
        if rec["event"] == "fork" and rec["ppid"] > 0:
            self.pid_parent[rec["pid"]] = rec["ppid"]
        elif rec["ppid"] == 0:
            rec["ppid"] = self.pid_parent.get(rec["pid"], 0)
        return rec

    def _build_evidence(self, key):
        q = self.events[key]
        evidence = []
        for item in list(q)[-self.evidence_limit :]:
            one = {
                "ts": item["ts"],
                "event": item["event"],
                "pid": item["pid"],
                "tid": item["tid"],
                "object": item.get("object", ""),
            }
            if "endpoint" in item:
                one["endpoint"] = item["endpoint"]
            evidence.append(one)
        return evidence

    def _stats(self, key):
        q = self.events[key]
        return {
            "window_seconds": self.window_seconds,
            "connect_count": sum(1 for e in q if e["event"] == "connect"),
            "open_count": sum(1 for e in q if e["event"] == "openat"),
            "unlink_count": sum(1 for e in q if e["event"] == "unlinkat"),
            "execve_count": sum(1 for e in q if e["event"] == "execve"),
            "fork_count": sum(1 for e in q if e["event"] == "fork"),
            "ssl_write_count": sum(1 for e in q if e["event"] == "ssl_write"),
            "ssl_read_count": sum(1 for e in q if e["event"] == "ssl_read"),
        }

    def threshold_snapshot(self):
        return {
            "connect_threshold": self.connect_threshold,
            "loop_threshold": self.loop_threshold,
        }

    def apply_threshold_delta(self, connect_delta, loop_delta):
        self.connect_threshold = int(clamp(self.connect_threshold + connect_delta, 3, 120))
        self.loop_threshold = int(clamp(self.loop_threshold + loop_delta, 5, 200))

    def _alert(self, rec, key, rule, severity, detail, obj=""):
        self.alert_seq += 1
        return {
            "alert_id": f"A{self.alert_seq:06d}",
            "ts": rec["ts"],
            "rule": rule,
            "severity": severity,
            "pid": rec["pid"],
            "tid": rec["tid"],
            "ppid": rec.get("ppid", 0),
            "comm": rec["comm"],
            "object": obj,
            "detail": detail,
            "trigger_event": rec["event"],
            "attribution": {
                "process": {
                    "pid": rec["pid"],
                    "tid": rec["tid"],
                    "ppid": rec.get("ppid", 0),
                    "comm": rec["comm"],
                },
                "recent_stats": self._stats(key),
                "evidence": self._build_evidence(key),
            },
        }

    def _detect_shell_exec(self, rec, key, now_ts):
        if rec["event"] != "execve":
            return None
        target = normalize_path(rec.get("object", ""))
        if target not in self.SHELL_BINARIES:
            return None
        caller = rec["comm"].lower()
        if any(expected in caller for expected in self.EXPECTED_SHELL_CALLERS):
            return None
        if not self._can_alert(rec["pid"], "unexpected_shell_exec", now_ts):
            return None
        return self._alert(
            rec,
            key,
            "unexpected_shell_exec",
            "high",
            "Shell interpreter executed by unexpected process",
            target,
        )

    def _detect_sensitive_access(self, rec, key, now_ts):
        if rec["event"] != "openat":
            return None
        obj = normalize_path(rec.get("object", ""))
        if not obj:
            return None
        if not any(obj.startswith(p) for p in self.SENSITIVE_PATHS):
            return None
        if not self._can_alert(rec["pid"], "sensitive_file_access", now_ts):
            return None
        return self._alert(
            rec,
            key,
            "sensitive_file_access",
            "high",
            "Sensitive file access attempt detected",
            obj,
        )

    def _detect_workspace_delete(self, rec, key, now_ts):
        if rec["event"] != "unlinkat" or not self.workspace_root:
            return None
        obj = normalize_path(rec.get("object", ""))
        if not obj:
            return None
        if obj.startswith(self.workspace_root):
            return None
        if not self._can_alert(rec["pid"], "out_of_workspace_delete", now_ts):
            return None
        return self._alert(
            rec,
            key,
            "out_of_workspace_delete",
            "critical",
            "File deletion outside workspace root",
            obj,
        )

    def _detect_resource_loop(self, rec, key, now_ts):
        q = self.events[key]
        connect_count = sum(1 for e in q if e["event"] == "connect")
        open_count = sum(1 for e in q if e["event"] == "openat")
        unlink_count = sum(1 for e in q if e["event"] == "unlinkat")

        if connect_count >= self.connect_threshold:
            if open_count + unlink_count >= max(10, self.connect_threshold // 2):
                if self._can_alert(rec["pid"], "api_io_loop_waste", now_ts):
                    return self._alert(
                        rec,
                        key,
                        "api_io_loop_waste",
                        "medium",
                        "High-frequency API connect with repetitive file I/O in short window",
                        rec.get("object", ""),
                    )

        # Same-path file operation churn is a strong loop signal.
        path_hits = defaultdict(int)
        for e in q:
            if e["event"] in ("openat", "unlinkat") and e.get("object"):
                path_hits[e["object"]] += 1
        if path_hits:
            max_path, max_cnt = max(path_hits.items(), key=lambda x: x[1])
            if max_cnt >= self.loop_threshold and self._can_alert(rec["pid"], "repetitive_file_loop", now_ts):
                return self._alert(
                    rec,
                    key,
                    "repetitive_file_loop",
                    "medium",
                    f"Repeated file operations on same path in {self.window_seconds}s window, count={max_cnt}",
                    max_path,
                )
        return None

    def feed(self, rec):
        now_ts = time.monotonic()
        rec["_monotonic"] = now_ts
        key = self._key(rec)
        self.events[key].append(rec)
        self._trim(key, now_ts)

        for checker in (self._detect_shell_exec, self._detect_sensitive_access, self._detect_workspace_delete):
            alert = checker(rec, key, now_ts)
            if alert:
                return alert
        return self._detect_resource_loop(rec, key, now_ts)


class AdaptiveThresholdController:
    """
    RL + forgetting controller for threshold tuning.

    The controller does not replace detection rules. It adaptively nudges
    thresholds based on recent workload and alert quality signals.
    """

    ACTIONS = [
        (0, 0),     # keep
        (-2, 0),    # more sensitive connect
        (2, 0),     # less sensitive connect
        (0, -2),    # more sensitive loop
        (0, 2),     # less sensitive loop
        (-1, -1),   # globally more sensitive
        (1, 1),     # globally less sensitive
    ]

    def __init__(self, args, detector):
        self.detector = detector
        self.interval_seconds = max(15, int(args.adaptive_interval_seconds))
        self.state_file = args.adaptive_state_file or str(
            Path(__file__).with_name("out").joinpath("adaptive_state.json")
        )
        self.last_ts = time.monotonic()
        self.window_event_count = 0
        self.window_connect_count = 0
        self.window_open_count = 0
        self.window_unlink_count = 0
        self.window_ssl_count = 0
        self.window_alert_total = 0
        self.window_alert_high = 0
        self.window_alert_critical = 0
        self.window_alert_medium = 0
        self.prev_context = None
        self.prev_action_idx = None

        loaded = ForgetfulBandit.load(self.state_file)
        if loaded is not None:
            self.bandit = loaded
        else:
            self.bandit = ForgetfulBandit(
                actions=self.ACTIONS,
                dim=8,
                learning_rate=args.adaptive_learning_rate,
                forgetting=args.adaptive_forgetting,
                exploration=args.adaptive_exploration,
                ucb_alpha=args.adaptive_ucb_alpha,
            )

    def _context_vector(self):
        # Scale features for stable online updates.
        connect_rate = self.window_connect_count / float(self.interval_seconds)
        file_rate = (self.window_open_count + self.window_unlink_count) / float(self.interval_seconds)
        ssl_rate = self.window_ssl_count / float(self.interval_seconds)
        alert_rate = self.window_alert_total / float(self.interval_seconds)
        snapshot = self.detector.threshold_snapshot()
        return [
            1.0,
            math.log1p(connect_rate),
            math.log1p(file_rate),
            math.log1p(ssl_rate),
            math.log1p(alert_rate),
            self.window_alert_high / max(1.0, self.window_alert_total),
            self.window_alert_critical / max(1.0, self.window_alert_total),
            snapshot["connect_threshold"] / 120.0,
        ]

    def _reward(self):
        # Heuristic reward: prefer meaningful alerts, penalize potential noise storms.
        informative = 1.0 * self.window_alert_critical + 0.6 * self.window_alert_high + 0.25 * self.window_alert_medium
        noise_penalty = max(0, self.window_alert_total - 6) * 0.35
        overload_penalty = max(0.0, (self.window_event_count / max(1, self.interval_seconds)) - 150.0) * 0.005
        # If traffic is very active but no alerts at all, this may indicate under-sensitive thresholds.
        blind_penalty = 0.4 if (self.window_connect_count > 20 and self.window_alert_total == 0) else 0.0
        return informative - noise_penalty - overload_penalty - blind_penalty

    def _reset_window(self):
        self.window_event_count = 0
        self.window_connect_count = 0
        self.window_open_count = 0
        self.window_unlink_count = 0
        self.window_ssl_count = 0
        self.window_alert_total = 0
        self.window_alert_high = 0
        self.window_alert_critical = 0
        self.window_alert_medium = 0

    def _maybe_tune(self, now_ts):
        if now_ts - self.last_ts < self.interval_seconds:
            return None

        context = self._context_vector()
        reward = self._reward()
        telemetry = {
            "reward": round(reward, 4),
            "thresholds_before": self.detector.threshold_snapshot(),
            "window": {
                "events": self.window_event_count,
                "connect": self.window_connect_count,
                "open": self.window_open_count,
                "unlink": self.window_unlink_count,
                "ssl": self.window_ssl_count,
                "alerts_total": self.window_alert_total,
                "alerts_high": self.window_alert_high,
                "alerts_critical": self.window_alert_critical,
            },
        }

        if self.prev_action_idx is not None and self.prev_context is not None:
            self.bandit.update(self.prev_action_idx, self.prev_context, reward)

        action_idx, (d_connect, d_loop) = self.bandit.select_action(context)
        self.detector.apply_threshold_delta(d_connect, d_loop)
        self.prev_context = context
        self.prev_action_idx = action_idx

        self.last_ts = now_ts
        telemetry["action"] = {"connect_delta": d_connect, "loop_delta": d_loop}
        telemetry["thresholds_after"] = self.detector.threshold_snapshot()
        self._reset_window()
        try:
            self.bandit.save(self.state_file)
        except OSError:
            pass
        return telemetry

    def observe(self, rec, alert):
        self.window_event_count += 1
        evt = rec.get("event", "")
        if evt == "connect":
            self.window_connect_count += 1
        elif evt == "openat":
            self.window_open_count += 1
        elif evt == "unlinkat":
            self.window_unlink_count += 1
        elif evt in ("ssl_write", "ssl_read"):
            self.window_ssl_count += 1

        if alert:
            self.window_alert_total += 1
            sev = alert.get("severity")
            if sev == "critical":
                self.window_alert_critical += 1
            elif sev == "high":
                self.window_alert_high += 1
            elif sev == "medium":
                self.window_alert_medium += 1

        return self._maybe_tune(time.monotonic())


def print_event(args, rec, event_writer=None):
    if args.json:
        print(json.dumps(rec, ensure_ascii=True))
    else:
        endpoint = ""
        if "endpoint" in rec:
            ep = rec["endpoint"]
            endpoint = f" endpoint={ep['ip']}:{ep['port']} ({ep['family']})"
        obj = f" object={rec['object']}" if rec["object"] else ""
        fd = f" fd={rec['fd']}" if rec.get("fd", -1) >= 0 else ""
        ns = rec.get("namespace", {})
        ns_info = f" cgroup={rec.get('cgroup_id', 0)} pid_ns={ns.get('pid_ns', 0)} mnt_ns={ns.get('mnt_ns', 0)}"
        app_data = ""
        if "app_data" in rec:
            text = rec["app_data"].get("text", "")
            if len(text) > 48:
                text = text[:48] + "..."
            app_data = f" app_data={text!r}"
        print(
            f"{rec['ts']} event={rec['event']} pid={rec['pid']} tid={rec['tid']} "
            f"ppid={rec['ppid']} comm={rec['comm']}{obj}{fd}{endpoint}{ns_info}{app_data}"
        )
    if event_writer:
        event_writer.write({"type": "event", **rec})


def main():
    args = parse_args()
    source = Path(args.ebpf)
    if not source.exists():
        raise FileNotFoundError(f"eBPF source not found: {source}")

    # Suppress known harmless BCC clang macro redefinition noise.
    bpf = BPF(src_file=str(source), cflags=["-Wno-macro-redefined"])
    name_filter = args.comm_contains.strip()
    exclude_comm = parse_exclude_comm(args.exclude_comm)
    ts_converter = KernelTsConverter()
    detector = AnomalyDetector(args) if args.detect_anomaly else None
    adaptive = AdaptiveThresholdController(args, detector) if (detector and args.adaptive_enable) else None
    baseline = None
    baseline_state_file = args.baseline_state_file or str(
        Path(__file__).with_name("out").joinpath("baseline_state.json")
    )
    if args.baseline_enable:
        baseline = BaselineProfiler.load(baseline_state_file)
        if baseline is None:
            baseline = BaselineProfiler(
                interval_seconds=args.baseline_interval_seconds,
                alpha=args.baseline_alpha,
                hist_size=args.baseline_hist_size,
                topk=args.baseline_topk,
                decay=args.baseline_decay,
            )
    event_writer = JsonlWriter(args.events_file) if args.events_file else None
    alert_writer = JsonlWriter(args.alerts_file) if args.alerts_file else None
    ssl_lib, ssl_attached = attach_ssl_uprobes(bpf, args)

    def handle_event(_cpu, data, _size):
        evt = ct.cast(data, ct.POINTER(Event)).contents
        rec = to_record(evt, ts_converter)

        if detector:
            rec = detector.enrich_process_context(rec)

        if name_filter and name_filter not in rec["comm"]:
            return
        if rec["comm"] in exclude_comm:
            return

        if baseline:
            agent_key, novelty = baseline.observe(rec)
            rec["baseline"] = {"agent_key": agent_key, "novelty": novelty}

        if not args.only_alert:
            print_event(args, rec, event_writer=event_writer)
        elif event_writer:
            event_writer.write({"type": "event", **rec})

        alert = None
        if detector:
            alert = detector.feed(rec)
            if alert:
                if baseline:
                    alert = baseline.enrich_alert(alert, rec)
                print_alert(args, alert, alert_writer=alert_writer)
                if baseline:
                    try:
                        baseline.save(baseline_state_file)
                    except OSError:
                        pass

        if adaptive:
            telemetry = adaptive.observe(rec, alert)
            if telemetry:
                print_policy_update(args, telemetry)
        if baseline:
            b_update = baseline.maybe_flush()
            if b_update:
                print_baseline_update(args, b_update)
                try:
                    baseline.save(baseline_state_file)
                except OSError:
                    pass

    bpf["events"].open_perf_buffer(handle_event)
    status = "enabled" if detector else "disabled"
    adaptive_status = "enabled" if adaptive else "disabled"
    baseline_status = "enabled" if baseline else "disabled"
    ssl_status = f"enabled ({ssl_lib})" if ssl_attached else "disabled"
    msg = (
        f"monitor started. anomaly detection={status}. adaptive={adaptive_status}. baseline={baseline_status}. "
        f"ssl_uprobes={ssl_status}. press Ctrl+C to stop."
    )
    if args.json:
        print(msg, file=sys.stderr)
    else:
        print(msg)
    try:
        while True:
            bpf.perf_buffer_poll()
    finally:
        if event_writer:
            event_writer.close()
        if alert_writer:
            alert_writer.close()
        if baseline:
            try:
                baseline.save(baseline_state_file)
            except OSError:
                pass


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        pass
