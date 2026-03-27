#!/usr/bin/env python3
import json
import math
import time
from collections import Counter, defaultdict, deque
from pathlib import Path


def percentile(values, q):
    if not values:
        return 0.0
    if q <= 0:
        return float(min(values))
    if q >= 100:
        return float(max(values))
    arr = sorted(values)
    idx = int(round((len(arr) - 1) * (q / 100.0)))
    return float(arr[idx])


def safe_ratio(a, b):
    if b <= 0:
        return 0.0
    return float(a) / float(b)


class EWStats:
    def __init__(self, alpha=0.2):
        self.alpha = float(alpha)
        self.mean = 0.0
        self.var = 0.0
        self.count = 0

    def update(self, x):
        x = float(x)
        if self.count == 0:
            self.mean = x
            self.var = 0.0
            self.count = 1
            return
        prev_mean = self.mean
        a = self.alpha
        self.mean = (1.0 - a) * self.mean + a * x
        # EW variance approximation using innovation.
        delta = x - prev_mean
        self.var = (1.0 - a) * (self.var + a * delta * delta)
        self.count += 1

    def std(self):
        return math.sqrt(max(0.0, self.var))

    def z(self, x):
        return abs(float(x) - self.mean) / (self.std() + 1e-6)

    def to_dict(self):
        return {"alpha": self.alpha, "mean": self.mean, "var": self.var, "count": self.count}

    @classmethod
    def from_dict(cls, data):
        obj = cls(alpha=data.get("alpha", 0.2))
        obj.mean = float(data.get("mean", 0.0))
        obj.var = float(data.get("var", 0.0))
        obj.count = int(data.get("count", 0))
        return obj


class AgentProfile:
    METRICS = ("connect", "open", "unlink", "execve", "ssl")

    def __init__(self, alpha=0.2, hist_size=50):
        self.alpha = float(alpha)
        self.hist_size = int(hist_size)
        self.stats = {m: EWStats(alpha=self.alpha) for m in self.METRICS}
        self.hist = {m: deque(maxlen=self.hist_size) for m in self.METRICS}
        self.path_counter = Counter()
        self.ip_counter = Counter()
        self.path_total = 0.0
        self.ip_total = 0.0
        self.window = defaultdict(int)
        self.last_seen = time.time()

    def observe_event(self, rec):
        evt = rec.get("event", "")
        if evt == "connect":
            self.window["connect"] += 1
        elif evt == "openat":
            self.window["open"] += 1
        elif evt == "unlinkat":
            self.window["unlink"] += 1
        elif evt == "execve":
            self.window["execve"] += 1
        elif evt in ("ssl_write", "ssl_read"):
            self.window["ssl"] += 1

        obj = rec.get("object", "")
        if obj:
            self.path_counter[obj] += 1.0
            self.path_total += 1.0
        ep = rec.get("endpoint", {})
        if ep and ep.get("ip"):
            key = f"{ep.get('ip')}:{ep.get('port', 0)}"
            self.ip_counter[key] += 1.0
            self.ip_total += 1.0
        self.last_seen = time.time()

    def decay_targets(self, decay=0.995):
        if not (0.0 < decay < 1.0):
            return
        for k in list(self.path_counter.keys()):
            self.path_counter[k] *= decay
            if self.path_counter[k] < 1e-3:
                self.path_counter.pop(k, None)
        for k in list(self.ip_counter.keys()):
            self.ip_counter[k] *= decay
            if self.ip_counter[k] < 1e-3:
                self.ip_counter.pop(k, None)
        self.path_total *= decay
        self.ip_total *= decay

    def flush_window(self):
        snapshot = {}
        for m in self.METRICS:
            x = self.window.get(m, 0)
            self.stats[m].update(x)
            self.hist[m].append(float(x))
            snapshot[m] = int(x)
            self.window[m] = 0
        return snapshot

    def topk_paths(self, k=10):
        return [x for x, _ in self.path_counter.most_common(max(1, int(k)))]

    def topk_ips(self, k=10):
        return [x for x, _ in self.ip_counter.most_common(max(1, int(k)))]

    def novelty(self, rec, topk=10):
        obj = rec.get("object", "")
        path_novel = 0.0
        ip_novel = 0.0

        if obj:
            top_paths = set(self.topk_paths(topk))
            if obj not in top_paths:
                path_novel = 1.0
        ep = rec.get("endpoint", {})
        if ep and ep.get("ip"):
            key = f"{ep.get('ip')}:{ep.get('port', 0)}"
            top_ips = set(self.topk_ips(topk))
            if key not in top_ips:
                ip_novel = 1.0
        return {"path_novelty": path_novel, "ip_novelty": ip_novel}

    def baseline_summary(self):
        result = {}
        for m in self.METRICS:
            values = list(self.hist[m])
            result[m] = {
                "mean": round(self.stats[m].mean, 4),
                "std": round(self.stats[m].std(), 4),
                "p50": round(percentile(values, 50), 4),
                "p95": round(percentile(values, 95), 4),
            }
        return result

    def to_dict(self):
        return {
            "alpha": self.alpha,
            "hist_size": self.hist_size,
            "stats": {k: v.to_dict() for k, v in self.stats.items()},
            "hist": {k: list(v) for k, v in self.hist.items()},
            "path_counter": dict(self.path_counter),
            "ip_counter": dict(self.ip_counter),
            "path_total": self.path_total,
            "ip_total": self.ip_total,
            "window": dict(self.window),
            "last_seen": self.last_seen,
        }

    @classmethod
    def from_dict(cls, data):
        obj = cls(alpha=data.get("alpha", 0.2), hist_size=data.get("hist_size", 50))
        stats = data.get("stats", {})
        for m in obj.METRICS:
            if m in stats:
                obj.stats[m] = EWStats.from_dict(stats[m])
        hist = data.get("hist", {})
        for m in obj.METRICS:
            obj.hist[m] = deque(hist.get(m, []), maxlen=obj.hist_size)
        obj.path_counter = Counter(data.get("path_counter", {}))
        obj.ip_counter = Counter(data.get("ip_counter", {}))
        obj.path_total = float(data.get("path_total", 0.0))
        obj.ip_total = float(data.get("ip_total", 0.0))
        obj.window = defaultdict(int, data.get("window", {}))
        obj.last_seen = float(data.get("last_seen", time.time()))
        return obj


class BaselineProfiler:
    """
    Per-agent baseline profiler with:
    - independent agent profiles (agent_key)
    - EW mean/std + p50/p95 baseline per metric
    - path/ip Top-K target distribution + novelty scoring
    """

    def __init__(self, interval_seconds=60, alpha=0.2, hist_size=50, topk=10, decay=0.995):
        self.interval_seconds = max(10, int(interval_seconds))
        self.alpha = float(alpha)
        self.hist_size = int(hist_size)
        self.topk = max(3, int(topk))
        self.decay = float(decay)
        self.agents = {}
        self.last_flush = time.monotonic()

    @staticmethod
    def agent_key(rec):
        ns = rec.get("namespace", {})
        return f"cgroup:{rec.get('cgroup_id', 0)}|pidns:{ns.get('pid_ns', 0)}|comm:{rec.get('comm', '')}"

    def _get_agent(self, key):
        agent = self.agents.get(key)
        if agent is None:
            agent = AgentProfile(alpha=self.alpha, hist_size=self.hist_size)
            self.agents[key] = agent
        return agent

    def observe(self, rec):
        key = self.agent_key(rec)
        agent = self._get_agent(key)
        agent.observe_event(rec)
        nov = agent.novelty(rec, topk=self.topk)
        return key, nov

    def enrich_alert(self, alert, rec):
        key = self.agent_key(rec)
        agent = self._get_agent(key)
        nov = agent.novelty(rec, topk=self.topk)
        baseline = agent.baseline_summary()

        # Simple anomaly score from z-scores + novelty.
        counts = {
            "connect": alert.get("attribution", {}).get("recent_stats", {}).get("connect_count", 0),
            "open": alert.get("attribution", {}).get("recent_stats", {}).get("open_count", 0),
            "unlink": alert.get("attribution", {}).get("recent_stats", {}).get("unlink_count", 0),
            "execve": alert.get("attribution", {}).get("recent_stats", {}).get("execve_count", 0),
            "ssl": alert.get("attribution", {}).get("recent_stats", {}).get("ssl_write_count", 0)
            + alert.get("attribution", {}).get("recent_stats", {}).get("ssl_read_count", 0),
        }
        z_sum = 0.0
        for metric, val in counts.items():
            z_sum += agent.stats[metric].z(val)
        novelty_score = nov["path_novelty"] + nov["ip_novelty"]
        anomaly_score = min(100.0, z_sum * 10.0 + novelty_score * 15.0)
        confidence = min(1.0, safe_ratio(len(alert.get("attribution", {}).get("evidence", [])), 6.0) + safe_ratio(z_sum, 10.0))

        alert["baseline"] = {
            "agent_key": key,
            "novelty": nov,
            "topk_path": agent.topk_paths(self.topk)[:3],
            "topk_ip": agent.topk_ips(self.topk)[:3],
            "stats": baseline,
            "score": {
                "anomaly_score": round(anomaly_score, 2),
                "confidence": round(confidence, 3),
            },
        }
        return alert

    def maybe_flush(self):
        now = time.monotonic()
        if now - self.last_flush < self.interval_seconds:
            return None
        self.last_flush = now

        agents_summary = []
        for key, profile in self.agents.items():
            profile.decay_targets(self.decay)
            window = profile.flush_window()
            agents_summary.append(
                {
                    "agent_key": key,
                    "window": window,
                    "baseline": profile.baseline_summary(),
                    "topk_path": profile.topk_paths(self.topk)[:5],
                    "topk_ip": profile.topk_ips(self.topk)[:5],
                }
            )
        return {"type": "baseline_update", "ts": time.time(), "agents": agents_summary}

    def to_dict(self):
        return {
            "interval_seconds": self.interval_seconds,
            "alpha": self.alpha,
            "hist_size": self.hist_size,
            "topk": self.topk,
            "decay": self.decay,
            "agents": {k: v.to_dict() for k, v in self.agents.items()},
        }

    @classmethod
    def from_dict(cls, data):
        obj = cls(
            interval_seconds=data.get("interval_seconds", 60),
            alpha=data.get("alpha", 0.2),
            hist_size=data.get("hist_size", 50),
            topk=data.get("topk", 10),
            decay=data.get("decay", 0.995),
        )
        for k, v in data.get("agents", {}).items():
            obj.agents[k] = AgentProfile.from_dict(v)
        return obj

    def save(self, path):
        p = Path(path)
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(json.dumps(self.to_dict(), ensure_ascii=True, indent=2), encoding="utf-8")

    @classmethod
    def load(cls, path):
        p = Path(path)
        if not p.exists():
            return None
        return cls.from_dict(json.loads(p.read_text(encoding="utf-8")))
