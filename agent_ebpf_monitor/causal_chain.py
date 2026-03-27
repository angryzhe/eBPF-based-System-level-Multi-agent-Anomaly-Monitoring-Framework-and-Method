#!/usr/bin/env python3
import argparse
import json
from datetime import datetime, timedelta, timezone
from pathlib import Path


def parse_iso(ts):
    try:
        return datetime.fromisoformat(ts.replace("Z", "+00:00"))
    except ValueError:
        return None


def read_jsonl(path):
    rows = []
    p = Path(path)
    if not p.exists():
        return rows
    with p.open("r", encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            try:
                rows.append(json.loads(line))
            except json.JSONDecodeError:
                continue
    return rows


def event_key(rec):
    return (
        rec.get("pid", 0),
        rec.get("tid", 0),
        rec.get("cgroup_id", 0),
        rec.get("namespace", {}).get("pid_ns", 0),
    )


def endpoint_str(rec):
    ep = rec.get("endpoint")
    if not ep:
        return ""
    ip = ep.get("ip", "")
    port = ep.get("port", 0)
    return f"{ip}:{port}" if ip else ""


def choose_initiator(events):
    # Prefer semantic trigger (ssl_write / execve) earliest in window.
    priority = {"ssl_write": 0, "execve": 1, "connect": 2, "openat": 3, "unlinkat": 4}
    scored = []
    for e in events:
        et = e.get("event", "")
        scored.append((priority.get(et, 9), e.get("_dt"), e))
    scored.sort(key=lambda x: (x[0], x[1] or datetime.max.replace(tzinfo=timezone.utc)))
    return scored[0][2] if scored else None


def choose_amplifier(events):
    # Prefer the actor with most repetitive connects/openat in window.
    score = {}
    for e in events:
        k = event_key(e)
        score.setdefault(k, {"connect": 0, "openat": 0, "comm": e.get("comm", ""), "pid": e.get("pid", 0), "tid": e.get("tid", 0)})
        if e.get("event") == "connect":
            score[k]["connect"] += 1
        if e.get("event") == "openat":
            score[k]["openat"] += 1
    if not score:
        return None
    best = max(score.values(), key=lambda s: (s["connect"] + s["openat"], s["connect"]))
    return {
        "pid": best["pid"],
        "tid": best["tid"],
        "comm": best["comm"],
        "evidence": {
            "connect_count": best["connect"],
            "open_count": best["openat"],
        },
    }


def choose_victim(alert, events):
    obj = alert.get("object", "")
    if obj:
        return {"type": "object", "value": obj}
    # Fallback: top remote endpoint if any.
    counts = {}
    for e in events:
        ep = endpoint_str(e)
        if ep:
            counts[ep] = counts.get(ep, 0) + 1
    if counts:
        top = max(counts.items(), key=lambda x: x[1])[0]
        return {"type": "endpoint", "value": top}
    return {"type": "process", "value": f"{alert.get('comm','')}({alert.get('pid',0)})"}


def build_chain(alert, events):
    initiator = choose_initiator(events)
    amplifier = choose_amplifier(events)
    victim = choose_victim(alert, events)

    chain = {
        "chain_id": f"C-{alert.get('alert_id', 'UNKNOWN')}",
        "alert_id": alert.get("alert_id", ""),
        "rule": alert.get("rule", ""),
        "severity": alert.get("severity", ""),
        "trigger_event": alert.get("trigger_event", ""),
        "initiator": {
            "pid": initiator.get("pid", 0) if initiator else 0,
            "tid": initiator.get("tid", 0) if initiator else 0,
            "comm": initiator.get("comm", "") if initiator else "",
            "event": initiator.get("event", "") if initiator else "",
            "ts": initiator.get("ts", "") if initiator else "",
            "object": initiator.get("object", "") if initiator else "",
        },
        "amplifier": amplifier or {"pid": 0, "tid": 0, "comm": "", "evidence": {"connect_count": 0, "open_count": 0}},
        "victim": victim,
        "causal_path": [
            {
                "stage": "trigger",
                "event": alert.get("trigger_event", ""),
                "ts": alert.get("ts", ""),
                "detail": alert.get("detail", ""),
            },
            {
                "stage": "evidence",
                "events": [
                    {
                        "ts": e.get("ts", ""),
                        "event": e.get("event", ""),
                        "pid": e.get("pid", 0),
                        "tid": e.get("tid", 0),
                        "object": e.get("object", ""),
                        "endpoint": endpoint_str(e),
                    }
                    for e in events[-6:]
                ],
            },
        ],
        "confidence": min(
            1.0,
            0.35
            + 0.1 * len(events)
            + 0.15 * (1 if initiator and initiator.get("event") in ("ssl_write", "execve") else 0)
            + 0.15 * (1 if victim.get("type") != "process" else 0),
        ),
    }
    return chain


def main():
    parser = argparse.ArgumentParser(description="Build causal chains from events/alerts JSONL")
    parser.add_argument("--events", required=True, help="Path to events.jsonl")
    parser.add_argument("--alerts", required=True, help="Path to alerts.jsonl")
    parser.add_argument("--out", required=True, help="Path to write causal_chains.jsonl")
    parser.add_argument("--window-seconds", type=int, default=20, help="Look-back window around each alert")
    parser.add_argument("--print", action="store_true", dest="do_print", help="Print concise chain summary")
    args = parser.parse_args()

    events = [e for e in read_jsonl(args.events) if (e.get("type") in (None, "event"))]
    alerts = [a for a in read_jsonl(args.alerts) if a.get("type") == "alert"]
    for e in events:
        e["_dt"] = parse_iso(e.get("ts", ""))
    for a in alerts:
        a["_dt"] = parse_iso(a.get("ts", ""))

    out_path = Path(args.out)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    chains = []
    for alert in alerts:
        adt = alert.get("_dt")
        if adt is None:
            continue
        lo = adt - timedelta(seconds=max(1, args.window_seconds))
        hi = adt + timedelta(seconds=1)

        related = []
        for e in events:
            edt = e.get("_dt")
            if edt is None:
                continue
            if not (lo <= edt <= hi):
                continue
            # Primary relation by actor key or evidence overlap.
            same_actor = (e.get("pid") == alert.get("pid")) or (e.get("tid") == alert.get("tid"))
            evidence_hit = any(
                ev.get("ts") == e.get("ts")
                for ev in alert.get("attribution", {}).get("evidence", [])
            )
            if same_actor or evidence_hit:
                related.append(e)

        chain = build_chain(alert, related)
        chains.append(chain)

    with out_path.open("w", encoding="utf-8") as f:
        for c in chains:
            f.write(json.dumps(c, ensure_ascii=True) + "\n")

    if args.do_print:
        for c in chains:
            print(
                "chain={cid} rule={rule} init={icomm}({ipid}) amp={acomm}({apid}) victim={v}".format(
                    cid=c.get("chain_id", ""),
                    rule=c.get("rule", ""),
                    icomm=c.get("initiator", {}).get("comm", ""),
                    ipid=c.get("initiator", {}).get("pid", 0),
                    acomm=c.get("amplifier", {}).get("comm", ""),
                    apid=c.get("amplifier", {}).get("pid", 0),
                    v=c.get("victim", {}).get("value", ""),
                )
            )


if __name__ == "__main__":
    main()
