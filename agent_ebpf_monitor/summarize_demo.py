#!/usr/bin/env python3
import argparse
import json
from collections import Counter
from pathlib import Path


def read_jsonl(path):
    items = []
    if not path.exists():
        return items
    with path.open("r", encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            try:
                items.append(json.loads(line))
            except json.JSONDecodeError:
                continue
    return items


def pick_first(items, pred):
    for item in items:
        if pred(item):
            return item
    return None


def main():
    parser = argparse.ArgumentParser(description="Summarize demo artifacts")
    parser.add_argument("--out-dir", required=True, help="Output directory")
    args = parser.parse_args()

    out_dir = Path(args.out_dir)
    events_path = out_dir / "events.jsonl"
    alerts_path = out_dir / "alerts.jsonl"
    baseline_state_path = out_dir / "baseline_state.json"

    events = read_jsonl(events_path)
    alerts = read_jsonl(alerts_path)

    print()
    print("=== demo artifacts ===")
    print(f"monitor log : {out_dir / 'monitor.log'}")
    print(f"events jsonl: {events_path}")
    print(f"alerts jsonl: {alerts_path}")
    print(f"baseline state: {baseline_state_path}")

    print()
    print("=== file sizes ===")
    print(f"{len(events):>6} {events_path}")
    print(f"{len(alerts):>6} {alerts_path}")

    print()
    print("=== alert summary ===")
    rule_counter = Counter(a.get("rule", "unknown") for a in alerts if a.get("type") == "alert")
    if rule_counter:
        for rule, cnt in sorted(rule_counter.items()):
            print(f"{cnt:>7} {rule}")
    else:
        print("      0 (no alerts)")

    print()
    print("=== ssl event summary ===")
    ssl_counter = Counter(e.get("event", "") for e in events if e.get("event") in ("ssl_read", "ssl_write"))
    if ssl_counter:
        for evt, cnt in sorted(ssl_counter.items()):
            print(f"{cnt:>7} {evt}")
    else:
        print("      0 (no ssl events)")

    print()
    print("=== live demo walkthrough (3 basics + 2 advanced) ===")
    print()
    print("[basic-1] multi-layer syscall capture")
    print("expect: fork/execve/openat/unlinkat/connect should all appear")
    evt_counter = Counter(e.get("event", "") for e in events)
    for evt in ("fork", "execve", "openat", "unlinkat", "connect"):
        print(f"  - {evt:<8} : {evt_counter.get(evt, 0)}")

    print()
    print("[basic-2] anomaly detection")
    print("expect: multiple alert rules triggered")
    if rule_counter:
        for rule, cnt in sorted(rule_counter.items()):
            print(f"{cnt:>7} {rule}")
    else:
        print("      0 (no alerts)")

    print()
    print("[basic-3] alert attribution context")
    print("expect: each alert includes ts/pid/tid/object/trigger/evidence")
    first_alert = pick_first(alerts, lambda x: x.get("type") == "alert")
    if first_alert:
        ev_count = len(first_alert.get("attribution", {}).get("evidence", []))
        print(f"  ts={first_alert.get('ts', '')}")
        print(f"  rule={first_alert.get('rule', '')}")
        print(f"  pid/tid={first_alert.get('pid', '')}/{first_alert.get('tid', '')}")
        print(f"  object={first_alert.get('object', '')}")
        print(f"  trigger={first_alert.get('trigger_event', '')}")
        print(f"  evidence_count={ev_count}")
    else:
        print("  no alert sample found")

    print()
    print("[advanced-1] ssl plaintext + cross-layer fields")
    print("expect: ssl_write/ssl_read with app_data and correlation fields")
    shown = 0
    for rec in events:
        if rec.get("event") not in ("ssl_write", "ssl_read"):
            continue
        app_data = rec.get("app_data", {})
        ns = rec.get("namespace", {})
        corr = rec.get("correlation", {})
        print(
            "  event={event} role={role} payload_len={plen} pid={pid} cgroup={cg} pid_ns={pidns} key={key}".format(
                event=rec.get("event", ""),
                role=app_data.get("role", ""),
                plen=app_data.get("payload_len", 0),
                pid=rec.get("pid", 0),
                cg=rec.get("cgroup_id", 0),
                pidns=ns.get("pid_ns", 0),
                key=corr.get("process_key", ""),
            )
        )
        shown += 1
        if shown >= 4:
            break
    if shown == 0:
        print("  no ssl sample found")

    print()
    print("[advanced-2] per-agent baseline profile")
    print("expect: agent_key + mean/std/p50/p95 + top-k novelty signals")
    baseline_alert = pick_first(alerts, lambda x: x.get("type") == "alert" and isinstance(x.get("baseline"), dict))
    if baseline_alert:
        b = baseline_alert["baseline"]
        c = b.get("stats", {}).get("connect", {})
        o = b.get("stats", {}).get("open", {})
        topk_path = (b.get("topk_path") or [""])[0]
        topk_ip = (b.get("topk_ip") or [""])[0]
        nov = b.get("novelty", {})
        print(f"  agent_key={b.get('agent_key', '')}")
        print(f"  connect_mean={c.get('mean', 0)} p95={c.get('p95', 0)}")
        print(f"  open_mean={o.get('mean', 0)} p95={o.get('p95', 0)}")
        print(f"  topk_path={topk_path}")
        print(f"  topk_ip={topk_ip}")
        print(f"  novelty(path/ip)={nov.get('path_novelty', 0)}/{nov.get('ip_novelty', 0)}")
    else:
        print("  no baseline sample parsed from alerts")


if __name__ == "__main__":
    main()
