#!/usr/bin/env python3
"""Throughput / stress test: real Postfix (private instance) + AliasBox + a fast local relay sink, driven by tools/loadgen.
Finds the highest rate that runs with NO failed mail, NO deferral, NO lost mail and NO latency hiccup on THIS host.
Run as root:  python3 tools/pftest/load.py [quick]        (quick = shorter stages)
              python3 tools/pftest/load.py soak 450 300   (one long run at a fixed rate: memory, queue and log behaviour over time)
Stages: closed loop (as fast as possible) with persistent connections and with one connection per mail, then open loop
at fixed rates (a share of the measured maximum, and the 300,000/hour target), then a burst with a slow relay."""
import json, os, re, shutil, signal, subprocess, sys, threading, time, urllib.request, urllib.error, http.cookiejar

ROOT = os.path.realpath(os.path.join(os.path.dirname(__file__), "..", ".."))
P = "/var/tmp/aliasbox-load"
SMTP, RELAY, HTTP, MAPP, POLP = 2541, 2642, 8083, 9031, 9032
PW = "a-Very-Long-Passw0rd!"
QUICK = len(sys.argv) > 1 and sys.argv[1] == "quick"
SOAK = (int(sys.argv[2]), int(sys.argv[3])) if len(sys.argv) > 3 and sys.argv[1] == "soak" else None   # soak <mails per second> <seconds>
D = 6 if QUICK else 15          # seconds per closed-loop stage
DO = 10 if QUICK else 25        # seconds per open-loop stage
procs, rows = [], []

def sh(*a, **k): return subprocess.run(a, capture_output=True, text=True, **k)

env = dict(os.environ, ALIASBOX_DOMAINS="notify.maskdomain.local", ALIASBOX_HOSTNAME="mx.test.local", ALIASBOX_ENVELOPE_FROM="bounce@example.test",
           ALIASBOX_RELAY_HOST=f"127.0.0.1:{RELAY}", ALIASBOX_RELAY_TLS="none", ALIASBOX_MAIL_LOG=f"{P}/log/mail.log", ALIASBOX_DATA=f"{P}/ab/data",
           ALIASBOX_LOG_DIR=f"{P}/ab/log", ALIASBOX_COOKIE_SECURE="false", ALIASBOX_SMTP_CHECK=f"127.0.0.1:{SMTP}", ALIASBOX_POSTFIX_CONFIG_DIR=f"{P}/etc",
           ALIASBOX_HTTP_ADDR=f"127.0.0.1:{HTTP}", ALIASBOX_MAP_ADDR=f"127.0.0.1:{MAPP}", ALIASBOX_POLICY_ADDR=f"127.0.0.1:{POLP}")

jar = http.cookiejar.CookieJar()
op = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(jar))
def api(method, path, body=None, key=None):
    h = {"X-AliasBox": "1", "Content-Type": "application/json"}
    if key: h["Authorization"] = "Bearer " + key
    req = urllib.request.Request(f"http://127.0.0.1:{HTTP}{path}", method=method, data=json.dumps(body).encode() if body is not None else None, headers=h)
    try:
        with op.open(req, timeout=60) as r: return r.status, r.read().decode()
    except urllib.error.HTTPError as e: return e.code, e.read().decode()

def start_relay(delay=""):
    for p in [p for p in procs if getattr(p, "tag", "") == "relay"]:
        p.terminate(); p.wait(); procs.remove(p)
    e = dict(os.environ, FAKERELAY_QUIET="1", FAKERELAY_DELAY=delay)
    p = subprocess.Popen([f"{P}/fakerelay", f":{RELAY}"], env=e, stdout=open(f"{P}/relay.log", "w"), stderr=subprocess.STDOUT); p.tag = "relay"
    procs.append(p); time.sleep(0.5)

def relay_count():
    try:
        for l in reversed(open(f"{P}/relay.log").read().splitlines()[-5:]):
            if l.startswith("COUNT"): return int(l.split()[1])
    except Exception: pass
    return 0

def queue_depth():
    n = 0
    for q in ("incoming", "active", "deferred", "maildrop"):
        for _, _, fs in os.walk(f"{P}/queue/{q}"): n += len(fs)
    return n

def cpu_times():
    f = open("/proc/stat").readline().split()[1:]; v = list(map(int, f)); return sum(v), v[3] + v[4]   # total, idle(+iowait)
def proc_cpu(pid):
    try: s = open(f"/proc/{pid}/stat").read().rsplit(")", 1)[1].split(); return int(s[11]) + int(s[12])
    except Exception: return 0
def rss_mb(pid):
    try: return int([l for l in open(f"/proc/{pid}/status") if l.startswith("VmRSS")][0].split()[1]) / 1024
    except Exception: return 0

samples, stop_sampling = [], threading.Event()
def sampler(ab_pid):
    prev_t, prev_i = cpu_times(); prev_ab = proc_cpu(ab_pid); tck = os.sysconf("SC_CLK_TCK"); ncpu = os.cpu_count()
    while not stop_sampling.is_set():
        time.sleep(1)
        t, i = cpu_times(); ab = proc_cpu(ab_pid)
        samples.append({"t": time.time(), "cpu": 100 * (1 - (i - prev_i) / max(1, t - prev_t)), "ab_cpu": 100 * (ab - prev_ab) / tck / 1.0 / ncpu * ncpu / ncpu,
                        "q": queue_depth(), "rss": rss_mb(ab_pid), "load": float(open("/proc/loadavg").read().split()[0])})
        prev_t, prev_i, prev_ab = t, i, ab

MON = {"key": None}
def metrics():
    code, txt = api("GET", "/metrics", key=MON["key"]); m = {}
    for l in txt.splitlines():
        if l.startswith("#") or " " not in l: continue
        k, v = l.rsplit(" ", 1)
        try: m[k] = float(v)
        except ValueError: pass
    return m

def log_counts(off):
    try: txt = open(f"{P}/log/mail.log").read()[off:]
    except FileNotFoundError: return {}, 0
    c = {k: len(re.findall(p, txt)) for k, p in {"sent": r"status=sent", "deferred": r"status=deferred", "bounced": r"status=bounced", "rejected": r"NOQUEUE: reject",
         "warnings": r"postfix/\w+\[\d+\]: warning:", "lost_conn": r"lost connection", "timeouts": r"timeout", "fatal": r"(fatal|panic):"}.items()}
    return c, off + len(txt.encode())

def mean_ms(m1, m0, name):
    dc = m1.get(f"{name}_count", 0) - m0.get(f"{name}_count", 0); ds = m1.get(f"{name}_sum", 0) - m0.get(f"{name}_sum", 0)
    return 1000 * ds / dc if dc else 0

def loadgen(*args):
    r = sh(f"{P}/loadgen", "-addr", f"127.0.0.1:{SMTP}", *map(str, args)); return json.loads(r.stdout)

def stage(name, *args, expect_lag=False):
    c0, q0 = relay_count(), None
    off = len(open(f"{P}/log/mail.log").read().encode()) if os.path.exists(f"{P}/log/mail.log") else 0
    m0 = metrics(); s0 = len(samples); t0 = time.time()
    res = loadgen(*args)
    t_end = time.time()
    # drain: everything accepted must reach the relay
    last, since = relay_count(), time.time()
    while time.time() - t_end < 90:
        time.sleep(0.5); cur = relay_count()
        if cur != last: last, since = cur, time.time()
        if queue_depth() == 0 and time.time() - since > 1.5: break
    drain = max(0.0, time.time() - t_end - 1.5)
    delivered = relay_count() - c0
    lc, _ = log_counts(off); m1 = metrics(); sm = [s for s in samples[s0:] if s["t"] <= t_end] or [{"cpu": 0, "ab_cpu": 0, "q": 0, "rss": 0, "load": 0}]
    ser = res["per_second"][1:-1] or res["per_second"]
    med = sorted(ser)[len(ser) // 2] if ser else 0
    hic = sum(1 for x in ser if med and x < 0.5 * med)
    lost = res["sent"] - delivered
    row = {"stage": name, "load": " ".join(map(str, args)), "rate": res["mails_per_second"], "sent": res["sent"], "failed": res["failed"], "errors": res["errors"],
           "p50": res["latency_ms"]["p50"], "p99": res["latency_ms"]["p99"], "p999": res["latency_ms"]["p999"], "max": res["latency_ms"]["max"], "late": res["late_starts"],
           "deferred": lc.get("deferred", 0), "bounced": lc.get("bounced", 0), "rejected": lc.get("rejected", 0), "warnings": lc.get("warnings", 0), "fatal": lc.get("fatal", 0), "lost": lost,
           "qpeak": max(s["q"] for s in sm), "cpu": sum(s["cpu"] for s in sm) / len(sm), "cpumax": max(s["cpu"] for s in sm), "ab_cpu": sum(s["ab_cpu"] for s in sm) / len(sm),
           "rss": max(s["rss"] for s in sm), "drain": drain, "hiccups": hic,
           "lookup_ms": mean_ms(m1, m0, "aliasbox_socketmap_lookup_seconds"), "policy_ms": mean_ms(m1, m0, "aliasbox_policy_decision_seconds"),
           "dropped": m1.get('aliasbox_log_dropped_total{log="activity"}', 0) - m0.get('aliasbox_log_dropped_total{log="activity"}', 0),
           "audit_fail": m1.get("aliasbox_audit_write_failures_total", 0) - m0.get("aliasbox_audit_write_failures_total", 0)}
    row["clean"] = (row["failed"] == 0 and row["deferred"] == 0 and row["bounced"] == 0 and row["lost"] == 0 and row["fatal"] == 0 and row["dropped"] == 0
                    and row["hiccups"] == 0 and row["p999"] < 1000 and row["max"] < 3000 and row["late"] <= max(2, 0.002 * row["sent"]) and row["drain"] < 10)
    rows.append(row)
    print(f"{'CLEAN' if row['clean'] else 'ISSUES':6} {name:34} {row['rate']:7.0f}/s ({row['rate']*3600:>10,.0f}/h)  failed {row['failed']:<4} lost {row['lost']:<3} defer {row['deferred']:<3} "
          f"p50 {row['p50']:5.1f} p99 {row['p99']:6.1f} max {row['max']:7.1f} ms  qpeak {row['qpeak']:<5} cpu {row['cpu']:3.0f}% (aliasbox {row['ab_cpu']:3.0f}%) hiccups {row['hiccups']} drain {row['drain']:.1f}s", flush=True)
    if row["errors"]: print("       errors:", row["errors"], flush=True)
    return row

def reconf(**over):
    e = dict(env, **over); r = sh("bash", os.path.join(ROOT, "deploy/postfix-config.sh"), f"{P}/etc", env=e); assert r.returncode == 0, r.stderr
    sh("postfix", "-c", f"{P}/etc", "reload"); time.sleep(2)

def cleanup():
    stop_sampling.set()
    for p in procs:
        try: p.send_signal(signal.SIGTERM)
        except Exception: pass
    sh(os.path.join(ROOT, "tools/pftest/instance.sh"), "stop", P); time.sleep(1); shutil.rmtree(P, ignore_errors=True)

try:
    sh(os.path.join(ROOT, "tools/pftest/instance.sh"), "stop", P); shutil.rmtree(P, ignore_errors=True)
    for d in ("ab/data", "ab/log", "log"): os.makedirs(f"{P}/{d}")
    for out, pkg in ((f"{P}/aliasbox", "."), (f"{P}/fakerelay", "./tools/fakerelay"), (f"{P}/loadgen", "./tools/loadgen")):
        r = sh("go", "build", "-o", out, pkg, cwd=ROOT); assert r.returncode == 0, r.stderr
    start_relay()
    ab = subprocess.Popen([f"{P}/aliasbox", "serve"], env=env, stdout=open(f"{P}/ab.log", "w"), stderr=subprocess.STDOUT, cwd=ROOT); procs.append(ab)
    time.sleep(1.5)
    print(sh(os.path.join(ROOT, "tools/pftest/instance.sh"), "start", P, str(SMTP), env=env).stdout.strip().splitlines()[-1])
    pw0 = [l for l in open(f"{P}/ab.log") if "temporary password" in l][0].split()[-1]
    api("POST", "/api/v1/auth/login", {"username": "admin", "password": pw0}); api("POST", "/api/v1/me/password", {"current": pw0, "new": PW})
    api("POST", "/api/v1/sources", {"name": "loadgen", "cidrs": "127.0.0.1"})
    items = [{"ref": f"c{i:04d}", "name": f"Client {i}", "emails": [f"real{i}@email.local"], "aliases": [f"u{i:04d}"]} for i in range(1, 1001)]
    code, txt = api("POST", "/api/v1/clients/bulk", {"items": items}); assert code == 200, txt
    MON["key"] = json.loads(api("POST", "/api/v1/apikeys", {"name": "load-monitor", "role": "monitor"})[1])["key"]
    threading.Thread(target=sampler, args=(ab.pid,), daemon=True).start()
    print(f"host: {os.cpu_count()} cores, {int(open('/proc/meminfo').readline().split()[1])/1024:.0f} MB RAM | 1000 clients/masks | stages {D}s closed-loop, {DO}s open-loop | relay = local sink (instant)\n")
    stage("warm-up (not counted)", "-workers", 4, "-duration", "4s"); rows.clear()
    if SOAK:
        rate, secs = SOAK
        r0 = rss_mb(ab.pid); n0 = len(samples)
        r = stage(f"soak {rate}/s for {secs}s", "-workers", 20, "-rate", rate, "-duration", f"{secs}s")
        sm = samples[n0:]; third = max(1, len(sm) // 3)
        print(f"\nsoak: {r['sent']:,} mails in {secs}s; AliasBox memory {r0:.0f} MB at start, {sm[-1]['rss']:.0f} MB at the end (max {r['rss']:.0f} MB); "
              f"queue peak {r['qpeak']}; CPU first third {sum(x['cpu'] for x in sm[:third])/third:.0f}% / last third {sum(x['cpu'] for x in sm[-third:])/third:.0f}%; "
              f"activity-log lines dropped {r['dropped']:.0f}; audit write failures {r['audit_fail']:.0f}; hiccup seconds {r['hiccups']}")
        json.dump(rows, open("/var/tmp/aliasbox-load-soak.json", "w"), indent=1)
        sys.exit(0 if r["clean"] else 1)

    print("== A. closed loop, persistent connections (how fast can it go?)")
    for w in (2, 5, 10, 20, 40): stage(f"persistent, {w} senders", "-workers", w, "-duration", f"{D}s")
    print("\n== B. closed loop, a NEW connection for every mail (how many platforms behave)")
    for w in (5, 10, 20, 40): stage(f"conn-per-mail, {w} senders", "-workers", w, "-reuse", 1, "-duration", f"{D}s")
    best = max((r for r in rows if r["stage"].startswith("persistent")), key=lambda r: r["rate"])["rate"]
    print(f"\n== C. open loop at fixed rates, persistent connections (does it hold a rate without a hiccup?)  [measured max {best:.0f}/s]")
    for rate in sorted({84, round(best * .25), round(best * .5), round(best * .75), round(best * .9)}):
        if rate >= 20: stage(f"sustain {rate}/s", "-workers", 20, "-rate", rate, "-duration", f"{DO}s")
    print("\n== D. open loop with a SLOW relay (400 ms per mail): the queue absorbs the burst and drains")
    start_relay("400ms")
    stage("burst 150/s, relay 400ms, 20 conns", "-workers", 20, "-rate", 150, "-duration", f"{DO}s")
    reconf(ALIASBOX_RELAY_CONCURRENCY="60")
    stage("burst 150/s, relay 400ms, 60 conns", "-workers", 20, "-rate", 150, "-duration", f"{DO}s")
    start_relay("")

    ok = [r for r in rows if r["clean"] and r["stage"].startswith(("persistent", "sustain"))]
    top = max(ok, key=lambda r: r["rate"]) if ok else None
    print("\n==== SUMMARY ====")
    if top: print(f"highest clean rate measured: {top['rate']:.0f} mails/s = {top['rate']*3600:,.0f}/hour ({top['stage']}); p99 {top['p99']:.1f} ms, max {top['max']:.1f} ms; no failed, deferred, lost or hiccuping mail")
    print(f"target 300,000/hour = 83 mails/s: " + ("sustained cleanly" if any(r["clean"] and r["stage"] == "sustain 84/s" for r in rows) else "NOT sustained cleanly"))
    print(f"mails sent in this run: {sum(r['sent'] for r in rows):,}; failed: {sum(r['failed'] for r in rows)}; lost: {sum(r['lost'] for r in rows)}; deferred: {sum(r['deferred'] for r in rows)}")
    json.dump(rows, open("/var/tmp/aliasbox-load-result.json", "w"), indent=1)
finally:
    cleanup()
