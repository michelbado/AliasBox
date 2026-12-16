#!/usr/bin/env python3
"""Throughput / stress test: real Postfix (private instance) + AliasBox + a fast local relay sink, driven by tools/loadgen.
Finds the highest rate that runs with NO failed mail, NO deferral, NO lost mail and NO latency hiccup on THIS host.
Run as root:  python3 tools/pftest/load.py [quick]        (quick = shorter stages)
              python3 tools/pftest/load.py soak 450 300   (one long run at a fixed rate: memory, queue and log behaviour over time)
              python3 tools/pftest/load.py sim              (no relay account needed: a local relay imitating the real one, calibrated to the SMTP2GO measurement; connection-count sweep,
                                                            sustained 84 mails/s, and what Postfix does when the relay refuses for quota, permanent and temporary)
              python3 tools/pftest/load.py real [mails] [conns ...]
                                                           (through the REAL relay of secrets/relay.env: its latency, the drain rate of a burst for EACH relay connection
                                                            count in [conns] (ALIASBOX_RELAY_CONCURRENCY, default 20 and 60), then sustained 84 mails/s with the last one.
                                                            Sends AT MOST [mails] mails in total, default 300, because free relay plans have a small monthly quota;
                                                            more than 1000 needs ALIASBOX_LOAD_CONFIRM_QUOTA=yes. Example: real 600 20 40
                                                            ALIASBOX_LOAD_PLAN_ONLY=1 prints the plan and exits without sending anything)
Stages: closed loop (as fast as possible) with persistent connections and with one connection per mail, then open loop
at fixed rates (a share of the measured maximum, and the 300,000/hour target), then a burst with a slow relay."""
import collections, json, math, os, re, shutil, signal, subprocess, sys, threading, time, urllib.request, urllib.error, http.cookiejar

ROOT = os.path.realpath(os.path.join(os.path.dirname(__file__), "..", ".."))
P = "/var/tmp/aliasbox-load"
SMTP, RELAY, HTTP, MAPP, POLP = 2541, 2642, 8083, 9031, 9032
PW = "a-Very-Long-Passw0rd!"
QUICK = len(sys.argv) > 1 and sys.argv[1] == "quick"
REFUSE = len(sys.argv) > 1 and sys.argv[1] == "refuse"   # refuse: the relay refuses everything with a permanent error (like an exhausted quota or a suspended account): must not cause a bounce storm
SIM = len(sys.argv) > 1 and sys.argv[1] in ("sim", "refuse")     # sim: a local relay that imitates a real one (TLS, AUTH, latency measured at SMTP2GO, quota refusals)
REAL = len(sys.argv) > 1 and sys.argv[1] == "real"   # real: send through the REAL relay of secrets/relay.env (use a sandbox/test account) instead of the local sink
SOAK = (int(sys.argv[2]), int(sys.argv[3])) if len(sys.argv) > 3 and sys.argv[1] == "soak" else None   # soak <mails per second> <seconds>
D = 6 if QUICK else 15          # seconds per closed-loop stage
DO = 10 if QUICK else 25        # seconds per open-loop stage
procs, rows = [], []

def sh(*a, **k): return subprocess.run(a, capture_output=True, text=True, **k)

env = dict(os.environ, ALIASBOX_2FA_REQUIRED_ROLES="none", ALIASBOX_DOMAINS="notify.maskdomain.local", ALIASBOX_HOSTNAME="mx.test.local", ALIASBOX_ENVELOPE_FROM="bounce@example.test",
           ALIASBOX_RELAY_HOST=f"127.0.0.1:{RELAY}", ALIASBOX_RELAY_TLS="none", ALIASBOX_MAIL_LOG=f"{P}/log/mail.log", ALIASBOX_DATA=f"{P}/ab/data",
           ALIASBOX_LOG_DIR=f"{P}/ab/log", ALIASBOX_COOKIE_SECURE="false", ALIASBOX_SMTP_CHECK=f"127.0.0.1:{SMTP}", ALIASBOX_POSTFIX_CONFIG_DIR=f"{P}/etc",
           ALIASBOX_HTTP_ADDR=f"127.0.0.1:{HTTP}", ALIASBOX_MAP_ADDR=f"127.0.0.1:{MAPP}", ALIASBOX_POLICY_ADDR=f"127.0.0.1:{POLP}")

FROM = "alerts@sender.example"
if REAL:
    budget = int(sys.argv[2]) if len(sys.argv) > 2 else 300
    CONCS = [int(x) for x in sys.argv[3:]] or [20, 60]
    if not all(1 <= c <= 500 for c in CONCS): sys.exit("relay connection counts must be between 1 and 500")
    if budget > 1000 and os.environ.get("ALIASBOX_LOAD_CONFIRM_QUOTA") != "yes":
        sys.exit(f"{budget} mails is a lot for a relay account (free plans are often ~1000 mails a MONTH). Check your plan's quota, then set ALIASBOX_LOAD_CONFIRM_QUOTA=yes to go ahead.")
    probe = min(60, max(20, budget // 5)); burst = min(1500, (budget - probe) // (len(CONCS) + 1)); rest = budget - probe - len(CONCS) * burst
    print(f"relay test plan: mail budget {budget} (this is what counts against the relay's quota): {probe} latency probe + a burst of {burst} for each relay connection count {CONCS}"
          + (f" + {rest} sustained at 84/s with {CONCS[-1]} connections" if rest >= 420 else " (budget too small for a sustained run)"))
    if burst < 400: print(f"note: bursts of {burst} mails last only a few seconds at relay speed, so the rates are rough (the first seconds dominate); more mails per burst give a steadier number")
    if os.environ.get("ALIASBOX_LOAD_PLAN_ONLY") == "1": sys.exit(0)
    creds = dict(l.strip().split("=", 1) for l in open(os.path.join(ROOT, "secrets", "relay.env")) if "=" in l and not l.startswith("#"))
    FROM = creds["RELAY_USER"]    # most relays only accept verified senders: use the login address as the From
    env.update(ALIASBOX_RELAY_HOST=f'{creds["RELAY_HOST"]}:{creds["RELAY_PORT"]}', ALIASBOX_RELAY_USER=creds["RELAY_USER"], ALIASBOX_RELAY_PASS=creds["RELAY_PASS"],
               ALIASBOX_RELAY_TLS="verify", ALIASBOX_ENVELOPE_FROM=creds["RELAY_USER"])

SHORT = os.environ.get("ALIASBOX_SIM_SHORT") == "1"   # sim: smaller stages, to check the flow quickly
SIM_LATENCY = "217ms,313ms"   # median, p95: with 20 connections this gives the 72 mails/s measured at SMTP2GO (about 0.277 s mean per mail)
if SIM:
    env.update(ALIASBOX_RELAY_USER="relay", ALIASBOX_RELAY_PASS="relay-secret", ALIASBOX_RELAY_TLS="encrypt")   # TLS + AUTH like a real relay (self-signed sink: encrypt, not verify)

jar = http.cookiejar.CookieJar()
op = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(jar))
def api(method, path, body=None, key=None):
    h = {"X-AliasBox": "1", "Content-Type": "application/json"}
    if key: h["Authorization"] = "Bearer " + key
    req = urllib.request.Request(f"http://127.0.0.1:{HTTP}{path}", method=method, data=json.dumps(body).encode() if body is not None else None, headers=h)
    try:
        with op.open(req, timeout=60) as r: return r.status, r.read().decode()
    except urllib.error.HTTPError as e: return e.code, e.read().decode()

def start_relay(delay="", **extra):
    if REAL: return
    for p in [p for p in procs if getattr(p, "tag", "") == "relay"]:
        p.terminate(); p.wait(); procs.remove(p)
    e = dict(os.environ, FAKERELAY_QUIET="1", FAKERELAY_DELAY=delay)
    if SIM: e.update(FAKERELAY_TLS="1", FAKERELAY_AUTH="relay:relay-secret", FAKERELAY_LATENCY=SIM_LATENCY)
    e.update({k: str(v) for k, v in extra.items()})
    p = subprocess.Popen([f"{P}/fakerelay", f":{RELAY}"], env=e, stdout=open(f"{P}/relay.log", "w"), stderr=subprocess.STDOUT); p.tag = "relay"
    procs.append(p); time.sleep(0.5)

class LogCounter:
    """Reads mail.log incrementally: delivered mails and how long the relay took for each (real mode has no sink to count)."""
    def __init__(self): self.off, self.sent, self.lat, self.reasons = 0, 0, [], {}
    def update(self):
        try:
            with open(f"{P}/log/mail.log", "rb") as f:
                f.seek(self.off); chunk = f.read()
        except FileNotFoundError: return
        self.off += len(chunk)
        for l in chunk.decode(errors="replace").splitlines():
            if "status=sent" in l and "postfix/smtp[" in l:
                self.sent += 1
                m = re.search(r"delay=([\d.]+), delays=([\d.]+)/([\d.]+)/([\d.]+)/([\d.]+)", l)
                if m: self.lat.append((float(m.group(1)), float(m.group(4)) + float(m.group(5))))   # total, connect + transmit
            elif re.search(r"status=(deferred|bounced)", l):
                r = re.sub(r"[0-9A-F]{8,}: |to=<[^>]*>, |orig_to=<[^>]*>, |relay=\S+, |delay=\S+, delays=\S+, |dsn=\S+, ", "", l.split("postfix/smtp[", 1)[-1].split("]: ", 1)[-1])[:140]
                self.reasons[r] = self.reasons.get(r, 0) + 1
LOGC = LogCounter()

def relay_count():
    if REAL:
        LOGC.update(); return LOGC.sent
    try:
        for l in reversed(open(f"{P}/relay.log").read().splitlines()[-5:]):
            if l.startswith("COUNT"): return int(l.split()[1])
    except Exception: pass
    return 0

def relay_series():
    """accepted mails per second as counted by the relay (one COUNT line per second)"""
    try: vals = [int(l.split()[1]) for l in open(f"{P}/relay.log") if l.startswith("COUNT")]
    except Exception: return []
    return [b - a for a, b in zip(vals, vals[1:])]

def queue_depth():
    n = 0
    for q in ("incoming", "active", "deferred", "maildrop"):
        for _, _, fs in os.walk(f"{P}/queue/{q}"): n += len(fs)
    return n

# ---------- host monitoring: everything needed to say WHY something slowed down ----------
NCPU = os.cpu_count(); TCK = os.sysconf("SC_CLK_TCK")
POSTFIX_COMMS = {"master", "pickup", "qmgr", "oqmgr", "cleanup", "smtpd", "smtp", "trivial-rewrite", "anvil", "proxymap", "bounce", "discard", "error", "local",
                 "scache", "tlsmgr", "flush", "virtual", "showq", "verify", "lmtp", "postlogd"}
GROUP_OF = {"aliasbox": "aliasbox", "loadgen": "loadgen", "fakerelay": "sink", "python3": "harness"}
GROUP_OF.update({c: "postfix" for c in POSTFIX_COMMS})
CUR = {"stage": "setup", "conc": 20}   # what the sampler tags its rows with

def disk_device():
    try:
        src = sh("df", "--output=source", "/var/tmp").stdout.split()[-1].replace("/dev/", "")
        names = {l.split()[2] for l in open("/proc/diskstats")}
        return src if src in names else None
    except Exception: return None
DISK = disk_device()

def read_proc_stat():
    d = {}
    for l in open("/proc/stat"):
        f = l.split()
        if f[0] == "cpu": v = list(map(int, f[1:])); d.update(total=sum(v[:8]), user=v[0] + v[1], system=v[2], idle=v[3], iowait=v[4], irq=v[5] + v[6], steal=v[7])
        elif f[0] in ("ctxt", "procs_running", "procs_blocked"): d[f[0]] = int(f[1])
    return d
def read_meminfo():
    m = {l.split(":")[0]: int(l.split()[1]) for l in open("/proc/meminfo")}
    return m
def read_vmstat():
    return {l.split()[0]: int(l.split()[1]) for l in open("/proc/vmstat") if l.split()[0] in ("pswpin", "pswpout", "pgmajfault")}
def read_disk():
    if not DISK: return None
    for l in open("/proc/diskstats"):
        f = l.split()
        if f[2] == DISK: return dict(r=int(f[3]), rs=int(f[5]), rt=int(f[6]), w=int(f[7]), ws=int(f[9]), wt=int(f[10]), busy=int(f[12]))
    return None
def read_procs():
    """cpu ticks per group, process counts, aliasbox rss"""
    ticks, counts, ab_rss = collections.Counter(), collections.Counter(), 0.0
    for pid in os.listdir("/proc"):
        if not pid.isdigit(): continue
        try:
            raw = open(f"/proc/{pid}/stat").read(); comm = raw[raw.index("(") + 1:raw.rindex(")")]; f = raw[raw.rindex(")") + 2:].split()
        except Exception: continue
        g = GROUP_OF.get(comm)
        if not g: continue
        ticks[g] += int(f[11]) + int(f[12]); counts[comm] += 1
        if comm in ("master", "python3"): ticks[g] += int(f[13]) + int(f[14])   # + children it already waited for: Postfix daemons that exited, loadgen, helpers
        if g == "aliasbox": ab_rss += int(f[21]) * 4096 / 1048576
    return ticks, counts, ab_rss
def read_conns():
    """established TCP connections as seen from the client side: to the relay (Postfix -> relay) and to the Postfix SMTP port (senders -> Postfix)"""
    relay = inbound = 0
    for fn in ("/proc/net/tcp", "/proc/net/tcp6"):
        try:
            for l in list(open(fn))[1:]:
                f = l.split()
                if f[3] != "01": continue
                rp = int(f[2].rsplit(":", 1)[1], 16)
                if rp == RELAY: relay += 1
                elif rp == SMTP: inbound += 1
        except Exception: pass
    return relay, inbound

samples, stop_sampling = [], threading.Event()
def sampler(ab_pid):
    prev = dict(t=time.time(), st=read_proc_stat(), vm=read_vmstat(), dk=read_disk(), pr=read_procs()[0])
    while not stop_sampling.is_set():
        time.sleep(1)
        now = time.time(); dt = now - prev["t"]; st = read_proc_stat(); vm = read_vmstat(); dk = read_disk(); ticks, counts, ab_rss = read_procs(); mem = read_meminfo()
        dtot = max(1, st["total"] - prev["st"]["total"]); pct = lambda k: 100 * (st[k] - prev["st"][k]) / dtot
        rc, inc = read_conns(); o = prev["dk"]
        sm = {"t": now, "stage": CUR["stage"], "cpu": 100 - pct("idle") - pct("iowait"), "user": pct("user"), "sys": pct("system"), "iowait": pct("iowait"), "steal": pct("steal"), "irq": pct("irq"),
              "ctxt": (st["ctxt"] - prev["st"]["ctxt"]) / dt, "runq": st["procs_running"], "blocked": st["procs_blocked"], "load": float(open("/proc/loadavg").read().split()[0]),
              "mem_avail": mem["MemAvailable"] / 1024, "swap_used": (mem["SwapTotal"] - mem["SwapFree"]) / 1024, "dirty": mem["Dirty"] / 1024,
              "swapio": (vm["pswpin"] + vm["pswpout"] - prev["vm"]["pswpin"] - prev["vm"]["pswpout"]) / dt, "majflt": (vm["pgmajfault"] - prev["vm"]["pgmajfault"]) / dt,
              "relay_conns": rc, "in_conns": inc, "smtpd": counts["smtpd"], "smtp": counts["smtp"], "q": queue_depth(), "rss": ab_rss}
        for g in ("aliasbox", "postfix", "sink", "loadgen", "harness"): sm["cores_" + g] = max(0.0, (ticks[g] - prev["pr"][g]) / TCK / dt)
        sm["ab_cpu"] = 100 * sm["cores_aliasbox"] / NCPU
        if dk and o:
            ios = (dk["r"] - o["r"]) + (dk["w"] - o["w"])
            sm.update(disk_r=(dk["r"] - o["r"]) / dt, disk_w=(dk["w"] - o["w"]) / dt, disk_kbs=((dk["rs"] - o["rs"]) + (dk["ws"] - o["ws"])) * 0.5 / dt,
                      disk_await=((dk["rt"] - o["rt"]) + (dk["wt"] - o["wt"])) / ios if ios else 0.0, disk_util=min(100.0, (dk["busy"] - o["busy"]) / (10 * dt)))
        else: sm.update(disk_r=0, disk_w=0, disk_kbs=0, disk_await=0, disk_util=0)
        samples.append(sm); prev = dict(t=now, st=st, vm=vm, dk=dk, pr=ticks)

def host_summary(sm, conc, quiet=False):
    """averages/maxima of the stage's samples, plus which resource (if any) was saturated"""
    if not sm: return {}, []
    avg = lambda k: sum(x[k] for x in sm) / len(sm); mx = lambda k: max(x[k] for x in sm); mn = lambda k: min(x[k] for x in sm)
    h = {k: avg(k) for k in ("cpu", "user", "sys", "iowait", "steal", "irq", "ctxt", "load", "disk_w", "disk_kbs", "disk_await", "disk_util", "cores_postfix", "cores_aliasbox", "cores_sink", "cores_loadgen", "cores_harness")}
    h.update(cpu_max=mx("cpu"), runq_avg=avg("runq"), runq_max=mx("runq"), iowait_max=mx("iowait"), steal_max=mx("steal"), disk_util_max=mx("disk_util"), disk_await_max=mx("disk_await"),
             disk_w_max=mx("disk_w"), mem_avail_min=mn("mem_avail"), swapio_max=mx("swapio"), swap_used_max=mx("swap_used"), majflt_max=mx("majflt"), relay_conns_max=mx("relay_conns"),
             in_conns_max=mx("in_conns"), smtpd_max=mx("smtpd"), smtp_max=mx("smtp"), dirty_max=mx("dirty"), q_max=mx("q"), rss_max=mx("rss"))
    flags = []
    if h["cpu"] >= 85 or h["cpu_max"] >= 97: flags.append(f"CPU saturated (avg {h['cpu']:.0f}%, max {h['cpu_max']:.0f}%)")
    elif h["runq_avg"] > 1.5 * NCPU: flags.append(f"CPU contended: {h['runq_avg']:.1f} runnable processes on {NCPU} cores (busy avg {h['cpu']:.0f}%, max {h['cpu_max']:.0f}%): work waits for a core in bursts")
    if h["iowait"] >= 10 or h["disk_util_max"] >= 80 or h["disk_await_max"] >= 50: flags.append(f"disk (iowait {h['iowait']:.0f}%, util max {h['disk_util_max']:.0f}%, latency max {h['disk_await_max']:.0f} ms)")
    if h["steal"] >= 5: flags.append(f"CPU stolen by the hypervisor (avg {h['steal']:.0f}%): a noisy neighbour or an over-sold VM")
    if h["mem_avail_min"] < 300 or h["swapio_max"] > 0: flags.append(f"memory pressure (available min {h['mem_avail_min']:.0f} MB, swap activity {h['swapio_max']:.0f} pages/s)")
    if conc and h["relay_conns_max"] >= conc: flags.append(f"relay connection limit reached ({h['relay_conns_max']:.0f} of {conc} in use)")
    return h, flags

def print_host(h, flags):
    if not h: return
    print(f"       host: cpu avg {h['cpu']:.0f}% max {h['cpu_max']:.0f}% (user {h['user']:.0f} sys {h['sys']:.0f} iowait {h['iowait']:.1f} steal {h['steal']:.1f} irq {h['irq']:.1f}) | cores used: postfix {h['cores_postfix']:.2f} aliasbox {h['cores_aliasbox']:.2f} "
          f"relay-sink {h['cores_sink']:.2f} loadgen+harness {h['cores_loadgen'] + h['cores_harness']:.2f} | runnable avg {h['runq_avg']:.1f} max {h['runq_max']:.0f}, ctx {h['ctxt']/1000:.0f}k/s, load {h['load']:.1f}", flush=True)
    print(f"             disk: util avg {h['disk_util']:.0f}% max {h['disk_util_max']:.0f}%, write {h['disk_w']:.0f} IOPS (max {h['disk_w_max']:.0f}), {h['disk_kbs']/1024:.1f} MB/s, latency avg {h['disk_await']:.1f} ms max {h['disk_await_max']:.0f} ms | memory available min {h['mem_avail_min']:.0f} MB, swap io {h['swapio_max']:.0f}/s, "
          f"dirty max {h['dirty_max']:.0f} MB | connections: to relay peak {h['relay_conns_max']:.0f}, from senders peak {h['in_conns_max']:.0f}, smtpd procs {h['smtpd_max']:.0f}, smtp procs {h['smtp_max']:.0f} | AliasBox RSS {h['rss_max']:.0f} MB", flush=True)
    print("             " + ("LIMITED BY: " + "; ".join(flags) if flags else "no host resource was saturated"), flush=True)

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
    r = sh(f"{P}/loadgen", "-addr", f"127.0.0.1:{SMTP}", "-from", FROM, *map(str, args)); return json.loads(r.stdout)

def dip_report(ser_r, sm, plateau):
    """were there seconds when the relay accepted noticeably less than its plateau, and what did the host look like then?"""
    n = min(len(ser_r), len(sm))
    if plateau < 5 or n < 12: return None
    idx = range(6, n - 4)   # skip the ramp and the tail
    dips = [i for i in idx if ser_r[i] < 0.7 * plateau]; ok = [i for i in idx if ser_r[i] >= 0.7 * plateau]
    if not dips: return "no slow seconds: the relay rate stayed within 30% of its plateau for the whole run"
    if not ok: return f"{len(dips)} slow seconds and no normal ones to compare with"
    avg = lambda ids, k: sum(sm[i][k] for i in ids) / len(ids)
    parts = ", ".join(f"{lab} {avg(dips, k):.1f} vs {avg(ok, k):.1f}" for k, lab in (("cpu", "cpu%"), ("iowait", "iowait%"), ("steal", "steal%"), ("disk_await", "disk ms"), ("disk_util", "disk util%"),
                                                                                    ("runq", "runnable"), ("relay_conns", "relay conns"), ("cores_postfix", "postfix cores")))
    return f"{len(dips)} slow seconds (relay rate < 70% of the {plateau}/s plateau); host during them vs normal seconds: {parts}"

def dump_samples():
    if not samples: return
    keys = list(samples[0].keys())
    with open("/var/tmp/aliasbox-load-host.csv", "w") as f:
        f.write(",".join(keys) + "\n")
        for x in samples: f.write(",".join(str(round(x[k], 3)) if isinstance(x[k], float) else str(x[k]) for k in keys) + "\n")

def stage(name, *args, expect_lag=False):
    CUR["stage"] = name
    c0, q0 = relay_count(), None
    off = len(open(f"{P}/log/mail.log").read().encode()) if os.path.exists(f"{P}/log/mail.log") else 0
    m0 = metrics(); s0 = len(samples); t0 = time.time(); r0 = len(relay_series())
    if REAL: LOGC.update(); l0 = len(LOGC.lat); LOGC.reasons.clear()
    res = loadgen(*args)
    t_end = time.time()
    # drain: everything accepted must reach the relay
    last, since = relay_count(), time.time()
    while time.time() - t_end < (900 if (REAL or SIM) else 90):
        time.sleep(0.5); cur = relay_count()
        if cur != last: last, since = cur, time.time()
        if queue_depth() == 0 and time.time() - since > 1.5: break
    drain = max(0.0, time.time() - t_end - 1.5)
    delivered = relay_count() - c0
    lc, _ = log_counts(off); m1 = metrics(); sm_full = samples[s0:]   # the whole stage: sending AND draining (for a burst the drain is the interesting part)
    sm = sm_full or [{"cpu": 0, "ab_cpu": 0, "q": 0, "rss": 0, "load": 0}]
    host, flags = host_summary(sm_full, CUR["conc"])
    ser = res["per_second"][1:-1] or res["per_second"]
    med = sorted(ser)[len(ser) // 2] if ser else 0
    hic = sum(1 for x in ser if med and x < 0.5 * med)
    lost = res["sent"] - delivered
    rl = {}
    if REAL:
        LOGC.update(); tot = sorted(x[0] for x in LOGC.lat[l0:]); tx = sorted(x[1] for x in LOGC.lat[l0:])
        if tot: rl = {"relay_total_p50": tot[len(tot) // 2] * 1000, "relay_total_p95": tot[int(len(tot) * .95)] * 1000, "relay_tx_p50": tx[len(tx) // 2] * 1000, "relay_tx_p95": tx[int(len(tx) * .95)] * 1000}
    ser_r = relay_series()[r0:]; pk = max(ser_r) if ser_r else 0
    plateau = sorted(x for x in ser_r if x >= 0.5 * pk)[len([x for x in ser_r if x >= 0.5 * pk]) // 2] if pk else 0   # median of the busy seconds
    row = {**rl, "relay_peak": pk, "relay_plateau": plateau, "relay_problems": dict(LOGC.reasons) if REAL else {}, "stage": name, "load": " ".join(map(str, args)), "rate": res["mails_per_second"], "sent": res["sent"], "failed": res["failed"], "errors": res["errors"],
           "p50": res["latency_ms"]["p50"], "p99": res["latency_ms"]["p99"], "p999": res["latency_ms"]["p999"], "max": res["latency_ms"]["max"], "late": res["late_starts"],
           "deferred": lc.get("deferred", 0), "bounced": lc.get("bounced", 0), "rejected": lc.get("rejected", 0), "warnings": lc.get("warnings", 0), "fatal": lc.get("fatal", 0), "lost": lost,
           "qpeak": max(s["q"] for s in sm), "cpu": sum(s["cpu"] for s in sm) / len(sm), "cpumax": max(s["cpu"] for s in sm), "ab_cpu": sum(s["ab_cpu"] for s in sm) / len(sm),
           "rss": max(s["rss"] for s in sm), "drain": drain, "hiccups": hic,
           "lookup_ms": mean_ms(m1, m0, "aliasbox_socketmap_lookup_seconds"), "policy_ms": mean_ms(m1, m0, "aliasbox_policy_decision_seconds"),
           "dropped": m1.get('aliasbox_log_dropped_total{log="activity"}', 0) - m0.get('aliasbox_log_dropped_total{log="activity"}', 0),
           "audit_fail": m1.get("aliasbox_audit_write_failures_total", 0) - m0.get("aliasbox_audit_write_failures_total", 0), "host": host, "limited_by": flags, "conc": CUR["conc"]}
    row["clean"] = (row["failed"] == 0 and row["deferred"] == 0 and row["bounced"] == 0 and row["lost"] == 0 and row["fatal"] == 0 and row["dropped"] == 0
                    and row["hiccups"] == 0 and row["p999"] < 1000 and row["max"] < 3000 and row["late"] <= max(2, 0.002 * row["sent"]) and row["drain"] < 10)
    rows.append(row)
    print(f"{'CLEAN' if row['clean'] else 'ISSUES':6} {name:34} {row['rate']:7.0f}/s ({row['rate']*3600:>10,.0f}/h)  failed {row['failed']:<4} lost {row['lost']:<3} defer {row['deferred']:<3} "
          f"p50 {row['p50']:5.1f} p99 {row['p99']:6.1f} max {row['max']:7.1f} ms  qpeak {row['qpeak']:<5} cpu {row['cpu']:3.0f}% (aliasbox {row['ab_cpu']:3.0f}%) hiccups {row['hiccups']} drain {row['drain']:.1f}s", flush=True)
    if rl: print(f"       relay: {len(tot)} delivered; per mail (connect + send) p50 {rl['relay_tx_p50']:.0f} ms, p95 {rl['relay_tx_p95']:.0f} ms; whole queue-to-relay time p50 {rl['relay_total_p50']:.0f} ms, p95 {rl['relay_total_p95']:.0f} ms; delivered {delivered}/{res['sent']} in {drain:.0f}s after the last mail", flush=True)
    if SIM and pk: print(f"       relay accepted per second: plateau {plateau}/s (peak {pk}/s)  = {plateau*3600:,}/hour; drained {drain:.0f}s after the last mail was sent", flush=True)
    if row["relay_problems"]: print("       relay problems:", row["relay_problems"], flush=True)
    print_host(host, flags)
    dr = dip_report(ser_r, sm_full, plateau) if pk else None
    if dr: print("       slowdowns:", dr, flush=True)
    row["dips"] = dr
    if row["errors"]: print("       errors:", row["errors"], flush=True)
    return row

def reconf(**over):
    if "ALIASBOX_RELAY_CONCURRENCY" in over: CUR["conc"] = int(over["ALIASBOX_RELAY_CONCURRENCY"])
    e = dict(env, **over); r = sh("bash", os.path.join(ROOT, "deploy/postfix-config.sh"), f"{P}/etc", env=e); assert r.returncode == 0, r.stderr
    if "ALIASBOX_RELAY_CONCURRENCY" in over:   # start at the full connection count: otherwise Postfix ramps up from 5 and a short burst measures the ramp, not the limit
        sh("postconf", "-c", f"{P}/etc", "-e", f"smtp_initial_destination_concurrency={over['ALIASBOX_RELAY_CONCURRENCY']}")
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
    print(f"host: {os.cpu_count()} cores, {int(open('/proc/meminfo').readline().split()[1])/1024:.0f} MB RAM | 1000 clients/masks | stages {D}s closed-loop, {DO}s open-loop | relay = {'the REAL relay' if REAL else 'local sink (instant)'}\n")
    if REFUSE:
        n = int(sys.argv[2]) if len(sys.argv) > 2 else 20
        print(f"REFUSE test: the relay answers every recipient with a permanent 552 (quota exceeded). {n} mails are sent; the stack is then watched for 90 s.\n")
        start_relay(FAKERELAY_QUOTA=1, FAKERELAY_QUOTA_CODE=552)
        if os.environ.get("ALIASBOX_REFUSE_SET"):   # experiment: extra Postfix settings, "name=value" separated by |
            sh("postconf", "-c", f"{P}/etc", "-e", *os.environ["ALIASBOX_REFUSE_SET"].split("|")); sh("postfix", "-c", f"{P}/etc", "reload"); time.sleep(2); print("active sender_canonical_maps:", sh("postconf", "-c", f"{P}/etc", "-h", "sender_canonical_maps").stdout.strip()[:200])
        off = len(open(f"{P}/log/mail.log", errors="replace").read().encode()); loadgen("-workers", 5, "-count", n)
        t0 = time.time(); series = []
        while time.time() - t0 < (25 if os.environ.get("ALIASBOX_REFUSE_SHORT") else 90):
            time.sleep(10); txt = open(f"{P}/log/mail.log", errors="replace").read().encode()[off:].decode(errors="replace")
            series.append((int(time.time() - t0), len(re.findall("status=bounced", txt)), queue_depth(), samples[-1]["cpu"] if samples else 0))
        print("seconds | bounced so far | queue | host CPU%")
        for x in series: print(f"{x[0]:7} | {x[1]:14} | {x[2]:5} | {x[3]:5.0f}")
        shutil.copy(f"{P}/log/mail.log", "/var/tmp/aliasbox-refuse-mail.log")
        senders = collections.Counter(re.findall(r"qmgr\[\d+\]: [0-9A-F]+: from=<([^>]*)>", txt))
        print("\nenvelope senders of the messages Postfix handled (count):", dict(senders.most_common(6)))
        ids = re.findall(r"sender non-delivery notification: ([0-9A-F]+)", txt)
        if ids:
            print(f"one notification ({ids[0]}) from creation to its own fate:")
            for l in [l for l in txt.splitlines() if ids[0] in l][:8]: print("   ", re.sub(r"^\S+ \S+ \S+ ", "", l)[:240])
        print("sample of the chain:")
        for l in [l for l in txt.splitlines() if "status=bounced" in l or "double-bounce" in l or "bounce" in l.split("]:")[0]][:6]: print("   ", re.sub(r"^\S+ \S+ \S+ ", "", l)[:230])
        print("\nfinal: bounced", len(re.findall("status=bounced", txt)), "| non-delivery notifications", len(re.findall("sender non-delivery notification", txt)), "| queue", queue_depth())
        sys.exit(0)
    if SIM:
        real_ref = 72   # mails/s measured at SMTP2GO with 20 relay connections (provider activity export)
        print("SIMULATED relay: STARTTLS + AUTH, latency median/p95 " + SIM_LATENCY + " (calibrated so that 20 connections give the " + str(real_ref) + " mails/s measured at SMTP2GO)\n")
        sweep = []
        NB, SUS, QUOTA, NQ = (600, 20, 200, 500) if SHORT else (3000, 120, 1000, 2500)
        print(f"== S1. connection sweep: a burst of {NB} mails is queued, the relay drains it (Postfix starts at the full connection count)")
        STAGES = os.environ.get("ALIASBOX_SIM_STAGES", "s1,s2,s3a,s3b").split(",")   # e.g. ALIASBOX_SIM_STAGES=s3b runs only the temporary-refusal stage
        for conc in ((10, 20, 40, 60, 100) if "s1" in STAGES else ()):
            reconf(ALIASBOX_RELAY_CONCURRENCY=str(conc))
            r = stage(f"burst {NB}, {conc} relay conns", "-workers", 20, "-count", NB); sweep.append((conc, r))
        print(f"\n== S2. sustained 84 mails/s (300,000/hour) for {SUS} s")
        for conc in ((20, 40) if "s2" in STAGES else ()):
            reconf(ALIASBOX_RELAY_CONCURRENCY=str(conc))
            stage(f"sustain 84/s, {SUS}s, {conc} conns", "-workers", 20, "-rate", 84, "-duration", f"{SUS}s")
        reconf(ALIASBOX_RELAY_CONCURRENCY="40")
        if "s3a" in STAGES:
            print(f"\n== S3a. the relay refuses for QUOTA with a PERMANENT error (552) after {QUOTA} mails; {NQ} mails are sent")
            start_relay(FAKERELAY_QUOTA=QUOTA, FAKERELAY_QUOTA_CODE=552)
            off = len(open(f"{P}/log/mail.log", errors="replace").read().encode()); c0 = relay_count()
            r = stage(f"quota 552 after {QUOTA}, {NQ} mails", "-workers", 20, "-count", NQ)
            txt = open(f"{P}/log/mail.log", errors="replace").read().encode()[off:].decode(errors="replace")
            print(f"       Postfix: bounced {len(re.findall('status=bounced', txt))}, non-delivery notifications created {len(re.findall('sender non-delivery notification', txt))}, "
                  f"double-bounces {len(re.findall('double-bounce|status=bounced.*to=<postmaster', txt))}, queue left {queue_depth()}; accepted by the relay {relay_count() - c0}")
            reasons = {}
            for l in re.findall(r"status=bounced \((.*)\)", txt): reasons[l[:90]] = reasons.get(l[:90], 0) + 1
            print("       bounce reasons:", dict(list(reasons.items())[:3]))
        if "s3b" in STAGES:
            print(f"\n== S3b. the relay refuses for QUOTA with a TEMPORARY error (452) after {QUOTA} mails; {NQ} mails are sent; the quota is renewed 60 s later")
            start_relay(FAKERELAY_QUOTA=QUOTA, FAKERELAY_QUOTA_CODE=452)
            off = len(open(f"{P}/log/mail.log", errors="replace").read().encode()); c0 = relay_count(); CUR["stage"] = "quota 452 (temporary)"
            loadgen("-workers", 20, "-count", NQ); t_sent = time.time()
            time.sleep(20 if SHORT else 60)
            relay_pid = [p.pid for p in procs if getattr(p, "tag", "") == "relay"][0]
            txt = open(f"{P}/log/mail.log", errors="replace").read().encode()[off:].decode(errors="replace")
            print(f"       60 s after sending: accepted by the relay {relay_count() - c0}, deferred events {len(re.findall('status=deferred', txt))}, bounced {len(re.findall('status=bounced', txt))}, queue {queue_depth()}")
            os.kill(relay_pid, signal.SIGUSR1); t_reset = time.time(); print("       quota renewed at the relay; waiting for Postfix to retry on its own (no manual flush) ...", flush=True)
            t_drain = None
            wait_s = 90 if SHORT else 420
            while time.time() - t_reset < wait_s:
                time.sleep(5)
                if queue_depth() == 0 and relay_count() - c0 >= NQ: t_drain = time.time() - t_reset; break
            print(f"       without any help the queue {'drained ' + format(t_drain, '.0f') + ' s after the quota was renewed' if t_drain else 'was NOT empty ' + str(wait_s) + ' s after the quota was renewed: ' + str(queue_depth()) + ' mails still queued'}; accepted by the relay {relay_count() - c0}/{NQ}")
            if not t_drain:
                tf = time.time(); sh("postqueue", "-c", f"{P}/etc", "-f")
                while time.time() - tf < 120 and not (queue_depth() == 0 and relay_count() - c0 >= NQ): time.sleep(2)
                print(f"       after a manual flush (postqueue -f) the queue drained in {time.time() - tf:.0f} s")
            print("       Postfix retry settings:", " ".join(sh("postconf", "-c", f"{P}/etc", "-h", "minimal_backoff_time", "maximal_backoff_time", "queue_run_delay", "maximal_queue_lifetime").stdout.split()), "(seconds / lifetime as printed)")

        print("\n==== SUMMARY (simulated relay) ====")
        lat_mean = 0.270 * math.exp((math.log(0.390 / 0.270) / 1.6449) ** 2 / 2)
        print("connections | model (conns / mean latency) | simulated plateau | host CPU | peak relay connections | what limited it")
        for conc, r in sweep:
            print(f"{conc:11} | {conc / lat_mean:8.0f}/s ({conc / lat_mean * 3600:>9,.0f}/h) | {r['relay_plateau']:6}/s ({r['relay_plateau'] * 3600:>9,}/h) | {r['cpu']:3.0f}% | {r['host'].get('relay_conns_max', 0):4.0f} | "
                  + ("; ".join(r["limited_by"]) if r["limited_by"] else "no host resource saturated"))
        print("\nper stage, what the host was doing (whole stage, sending and draining):")
        for r in rows:
            h = r["host"]
            if h: print(f"  {r['stage']:38} cpu {h['cpu']:3.0f}% (max {h['cpu_max']:3.0f}) iowait {h['iowait']:4.1f}% steal {h['steal']:4.1f}% disk util max {h['disk_util_max']:3.0f}% latency max {h['disk_await_max']:5.0f} ms  "
                           f"mem avail min {h['mem_avail_min']:5.0f} MB  runnable max {h['runq_max']:3.0f}  -> " + ("; ".join(r["limited_by"]) if r["limited_by"] else "nothing saturated"))
        print("\nfull per-second host data: /var/tmp/aliasbox-load-host.csv")
        json.dump(rows, open("/var/tmp/aliasbox-load-sim.json", "w"), indent=1)
        sys.exit(0)
    if REAL:
        print(f"REAL relay mode: {creds['RELAY_HOST']}:{creds['RELAY_PORT']} (certificate verified), sender {FROM}\n")
        print(f"== R1. latency probe: {probe} mails at 5/s, relay connections = default 20")
        stage("latency probe 5/s", "-workers", 5, "-rate", 5, "-count", probe)
        for conc in CONCS:
            reconf(ALIASBOX_RELAY_CONCURRENCY=str(conc))
            print(f"\n== R2. burst of {burst} mails into the queue, then watch the relay drain it: relay connections = {conc}")
            stage(f"burst {burst} mails, {conc} relay conns", "-workers", 20, "-count", burst)
        if rest >= 420:
            reconf(ALIASBOX_RELAY_CONCURRENCY=str(CONCS[-1]))
            print(f"\n== R3. sustained 84 mails/s (300,000/hour): {rest} mails (about {rest // 84} s), relay connections = {CONCS[-1]}")
            stage(f"sustain 84/s, {rest} mails, {CONCS[-1]} conns", "-workers", 20, "-rate", 84, "-count", rest)
        else:
            print("\n(budget too small for a sustained 84 mails/s run: skipped)")
        print("\n==== SUMMARY (real relay) ====")
        for r in rows:
            print(f"{r['stage']:40} sent {r['sent']:6}  accepted {r['rate']:5.0f}/s  failed {r['failed']}  lost {r['lost']}  deferred {r['deferred']}  bounced {r['bounced']}  queue peak {r['qpeak']:5}  drained {r['drain']:5.1f}s after the last mail")
        print(f"total mails sent to the relay in this run: {sum(r['sent'] for r in rows)}")
        json.dump(rows, open("/var/tmp/aliasbox-load-real.json", "w"), indent=1)
        sys.exit(0)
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
    print("\n== B. closed loop, a NEW connection for every mail (how many sending systems behave)")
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
    dump_samples()
    cleanup()
