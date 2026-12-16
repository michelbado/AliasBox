#!/usr/bin/env python3
"""Crash and restart tests (B-004): real Postfix (private instance) + AliasBox + a local relay, mail flowing the whole time.
Run as root:  python3 tools/pftest/crash.py [scenario ...]        (default: all; ALIASBOX_CRASH_SECS=25 seconds of traffic, ALIASBOX_CRASH_RATE=100 mails/s)

Scenarios: ab-restart (AliasBox stopped and started every few seconds), ab-kill9 (kill -9 instead), postfix-kill9 (every Postfix process killed with -9,
then Postfix started again), relay-kill9 (the relay dies for a while), everything-kill9 (all three at once, like a power cut without disk loss),
log-disk-full (the activity and access logs cannot be written, as on a full disk, while mail flows).

What must hold in every scenario (exact accounting by Message-ID, see tools/loadgen -ids and tools/fakerelay FAKERELAY_IDS):
  * every mail the gateway accepted (SMTP 250 after DATA) reaches the relay: nothing lost (a duplicate is allowed, a loss is not);
  * the sender only ever gets temporary errors (4xx) or a dropped connection, never a permanent refusal (5xx): a sending system must not conclude
    that a valid address is unknown because AliasBox was restarting;
  * nothing is bounced, the queue ends empty, AliasBox comes back healthy with its data and audit chain intact."""
import json, os, re, shutil, signal, subprocess, sys, threading, time, urllib.request, urllib.error, http.cookiejar

ROOT = os.path.realpath(os.path.join(os.path.dirname(__file__), "..", ".."))
P = "/var/tmp/aliasbox-crash"
SMTP, RELAY, HTTP, MAPP, POLP = 2543, 2644, 8084, 9041, 9042
PW = "a-Very-Long-Passw0rd!"
SECS = int(os.environ.get("ALIASBOX_CRASH_SECS", "25")); RATE = int(os.environ.get("ALIASBOX_CRASH_RATE", "100"))
ALL = ["ab-restart", "ab-kill9", "postfix-kill9", "relay-kill9", "everything-kill9", "log-disk-full"]
WANT = sys.argv[1:] or ALL
procs = {}

def sh(*a, **k): return subprocess.run(a, capture_output=True, text=True, **k)
env = dict(os.environ, ALIASBOX_2FA_REQUIRED_ROLES="none", ALIASBOX_DOMAINS="notify.maskdomain.local", ALIASBOX_HOSTNAME="mx.test.local", ALIASBOX_ENVELOPE_FROM="bounce@example.test",
           ALIASBOX_RELAY_HOST=f"127.0.0.1:{RELAY}", ALIASBOX_RELAY_TLS="none", ALIASBOX_MAIL_LOG=f"{P}/log/mail.log", ALIASBOX_DATA=f"{P}/ab/data",
           ALIASBOX_LOG_DIR=f"{P}/ab/log", ALIASBOX_COOKIE_SECURE="false", ALIASBOX_SMTP_CHECK=f"127.0.0.1:{SMTP}", ALIASBOX_POSTFIX_CONFIG_DIR=f"{P}/etc",
           ALIASBOX_HTTP_ADDR=f"127.0.0.1:{HTTP}", ALIASBOX_MAP_ADDR=f"127.0.0.1:{MAPP}", ALIASBOX_POLICY_ADDR=f"127.0.0.1:{POLP}")

jar = http.cookiejar.CookieJar(); op = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(jar))
def api(method, path, body=None, timeout=10):
    req = urllib.request.Request(f"http://127.0.0.1:{HTTP}{path}", method=method, data=json.dumps(body).encode() if body is not None else None,
                                 headers={"X-AliasBox": "1", "Content-Type": "application/json"})
    try:
        with op.open(req, timeout=timeout) as r: return r.status, r.read().decode()
    except urllib.error.HTTPError as e: return e.code, e.read().decode()
    except Exception as e: return 0, str(e)

def say(*a): print(*a, flush=True)

# ---------- the components ----------
def ab_up():
    return api("GET", "/healthz", timeout=2)[0] == 200
def start_ab():
    procs["ab"] = subprocess.Popen([f"{P}/aliasbox", "serve"], env=env, stdout=open(f"{P}/ab.log", "a"), stderr=subprocess.STDOUT, cwd=ROOT)
    t0 = time.time()
    while time.time() - t0 < 30:
        if procs["ab"].poll() is not None: return None
        if ab_up(): return time.time() - t0
        time.sleep(0.1)
    return None
def stop_ab(sig=signal.SIGTERM):
    p = procs.get("ab")
    if p and p.poll() is None:
        p.send_signal(sig)
        try: p.wait(15)
        except subprocess.TimeoutExpired: p.kill(); p.wait()
def start_relay(ids):
    e = dict(os.environ, FAKERELAY_QUIET="1", FAKERELAY_IDS=ids, FAKERELAY_DELAY="5ms")
    procs["relay"] = subprocess.Popen([f"{P}/fakerelay", f":{RELAY}"], env=e, stdout=open(f"{P}/relay.log", "a"), stderr=subprocess.STDOUT); time.sleep(0.4)
def kill_relay():
    p = procs.get("relay")
    if p and p.poll() is None: p.kill(); p.wait()
def pf_pids():
    try: master = int(open(f"{P}/queue/pid/master.pid").read().split()[0])
    except Exception: return []
    kids = []
    for d in os.listdir("/proc"):
        if d.isdigit():
            try:
                if int(open(f"/proc/{d}/stat").read().rsplit(")", 1)[1].split()[1]) == master: kids.append(int(d))
            except Exception: pass
    return kids + [master]
def pf_kill9():
    for pid in pf_pids():
        try: os.kill(pid, signal.SIGKILL)
        except ProcessLookupError: pass
    time.sleep(0.3)
def pf_start():
    sh("postfix", "-c", f"{P}/etc", "start")
    for _ in range(100):
        try:
            import socket; socket.create_connection(("127.0.0.1", SMTP), 1).close(); return
        except OSError: time.sleep(0.1)
def queue_depth():
    n = 0
    for q in ("incoming", "active", "deferred", "maildrop", "hold"):
        for _, _, fs in os.walk(f"{P}/queue/{q}"): n += len(fs)
    return n
def read_ids(f):
    try: return [l.strip() for l in open(f) if l.strip()]
    except FileNotFoundError: return []

# ---------- chaos ----------
def chaos_ab(sig, every=4.0, down=1.0):
    def run(stop):
        n = 0
        while not stop.wait(every):
            stop_ab(sig); n += 1
            time.sleep(down)
            start_ab()
        return n
    return run
def chaos_postfix(stop):
    for _ in range(2):
        if stop.wait(6): return
        pf_kill9(); time.sleep(1.0); pf_start()
def chaos_relay(stop):
    if stop.wait(5): return
    kill_relay(); stop.wait(8); start_relay(CUR["relay_ids"])
def chaos_all(stop):
    if stop.wait(6): return
    pf_kill9(); stop_ab(signal.SIGKILL); kill_relay(); time.sleep(2)
    start_relay(CUR["relay_ids"]); start_ab(); pf_start()
CUR = {}

def scenario(name, chaos, pre=None, post=None):
    say(f"\n== {name}")
    sent_f, got_f = f"{P}/sent-{name}.txt", f"{P}/got-{name}.txt"
    for f in (sent_f, got_f): open(f, "w").close()
    CUR["relay_ids"] = got_f
    kill_relay(); start_relay(got_f)
    for fn in (ab_up,): pass
    extra = pre() if pre else None
    off = os.path.getsize(f"{P}/log/mail.log") if os.path.exists(f"{P}/log/mail.log") else 0
    gen = subprocess.Popen([f"{P}/loadgen", "-addr", f"127.0.0.1:{SMTP}", "-workers", "20", "-rate", str(RATE), "-duration", f"{SECS}s", "-ids", sent_f],
                           stdout=subprocess.PIPE, text=True)
    stop = threading.Event(); res = {}
    th = threading.Thread(target=lambda: res.setdefault("chaos", chaos(stop)), daemon=True); th.start()
    out = gen.communicate()[0]; stop.set(); th.join(60)
    lg = json.loads(out)
    # put everything back, then let the queue drain on its own (no manual flush: this is what an operator would get)
    if not ab_up(): start_ab()
    if not pf_pids(): pf_start()
    if procs["relay"].poll() is not None: start_relay(got_f)
    t0 = time.time(); last, since = -1, time.time()
    while time.time() - t0 < 420:
        time.sleep(1); n = len(read_ids(got_f))
        if n != last: last, since = n, time.time()
        if queue_depth() == 0 and time.time() - since > 4: break
    drain = time.time() - t0
    sent, got = read_ids(sent_f), read_ids(got_f)
    lost = set(sent) - set(got); dups = len(got) - len(set(got))
    errs = lg["errors"]; perm = {k: v for k, v in errs.items() if re.match(r"smtp 5", k)}
    log = open(f"{P}/log/mail.log", errors="replace").read().encode()[off:].decode(errors="replace")
    bounced = len(re.findall(r"status=bounced", log))
    abtxt = open(f"{P}/ab.log", errors="replace").read()
    panics = len(re.findall(r"panic|fatal error|SQLITE_CORRUPT|database disk image is malformed", abtxt))
    code, vtxt = api("GET", "/api/v1/audit/verify"); verify = json.loads(vtxt) if code == 200 else {"error": vtxt[:100]}
    code, ctxt = api("GET", "/api/v1/clients?limit=1"); clients_ok = code == 200
    health = ab_up()
    problems = []
    if lost: problems.append(f"{len(lost)} accepted mails never reached the relay")
    if perm: problems.append(f"permanent refusals to the sender: {perm}")
    if bounced: problems.append(f"{bounced} mails bounced")
    if queue_depth(): problems.append(f"queue not empty ({queue_depth()})")
    if panics: problems.append("AliasBox logged a panic/corruption")
    if not health: problems.append("AliasBox not healthy at the end")
    if not clients_ok: problems.append("client API not working after the crashes")
    if not (verify.get("ok") or verify.get("valid") or verify.get("intact")): problems.append(f"audit chain check: {verify}")
    say(f"   traffic: {lg['sent']} accepted, {lg['failed']} not accepted {errs} | relay got {len(set(got))} distinct (duplicates {dups}) | drained {drain:.0f}s after the traffic ended")
    say(f"   bounced {bounced} | lost {len(lost)} | AliasBox panics {panics} | healthz {'ok' if health else 'DOWN'} | audit chain {json.dumps(verify)[:80]}")
    if post: problems += post(extra) or []
    say("   " + ("PASS" if not problems else "FAIL: " + "; ".join(problems)))
    return not problems

def full_files():
    d = time.strftime("%Y-%m-%d", time.gmtime())
    return [f"{P}/ab/log/activity-{d}.jsonl", f"{P}/ab/log/access-{d}.jsonl"]
def pre_diskfull():
    # mounting a small filesystem is not possible in every container, so today's activity and access logs are pointed at /dev/full:
    # every write fails with "no space left on device", exactly what a full disk does to them
    stop_ab()
    for f in full_files():
        try: os.remove(f)
        except FileNotFoundError: pass
        os.symlink("/dev/full", f)
    return start_ab()
def post_diskfull(started):
    say(f"   AliasBox started while its activity/access logs cannot be written: {'yes' if started else 'NO'}")
    problems = []
    code, txt = api("GET", "/api/v1/health")
    seen = ""
    if code == 200:
        for c in json.loads(txt).get("components", []):
            if c.get("name") == "logs": seen = c
            if "log" in c.get("name", "").lower() or c.get("status") in ("warn", "crit"):
                say(f"   health: {c.get('name')}: {c.get('status')} {str(c.get('detail', ''))[:140]}")
    if not (seen and seen.get("status") == "crit" and "could not be written" in seen.get("detail", "")): problems.append("health does not show that the activity log cannot be written")
    n = len(re.findall(r"activity log write failed", open(f"{P}/ab.log", errors="replace").read()))
    say(f"   AliasBox wrote {n} 'activity log write failed' warning(s) to its own log (at most one per 30 s)")
    if not n: problems.append("the failure was not reported in AliasBox's own log")
    stop_ab()
    for f in full_files():
        if os.path.islink(f): os.remove(f)
    start_ab()
    return problems

def cleanup():
    for k in ("ab", "relay"):
        p = procs.get(k)
        if p and p.poll() is None: p.kill()
    sh(os.path.join(ROOT, "tools/pftest/instance.sh"), "stop", P); time.sleep(1); shutil.rmtree(P, ignore_errors=True)

ok_all = True
try:
    sh(os.path.join(ROOT, "tools/pftest/instance.sh"), "stop", P); shutil.rmtree(P, ignore_errors=True)
    for d in ("ab/data", "ab/log", "log"): os.makedirs(f"{P}/{d}")
    for out, pkg in ((f"{P}/aliasbox", "."), (f"{P}/fakerelay", "./tools/fakerelay"), (f"{P}/loadgen", "./tools/loadgen")):
        r = sh("go", "build", "-o", out, pkg, cwd=ROOT); assert r.returncode == 0, r.stderr
    start_relay(f"{P}/got-setup.txt")
    assert start_ab() is not None, "AliasBox did not start"
    say(sh(os.path.join(ROOT, "tools/pftest/instance.sh"), "start", P, str(SMTP), env=env).stdout.strip().splitlines()[-1])
    pw0 = [l for l in open(f"{P}/ab.log") if "temporary password" in l][0].split()[-1]
    api("POST", "/api/v1/auth/login", {"username": "admin", "password": pw0}); api("POST", "/api/v1/me/password", {"current": pw0, "new": PW})
    api("POST", "/api/v1/sources", {"name": "loadgen", "cidrs": "127.0.0.1"})
    items = [{"ref": f"c{i:04d}", "name": f"Client {i}", "emails": [f"real{i}@email.local"], "aliases": [f"u{i:04d}"]} for i in range(1, 1001)]
    code, txt = api("POST", "/api/v1/clients/bulk", {"items": items}, timeout=60); assert code == 200, txt
    say(f"crash tests: {RATE} mails/s for {SECS} s per scenario, 1000 clients; scenarios: {', '.join(WANT)}")
    table = {"ab-restart": (chaos_ab(signal.SIGTERM), None, None), "ab-kill9": (chaos_ab(signal.SIGKILL), None, None), "postfix-kill9": (chaos_postfix, None, None),
             "relay-kill9": (chaos_relay, None, None), "everything-kill9": (chaos_all, None, None),
             "log-disk-full": (lambda stop: stop.wait(SECS), pre_diskfull, post_diskfull)}
    for n in WANT:
        c, pre, post = table[n]
        ok_all &= scenario(n, c, pre, post)
    say("\n" + ("ALL SCENARIOS PASSED" if ok_all else "SOME SCENARIOS FAILED"))
finally:
    cleanup()
sys.exit(0 if ok_all else 1)
