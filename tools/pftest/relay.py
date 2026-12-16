#!/usr/bin/env python3
"""Real-relay test (BACKLOG B-002): sending system -> real Postfix (private instance) -> AliasBox -> a REAL SMTP relay (any provider).
Credentials come from secrets/relay.env (gitignored): RELAY_HOST, RELAY_PORT, RELAY_USER, RELAY_PASS (RELAY_USER/RELAY_PASS may be empty for a relay that allow-lists by IP).
Only generic sample addresses are used. Use a SANDBOX/test account of your provider if it has one (accepts mail but delivers nothing).
Run as root:  python3 tools/pftest/relay.py [count]      (count = messages to send, default 1)
Env overrides: MASK_DOMAIN (default notify.maskdomain.local), MASK_ALIAS (local part of the masked address, default mask1), SHOW=1 (hold the message in the Postfix queue first, print the exact message and envelope, then release it), TEST_FROM (From header of the test mail, default = the SMTP user; its domain must be verified at the relay), ALIASBOX_ENVELOPE_FROM (default = the SMTP user), ALIASBOX_RELAY_TLS (verify|encrypt, default verify), RCPT_REAL (destination)."""
import json, os, re, shutil, signal, smtplib, subprocess, sys, time, urllib.request, urllib.error, http.cookiejar

ROOT = os.path.realpath(os.path.join(os.path.dirname(__file__), "..", ".."))
P = "/var/tmp/aliasbox-relay"
SMTP, HTTP, MAPP, POLP = 2529, 8082, 9021, 9022
PW = "a-Very-Long-Passw0rd!"
N = int(sys.argv[1]) if len(sys.argv) > 1 else 1
procs, fails = [], []

def check(name, cond, extra=""):
    print(("PASS  " if cond else "FAIL  ") + name + (("  -> " + str(extra)) if (extra and not cond) else ""))
    if not cond: fails.append(name)

def sh(*a, **k): return subprocess.run(a, capture_output=True, text=True, **k)

try:
    creds = dict(l.strip().split("=", 1) for l in open(os.path.join(ROOT, "secrets", "relay.env")) if "=" in l and not l.startswith("#"))
except FileNotFoundError:
    sys.exit("secrets/relay.env not found (RELAY_HOST, RELAY_PORT, RELAY_USER, RELAY_PASS)")
REAL = os.environ.get("RCPT_REAL", "real1@email.local")
# Most relays only accept senders they have verified: some check the From HEADER, some the envelope sender, some both.
# Use an address of a domain/sender verified at your relay (default: the relay login, which is usually an e-mail address).
FROM = os.environ.get("TEST_FROM", creds["RELAY_USER"])
MASK_DOMAIN = os.environ.get("MASK_DOMAIN", "notify.maskdomain.local")
MASK_ALIAS = os.environ.get("MASK_ALIAS", "mask1")
MASK = f"{MASK_ALIAS}@{MASK_DOMAIN}"
SHOW = os.environ.get("SHOW") == "1"
env = dict(os.environ, ALIASBOX_2FA_REQUIRED_ROLES="none", ALIASBOX_DOMAINS=os.environ.get("MASK_DOMAIN", "notify.maskdomain.local"), ALIASBOX_HOSTNAME="mx.test.local",
           ALIASBOX_ENVELOPE_FROM=os.environ.get("ALIASBOX_ENVELOPE_FROM", creds["RELAY_USER"]),
           ALIASBOX_RELAY_HOST=f'{creds["RELAY_HOST"]}:{creds["RELAY_PORT"]}', ALIASBOX_RELAY_USER=creds["RELAY_USER"], ALIASBOX_RELAY_PASS=creds["RELAY_PASS"],
           ALIASBOX_RELAY_TLS=os.environ.get("ALIASBOX_RELAY_TLS", "verify"),
           ALIASBOX_MAIL_LOG=f"{P}/log/mail.log", ALIASBOX_DATA=f"{P}/ab/data", ALIASBOX_LOG_DIR=f"{P}/ab/log", ALIASBOX_COOKIE_SECURE="false",
           ALIASBOX_SMTP_CHECK=f"127.0.0.1:{SMTP}", ALIASBOX_POSTFIX_CONFIG_DIR=f"{P}/etc", ALIASBOX_HTTP_ADDR=f"127.0.0.1:{HTTP}",
           ALIASBOX_MAP_ADDR=f"127.0.0.1:{MAPP}", ALIASBOX_POLICY_ADDR=f"127.0.0.1:{POLP}")

jar = http.cookiejar.CookieJar()
op = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(jar))
def api(method, path, body=None):
    req = urllib.request.Request(f"http://127.0.0.1:{HTTP}/api/v1{path}", method=method,
        data=json.dumps(body).encode() if body is not None else None, headers={"X-AliasBox": "1", "Content-Type": "application/json"})
    try:
        with op.open(req, timeout=30) as r: return r.status, json.loads(r.read() or b"{}")
    except urllib.error.HTTPError as e: return e.code, json.loads(e.read() or b"{}")

def cleanup():
    for p in procs:
        try: p.send_signal(signal.SIGTERM)
        except Exception: pass
    sh(os.path.join(ROOT, "tools/pftest/instance.sh"), "stop", P)
    time.sleep(1); shutil.rmtree(P, ignore_errors=True)   # also removes the instance's sasl_passwd

try:
    sh(os.path.join(ROOT, "tools/pftest/instance.sh"), "stop", P); shutil.rmtree(P, ignore_errors=True)
    for d in ("ab/data", "ab/log", "log"): os.makedirs(f"{P}/{d}")
    r = sh("go", "build", "-o", f"{P}/aliasbox", ".", cwd=ROOT); assert r.returncode == 0, r.stderr
    ab = subprocess.Popen([f"{P}/aliasbox", "serve"], env=env, stdout=open(f"{P}/ab.log", "w"), stderr=subprocess.STDOUT, cwd=ROOT); procs.append(ab)
    time.sleep(1.2)
    r = sh(os.path.join(ROOT, "tools/pftest/instance.sh"), "start", P, str(SMTP), env=env); print(r.stdout.strip().splitlines()[-1] if r.stdout.strip() else r.stderr[-300:])
    pw0 = [l for l in open(f"{P}/ab.log") if "temporary password" in l][0].split()[-1]
    check("admin login", api("POST", "/auth/login", {"username": "admin", "password": pw0})[0] == 200)
    api("POST", "/me/password", {"current": pw0, "new": PW})
    check("source 127.0.0.1 added", api("POST", "/sources", {"name": "test-sender", "cidrs": "127.0.0.1"})[0] == 200)
    check("client with one mask and one destination", api("POST", "/clients", {"ref": "123", "name": "T", "emails": [REAL], "aliases": [MASK_ALIAS]})[0] == 200)
    time.sleep(0.5)
    if SHOW: sh("postconf", "-c", f"{P}/etc", "-e", "defer_transports=smtp"); sh("postfix", "-c", f"{P}/etc", "reload"); time.sleep(1)
    t0 = time.time(); sent = 0; stamp = time.strftime("%Y-%m-%d %H:%M:%S UTC", time.gmtime())
    for i in range(N):
        s = smtplib.SMTP("127.0.0.1", SMTP, timeout=20)
        s.sendmail(FROM, [MASK],
                   f"From: {FROM}\r\nTo: {MASK}\r\nSubject: AliasBox relay test {i} ({stamp})\r\nMessage-ID: <relaytest-{i}-{int(time.time())}@{FROM.split('@')[1]}>\r\n\r\n"
                   f"Hello,\r\n\r\nThis is test message {i} sent through AliasBox at {stamp}.\r\n"
                   f"The sending system addressed it to the masked address {MASK}; AliasBox resolved that to the client's real address and handed it to the relay.\r\n")
        s.quit(); sent += 1
    if SHOW:
        time.sleep(2)
        ids = re.findall(r"^([0-9A-F]{8,}) ", sh("postqueue", "-c", f"{P}/etc", "-p").stdout, re.M)
        print("\n--- held in the Postfix queue (exactly what will be relayed) ---")
        for qid in ids[:N]: print(sh("postcat", "-c", f"{P}/etc", "-q", qid).stdout.strip()[:1800])
        sh("postconf", "-c", f"{P}/etc", "-e", "defer_transports="); sh("postfix", "-c", f"{P}/etc", "reload"); sh("postqueue", "-c", f"{P}/etc", "-f")
    check(f"{sent} message(s) accepted by Postfix (250)", sent == N)
    log = lambda: open(f"{P}/log/mail.log").read() if os.path.exists(f"{P}/log/mail.log") else ""
    def outcome():
        L = [l for l in log().splitlines() if "postfix/smtp[" in l and "status=" in l]
        return L
    t = time.time()
    while time.time() - t < 90 and len(outcome()) < N: time.sleep(0.5)
    L = outcome()
    print("\n--- Postfix delivery lines (relay answers) ---")
    for l in L[:10]: print(re.sub(r"^\S+ \S+ \S+ ", "", l))
    sentok = [l for l in L if "status=sent" in l]
    check("relay accepted every message (status=sent)", len(sentok) == N, f"{len(sentok)}/{N}")
    check("delivered via the configured relay host", all(creds["RELAY_HOST"] in l for l in sentok) and bool(sentok))
    check("relay answered 250", all(" 250 " in l or "(250" in l for l in sentok) and bool(sentok))
    full = log()
    want_tls = "Verified TLS connection established" if env["ALIASBOX_RELAY_TLS"] == "verify" else "TLS connection established"
    check("TLS to the relay (certificate verified when RELAY_TLS=verify, the default)", want_tls in full, [l for l in full.splitlines() if "TLS" in l][:2])
    print("TLS to the relay:", [re.sub(r"^\S+ \S+ \S+ ", "", l) for l in full.splitlines() if "TLS connection established" in l][:1])
    check("no SASL authentication failure", "SASL authentication failed" not in full and "No worthy mechs" not in full, [l for l in full.splitlines() if "SASL" in l][:2])
    check("envelope sender rewritten to the configured sender", f"from=<{env['ALIASBOX_ENVELOPE_FROM']}>" in full)
    check("the relay password is not in any log", creds["RELAY_PASS"] not in full and creds["RELAY_PASS"] not in open(f"{P}/ab.log").read())
    print(f"\nelapsed {time.time()-t0:.1f}s for {N} message(s)")
finally:
    cleanup()
print("\n%d check(s) failed" % len(fails) if fails else "\nALL CHECKS PASSED")
sys.exit(1 if fails else 0)
