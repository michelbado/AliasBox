#!/usr/bin/env python3
"""SMTP login (B-019) end to end: real Postfix (private instance) + AliasBox + a real Dovecot (auth only, deploy/dovecot-auth.sh) + a fake relay.
Run as root:  python3 tools/pftest/auth.py        (needs postfix and dovecot-core installed; the stock dovecot service is not touched)
Checks the login itself (STARTTLS first, wrong password, no login, a source that was disabled or lost its login), that IP-based
sources keep working, the Postfix attempt limit, and measures what a login costs per mail (new connection per mail vs. reused connection).
AUTH_DOVECOT_CHROOT=<dir> runs another Dovecot version inside a Debian root built by tools/pftest/mkdovecotroot.sh (e.g. bookworm = Dovecot 2.3).
Ports: SMTP 2547, HTTP 8085, MAP 9051, POLICY 9052, RELAY 2648; directory /var/tmp/aliasbox-auth."""
import json, os, shutil, signal, smtplib, ssl, subprocess, sys, threading, time, urllib.request, urllib.error, http.cookiejar

ROOT = os.path.realpath(os.path.join(os.path.dirname(__file__), "..", ".."))
P = "/var/tmp/aliasbox-auth"
SMTP, RELAY, HTTP, MAPP, POLP = 2547, 2648, 8085, 9051, 9052
PW = "a-Very-Long-Passw0rd!"
procs, fails = [], []

def check(name, cond, extra=""):
    print(("PASS  " if cond else "FAIL  ") + name + (("  -> " + str(extra)) if (extra and not cond) else ""), flush=True)
    if not cond: fails.append(name)
def sh(*a, **k): return subprocess.run(a, capture_output=True, text=True, **k)

# AUTH_DOVECOT_CHROOT=<dir made by tools/pftest/mkdovecotroot.sh>: run another Dovecot version (e.g. 2.3 from Debian 12) inside that root instead of this host's
CH = os.environ.get("AUTH_DOVECOT_CHROOT", "").rstrip("/")
SOCK_IN, PLIST_IN = "/srv/auth/auth", "/srv/auth/smtp-users"
SOCK = CH + SOCK_IN if CH else f"{P}/dovecot-auth"; PLIST = CH + PLIST_IN if CH else f"{P}/ab/auth/smtp-users"
env = dict(os.environ, ALIASBOX_2FA_REQUIRED_ROLES="none", ALIASBOX_DOMAINS="notify.maskdomain.local", ALIASBOX_HOSTNAME="mx.test.local", ALIASBOX_ENVELOPE_FROM="bounce@example.test",
           ALIASBOX_RELAY_HOST=f"127.0.0.1:{RELAY}", ALIASBOX_RELAY_TLS="none", ALIASBOX_MAIL_LOG=f"{P}/log/mail.log", ALIASBOX_DATA=f"{P}/ab/data", ALIASBOX_LOG_DIR=f"{P}/ab/log",
           ALIASBOX_COOKIE_SECURE="false", ALIASBOX_SMTP_CHECK=f"127.0.0.1:{SMTP}", ALIASBOX_POSTFIX_CONFIG_DIR=f"{P}/etc", ALIASBOX_HTTP_ADDR=f"127.0.0.1:{HTTP}",
           ALIASBOX_MAP_ADDR=f"127.0.0.1:{MAPP}", ALIASBOX_POLICY_ADDR=f"127.0.0.1:{POLP}", ALIASBOX_SMTP_TLS="may", ALIASBOX_SMTP_TLS_CERT=f"{P}/tls/cert.pem", ALIASBOX_SMTP_TLS_KEY=f"{P}/tls/key.pem",
           ALIASBOX_SMTP_AUTH="true", ALIASBOX_SMTP_AUTH_FILE=PLIST, ALIASBOX_SMTP_AUTH_SOCKET=SOCK, ALIASBOX_SMTP_AUTH_RATE="0", ALIASBOX_SMTP_AUTH_CACHE_TTL="3",
           ALIASBOX_DOVECOT_RUN=f"{P}/dovecot-run", ALIASBOX_DOVECOT_AUTH_USER="root", ALIASBOX_SMTP_AUTH_GROUP="")
jar = http.cookiejar.CookieJar(); op = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(jar))
def api(method, path, body=None):
    req = urllib.request.Request(f"http://127.0.0.1:{HTTP}/api/v1{path}", method=method, data=json.dumps(body).encode() if body is not None else None,
                                 headers={"X-AliasBox": "1", "Content-Type": "application/json"})
    try:
        with op.open(req, timeout=30) as r: return r.status, json.loads(r.read() or b"{}")
    except urllib.error.HTTPError as e: return e.code, json.loads(e.read() or b"{}")
def relay_lines():
    try: return [l for l in open(f"{P}/relay.log") if l.startswith("RELAY")]
    except FileNotFoundError: return []
def wait(cond, secs=30):
    t = time.time()
    while time.time() - t < secs:
        if cond(): return True
        time.sleep(0.2)
    return False

CTX = ssl.create_default_context(); CTX.check_hostname = False; CTX.verify_mode = ssl.CERT_NONE
MSG = "From: p@trading.example\r\nTo: 123@notify.maskdomain.local\r\nSubject: %s\r\n\r\nbody\r\n"
def send(subj, user=None, pw=None, tls=True, port=SMTP):
    """returns (code, text): 250 when accepted; 535 wrong password; the RCPT code when refused"""
    try: s = smtplib.SMTP("127.0.0.1", port, timeout=20)
    except smtplib.SMTPConnectError as e: return e.smtp_code, e.smtp_error.decode()
    try:
        s.ehlo()
        if tls: s.starttls(context=CTX); s.ehlo()
        if user:
            try: s.login(user, pw)
            except smtplib.SMTPAuthenticationError as e: return e.smtp_code, e.smtp_error.decode()
            except smtplib.SMTPNotSupportedError: return -1, "AUTH not offered"
        try: s.sendmail("p@trading.example", ["123@notify.maskdomain.local"], MSG % subj); return 250, ""
        except smtplib.SMTPRecipientsRefused as e: r = list(e.recipients.values())[0]; return r[0], r[1].decode()
    except smtplib.SMTPServerDisconnected as e: return 421, str(e)
    finally:
        try: s.quit()
        except Exception: pass

def dovecot_cpu():
    """user+system CPU seconds of Dovecot's master and every child (auth, log, ...)"""
    root = DOVE["p"].pid if DOVE else 0
    kids, tot = {root}, 0.0
    stats = {}
    for d in os.listdir("/proc"):
        if d.isdigit():
            try: f = open(f"/proc/{d}/stat").read().rsplit(")", 1)[1].split(); stats[int(d)] = (int(f[1]), int(f[11]) + int(f[12]))
            except Exception: pass
    grew = True
    while grew:
        grew = False
        for pid, (ppid, _) in stats.items():
            if ppid in kids and pid not in kids: kids.add(pid); grew = True
    return sum(stats[p][1] for p in kids if p in stats) / os.sysconf("SC_CLK_TCK")
DOVE = {}

def burst(n, threads, one_connection_per_mail, user=None, pw=None, tls=True):
    ok, errs = [0], []
    def w():
        if one_connection_per_mail:
            for i in range(n // threads):
                c, t = send("perf", user, pw, tls)
                if c == 250: ok[0] += 1
                else: errs.append((c, t))
        else:
            s = smtplib.SMTP("127.0.0.1", SMTP, timeout=30); s.ehlo()
            if tls: s.starttls(context=CTX); s.ehlo()
            if user: s.login(user, pw)
            for i in range(n // threads):
                try: s.sendmail("p@trading.example", ["123@notify.maskdomain.local"], MSG % "perf"); ok[0] += 1
                except Exception as e: errs.append(repr(e))
            s.quit()
    cpu0, t0 = dovecot_cpu(), time.time()
    th = [threading.Thread(target=w) for _ in range(threads)]; [x.start() for x in th]; [x.join() for x in th]
    dt = time.time() - t0
    return ok[0], errs, dt, dovecot_cpu() - cpu0

def cleanup():
    for p in procs:
        try: p.send_signal(signal.SIGTERM)
        except Exception: pass
    sh(os.path.join(ROOT, "tools/pftest/instance.sh"), "stop", P)

try:
    if not shutil.which("dovecot"): print("dovecot is not installed (apt install dovecot-core): skipping"); sys.exit(0)
    sh(os.path.join(ROOT, "tools/pftest/instance.sh"), "stop", P)
    shutil.rmtree(P, ignore_errors=True)
    for d in ("ab/data", "ab/log", "ab/auth", "log", "tls"): os.makedirs(f"{P}/{d}")
    r = sh("openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "2", "-subj", "/CN=mx.test.local", "-keyout", f"{P}/tls/key.pem", "-out", f"{P}/tls/cert.pem"); assert r.returncode == 0, r.stderr
    for out, pkg in ((f"{P}/aliasbox", "."), (f"{P}/fakerelay", "./tools/fakerelay")):
        r = sh("go", "build", "-o", out, pkg, cwd=ROOT); assert r.returncode == 0, r.stderr
    procs.append(subprocess.Popen([f"{P}/fakerelay", f":{RELAY}"], stdout=open(f"{P}/relay.log", "a"), stderr=subprocess.STDOUT)); time.sleep(0.4)
    procs.append(subprocess.Popen([f"{P}/aliasbox", "serve"], env=env, stdout=open(f"{P}/ab.log", "w"), stderr=subprocess.STDOUT, cwd=ROOT)); time.sleep(1.2)
    if CH:
        for d in ("srv/auth", "run", "dev"): os.makedirs(f"{CH}/{d}", exist_ok=True)
        for d in ("", "srv", "srv/auth"): os.chmod(f"{CH}/{d}".rstrip("/"), 0o755)   # the postfix user must be able to reach the socket inside
        open(f"{CH}/dev/null", "a").close(); os.chmod(f"{CH}/dev/null", 0o666)
        if os.path.lexists(f"{CH}/dev/urandom"): os.remove(f"{CH}/dev/urandom")
        os.mkfifo(f"{CH}/dev/urandom", 0o666)      # mknod/mount are not possible here: a fifo fed with random bytes stands in for /dev/urandom
        if os.path.lexists(f"{CH}/dev/random"): os.remove(f"{CH}/dev/random")
        os.symlink("urandom", f"{CH}/dev/random")
        procs.append(subprocess.Popen(["sh", "-c", f"while true; do head -c 1048576 /dev/urandom; done > {CH}/dev/urandom"], stderr=subprocess.DEVNULL))
        shutil.copy(os.path.join(ROOT, "deploy/dovecot-auth.sh"), f"{CH}/dovecot-auth.sh")
        r = sh("chroot", CH, "env", f"ALIASBOX_SMTP_AUTH_FILE={PLIST_IN}", f"ALIASBOX_SMTP_AUTH_SOCKET={SOCK_IN}", "ALIASBOX_DOVECOT_RUN=/run/aliasbox-auth", "ALIASBOX_DOVECOT_AUTH_USER=root",
               "ALIASBOX_DOVECOT_SOCKET_USER=root", "ALIASBOX_DOVECOT_SOCKET_GROUP=root", "ALIASBOX_DOVECOT_SOCKET_MODE=0666", "ALIASBOX_SMTP_AUTH_CACHE_TTL=3", "bash", "/dovecot-auth.sh", "/dovecot.conf")
        dcmd = ["chroot", CH, "dovecot", "-F", "-c", "/dovecot.conf"]
        dver = sh("chroot", CH, "dovecot", "--version").stdout.split()[0]
    else:
        r = sh(os.path.join(ROOT, "deploy/dovecot-auth.sh"), f"{P}/dovecot.conf", env=env)
        dcmd = ["dovecot", "-F", "-c", f"{P}/dovecot.conf"]; dver = sh("dovecot", "--version").stdout.split()[0]
    print(f"INFO  Dovecot {dver}" + (f" (in {CH})" if CH else " (this host)"), flush=True)
    check(f"Dovecot {dver}: configuration generated by deploy/dovecot-auth.sh and accepted by doveconf", r.returncode == 0, r.stderr + r.stdout)
    DOVE["p"] = subprocess.Popen(dcmd, stdout=open(f"{P}/dovecot.log", "w"), stderr=subprocess.STDOUT); procs.append(DOVE["p"])
    check("Dovecot auth socket is up", wait(lambda: os.path.exists(SOCK), 10), open(f"{P}/dovecot.log").read()[-600:])
    r = sh(os.path.join(ROOT, "tools/pftest/instance.sh"), "start", P, str(SMTP), env=env); print(r.stdout.strip().splitlines()[-1] if r.stdout.strip() else r.stderr[-300:])
    pw0 = [l for l in open(f"{P}/ab.log") if "temporary password" in l][0].split()[-1]
    api("POST", "/auth/login", {"username": "admin", "password": pw0}); api("POST", "/me/password", {"current": pw0, "new": PW})
    api("POST", "/clients", {"ref": "123", "name": "T", "emails": ["real1@email.local"], "aliases": ["123"]})
    _, s1 = api("POST", "/sources", {"name": "roaming-sender", "cidrs": "10.99.0.0/24"})   # 127.0.0.1 (this test) is NOT in any source
    code, cred = api("POST", f"/sources/{s1['id']}/login")
    check("a login is created for the source (password shown once)", code == 200 and len(cred.get("password", "")) == 32, cred)
    user, pw = cred["user"], cred["password"]
    check("the password list reaches Dovecot's file (hash only, mode 640)", os.path.exists(PLIST) and pw not in open(PLIST).read() and user in open(PLIST).read() and oct(os.stat(PLIST).st_mode & 0o777) == "0o640")
    time.sleep(0.5)

    # --- who gets in
    c, t = send("nologin")
    check("an address that is in no source and does not log in is refused (550)", c == 550, (c, t))
    s = smtplib.SMTP("127.0.0.1", SMTP, timeout=20); s.ehlo(); clear = "auth" in s.esmtp_features; s.starttls(context=CTX); s.ehlo(); tlsfeat = s.esmtp_features; s.quit()
    check("AUTH is offered only after STARTTLS, never in clear text", not clear and "auth" in tlsfeat, (clear, tlsfeat.get("auth")))
    n0 = len(relay_lines()); c, t = send("withlogin", user, pw)
    check("a sending system that logs in is accepted from an address no source lists", c == 250, (c, t))
    check("...and the mail reaches the relay for the real address", wait(lambda: any("real1@email.local" in l for l in relay_lines()[n0:]), 20), relay_lines()[-2:])
    time.sleep(15)   # an idle connection between Postfix and Dovecot must not break the next login
    c, t = send("afteridle", user, pw)
    check("a login still works after the connection to Dovecot sat idle for 15 s", c == 250, (c, t))
    code, hs = api("GET", "/health"); sa = [x for x in hs.get("components", []) if x["name"] == "smtp_auth"]
    check("health shows the login service as ok", sa and sa[0]["status"] == "ok", sa)

    # --- IP-based sources keep working with no login
    _, s2 = api("POST", "/sources", {"name": "ip-sender", "cidrs": "127.0.0.1"}); time.sleep(0.5)
    c, t = send("iponly", tls=False)
    check("an IP-based source still sends without any login, even in clear text", c == 250, (c, t))
    api("PATCH", f"/sources/{s2['id']}", {"disabled": True}); time.sleep(0.5)

    # --- revocation: refused at once by the policy even while Dovecot still remembers the password (cache)
    api("PATCH", f"/sources/{s1['id']}", {"disabled": True}); time.sleep(0.5)
    c, t = send("disabled", user, pw)
    check("a disabled source is refused at once (Dovecot drops the user, and the policy would refuse a cached login with 550)", c in (535, 550), (c, t))
    api("PATCH", f"/sources/{s1['id']}", {"disabled": False}); time.sleep(0.5)
    check("enabled again: works again", send("again", user, pw)[0] == 250)
    code, cred2 = api("POST", f"/sources/{s1['id']}/login"); pw2, user2 = cred2["password"], cred2["user"]; time.sleep(0.5)
    check("a rotation gives a new user name and password", user2 != user and pw2 != pw, (user, user2))
    c, t = send("old", user, pw)
    check("after a rotation the old login stops at once, on any Dovecot version (the user name changed, the policy refuses it)", c in (535, 550), (c, t))
    check("...and the new login works", send("new", user2, pw2)[0] == 250)
    user, pw = user2, pw2
    api("DELETE", f"/sources/{s1['id']}/login"); time.sleep(0.5)
    c, t = send("removed", user, pw)
    check("a removed login is refused at once", c in (535, 550), (c, t))
    code, cred3 = api("POST", f"/sources/{s1['id']}/login"); user, pw = cred3["user"], cred3["password"]; time.sleep(0.5)

    # --- wrong credentials (Dovecot slows repeated failures from one address on purpose, so these come after the checks above)
    c, t = send("badpw", user, "x" * 32)
    check("a wrong password is answered 535", c == 535, (c, t))
    c, t = send("noone", "src-77-nobody", pw)
    check("an unknown user name is refused (535; 454 when Dovecot's growing failure delay outlasts Postfix's wait)", c in (535, 454), (c, t))

    # --- attack protection: Postfix limits attempts per client address
    sh("postconf", "-c", f"{P}/etc", "-e", "smtpd_client_event_limit_exceptions=", "smtpd_client_auth_rate_limit=20"); sh("postfix", "-c", f"{P}/etc", "reload"); time.sleep(1.5)   # this test connects from loopback, which Postfix exempts from its rate limits by default
    res = []
    def brute():
        for _ in range(6): res.append(send("brute", user, "y" * 32)[0])
    th = [threading.Thread(target=brute) for _ in range(20)]; [x.start() for x in th]; [x.join() for x in th]
    check("many failed logins from one address are cut off by Postfix (421/450) instead of all being tried", any(c in (421, 450, 454) for c in res) and res.count(535) < len(res), sorted(set(res)) + [res.count(535), len(res)])
    sh("postconf", "-c", f"{P}/etc", "-e", "smtpd_client_auth_rate_limit=0"); sh("postfix", "-c", f"{P}/etc", "reload"); time.sleep(1.5)   # the optional Postfix limit is off again; only Dovecot's own failure delays are left
    t0 = time.time(); c, t = send("goodafterfail", user, pw); lat = time.time() - t0
    check("a correct login right after 120 failures from the same address still works", c == 250, (c, t, round(lat, 1)))
    print(f"INFO  that login took {lat:.1f} s", flush=True)
    time.sleep(65)   # the optional limit is off again; also let Dovecot's failure penalty for this address fade

    # --- cost of a login
    api("PATCH", f"/sources/{s2['id']}", {"disabled": False}); time.sleep(0.5)
    N, T = 400, 8
    print(f"INFO  measuring {N} mails each, {T} parallel senders, this machine", flush=True)
    rows = []
    for label, kw in (("IP only, new connection per mail, no TLS", dict(one_connection_per_mail=True, tls=False)),
                      ("STARTTLS, new connection per mail", dict(one_connection_per_mail=True, tls=True)),
                      ("STARTTLS + login, new connection per mail", dict(one_connection_per_mail=True, tls=True, user=user, pw=pw)),
                      ("STARTTLS + login, connection reused", dict(one_connection_per_mail=False, tls=True, user=user, pw=pw))):
        ok, errs, dt, cpu = burst(N, T, kw.pop("one_connection_per_mail"), **kw)
        rows.append((label, ok, dt, cpu, errs))
        print(f"INFO  {label:46} {ok:4d} ok  {ok/dt:6.0f} mails/s   Dovecot CPU {cpu:5.2f}s ({cpu/max(ok,1)*1000:.2f} ms per mail)", flush=True)
    check("every measured mail was accepted", all(r[1] == N for r in rows), [(r[0], r[1], r[4][:2]) for r in rows])
    per_login_ms = rows[2][3] / max(rows[2][1], 1) * 1000
    check("a login costs under 5 ms of Dovecot CPU per mail even with a new connection each time", per_login_ms < 5, f"{per_login_ms:.2f} ms")
    ok, v = api("GET", "/audit/verify"); check("admin audit chain intact", v.get("ok") is True, v)
    with open(f"{P}/ab.log") as f: leaked = pw in f.read() or pw2 in open(f"{P}/dovecot.log").read()
    check("no password in the AliasBox or Dovecot log", not leaked)
finally:
    cleanup()
print("\n%d check(s) failed" % len(fails) if fails else "\nALL CHECKS PASSED")
sys.exit(1 if fails else 0)
