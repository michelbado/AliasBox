#!/usr/bin/env python3
"""End-to-end regression test: real Postfix (private instance) + AliasBox + fake relay.
Run as root:  python3 tools/pftest/e2e.py            (needs: go build ok, postfix + ripgrep installed)
Prints one line per check; exit code 1 if any fails."""
import json, os, re, shutil, signal, smtplib, subprocess, sys, threading, time, urllib.request, urllib.error, http.cookiejar

ROOT = os.path.realpath(os.path.join(os.path.dirname(__file__), "..", ".."))
P = "/var/tmp/aliasbox-e2e"          # must be traversable by the 'postfix' user (not /tmp/claude-*)
SMTP, RELAY, HTTP, SMTPS = 2525, 2626, 8080, 2535   # SMTPS = the implicit-TLS ("SSL on connect") listener
PW = "a-Very-Long-Passw0rd!"
procs, fails = [], []

def check(name, cond, extra=""):
    print(("PASS  " if cond else "FAIL  ") + name + (("  -> " + str(extra)) if (extra and not cond) else ""))
    if not cond: fails.append(name)

def sh(*a, **k): return subprocess.run(a, capture_output=True, text=True, **k)

env = dict(os.environ, ALIASBOX_2FA_REQUIRED_ROLES="none", ALIASBOX_DOMAINS="notify.maskdomain.local,alt.maskdomain.local", ALIASBOX_HOSTNAME="mx.test.local",
           ALIASBOX_ENVELOPE_FROM="bounce@example.test", ALIASBOX_RELAY_HOST=f"127.0.0.1:{RELAY}", ALIASBOX_RELAY_TLS="none",
           ALIASBOX_MAIL_LOG=f"{P}/log/mail.log", ALIASBOX_DATA=f"{P}/ab/data", ALIASBOX_LOG_DIR=f"{P}/ab/log",
           ALIASBOX_COOKIE_SECURE="false", ALIASBOX_SMTPS_PORT=f"127.0.0.1:{SMTPS}", ALIASBOX_SMTP_TLS_CERT=f"{P}/tls/cert.pem", ALIASBOX_SMTP_TLS_KEY=f"{P}/tls/key.pem", ALIASBOX_SMTP_CHECK=f"127.0.0.1:{SMTP}", ALIASBOX_POSTFIX_CONFIG_DIR=f"{P}/etc", ALIASBOX_HTTP_ADDR=f"127.0.0.1:{HTTP}")

def start_relay():
    f = open(f"{P}/relay.log", "a")
    p = subprocess.Popen([f"{P}/fakerelay", f":{RELAY}"], stdout=f, stderr=f)
    procs.append(p); time.sleep(0.4); return p

def relay_lines():
    try: return [l for l in open(f"{P}/relay.log") if l.startswith("RELAY")]
    except FileNotFoundError: return []

jar = http.cookiejar.CookieJar()
op = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(jar))
def api(method, path, body=None):
    req = urllib.request.Request(f"http://127.0.0.1:{HTTP}/api/v1{path}", method=method,
        data=json.dumps(body).encode() if body is not None else None, headers={"X-AliasBox": "1", "Content-Type": "application/json"})
    try:
        with op.open(req, timeout=60) as r: return r.status, json.loads(r.read() or b"{}")
    except urllib.error.HTTPError as e: return e.code, json.loads(e.read() or b"{}")

def send(rcpts, subj="hi", sender="alerts@trading.example", port=SMTP):
    try:
        s = smtplib.SMTP("127.0.0.1", port, timeout=20)
    except smtplib.SMTPConnectError as e:   # refused right at connect (client not allowed)
        return e.smtp_code, e.smtp_error.decode()
    try:
        s.sendmail(sender, rcpts if isinstance(rcpts, list) else [rcpts],
            f"From: {sender}\r\nTo: {', '.join(rcpts) if isinstance(rcpts, list) else rcpts}\r\nSubject: {subj}\r\nMessage-ID: <{subj}-{time.time()}@t.example>\r\n\r\nbody\r\n")
        return 250, ""
    except smtplib.SMTPRecipientsRefused as e: return list(e.recipients.values())[0][0], list(e.recipients.values())[0][1].decode()
    finally:
        try: s.quit()
        except Exception: pass

def wait(cond, secs=30):
    t = time.time()
    while time.time() - t < secs:
        if cond(): return True
        time.sleep(0.3)
    return False

def cleanup():
    for p in procs:
        try: p.send_signal(signal.SIGTERM)
        except Exception: pass
    sh(os.path.join(ROOT, "tools/pftest/instance.sh"), "stop", P)

try:
    sh(os.path.join(ROOT, "tools/pftest/instance.sh"), "stop", P)
    shutil.rmtree(P, ignore_errors=True); os.makedirs(f"{P}/ab/data"); os.makedirs(f"{P}/ab/log"); os.makedirs(f"{P}/log"); os.makedirs(f"{P}/tls")
    r = sh("openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "2", "-subj", "/CN=mx.test.local", "-keyout", f"{P}/tls/key.pem", "-out", f"{P}/tls/cert.pem"); assert r.returncode == 0, r.stderr
    for t, out in (("fakerelay", f"{P}/fakerelay"), (".", f"{P}/aliasbox")):
        r = sh("go", "build", "-o", out, "./tools/fakerelay" if t == "fakerelay" else ".", cwd=ROOT); assert r.returncode == 0, r.stderr
    start_relay()
    ab = subprocess.Popen([f"{P}/aliasbox", "serve"], env=env, stdout=open(f"{P}/ab.log", "w"), stderr=subprocess.STDOUT, cwd=ROOT); procs.append(ab)
    time.sleep(1.2)
    r = sh(os.path.join(ROOT, "tools/pftest/instance.sh"), "start", P, str(SMTP), env=env); print(r.stdout.strip().splitlines()[-1] if r.stdout.strip() else r.stderr[-300:])
    pw0 = [l for l in open(f"{P}/ab.log") if "temporary password" in l][0].split()[-1]
    check("admin login with one-time password", api("POST", "/auth/login", {"username": "admin", "password": pw0})[0] == 200)
    check("password change", api("POST", "/me/password", {"current": pw0, "new": PW})[0] == 200)

    # --- unauthorized until a source exists
    code, msg = send("x@notify.maskdomain.local")
    check("sender IP not in any source is refused (550)", code == 550, (code, msg))
    check("create source", api("POST", "/sources", {"name": "main-sender", "cidrs": "127.0.0.1"})[0] == 200)
    time.sleep(0.5)

    # --- fan-out
    _, c = api("POST", "/clients", {"ref": "123", "name": "T", "emails": ["real1@email.local", "real2@email.local"], "aliases": ["mask1"]})
    cid = c["id"]
    n0 = len(relay_lines()); check("send to masked address", send("mask1@notify.maskdomain.local", "fanout")[0] == 250)
    check("mail reaches BOTH real addresses via relay, envelope rewritten to bounce address",
          wait(lambda: any("real1@email.local" in l and "real2@email.local" in l and "from=bounce@example.test" in l for l in relay_lines()[n0:])), relay_lines()[n0:])
    # second masking domain + second alias for the same client
    a = api("POST", f"/clients/{cid}/aliases", {"address": "vip@alt.maskdomain.local"}); check("second alias on second domain", a[0] == 200)
    n0 = len(relay_lines()); send("vip@alt.maskdomain.local", "alt")
    check("mail to the second alias also fans out", wait(lambda: len(relay_lines()) > n0))

    # --- rejects
    check("unknown alias -> 550", send("nobody@notify.maskdomain.local")[0] == 550)
    check("foreign domain is refused with a 5xx (not an open relay)", 500 <= send("victim@gmail.com")[0] < 600)

    # --- disabled client: sender sees 250, nothing relayed, drop is logged
    api("PATCH", f"/clients/{cid}", {"disabled": True}); n0 = len(relay_lines())
    check("disabled client: sender still gets 250", send("mask1@notify.maskdomain.local", "disabled")[0] == 250)
    time.sleep(2.5)
    check("disabled client: nothing reached the relay", len(relay_lines()) == n0)
    ml = open(f"{P}/log/mail.log").read()
    check("disabled client: Postfix log shows the discard with orig_to", "discard.aliasbox.invalid" in ml and "orig_to=<mask1@notify.maskdomain.local>" in ml)
    act = "".join(open(f"{P}/ab/log/" + f).read() for f in os.listdir(f"{P}/ab/log") if f.startswith("activity"))
    check("disabled client: AliasBox activity log records ignored_disabled with client ref", '"action":"mail.ignored_disabled"' in act and '"client":"123"' in act)
    api("PATCH", f"/clients/{cid}", {"disabled": False})
    n0 = len(relay_lines()); send("mask1@notify.maskdomain.local", "reenabled"); check("re-enabled client receives again", wait(lambda: len(relay_lines()) > n0))

    # --- log search
    time.sleep(1)
    code, s = api("GET", "/logs/search?q=real2@email.local")
    tx = s.get("transactions", [])
    check("log search by REAL address finds the deliveries", code == 200 and len(tx) >= 3, (code, len(tx)))
    t0 = [t for t in tx if t["to"] and t["to"][0]["orig_to"] == "mask1@notify.maskdomain.local"]
    check("search result joins queue id, client IP, original sender, relay answer",
          bool(t0) and "127.0.0.1" in t0[0]["client_ip"] and t0[0]["sender"] == "alerts@trading.example" and t0[0]["to"][0]["status"] == "sent", t0[:1])
    check("search by alias", len(api("GET", "/logs/search?q=mask1@notify.maskdomain.local")[1]["transactions"]) >= 3)
    check("search by sender", len(api("GET", "/logs/search?q=alerts@trading.example")[1]["transactions"]) >= 3)
    check("search by client IP over an explicit range", len(api("GET", "/logs/search?q=127.0.0.1&from=" + time.strftime("%Y-%m-%d", time.gmtime(time.time() - 5 * 86400)))[1]["transactions"]) >= 3)
    rej = api("GET", "/logs/search?q=nobody@notify.maskdomain.local")[1]
    check("search finds rejected attempts (no queue id)", len(rej.get("events", [])) >= 1)

    # --- inbound TLS: STARTTLS on the sender-facing port (certificate configured -> "may"; then switched to "encrypt")
    import ssl
    tctx = ssl.create_default_context(); tctx.check_hostname = False; tctx.verify_mode = ssl.CERT_NONE   # self-signed test certificate
    def send_tls(subj, use_tls=True):
        s = smtplib.SMTP("127.0.0.1", SMTP, timeout=20)
        try:
            s.ehlo()
            if use_tls: s.starttls(context=tctx); s.ehlo()
            s.sendmail("alerts@trading.example", ["mask1@notify.maskdomain.local"], f"From: alerts@trading.example\r\nTo: mask1@notify.maskdomain.local\r\nSubject: {subj}\r\nMessage-ID: <{subj}-{time.time()}@t.example>\r\n\r\nbody\r\n")
            return 250, (s.sock.version() if use_tls else "plain")
        except smtplib.SMTPSenderRefused as e: return e.smtp_code, e.smtp_error.decode()
        finally:
            try: s.quit()
            except Exception: pass
    s = smtplib.SMTP("127.0.0.1", SMTP, timeout=20); s.ehlo(); offered = s.has_extn("starttls"); s.quit()
    check("port 25 offers STARTTLS once a certificate is configured", offered)
    n0 = len(relay_lines()); code, ver = send_tls("tls-may")
    check("mail sent over STARTTLS (TLS 1.2 or 1.3) is accepted and relayed", code == 250 and ver in ("TLSv1.2", "TLSv1.3") and wait(lambda: len(relay_lines()) > n0), (code, ver))
    check("Postfix logs the inbound TLS session", wait(lambda: "TLS connection established from" in open(f"{P}/log/mail.log").read(), 5))
    check("clear text is still accepted in 'may' mode (sending systems without TLS)", send_tls("plain-may", use_tls=False)[0] == 250)
    sh("postconf", "-c", f"{P}/etc", "-e", "smtpd_tls_security_level=encrypt"); sh("postfix", "-c", f"{P}/etc", "reload"); time.sleep(1.5)
    code, msg = send_tls("plain-encrypt", use_tls=False)
    check("'encrypt' mode refuses a client that does not use TLS (530)", code == 530, (code, msg))
    n0 = len(relay_lines()); code, ver = send_tls("tls-encrypt")
    check("'encrypt' mode accepts the same client over STARTTLS", code == 250 and wait(lambda: len(relay_lines()) > n0), (code, ver))
    sh("postconf", "-c", f"{P}/etc", "-e", "smtpd_tls_security_level=may"); sh("postfix", "-c", f"{P}/etc", "reload"); time.sleep(1.5)

    # --- implicit TLS ("SSL on connect") listener: TLS from the first byte, always strict
    def send_ssl(subj):
        try:
            s = smtplib.SMTP_SSL("127.0.0.1", SMTPS, timeout=20, context=tctx)
        except Exception as e: return 0, str(e)
        try:
            s.sendmail("alerts@trading.example", ["mask1@notify.maskdomain.local"], f"From: alerts@trading.example\r\nTo: mask1@notify.maskdomain.local\r\nSubject: {subj}\r\nMessage-ID: <{subj}-{time.time()}@t.example>\r\n\r\nbody\r\n")
            return 250, s.sock.version()
        except smtplib.SMTPException as e: return getattr(e, "smtp_code", 0), str(e)
        finally:
            try: s.quit()
            except Exception: pass
    n0 = len(relay_lines()); code, ver = send_ssl("ssl-on-connect")
    check("SSL on connect: mail sent to the implicit-TLS port is accepted and relayed", code == 250 and ver in ("TLSv1.2", "TLSv1.3") and wait(lambda: len(relay_lines()) > n0), (code, ver))
    try:
        smtplib.SMTP("127.0.0.1", SMTPS, timeout=4).quit(); plain_ok = True
    except Exception: plain_ok = False
    check("SSL on connect: a client that starts in clear text gets no SMTP session", not plain_ok)
    hc = {c["name"]: c for c in api("GET", "/health")[1].get("components", [])}
    check("health probes the implicit-TLS listener", hc.get("postfix_smtps", {}).get("status") == "ok", hc.get("postfix_smtps"))
    check("health flags an inbound SMTP certificate that expires within days (the test certificate lives 2 days)", hc.get("smtp_cert", {}).get("status") == "crit" and "expires in" in hc.get("smtp_cert", {}).get("detail", ""), hc.get("smtp_cert"))

    # --- Certificates page: replace the inbound SMTP certificate from an upload (real Postfix reload), then roll back
    def served_fp(starttls_port=None):
        a = ["openssl", "s_client", "-connect", f"127.0.0.1:{starttls_port or SMTPS}", "-servername", "mx.test.local"] + (["-starttls", "smtp"] if starttls_port else [])
        out = sh(*a, input="QUIT\n").stdout
        crt = re.search(r"-----BEGIN CERTIFICATE-----.*?-----END CERTIFICATE-----", out, re.S)
        r = sh("openssl", "x509", "-noout", "-fingerprint", "-sha256", input=crt.group(0) if crt else "")
        return r.stdout.strip().split("=")[-1]
    fp_old = served_fp()
    sh("openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes", "-days", "60", "-subj", "/CN=mx.test.local",
       "-addext", "subjectAltName=DNS:mx.test.local", "-keyout", f"{P}/new-key.pem", "-out", f"{P}/new-cert.pem")
    fp_new = sh("openssl", "x509", "-noout", "-fingerprint", "-sha256", "-in", f"{P}/new-cert.pem").stdout.strip().split("=")[-1]
    code, st = api("POST", "/certificates/stage", {"cert_pem": open(f"{P}/new-cert.pem").read(), "key_pem": open(f"{P}/new-key.pem").read()})
    check("certificates: an uploaded certificate + key is checked and staged", code == 200 and st.get("ok") is True and st.get("token") and st["summary"]["fingerprint_sha256"] == fp_new, st)
    check("certificates: the plan names what will be reloaded", any("gracefully" in t.get("plan", "") for t in st.get("targets", [])))
    code, inst = api("POST", "/certificates/install", {"token": st.get("token"), "targets": ["smtp"], "accept_warnings": True})
    res = (inst.get("results") or [{}])[0]
    check("certificates: install reloads Postfix and AliasBox verifies what Postfix serves", code == 200 and res.get("applied") is True and "verified: Postfix now serves the new certificate" in res.get("verified", ""), inst)
    check("certificates: the SSL-on-connect port presents the new certificate", served_fp() == fp_new and fp_old != fp_new, (served_fp(), fp_new))
    check("certificates: STARTTLS on port 25 presents the new certificate too", served_fp(SMTP) == fp_new)
    n0 = len(relay_lines()); code, ver = send_tls("after-cert-replacement")
    check("certificates: mail keeps flowing through the reloaded Postfix", code == 250 and wait(lambda: len(relay_lines()) > n0), (code, ver))
    code, lst = api("GET", "/certificates")
    smtp = [t for t in lst.get("targets", []) if t["target"] == "smtp"][0]
    check("certificates: the old certificate is kept as a backup", len(smtp["backups"]) == 1 and smtp["backups"][0]["fingerprint_sha256"] == fp_old, smtp.get("backups"))
    code, rb = api("POST", "/certificates/rollback", {"target": "smtp", "backup_id": smtp["backups"][0]["id"]})
    check("certificates: rollback restores the previous certificate in Postfix", code == 200 and rb["result"]["applied"] is True and served_fp() == fp_old, rb)
    check("certificates: the audit log records stage, install and rollback without any key", all(any(i["action"] == a for i in api("GET", f"/audit?action={a}")[1].get("items", [])) for a in ("certificate.stage", "certificate.install", "certificate.rollback"))
          and "PRIVATE" not in json.dumps(api("GET", "/audit?action_prefix=certificate.")[1]))

    # --- post-quantum key exchange (ML-KEM hybrid) on inbound TLS: prefer (auto) and require, real Postfix + OpenSSL
    def s_client(*extra, groups=None):
        a = ["openssl", "s_client", "-starttls", "smtp", "-connect", f"127.0.0.1:{SMTP}", "-servername", "mx.test.local"] + list(extra)
        if groups: a += ["-groups", groups]
        r = sh(*a, input="QUIT\n"); return r.stdout + r.stderr
    def group_of(out):   # OpenSSL prints the group as "Negotiated TLS1.3 group" (hybrids) or "Peer Temp Key" (classical); "<NULL>" = no handshake
        m = re.search(r"Negotiated TLS1\.3 group: (\S+)", out)
        if m and m.group(1) != "<NULL>": return m.group(1)
        m = re.search(r"(?:Peer|Server) Temp Key: ([^,\s]+)", out)
        return m.group(1) if m else None
    def reconf(**over):
        e = dict(env, **over); r = sh("bash", os.path.join(ROOT, "deploy/postfix-config.sh"), f"{P}/etc", env=e)
        assert r.returncode == 0, r.stderr
        sh("postfix", "-c", f"{P}/etc", "reload"); time.sleep(1.5)
    if sh("openssl", "list", "-tls1_3", "-tls-groups").stdout.find("X25519MLKEM768") >= 0:
        check("auto: the hybrid is negotiated with a client that supports ML-KEM", group_of(s_client(groups="X25519MLKEM768:X25519")) == "X25519MLKEM768", group_of(s_client(groups="X25519MLKEM768:X25519")))
        check("auto: a classical-only client still connects (X25519)", group_of(s_client(groups="X25519")) == "X25519")
        def s_client_ssl(groups):   # implicit TLS: no -starttls
            r = sh("openssl", "s_client", "-connect", f"127.0.0.1:{SMTPS}", "-servername", "mx.test.local", "-groups", groups, input="QUIT\n"); return r.stdout + r.stderr
        check("auto: the implicit-TLS listener also negotiates the hybrid", group_of(s_client_ssl("X25519MLKEM768:X25519")) == "X25519MLKEM768")
        check("Postfix logs the post-quantum key exchange", wait(lambda: re.search(r"postfix/smtpd\[\d+\]: .*TLS connection established from .*key-exchange X25519MLKEM768", open(f"{P}/log/mail.log").read()) is not None, 5))
        reconf(ALIASBOX_SMTP_TLS="encrypt", ALIASBOX_SMTP_TLS_PQ="require")
        check("require: a client with ML-KEM connects with the hybrid", group_of(s_client(groups="X25519MLKEM768:X25519")) == "X25519MLKEM768")
        out = s_client(groups="X25519")
        check("require: a classical-only client is refused", group_of(out) is None and ("alert" in out.lower() or "error" in out.lower()), out[-300:])
        out = s_client("-tls1_2")
        check("require: a TLS 1.2 client is refused", "Negotiated TLS1.3 group" not in out and "Cipher is TLS" not in out and ("alert" in out.lower() or "error" in out.lower()), out[-200:])
        out = s_client_ssl("X25519")
        check("require: the implicit-TLS listener refuses a classical-only client too", group_of(out) is None and ("alert" in out.lower() or "error" in out.lower()), out[-200:])
        n0 = len(relay_lines()); code, ver = send_ssl("ssl-require")
        check("require: SSL on connect still delivers for a client with ML-KEM", code == 250 and wait(lambda: len(relay_lines()) > n0), (code, ver))
        n0 = len(relay_lines()); code, ver = send_tls("pq-require")
        check("require: a normal mail client (OpenSSL 3.5, ML-KEM) delivers through it", code == 250 and wait(lambda: len(relay_lines()) > n0), (code, ver))
        reconf(ALIASBOX_SMTP_TLS_PQ="off")
        check("off: the hybrid is not offered any more", group_of(s_client(groups="X25519MLKEM768:X25519")) == "X25519")
    reconf()   # back to the default (STARTTLS offered, clear text allowed, post-quantum auto) for the rest of the run

    # --- queue: relay down -> deferred -> visible -> cancelled on disable
    for p in list(procs):
        if p.args and "fakerelay" in str(p.args): p.terminate()
    time.sleep(0.5)
    _, c2 = api("POST", "/clients", {"ref": "200", "emails": ["only.one@example.org"]})
    _, c3 = api("POST", "/clients", {"ref": "300", "emails": ["other.one@example.org"]})
    send("200@notify.maskdomain.local", "queued-solo"); send(["200@notify.maskdomain.local", "300@notify.maskdomain.local"], "queued-shared")
    check("relay down: mail waits in the Postfix queue", wait(lambda: sum(api("GET", "/queue")[1].get("counts", {}).values()) >= 2, 20), api("GET", "/queue")[1].get("counts"))
    code, q = api("GET", "/queue?q=only.one@example.org")
    check("queue view lists the waiting message with its recipient and reason", code == 200 and len(q["items"]) >= 2 and q["items"][0]["recipients"][0]["address"] == "only.one@example.org", q)
    # --- health and metrics while the relay is down (real Postfix)
    def raw(path, bearer=None):
        rq = urllib.request.Request(f"http://127.0.0.1:{HTTP}{path}", headers={"Authorization": "Bearer " + bearer} if bearer else {})
        try:
            with urllib.request.urlopen(rq, timeout=30) as r: return r.status, r.read().decode()
        except urllib.error.HTTPError as e: return e.code, e.read().decode()
    check("public /healthz says only ok:true", raw("/healthz") == (200, '{"ok":true}\n'), raw("/healthz"))
    check("/metrics refuses anonymous requests", raw("/metrics")[0] == 401)
    code, hd = api("GET", "/health")
    comps = {c["name"]: c for c in hd.get("components", [])}
    check("health detail: Postfix SMTP port, socketmap and policy are up", code == 200 and all(comps.get(n, {}).get("status") == "ok" for n in ("postfix_smtp", "socketmap", "policy", "database")), comps)
    check("health detail sees the waiting queue", "queued" in comps.get("postfix_queue", {}).get("detail", "") and comps["postfix_queue"]["status"] in ("ok", "warn"), comps.get("postfix_queue"))
    code, mk = api("POST", "/apikeys", {"name": "prometheus", "role": "monitor"})
    def deferred_in_metrics():   # the queue figures are cached for 20 s: poll instead of reading one possibly stale snapshot
        c, t = raw("/metrics", mk.get("key"))
        return c == 200 and 'aliasbox_queue_up 1' in t and any(l.startswith('aliasbox_queue_messages{queue="deferred"}') and int(l.split()[-1]) >= 1 for l in t.splitlines())
    metrics_ok = wait(deferred_in_metrics, 40)
    mcode, mtxt = raw("/metrics", mk.get("key"))
    check("monitor API key reads /metrics with queue depth from real Postfix", metrics_ok, mtxt[:300])
    check("metrics show lookups, policy decisions and mail events", "aliasbox_socketmap_lookup_seconds_count" in mtxt and 'aliasbox_mail_events_total{action="mail.received"}' in mtxt)
    check("monitor key cannot read client data", raw("/api/v1/clients", mk.get("key"))[0] == 403)
    check("access log recorded the API calls with status codes", wait(lambda: '"path":"/api/v1/health","status":200' in open(f"{P}/ab/log/access-" + time.strftime("%Y-%m-%d", time.gmtime()) + ".jsonl").read(), 5))
    code, d = api("PATCH", f"/clients/{c2['id']}", {"disabled": True})
    time.sleep(1)
    left = api("GET", "/queue?q=only.one@example.org")[1]["items"]
    # the solo message is gone; the shared one (also addressed to client 300) must survive
    check("disabling a client cancels queued mail addressed ONLY to them", len(left) == 1, [i["queue_id"] for i in left])
    check("mail shared with another client is left alone", len(left) == 1 and len(left[0]["recipients"]) == 2)
    check("cancel result is reported in the audit log", any('"cancelled":1' in json.dumps(i["detail"]).replace(" ", "") for i in api("GET", "/audit?action=client.disable")[1]["items"]))
    # --- B-025: disabling ONE masked address cancels the queued mail that came in through it
    _, c4 = api("POST", "/clients", {"ref": "400", "emails": ["alias.one@example.org"], "aliases": ["400a", "400b"]})
    aid = {a["address"].split("@")[0]: a["id"] for a in api("GET", f"/clients/{c4['id']}/aliases")[1]["items"]}
    send("400a@notify.maskdomain.local", "alias-a-solo"); send("400b@notify.maskdomain.local", "alias-b-solo")
    send(["400a@notify.maskdomain.local", "400b@notify.maskdomain.local"], "alias-a-and-b"); send(["400a@notify.maskdomain.local", "300@notify.maskdomain.local"], "alias-a-and-other-client")
    check("four messages for the new client wait in the queue", wait(lambda: len(api("GET", "/queue?q=alias.one@example.org")[1]["items"]) >= 4, 20))
    code, d = api("PATCH", f"/aliases/{aid['400a']}", {"disabled": True})
    time.sleep(1)
    left = api("GET", "/queue?q=alias.one@example.org")[1]["items"]
    check("disabling one alias cancels the message that came in only through it", code == 200 and len(left) == 3, [(i["queue_id"], len(i["recipients"])) for i in left])
    check("mail for the client's other alias, for both aliases, and shared with another client stays",
          sorted(len(i["recipients"]) for i in left) == [1, 2, 2], [(i["queue_id"], len(i["recipients"])) for i in left])
    check("the cancel result is in the audit log", any('"cancelled":1' in json.dumps(i["detail"]).replace(" ", "") and '"left_shared":2' in json.dumps(i["detail"]).replace(" ", "") for i in api("GET", "/audit?action=alias.disable")[1]["items"]), api("GET", "/audit?action=alias.disable")[1]["items"][:1])
    code, d = api("DELETE", f"/aliases/{aid['400b']}")
    time.sleep(1)
    left = api("GET", "/queue?q=alias.one@example.org")[1]["items"]
    check("deleting an alias also cancels the mail that came in only through it", code == 200 and len(left) == 2, [(i["queue_id"], len(i["recipients"])) for i in left])
    # relay back: the surviving message is delivered
    start_relay(); sh("postqueue", "-c", f"{P}/etc", "-f")
    n0 = len(relay_lines())
    check("after the relay returns the remaining mail is delivered", wait(lambda: any("other.one@example.org" in l for l in relay_lines()), 40))

    # --- B-024: a recipient the relay refuses for good is bounced, listed per client, and the failure notice is dropped locally (default)
    _, c5 = api("POST", "/clients", {"ref": "500", "emails": ["reject@example.com"], "aliases": ["500"]})
    send("500@notify.maskdomain.local", "refused-for-good")
    ok = wait(lambda: any(i["client"] == "500" for i in api("GET", "/bounces?days=1")[1].get("items", [])), 20)
    code, bl = api("GET", "/bounces?days=1&client=500")
    row = (bl.get("items") or [{}])[0]
    check("the refused recipient is listed under its client with the relay's answer", ok and row.get("alias") == "500@notify.maskdomain.local" and row.get("dsn", "").startswith("5.") and "no such user" in row.get("reason", ""), bl)
    check("the failure notice does not stay in the queue (dropped locally)", wait(lambda: sum(api("GET", "/queue")[1].get("counts", {}).values()) == 0, 20), api("GET", "/queue")[1].get("counts"))
    check("the failure notice is dropped by Postfix (discard), not sent to the relay", wait(lambda: any("postfix/discard" in l and "to=<bounce@example.test>" in l for l in open(f"{P}/log/mail.log")), 10))

    # --- B-010: an alert mail goes through the real local Postfix (sendmail) and the relay; webhook recipients are validated
    code, r1 = api("POST", "/alerts/recipients", {"type": "email", "label": "Ops", "target": "ops1@email.local", "kinds": ["disk", "relay"]})
    check("alerts: e-mail recipient added", code == 200, r1)
    code, rt = api("POST", f"/alerts/recipients/{r1.get('id')}/test")
    check("alerts: test message accepted by Postfix", code == 200 and rt.get("ok") is True, rt)
    check("alerts: the test mail reaches the relay for that recipient (envelope sender rewritten)",
          wait(lambda: any("ops1@email.local" in l and "from=bounce@example.test" in l for l in relay_lines()), 40), relay_lines()[-3:])
    check("alerts: a webhook with a private address is refused", api("POST", "/alerts/recipients", {"type": "webhook", "label": "x", "target": "https://127.0.0.1/hook", "kinds": ["disk"]})[0] == 400)
    code, hs = api("GET", "/alerts/settings")
    check("alerts: settings list every kind and carry the e-mail notice", code == 200 and len(hs.get("kinds", [])) >= 8 and "Postfix or the relay" in hs.get("notice", ""), hs)
    api("DELETE", f"/alerts/recipients/{r1.get('id')}")

    # --- B-027: abuse limits per source: an enforcing limit answers 450 (temporary), mode none is never limited
    _, sl = api("GET", "/sources"); sid = sl["items"][0]["id"]
    check("a source has no limits by default", sl["items"][0]["limit_mode"] == "none", sl["items"][0])
    api("PATCH", f"/sources/{sid}", {"limit_mode": "enforce", "limit_per_minute": 2})
    codes = [send("mask1@notify.maskdomain.local", f"abuse{i}")[0] for i in range(4)]
    check("over an enforcing limit Postfix answers 450 to the sender (temporary), not 5xx", codes[:2] == [250, 250] and all(c == 450 for c in codes[2:]), codes)
    api("PATCH", f"/sources/{sid}", {"limit_mode": "none"})
    codes = [send("mask1@notify.maskdomain.local", f"free{i}")[0] for i in range(6)]
    check("with mode none the same source is never limited", codes == [250] * 6, codes)

    # --- B-040: the audit anchor leaves the server by real mail (Postfix -> relay), and "Verify integrity" shows the keyed chain
    code, ra = api("POST", "/alerts/recipients", {"type": "email", "label": "Witness", "target": "witness1@email.local", "kinds": ["audit_anchor"]})
    check("audit anchor: a recipient chooses the daily anchor copy", code == 200, ra)
    code, snd = api("POST", "/audit/anchor/send")
    check("audit anchor: send now reports one recipient", code == 200 and snd.get("sent") is True and snd.get("recipients") == 1, snd)
    check("audit anchor: the message reaches the relay for that recipient", wait(lambda: any("witness1@email.local" in l for l in relay_lines()), 40), relay_lines()[-3:])
    code, vv = api("GET", "/audit/verify")
    check("audit verify reports the keyed chain and its anchors", code == 200 and vv.get("ok") is True and vv.get("keyed_from") == 1, vv)
    api("DELETE", f"/alerts/recipients/{ra.get('id')}")

    # --- throughput through real Postfix
    api("PATCH", f"/clients/{c2['id']}", {"disabled": False})
    N, T = 3000, 10; n0 = len(relay_lines()); t0 = time.time(); errs = []
    def worker():
        s = smtplib.SMTP("127.0.0.1", SMTP, timeout=60)
        for i in range(N // T):
            try: s.sendmail("load@trading.example", ["mask1@notify.maskdomain.local"], "From: load@trading.example\r\nTo: mask1@notify.maskdomain.local\r\nSubject: load\r\n\r\n" + "x" * 60 + "\r\n")
            except Exception as e: errs.append(repr(e))
        s.quit()
    th = [threading.Thread(target=worker) for _ in range(T)]; [x.start() for x in th]; [x.join() for x in th]
    intake = time.time() - t0
    ok = wait(lambda: len(relay_lines()) - n0 >= N, 120)  # one relay transaction per message (2 recipients batched)
    total = time.time() - t0
    print(f"INFO  {N} messages accepted in {intake:.1f}s = {N/intake*3600:,.0f}/hour intake; all delivered to relay in {total:.1f}s = {N/total*3600:,.0f}/hour end-to-end; errors={len(errs)}")
    check("load: no SMTP errors and everything delivered", not errs and ok, (len(errs), len(relay_lines()) - n0))
    check("load: end-to-end rate above the 300,000/hour target", N / total * 3600 > 300000, f"{N/total*3600:,.0f}/h")
    st = api("GET", "/stats")[1]
    check("dashboard counters come from the Postfix log", st["last_hour"].get("mail.relayed", 0) >= N, st["last_hour"])
    ok2, v = api("GET", "/audit/verify"); check("admin audit chain intact", v.get("ok") is True, v)
finally:
    cleanup()
print("\n%d check(s) failed" % len(fails) if fails else "\nALL CHECKS PASSED")
sys.exit(1 if fails else 0)
