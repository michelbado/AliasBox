#!/usr/bin/env python3
"""Browser regression test of the admin UI (Playwright + Chromium) against AliasBox + a private Postfix.
   python3 tools/pftest/ui.py [screenshot_dir]      (run as root; see tools/pftest/instance.sh)"""
import base64, hashlib, hmac, struct, json, os, shutil, signal, smtplib, subprocess, sys, time, urllib.request, http.cookiejar
from playwright.sync_api import sync_playwright

ROOT = os.path.realpath(os.path.join(os.path.dirname(__file__), "..", ".."))
P = "/var/tmp/aliasbox-ui"; SMTP, RELAY, HTTP = 2527, 2628, 8081
SHOTS = sys.argv[1] if len(sys.argv) > 1 else None
PW = "a-Very-Long-Passw0rd!"; procs, fails = [], []
GMAIL, HOTMAIL = "jane.doe@gmail.com", "jane.doe@hotmail.com"   # generic sample destinations


def totp(secret_b32, step_offset=0):
    key = base64.b32decode(secret_b32.upper() + "=" * (-len(secret_b32) % 8))
    d = hmac.new(key, struct.pack(">Q", int(time.time()) // 30 + step_offset), hashlib.sha1).digest()
    o = d[-1] & 15
    return "%06d" % ((struct.unpack(">I", d[o:o + 4])[0] & 0x7fffffff) % 1000000)


def check(n, c, x=""):
    print(("PASS  " if c else "FAIL  ") + n + ((" -> " + str(x)) if (x and not c) else ""))
    if not c:
        fails.append(n)


def sh(*a, **k):
    return subprocess.run(a, capture_output=True, text=True, **k)


env = dict(os.environ, ALIASBOX_2FA_REQUIRED_ROLES="none", ALIASBOX_DOMAINS="clients.example.test", ALIASBOX_HOSTNAME="mx.test.local", ALIASBOX_ENVELOPE_FROM="bounce@example.test",
           ALIASBOX_RELAY_HOST=f"127.0.0.1:{RELAY}", ALIASBOX_RELAY_TLS="none", ALIASBOX_MAIL_LOG=f"{P}/log/mail.log", ALIASBOX_DATA=f"{P}/ab/data",
           ALIASBOX_LOG_DIR=f"{P}/ab/log", ALIASBOX_COOKIE_SECURE="false", ALIASBOX_POSTFIX_CONFIG_DIR=f"{P}/etc", ALIASBOX_HTTP_ADDR=f"127.0.0.1:{HTTP}",
           ALIASBOX_SMTP_CHECK=f"127.0.0.1:{SMTP}", ALIASBOX_MAP_ADDR="127.0.0.1:9011", ALIASBOX_POLICY_ADDR="127.0.0.1:9012")
jar = http.cookiejar.CookieJar()
op = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(jar))


def api(m, path, body=None):
    r = urllib.request.Request(f"http://127.0.0.1:{HTTP}/api/v1{path}", method=m, data=json.dumps(body).encode() if body is not None else None,
                               headers={"X-AliasBox": "1", "Content-Type": "application/json"})
    with op.open(r, timeout=30) as x:
        return json.loads(x.read() or b"{}")


try:
    sh(os.path.join(ROOT, "tools/pftest/instance.sh"), "stop", P)
    shutil.rmtree(P, ignore_errors=True)
    for d in ("ab/data", "ab/log", "log"):
        os.makedirs(f"{P}/{d}")
    sh("go", "build", "-o", f"{P}/fakerelay", "./tools/fakerelay", cwd=ROOT)
    sh("go", "build", "-o", f"{P}/aliasbox", ".", cwd=ROOT)
    procs.append(subprocess.Popen([f"{P}/fakerelay", f":{RELAY}"], stdout=open(f"{P}/relay.log", "w"), stderr=subprocess.STDOUT))
    procs.append(subprocess.Popen([f"{P}/aliasbox", "serve"], env=env, stdout=open(f"{P}/ab.log", "w"), stderr=subprocess.STDOUT))
    time.sleep(1.2)
    sh(os.path.join(ROOT, "tools/pftest/instance.sh"), "start", P, str(SMTP), env=env)
    pw0 = [l for l in open(f"{P}/ab.log") if "temporary password" in l][0].split()[-1]
    # seed through the API; the screens themselves are exercised in the browser below
    api("POST", "/auth/login", {"username": "admin", "password": pw0})
    api("POST", "/me/password", {"current": pw0, "new": PW})
    api("POST", "/sources", {"name": "sample-sender", "cidrs": "127.0.0.1"})
    api("POST", "/clients", {"ref": "123", "name": "Sample Account", "emails": [GMAIL, HOTMAIL]})
    api("POST", "/users", {"username": "auditor1", "role": "auditor", "password": "auditor-temp-pass-1"})
    time.sleep(0.5)
    for i in range(3):
        s = smtplib.SMTP("127.0.0.1", SMTP)
        s.sendmail("alerts@sender.example", ["123@clients.example.test"],
                   f"From: alerts@sender.example\r\nTo: 123@clients.example.test\r\nSubject: n{i}\r\n\r\nx\r\n")
        s.quit()
    time.sleep(2)

    errors = []
    with sync_playwright() as pw:
        b = pw.chromium.launch(args=["--no-sandbox"])
        pg = b.new_page(viewport={"width": 1300, "height": 900})
        pg.on("console", lambda m: errors.append(m.text) if m.type in ("error", "warning") else None)
        pg.on("pageerror", lambda e: errors.append(str(e)))
        if SHOTS:
            os.makedirs(SHOTS, exist_ok=True)
        shot = lambda n: pg.screenshot(path=f"{SHOTS}/{n}.png") if SHOTS else None

        pg.goto(f"http://127.0.0.1:{HTTP}/")
        pg.wait_for_selector("input")
        check("login page renders", "AliasBox" in pg.inner_text("body"))
        shot("1-login")
        # a new user is forced to choose a password
        pg.fill("input >> nth=0", "auditor1")
        pg.fill("input[type=password]", "auditor-temp-pass-1")
        pg.click("button")
        pg.wait_for_selector("text=Choose a new password")
        check("forced password change screen for a new user", True)
        f = pg.locator("input[type=password]")
        f.nth(0).fill("auditor-temp-pass-1")
        f.nth(1).fill("auditor-new-password-22")
        f.nth(2).fill("auditor-new-password-22")
        pg.click("button")
        pg.wait_for_selector("nav")
        nav = pg.inner_text("nav")
        check("auditor sees read-only sections and not Users/Sources", "Log search" in nav and "Audit log" in nav and "Users" not in nav and "Sources" not in nav, nav)
        pg.click("nav >> text=Clients")
        pg.wait_for_selector("td:has-text('Sample Account')")
        txt = pg.inner_text("tbody")
        check("auditor sees only masked destinations", "j***@gmail.com" in txt and GMAIL not in txt, txt[:200])
        check("auditor has no 'New client' button", pg.locator("text=New client").count() == 0)
        pg.click("nav >> text=Bounces")
        pg.wait_for_selector("h2:has-text('Bounces')")
        pg.wait_for_selector("text=/refused recipient/")
        check("bounces page opens for the auditor", pg.locator("text=Reading the Postfix log").count() == 0)
        pg.click("nav >> text=Alerts")
        pg.wait_for_selector("text=/Postfix or the relay/")
        check("auditor sees the alerts page but cannot add recipients", pg.locator("button:has-text('Add recipient')").count() == 0 and pg.locator("input[type=checkbox][disabled]").count() >= 8)
        pg.click("nav >> text=Log search")
        pg.fill("input >> nth=0", GMAIL)
        pg.click("button:has-text('Search')")
        pg.wait_for_selector("text=message(s)")
        body = pg.inner_text("main")
        check("log search shows 3 messages with status and relay answer", "3 message(s)" in body and "sent" in body and "250 2.0.0 OK" in body, body[:300])
        results = body + " ".join(pg.locator("main details").all_text_contents())   # visible table + collapsed raw log lines
        check("auditor's log search masks the real address everywhere in the results", "j***@gmail.com" in results and GMAIL not in results, results[:300])
        shot("2-log-search-auditor")
        pg.click("button:has-text('Sign out')")
        pg.wait_for_selector("button:has-text('Sign in')")   # not "input": the old page's inputs are still there until the login page renders

        # superadmin
        pg.fill("input >> nth=0", "admin")
        pg.fill("input[type=password]", PW)
        pg.click("button")
        pg.wait_for_selector("nav")
        pg.wait_for_selector(".stat")
        check("dashboard has counters", "delivered to relay" in pg.inner_text("main"))
        check("no stray 'false' text on the dashboard", "false" not in pg.inner_text("main").split("\n"), pg.inner_text("main"))
        shot("3-dashboard")
        pg.click("nav >> text=Alerts")
        pg.wait_for_selector("button:has-text('Add recipient')")
        check("alerts page warns that e-mail may not arrive when Postfix or the relay is broken", "Postfix or the relay" in pg.inner_text("main"))
        pg.fill("input[placeholder^='name']", "On-call")
        pg.fill("input[placeholder^='ops@']", "oncall1@email.local")
        pg.click("button:has-text('Add recipient')")
        pg.wait_for_selector("td:has-text('On-call')")
        check("a recipient added in the UI is listed with the chosen kinds", "oncall1@email.local" in pg.inner_text("main"))
        pg.click("button:has-text('Send test')")
        pg.wait_for_selector("text=/Test sent|Test failed/")
        check("the test button gives an answer", "Test sent to On-call" in pg.inner_text("main"), pg.inner_text("main")[:300])
        shot("3b-alerts")
        pg.click("nav >> text=Clients")
        pg.fill("input >> nth=0", HOTMAIL)
        pg.wait_for_selector("td:has-text('Sample Account')")
        check("search by a full real address finds the client", pg.locator("tbody tr").count() == 1)
        pg.click("button:has-text('Open')")
        pg.wait_for_selector("dialog textarea")
        check("admin sees real addresses in the client dialog", GMAIL in pg.input_value("dialog textarea"))
        check("no stray 'false' text in the client dialog", "false" not in pg.inner_text("dialog").split("\n"), pg.inner_text("dialog"))
        pg.fill("dialog textarea", f"{GMAIL}\n{HOTMAIL}\nthird@example.org")
        pg.click("dialog button:has-text('Save')")
        pg.wait_for_selector("dialog >> text=Saved")
        pg.click("dialog button:has-text('Disable client')")
        pg.wait_for_selector("dialog >> text=Enable client")
        shot("4-client-dialog")
        pg.click("dialog button:has-text('Close')")
        pg.wait_for_selector("td .tag:has-text('disabled')")
        check("client shows as disabled in the list", True)
        pg.click("nav >> text=Recent activity")
        pg.wait_for_selector("td:has-text('mail.')")
        check("recent activity lists policy decisions", "mail.rcpt_accepted" in pg.inner_text("main") or "mail.received" in pg.inner_text("main"))
        pg.click("nav >> text=Queue")
        pg.wait_for_selector("text=Refresh")
        check("queue page renders with Postfix", "Queue is empty" in pg.inner_text("main") or "deferred" in pg.inner_text("main"), pg.inner_text("main")[:200])
        pg.click("nav >> text=Health")
        pg.wait_for_selector("td:has-text('Postfix SMTP port')")
        ht = pg.inner_text("main")
        check("health page lists every component with a status", all(x in ht for x in ("AliasBox API", "Database", "Alias lookup", "Sender policy", "Postfix SMTP port", "Postfix queue", "Relay delivery", "Disk free: data directory", "Disk free: log directory")), ht[:400])
        check("health page: Postfix SMTP, lookup and policy are OK", pg.locator("tr:has-text('Postfix SMTP port') .tag:has-text('OK')").count() == 1 and pg.locator("tr:has-text('Alias lookup') .tag:has-text('OK')").count() == 1)
        check("health page shows disk free and queue age text", "free of" in ht and ("queue is empty" in ht or "oldest" in ht), ht[:600])
        check("no stray 'false' text on the health page", "false" not in ht.split("\n"))
        shot("5-health")
        pg.click("nav >> text=Audit log")
        pg.wait_for_selector("td:has-text('client.')")
        check("audit log shows the disable action", "client.disable" in pg.inner_text("main"))
        check("the audit page says nothing is deleted when no retention is set", "Nothing is ever deleted" in pg.inner_text("main"))
        check("the audit page shows the keyed chain and warns that nobody gets the off-server copy yet", "keyed (HMAC)" in pg.inner_text("main") and "Nobody receives the daily off-server copy" in pg.inner_text("main"), pg.inner_text("main")[:400])
        answers = iter(["1", "a" * 64])
        answer_dialog = lambda d: d.accept(next(answers, ""))
        pg.on("dialog", answer_dialog)
        pg.click("button:has-text('Check an anchor copy')")
        pg.wait_for_selector("text=/different|missing/")
        check("an anchor copy with a wrong hash is reported as different", "hash is different" in pg.inner_text("main") or "missing" in pg.inner_text("main"), pg.inner_text("main")[:300])
        pg.remove_listener("dialog", answer_dialog)
        pg.once("dialog", lambda d: d.accept("ui test hold"))
        pg.click("button:has-text('Set legal hold')")
        pg.wait_for_selector("text=LEGAL HOLD is on")
        check("a legal hold set from the page is shown with its reason", "ui test hold" in pg.inner_text("main"))
        pg.once("dialog", lambda d: d.accept())
        pg.click("button:has-text('Lift legal hold')")
        pg.wait_for_selector("button:has-text('Set legal hold')")
        check("...and can be lifted again", "LEGAL HOLD is on" not in pg.inner_text("main"))
        pg.click("button:has-text('Verify integrity')")
        pg.wait_for_selector("text=audit chain intact")
        check("audit integrity check from the UI", True)
        pg.once("dialog", lambda d: d.accept("7"))
        pg.click("button:has-text('Verify mail logs')")
        pg.wait_for_selector("text=/no log seals recorded yet|sealed log files/")
        check("mail log verification can be run from the audit page", True)
        pg.click("nav >> text=Sources")
        pg.wait_for_selector("td:has-text('sample-sender')")
        check("sources page lists the sending system", True)
        check("the SMTP login column is hidden while the feature is off", "SMTP login" not in pg.inner_text("main"), pg.inner_text("main")[:200])
        check("a source is never limited by default", "never limited" in pg.inner_text("main"), pg.inner_text("main")[:300])
        pg.click("nav >> text=Trusted logins")
        pg.wait_for_selector("text=Your address as AliasBox sees it")
        check("trusted logins page offers the caller's own address", pg.locator("input[placeholder*='203.0.113.5']").input_value() == "127.0.0.1")
        pg.fill("label:has-text('Name') input", "office-vpn")
        pg.click("button:has-text('Add')")
        pg.wait_for_selector("td:has-text('office-vpn')")
        check("trusted address can be added from the UI", "127.0.0.1" in pg.inner_text("main") and "false" not in pg.inner_text("main").split("\n"))
        # certificates page: upload + check (no certificate target is configured in this environment, so nothing is installed)
        sh("openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes", "-days", "30", "-subj", "/CN=ui.test.local",
           "-addext", "subjectAltName=DNS:ui.test.local", "-keyout", f"{P}/ui-key.pem", "-out", f"{P}/ui-cert.pem")
        pg.click("nav >> text=Certificates")
        pg.wait_for_selector("text=Replace a certificate")
        check("certificates page shows both targets", "Web UI and API" in pg.inner_text("main") and "Inbound SMTP" in pg.inner_text("main") and pg.inner_text("main").count("Not configured here") == 2, pg.inner_text("main")[:300])
        pg.locator("input[type=file]").nth(0).set_input_files(f"{P}/ui-cert.pem")
        pg.locator("input[type=file]").nth(2).set_input_files(f"{P}/ui-key.pem")
        pg.click("button:has-text('Check certificate')")
        pg.wait_for_selector("text=ui.test.local")
        ct = pg.inner_text("main")
        check("upload check shows subject, names and the self-signed warning", "ui.test.local" in ct and "self-signed" in ct and "SHA-256 fingerprint" in ct, ct[:400])
        check("with no configured target there is nothing to install on", "Not configured: set the certificate and key paths" in ct)
        check("no stray 'false' text on the certificates page", "false" not in ct.split("\n"))
        shot("6-certificates")
        pg.click("nav >> text=Users")
        pg.wait_for_selector("td:has-text('auditor1')")
        check("users page lists users", True)
        shot("5-users")
        pg.click("nav >> text=API keys")
        pg.wait_for_selector("h3:has-text('API keys')")
        check("api keys page renders", True)
        pg.fill("input >> nth=0", "sender-key")
        pg.fill("input[placeholder^='address of your sending system']", "203.0.113.5")
        pg.click("button:has-text('Create')")
        pg.wait_for_selector("td:has-text('sender-key')")
        check("a key created with an address list and a limit shows both", "203.0.113.5" in pg.inner_text("main") and "0 / 10000" in pg.inner_text("main"), pg.inner_text("main")[:400])
        # two-factor sign-in: set up from the Account page, then sign in with password + code
        pg.click("nav >> text=Account")
        pg.wait_for_selector("button:has-text('Set up two-factor sign-in')")
        pg.click("button:has-text('Set up two-factor sign-in')")
        pg.wait_for_selector(".secretkey")
        sec = pg.inner_text(".secretkey").strip()
        pg.fill("input[placeholder='6-digit code']", totp(sec))
        pg.click("button:has-text('Turn on')")
        pg.wait_for_selector("text=Two-factor sign-in is on.")
        check("setup shows 10 recovery codes once", pg.locator(".secret .mono").count() == 10, pg.locator(".secret .mono").count())
        shot("6-2fa-recovery")
        pg.click("button:has-text('Done')")
        pg.click("button:has-text('Sign out')")
        pg.wait_for_selector("button:has-text('Sign in')")
        pg.fill("input >> nth=0", "admin")
        pg.fill("input[type=password]", PW)
        pg.click("button:has-text('Sign in')")
        pg.wait_for_selector("h2:has-text('Two-factor code')")
        check("password alone shows the code step, not the dashboard", pg.locator("nav").count() == 0)
        pg.fill("input >> nth=0", "000000")
        pg.click("button:has-text('Verify')")
        pg.wait_for_selector("text=invalid code")
        errors[:] = [e for e in errors if "401" not in e]   # the browser logs the expected 401 of the wrong code
        pg.fill("input >> nth=0", totp(sec, 1))
        pg.click("button:has-text('Verify')")
        pg.wait_for_selector("nav")
        check("a wrong code is refused and the right code signs in", pg.locator("nav >> text=Account").count() == 1)
        b.close()
    csp = [e for e in errors if "Content Security Policy" in e or "Refused" in e]
    check("no CSP violations in the browser console", not csp, csp[:3])
    check("no JavaScript errors or console errors", not errors, errors[:5])
finally:
    for p in procs:
        try:
            p.send_signal(signal.SIGTERM)
        except Exception:
            pass
    sh(os.path.join(ROOT, "tools/pftest/instance.sh"), "stop", P)
print("\n%d check(s) failed" % len(fails) if fails else "\nALL UI CHECKS PASSED")
sys.exit(1 if fails else 0)
