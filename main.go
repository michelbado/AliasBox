package main

import (
	"context"
	"database/sql"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"sync"
	"syscall"
	"time"

	"golang.org/x/crypto/bcrypt"
)

var version = "0.1.0"

type App struct {
	cfg   *Config
	db    *DB
	keys  *Keys
	audit *Auditor
	src   *Sources
	act   *ActLog
	acc   *AccessLog

	trusted      *Sources      // addresses exempt from the login throttle
	webCert      *certReloader // built-in HTTPS certificate, reloaded without a restart
	webCertOnce  sync.Once
	certMu       sync.Mutex // guards certStaged (certificates being replaced from the UI)
	certStaged   map[string]*stagedCert
	certStageTTL time.Duration // 0 = 10 minutes
	trustedOnce  sync.Once
	authAudit    auditLimiter // caps audit rows caused by unauthenticated login failures
	hc           healthCache
	healthTTL    time.Duration // 0 = no caching (tests)
	cnt          *Counters
	lg           *loginLimiter
	alertOnce    sync.Once
	alertEng     *alertEngine      // alert watcher state (alerts.go)
	abuse        abuseStore        // per-source rate counters (abuse.go)
	anchorMem    anchorMem         // what this process last wrote as the anchor record (auditanchor.go)
	auditCheck   auditCheckState   // result of the audit chain / anchor self-check (auditanchor.go)
	auditArchive auditArchiveState // retention of the admin audit log (auditretention.go)
	logIdx       logIndexState     // search index of closed log files (logindex.go)
	searchHook   func(path string) // tests: called for every file a search is about to scan
	logSeal      logSealer         // tamper evidence for the mail logs (logseal.go)
	authFile     authSync          // Dovecot password list (smtpauth.go)
	mfa          mfaStore          // sign-ins waiting for the second factor
	keyMu        sync.Mutex
	keyUses      map[int64]*keyUse // per API key change counters (keylimit.go)
}

func main() {
	cmd := "serve"
	if len(os.Args) > 1 {
		cmd = os.Args[1]
	}
	if cmd == "version" {
		fmt.Println("aliasbox", version)
		return
	}
	cfg, err := loadConfig()
	if err != nil {
		log.Fatalf("config: %v", err)
	}
	db, err := openDB(cfg.DataDir)
	if err != nil {
		log.Fatalf("database: %v", err)
	}
	au, err := newAuditor(db, newKeys(cfg.MasterKey).audit)
	if err != nil {
		log.Fatalf("audit: %v", err)
	}
	a := &App{cfg: cfg, db: db, keys: newKeys(cfg.MasterKey), audit: au, lg: newLoginLimiter(), cnt: newCounters()}
	a.src = &Sources{db: db}
	a.act = newActLog(cfg.LogDir, a.cnt)

	switch cmd {
	case "reset-password": // aliasbox reset-password <username>   (local recovery, audited)
		if len(os.Args) < 3 {
			log.Fatal("usage: aliasbox reset-password <username>")
		}
		pw := randSecret(20)
		h, _ := bcrypt.GenerateFromPassword([]byte(pw), 12)
		res, err := db.w.Exec(`UPDATE users SET pass_hash=?, must_change=1, disabled=0 WHERE username=?`, string(h), os.Args[2])
		if n, _ := res.RowsAffected(); err != nil || n == 0 {
			log.Fatalf("user not found")
		}
		db.w.Exec(`DELETE FROM sessions WHERE user_id=(SELECT id FROM users WHERE username=?)`, os.Args[2])
		au.LogSync(Event{Kind: "admin", Actor: "local-cli", IP: "-", Action: "user.password_reset_cli", Object: os.Args[2]})
		fmt.Printf("new temporary password for %s: %s\n(must be changed at next login)\n", os.Args[2], pw)
		au.Close()
		a.act.Close()
		db.Close()
		return
	case "verify-logs": // aliasbox verify-logs [days]   re-hash sealed logs against the audit log (0 or no argument = everything); exit 1 on a mismatch
		days := 0
		if len(os.Args) > 2 {
			fmt.Sscan(os.Args[2], &days)
		}
		rep, err := a.verifyLogs(context.Background(), days)
		if err != nil {
			log.Fatalf("verify-logs: %v", err)
		}
		fmt.Println(rep.Message)
		for _, p := range rep.Problems {
			fmt.Printf("  %-9s %s: %s\n", strings.ToUpper(p.Status), p.Name, p.Detail)
		}
		fmt.Printf("checked %d, intact %d, expired by retention %d, %d MB read\n", rep.Checked, rep.Intact, rep.Expired, rep.Bytes>>20)
		au.Close()
		a.act.Close()
		db.Close()
		if len(rep.Problems) > 0 {
			os.Exit(1)
		}
		if !rep.OK { // not everything could be checked
			os.Exit(2)
		}
		return
	case "reindex": // aliasbox reindex [force]   build the search index of closed log files now (force = rebuild all)
		n, err := a.indexPass(context.Background(), len(os.Args) > 2 && os.Args[2] == "force")
		if err != nil {
			log.Fatalf("reindex: %v", err)
		}
		fmt.Printf("%d log files indexed\n", n)
		au.Close()
		a.act.Close()
		db.Close()
		return
	case "archive-audit": // aliasbox archive-audit   archive the audit rows older than ALIASBOX_AUDIT_RETAIN_DAYS now (nothing happens while a legal hold is on)
		if a.cfg.AuditRetainDays <= 0 {
			fmt.Println("ALIASBOX_AUDIT_RETAIN_DAYS is 0: the audit log is kept forever, nothing to archive")
		} else if h := a.legalHold(); h.On {
			fmt.Println("legal hold is on: nothing is archived or deleted")
		} else if n, err := a.archiveAudit(context.Background(), time.Now()); err != nil {
			log.Fatalf("archive-audit: %v", err)
		} else {
			fmt.Printf("%d audit rows archived\n", n)
		}
		au.Close()
		a.act.Close()
		db.Close()
		return
	case "anchor-audit": // aliasbox anchor-audit   write an anchor line now and print the newest entry number and hash (to keep a copy elsewhere)
		if l, wrote, err := a.writeAuditAnchor(time.Now()); err != nil {
			log.Fatalf("anchor-audit: %v", err)
		} else if l.ID == 0 {
			fmt.Println("the audit log is empty: nothing to anchor")
		} else {
			fmt.Printf("entry #%d\nhash %s\n(%s)\n", l.ID, l.Hash, map[bool]string{true: "anchor written", false: "no new entries since the last anchor"}[wrote])
		}
		au.Close()
		a.act.Close()
		db.Close()
		return
	case "verify-audit-anchor": // aliasbox verify-audit-anchor <entry number> <hash>   check an anchor from an off-server copy; exit 1 on a mismatch
		if len(os.Args) < 4 {
			log.Fatal("usage: aliasbox verify-audit-anchor <entry number> <hash>")
		}
		var id int64
		fmt.Sscan(os.Args[2], &id)
		res := a.checkAnchorValue(id, strings.ToLower(os.Args[3]))
		if len(os.Args) > 4 { // optional: the "keyed since entry #N" number from the same message
			var kf int64
			fmt.Sscan(os.Args[4], &kf)
			if kf > 0 && a.audit.keyedFrom > 0 && kf != a.audit.keyedFrom {
				res = map[string]any{"match": false, "status": "different", "detail": fmt.Sprintf("the keyed-chain boundary was entry #%d when this anchor was made and is #%d now: the chain was rewritten", kf, a.audit.keyedFrom)}
			}
		}
		fmt.Println(res["status"], "-", res["detail"])
		au.Close()
		a.act.Close()
		db.Close()
		if res["match"] != true {
			os.Exit(1)
		}
		return
	case "adopt-audit-boundary": // aliasbox adopt-audit-boundary   confirm the keyed-chain boundary written by an earlier version (checks the chain first)
		kf, err := au.AdoptLegacyBoundary()
		if err != nil {
			fmt.Println("not adopted:", err)
			au.Close()
			a.act.Close()
			db.Close()
			os.Exit(1)
		}
		fmt.Printf("the keyed-chain boundary (entry #%d) is now authenticated; restart the service\n", kf)
		au.Close()
		a.act.Close()
		db.Close()
		return
	case "reset-2fa": // aliasbox reset-2fa <username>   (local recovery when the authenticator and the recovery codes are lost, audited)
		if len(os.Args) < 3 {
			log.Fatal("usage: aliasbox reset-2fa <username>")
		}
		if err := a.clear2FA(0, os.Args[2], true); err != nil {
			log.Fatalf("%v", err)
		}
		au.LogSync(Event{Kind: "admin", Actor: "local-cli", IP: "-", Action: "user.2fa_reset_cli", Object: os.Args[2]})
		fmt.Printf("two-factor sign-in removed for %s; roles that require it set it up again at the next login\n", os.Args[2])
		au.Close()
		a.act.Close()
		db.Close()
		return
	case "serve":
		if err := cfg.checkGuards(); err != nil {
			log.Fatalf("configuration: %v", err)
		}
		mode, err := cfg.httpExposure()
		if err != nil {
			log.Fatalf("web interface: %v", err)
		}
		log.Printf("web interface: %s on %s", mode, cfg.HTTPAddr)
	default:
		log.Fatalf("unknown command %q (serve | reset-password <user> | reset-2fa <user> | verify-logs [days] | reindex [force] | archive-audit | anchor-audit | verify-audit-anchor <id> <hash> [keyed-from] | adopt-audit-boundary | version)", cmd)
	}

	if len(cfg.Domains) == 0 {
		log.Fatal("ALIASBOX_DOMAINS is required (e.g. clients.example.com)")
	}
	a.acc = newAccessLog(cfg.LogDir)
	a.healthTTL = 5 * time.Second
	if err := a.bootstrapAdmin(); err != nil {
		log.Fatalf("bootstrap: %v", err)
	}
	if err := a.src.Reload(); err != nil {
		log.Fatalf("sources: %v", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	mapLn, err := net.Listen("tcp", cfg.MapAddr)
	if err != nil {
		log.Fatalf("socketmap listen %s: %v", cfg.MapAddr, err)
	}
	polLn, err := net.Listen("tcp", cfg.PolicyAddr)
	if err != nil {
		log.Fatalf("policy listen %s: %v", cfg.PolicyAddr, err)
	}
	go a.serveMap(mapLn)
	go a.servePolicy(polLn)
	go a.tailMailLog(ctx)
	go a.alertLoop(ctx)
	go func() { // forget the login-throttle keys of clients that went quiet
		for ctx.Err() == nil {
			select {
			case <-ctx.Done():
			case <-time.After(5 * time.Minute):
				a.lg.prune()
			}
		}
	}()
	if err := a.syncAuthFile(); err != nil {
		log.Printf("SMTP login: password list not written: %v", err)
	}
	go a.logSealLoop(ctx)
	go a.auditArchiveLoop(ctx)
	go a.auditAnchorLoop(ctx)
	go a.logIndexLoop(ctx)
	go func() { // housekeeping: compress/expire activity logs, drop expired sessions
		for {
			maintainActLogs(cfg.LogDir, cfg.RetainDays, cfg.CompressAfter)
			maintainMailLogs(cfg.MailLog, cfg.CompressAfter, cfg.RetainDays)
			a.db.w.Exec(`DELETE FROM sessions WHERE expires_at<?`, time.Now().Unix())
			select {
			case <-ctx.Done():
				return
			case <-time.After(time.Hour):
			}
		}
	}()
	if err := a.initWebCert(); err != nil {
		log.Fatalf("web interface: %v", err)
	}
	httpSrv := a.newHTTPServer()
	go func() {
		var err error
		if cfg.HTTPCert != "" {
			err = httpSrv.ListenAndServeTLS("", "") // the certificate comes from GetCertificate (hot reload)
		} else {
			err = httpSrv.ListenAndServe()
		}
		if err != http.ErrServerClosed {
			log.Fatalf("http: %v", err)
		}
	}()
	go func() { // keep the in-memory source list fresh even if changed by another process
		for ctx.Err() == nil {
			time.Sleep(30 * time.Second)
			a.src.Reload()
			a.trustedSet().Reload()
			if err := a.syncAuthFile(); err != nil {
				log.Printf("SMTP login: password list not written: %v", err)
			}
		}
	}()
	au.Log(Event{Kind: "admin", Actor: "system", IP: "-", Action: "system.start", Object: "aliasbox", Detail: map[string]any{"version": version}})
	log.Printf("AliasBox %s up: socketmap %s, policy %s, http %s, domains %v", version, cfg.MapAddr, cfg.PolicyAddr, cfg.HTTPAddr, cfg.Domains)

	hup := make(chan os.Signal, 1) // SIGHUP (systemctl reload aliasbox): reload the web certificate now, without a restart
	signal.Notify(hup, syscall.SIGHUP)
	go func() {
		for range hup {
			if a.webCert == nil {
				log.Print("SIGHUP: no built-in HTTPS certificate to reload")
				continue
			}
			if err := a.webCert.Reload(); err != nil {
				log.Printf("SIGHUP: web certificate NOT reloaded, still serving the previous one: %v", err)
			}
		}
	}()
	sig := make(chan os.Signal, 1)
	signal.Notify(sig, syscall.SIGINT, syscall.SIGTERM)
	<-sig
	log.Print("shutting down...")
	sc, sdone := context.WithTimeout(context.Background(), 20*time.Second)
	defer sdone()
	mapLn.Close()
	polLn.Close()
	httpSrv.Shutdown(sc)
	cancel()
	au.Log(Event{Kind: "admin", Actor: "system", IP: "-", Action: "system.stop", Object: "aliasbox"})
	a.acc.Close()
	a.act.Close()
	au.Close()
	db.Close()
}

// bootstrapAdmin creates the first superadmin with a random one-time password printed to stdout.
func (a *App) bootstrapAdmin() error {
	var n int
	if err := a.db.w.QueryRow(`SELECT COUNT(*) FROM users`).Scan(&n); err != nil && err != sql.ErrNoRows {
		return err
	}
	if n > 0 {
		return nil
	}
	pw := randSecret(20)
	h, _ := bcrypt.GenerateFromPassword([]byte(pw), 12)
	if _, err := a.db.w.Exec(`INSERT INTO users(username,pass_hash,role,must_change,created_at) VALUES('admin',?,'superadmin',1,?)`, string(h), time.Now().Unix()); err != nil {
		return err
	}
	a.audit.LogSync(Event{Kind: "admin", Actor: "system", IP: "-", Action: "user.create", Object: "admin", Detail: map[string]any{"role": "superadmin", "bootstrap": true}})
	fmt.Printf("\n=== FIRST RUN ===\nsuperadmin user: admin\ntemporary password: %s\n(change it at first login; this is shown only once)\n=================\n\n", pw)
	return nil
}
