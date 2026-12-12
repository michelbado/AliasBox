package main

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// Security review #2 (C-053): the sudo rule used wildcards ("postsuper -d [0-9A-Za-z]*") which also match spaces and
// further options, so "postsuper -d A -c /attacker/dir" was allowed and made a root process read an attacker's
// Postfix configuration. sudo now only runs a root-owned helper that accepts six exact forms.

const helperPath = "/usr/local/sbin/aliasbox-queue"

func TestSudoersGrantsOnlyTheValidatingHelper(t *testing.T) {
	b, err := os.ReadFile("deploy/aliasbox.sudoers")
	if err != nil {
		t.Fatal(err)
	}
	var rules []string
	for _, l := range strings.Split(strings.ReplaceAll(string(b), "\\\n", " "), "\n") {
		if l = strings.TrimSpace(l); l != "" && !strings.HasPrefix(l, "#") && !strings.HasPrefix(l, "Defaults") {
			rules = append(rules, l)
		}
	}
	if len(rules) != 1 {
		t.Fatalf("want exactly one rule, got %d: %v", len(rules), rules)
	}
	for _, bad := range []string{"/usr/sbin/postsuper", "/usr/sbin/postqueue", "/usr/sbin/postfix", "ALL=(ALL", "[0-9A-Za-z]*", "NOPASSWD: ALL"} {
		if strings.Contains(rules[0], bad) {
			t.Errorf("sudo rule must not grant %q directly: %s", bad, rules[0])
		}
	}
	for _, cmd := range strings.Split(strings.SplitN(rules[0], "NOPASSWD:", 2)[1], ",") {
		cmd = strings.TrimSpace(cmd)
		if !strings.HasPrefix(cmd, helperPath+" ") {
			t.Errorf("every allowed command must be the helper, got %q", cmd)
		}
	}
	if visudo, err := exec.LookPath("visudo"); err == nil {
		if out, err := exec.Command(visudo, "-cf", "deploy/aliasbox.sudoers").CombinedOutput(); err != nil {
			t.Errorf("visudo rejects the file: %s", out)
		}
	}
}

// the helper, run against fake postqueue/postsuper that record how they were called
func runHelper(t *testing.T, stdin string, args ...string) (exit int, calls string) {
	t.Helper()
	dir := t.TempDir()
	src, err := os.ReadFile("deploy/aliasbox-queue")
	if err != nil {
		t.Fatal(err)
	}
	script := strings.ReplaceAll(string(src), "/usr/sbin/", dir+"/")
	if script == string(src) {
		t.Fatal("helper does not call the Postfix tools by absolute /usr/sbin path")
	}
	os.WriteFile(filepath.Join(dir, "helper"), []byte(script), 0o755)
	rec := filepath.Join(dir, "calls.txt")
	for _, tool := range []string{"postqueue", "postsuper", "postfix", "postcat"} {
		os.WriteFile(filepath.Join(dir, tool), []byte("#!/bin/sh\necho \""+tool+" $*\" >> "+rec+"\ncat >> "+rec+" 2>/dev/null\n"), 0o755)
	}
	cmd := exec.Command(filepath.Join(dir, "helper"), args...)
	cmd.Stdin = strings.NewReader(stdin)
	cmd.Env = []string{"PATH=/usr/bin:/bin"}
	err = cmd.Run()
	if ee, ok := err.(*exec.ExitError); ok {
		exit = ee.ExitCode()
	} else if err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(rec)
	return exit, strings.TrimSpace(string(b))
}

func TestQueueHelperAcceptsOnlyTheSixExactForms(t *testing.T) {
	ok := []struct {
		stdin string
		args  []string
		want  string
	}{
		{"", []string{"list"}, "postqueue -j"},
		{"", []string{"retry", "ABC123DEF0"}, "postqueue -i ABC123DEF0"},
		{"", []string{"delete", "ABC123DEF0"}, "postsuper -d ABC123DEF0"},
		{"ABC123DEF0\n0123456789AbCdEfG\n", []string{"delete-stdin"}, "postsuper -d -\nABC123DEF0\n0123456789AbCdEfG"},
		{"", []string{"reload-postfix"}, "postfix reload"},
		{"", []string{"recipients", "ABC123DEF0"}, "postcat -q ABC123DEF0"},
	}
	for _, c := range ok {
		if exit, calls := runHelper(t, c.stdin, c.args...); exit != 0 || calls != c.want {
			t.Errorf("%v: exit %d, calls %q, want %q", c.args, exit, calls, c.want)
		}
	}
	long := strings.Repeat("A", 21)
	refused := []struct {
		stdin string
		args  []string
	}{
		{"", nil},
		{"", []string{"list", "-c", "/tmp/evil"}},
		{"", []string{"list", "extra"}},
		{"", []string{"delete"}},
		{"", []string{"delete", "ABC123DEF0", "-c", "/tmp/evil"}}, // what the old wildcard rule allowed
		{"", []string{"delete", "ABC123DEF0 -c /tmp/evil"}},
		{"", []string{"delete", "-c"}},
		{"", []string{"delete", "-d"}},
		{"", []string{"delete", "ALL"}},
		{"", []string{"delete", "ABC"}}, // too short
		{"", []string{"delete", long}},  // too long
		{"", []string{"delete", "ABC123DEF0;id"}},
		{"", []string{"delete", "ABC123$(id)"}},
		{"", []string{"delete", "ABC123\nDEF0"}},
		{"", []string{"delete", "ABC1ü3DEF0"}},
		{"", []string{"retry", "../../etc/passwd"}},
		{"", []string{"retry", "ABC123DEF0", "extra"}},
		{"", []string{"retry", "-c", "/tmp/evil"}},
		{"", []string{"flush"}},
		{"", []string{"recipients"}},
		{"", []string{"recipients", "ABC123DEF0", "extra"}},
		{"", []string{"recipients", "-c", "/tmp/evil"}},
		{"", []string{"recipients", "ABC123DEF0;id"}},
		{"", []string{"recipients", "ABC"}},
		{"", []string{"reload-postfix", "-c", "/tmp/evil"}}, // no options through the reload verb
		{"", []string{"reload-postfix", "extra"}},
		{"", []string{"reload"}}, // the verb is "reload-postfix"
		{"", []string{"stop"}},
		{"", []string{"-j"}},
		{"", []string{"delete-stdin", "extra"}},
		{"", []string{"delete-stdin"}},                  // nothing to delete
		{"ALL\n", []string{"delete-stdin"}},             // "ALL" would mean the whole queue
		{"ABC123DEF0\nALL\n", []string{"delete-stdin"}}, // one bad line refuses all, nothing is deleted
		{"ABC123DEF0\n-c /tmp/evil\n", []string{"delete-stdin"}},
		{"ABC123DEF0\n\n", []string{"delete-stdin"}}, // empty line
	}
	for _, c := range refused {
		exit, calls := runHelper(t, c.stdin, c.args...)
		if exit == 0 || calls != "" {
			t.Errorf("args %q stdin %q must be refused without running anything: exit %d, calls %q", c.args, c.stdin, exit, calls)
		}
	}
}

func TestServiceCallsPostfixOnlyThroughTheHelperWhenUsingSudo(t *testing.T) {
	a := newTestApp(t)
	a.cfg.PostfixSudo = true
	a.cfg.PostfixConfigDir = "/some/private/config" // must never reach a root process
	cases := []struct {
		prog string
		args []string
		want string
	}{
		{"postqueue", []string{"-j"}, "sudo -n " + helperPath + " list"},
		{"postqueue", []string{"-i", "ABC123DEF0"}, "sudo -n " + helperPath + " retry ABC123DEF0"},
		{"postsuper", []string{"-d", "ABC123DEF0"}, "sudo -n " + helperPath + " delete ABC123DEF0"},
		{"postsuper", []string{"-d", "-"}, "sudo -n " + helperPath + " delete-stdin"},
		{"postfix", []string{"reload"}, "sudo -n " + helperPath + " reload-postfix"},
	}
	for _, c := range cases {
		cmd := a.pfCmd(context.Background(), c.prog, c.args...)
		if got := strings.Join(cmd.Args, " "); got != c.want {
			t.Errorf("%s %v: got %q, want %q", c.prog, c.args, got, c.want)
		}
	}
	// anything else is not translatable and must not become a root command
	for _, args := range [][]string{{"-f"}, {"-d", "ALL"}, {"-c", "/x", "-j"}, {"stop"}, {"reload", "-c", "/x"}} {
		for _, prog := range []string{"postsuper", "postfix"} {
			cmd := a.pfCmd(context.Background(), prog, args...)
			if strings.Contains(strings.Join(cmd.Args, " "), "sudo") {
				t.Errorf("%s %v must not be sent to sudo: %v", prog, args, cmd.Args)
			}
		}
	}
	// without sudo (private test instances) the tools are called directly, with -c
	a.cfg.PostfixSudo = false
	if got := strings.Join(a.pfCmd(context.Background(), "postqueue", "-j").Args, " "); !strings.HasSuffix(got, "postqueue -c /some/private/config -j") {
		t.Errorf("direct call: %q", got)
	}
}

// "recipients" must show the envelope recipients and NOTHING of the message: the helper cuts postcat's output before the contents.
func TestQueueHelperRecipientsNeverShowsTheMessage(t *testing.T) {
	dir := t.TempDir()
	src, _ := os.ReadFile("deploy/aliasbox-queue")
	os.WriteFile(filepath.Join(dir, "helper"), []byte(strings.ReplaceAll(string(src), "/usr/sbin/", dir+"/")), 0o755)
	os.WriteFile(filepath.Join(dir, "postcat"), []byte(`#!/bin/sh
cat <<'EOF'
*** ENVELOPE RECORDS deferred/A/ABC123DEF0 ***
message_size:             259             794               2               0             259               0
sender: bounce@example.test
original_recipient: mask1@notify.maskdomain.local
recipient: real1@email.local
original_recipient: mask2@notify.maskdomain.local
recipient: real2@email.local
*** MESSAGE CONTENTS deferred/A/ABC123DEF0 ***
Subject: SECRET SUBJECT
recipient: body-line-that-looks-like-a-record@evil.test

SECRET BODY
*** HEADER EXTRACTED deferred/A/ABC123DEF0 ***
*** MESSAGE FILE END deferred/A/ABC123DEF0 ***
EOF
`), 0o755)
	out, err := exec.Command(filepath.Join(dir, "helper"), "recipients", "ABC123DEF0").Output()
	if err != nil {
		t.Fatal(err)
	}
	want := "original_recipient: mask1@notify.maskdomain.local\nrecipient: real1@email.local\noriginal_recipient: mask2@notify.maskdomain.local\nrecipient: real2@email.local\n"
	if string(out) != want {
		t.Errorf("helper output:\n%s\nwant:\n%s", out, want)
	}
}
