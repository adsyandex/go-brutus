package main

import (
	"testing"

	"github.com/elastic/go-grok"
	"github.com/elastic/go-grok/patterns"
)

func TestParseLine(t *testing.T) {
	g := grok.New()
	g.AddPatterns(patterns.Syslog)

	basePatterns := map[string]string{
		"LOG_PREFIX": `%{SYSLOGBASE2} %{DATA:logSrc} %{DATA:program}(?:\[%{BASE10NUM:pid}\])?:`,
	}
	logEntries := map[string]string{
		"SSH_AUTH": `%{LOG_PREFIX} %{WORD:result} password for (?:invalid user )?%{USERNAME:user} (?:account )?from %{IP:src_ip} port %{BASE10NUM:port} %{WORD:protocol}`,
	}
	g.AddPatterns(basePatterns)
	g.AddPatterns(logEntries)

	var pattern string
	for k := range logEntries {
		pattern += "%{" + k + "}|"
	}
	pattern = pattern[:len(pattern)-1]

	if err := g.Compile(pattern, true); err != nil {
		t.Fatalf("compile error: %v", err)
	}

	line := "Dec 18 06:41:01 host sshd[1234]: Failed password for invalid user svc from 65.2.161.68 port 46786 ssh2"
	res, err := g.ParseString(line)
	if err != nil {
		t.Fatalf("parse error: %v", err)
	}

	if res["src_ip"] != "65.2.161.68" {
		t.Errorf("ожидался IP 65.2.161.68, получено %v", res["src_ip"])
	}
	if res["user"] != "svc" {
		t.Errorf("ожидался user svc, получено %v", res["user"])
	}
}
