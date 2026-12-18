package main

import (
	"encoding/base64"
	"net"
	"testing"
	"time"

	"github.com/miekg/dns"
)

// startTSIGServer runs the handler behind a real miekg/dns TCP server so the
// library's own TSIG signing and verification are in the loop, which the
// fake ResponseWriters used elsewhere cannot exercise.
func startTSIGServer(t *testing.T, h *Handler) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	started := make(chan struct{})
	srv := &dns.Server{
		Listener:          ln,
		Handler:           h,
		TsigProvider:      h.tsigProvider,
		MsgAcceptFunc:     acceptFunc,
		NotifyStartedFunc: func() { close(started) },
	}
	go func() { _ = srv.ActivateAndServe() }()
	<-started
	t.Cleanup(func() { _ = srv.Shutdown() })
	return ln.Addr().String()
}

// A transfer is always several messages (SOA, records, SOA). RFC 8945 §5.3.1
// signs every message after the first over the previous MAC plus the TSIG
// timers only, and a standard client verifies them that way.
func TestTSIGSignedTransferVerifiesEndToEnd(t *testing.T) {
	const keyName = "xfer.key."
	provider, err := newHMACProvider(map[string]string{
		keyName: base64.StdEncoding.EncodeToString([]byte("an-adequately-long-test-secret!!")),
	})
	if err != nil {
		t.Fatal(err)
	}

	for _, tc := range []struct {
		name  string
		qtype uint16
	}{
		{"AXFR", dns.TypeAXFR},
		{"IXFR", dns.TypeIXFR},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := NewHandler(NewSampleStore(), Config{Zone: "contractdb.internal.", TTL: 5, Serial: 100})
			h.tsigProvider = provider
			h.changelog = NewMemChangeLog(100)
			h.commitWrite(nil, []dns.RR{txtRR("a.contractdb.internal.", 5, "{}")})
			addr := startTSIGServer(t, h)

			req := new(dns.Msg)
			if tc.qtype == dns.TypeIXFR {
				req.SetIxfr(h.cfg.Zone, 100, "ns1."+h.cfg.Zone, "hostmaster."+h.cfg.Zone)
			} else {
				req.SetAxfr(h.cfg.Zone)
			}
			req.SetTsig(keyName, dns.HmacSHA256, 300, time.Now().Unix())

			tr := &dns.Transfer{TsigProvider: provider}
			env, err := tr.In(req, addr)
			if err != nil {
				t.Fatal(err)
			}
			envelopes, rrs := 0, 0
			for e := range env {
				if e.Error != nil {
					t.Fatalf("envelope %d: %v", envelopes+1, e.Error)
				}
				envelopes++
				rrs += len(e.RR)
			}
			if envelopes < 2 || rrs < 3 {
				t.Fatalf("got %d envelopes carrying %d records, want a complete multi-message transfer", envelopes, rrs)
			}
		})
	}
}
