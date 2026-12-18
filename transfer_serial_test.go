package main

import (
	"testing"

	"github.com/miekg/dns"
)

// writeDuringStream commits a write the first time the transfer sends a
// message, standing in for an UPDATE that lands while a stream is open.
type writeDuringStream struct {
	streamWriter
	h    *Handler
	done bool
}

func (w *writeDuringStream) WriteMsg(m *dns.Msg) error {
	err := w.streamWriter.WriteMsg(m)
	if !w.done {
		w.done = true
		w.h.commitWrite(nil, []dns.RR{txtRR("late."+w.h.cfg.Zone, 5, "{}")})
	}
	return err
}

func ixfrRequest(zone string, serial uint32) *dns.Msg {
	req := axfrRequest(zone, dns.TypeIXFR)
	req.Ns = []dns.RR{&dns.SOA{Hdr: dns.RR_Header{Name: zone, Rrtype: dns.TypeSOA}, Serial: serial}}
	return req
}

func streamRRs(msgs []*dns.Msg) []dns.RR {
	var out []dns.RR
	for _, m := range msgs {
		out = append(out, m.Answer...)
	}
	return out
}

// The closing SOA tells the client which serial it now holds. If a write
// lands mid-stream, the stream must still end at the serial its deltas reach;
// otherwise the client skips the new write for good.
func TestIXFRClosingSOAMatchesReplayedDeltas(t *testing.T) {
	cfg := testConfig()
	h := NewHandler(NewSampleStore(), cfg)
	h.serial.Store(100)
	h.changelog = NewMemChangeLog(100)
	h.commitWrite(nil, []dns.RR{txtRR("first."+cfg.Zone, 5, "{}")}) // serial 101

	w := &writeDuringStream{streamWriter: streamWriter{proto: "tcp"}, h: h}
	handleIXFR(h, w, ixfrRequest(cfg.Zone, 100))

	rrs := streamRRs(w.msgs)
	first, ok1 := rrs[0].(*dns.SOA)
	last, ok2 := rrs[len(rrs)-1].(*dns.SOA)
	if !ok1 || !ok2 {
		t.Fatalf("stream must open and close with an SOA, got %T ... %T", rrs[0], rrs[len(rrs)-1])
	}
	if first.Serial != 101 || last.Serial != 101 {
		t.Fatalf("stream opened at serial %d and closed at %d, want 101 for both: only the delta to 101 was sent", first.Serial, last.Serial)
	}
	for _, rr := range rrs {
		if rr.Header().Name == "late."+cfg.Zone {
			t.Fatalf("stream ending at serial 101 carried the serial-102 write")
		}
	}
}

// commitWrite bumps the serial before it journals the delta. An IXFR that
// arrives in between must not be answered with an empty difference list,
// which tells the client it is current while it is missing the write.
func TestIXFRFallsBackToFullWhenJournalTrailsSerial(t *testing.T) {
	cfg := testConfig()
	h := NewHandler(NewSampleStore(), cfg)
	h.serial.Store(100)
	h.changelog = NewMemChangeLog(100)
	h.serial.Add(1) // serial is 101, delta 101 not yet recorded

	w := &streamWriter{proto: "tcp"}
	handleIXFR(h, w, ixfrRequest(cfg.Zone, 100))

	var txt int
	for _, rr := range streamRRs(w.msgs) {
		if _, ok := rr.(*dns.TXT); ok {
			txt++
		}
	}
	if txt == 0 {
		t.Fatalf("IXFR from 100 at serial 101 sent no records; want a full transfer when the journal cannot explain the gap")
	}
}
