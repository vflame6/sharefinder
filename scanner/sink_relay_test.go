package scanner

import (
	"bytes"
	"testing"
)

func TestRelaySink(t *testing.T) {
	var buf bytes.Buffer
	sink := NewRelaySink(&buf)
	// fed by the negotiation, whatever the logon gives afterwards
	sink.Negotiated("10.0.0.5", false)
	sink.Negotiated("10.0.0.6", true)
	sink.Negotiated("10.0.0.7", false)
	sink.Negotiated("10.0.0.5", false) // the same host again (another identity, a redial)
	if err := sink.Close(EndRecord{}); err != nil {
		t.Fatal(err)
	}
	if got, want := buf.String(), "10.0.0.5\n10.0.0.7\n"; got != want {
		t.Fatalf("relay list = %q, want %q", got, want)
	}
}
