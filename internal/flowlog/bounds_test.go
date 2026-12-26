package flowlog

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func readEvents(t *testing.T, path string) []Event {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var evs []Event
	for _, line := range strings.Split(strings.TrimSpace(string(data)), "\n") {
		var e Event
		if err := json.Unmarshal([]byte(line), &e); err != nil {
			t.Fatal(err)
		}
		evs = append(evs, e)
	}
	return evs
}

// A flood of one kind of event is cut and counted; it hides neither another
// kind nor anything from the observer.
func TestSinkBoundsAFlood(t *testing.T) {
	dir := t.TempDir()
	s, err := NewSink(dir)
	if err != nil {
		t.Fatal(err)
	}
	seen := 0
	s.SetObserver(func(Event) { seen++ })
	if err := s.Open("a"); err != nil {
		t.Fatal(err)
	}
	const flood = 20000
	for i := range flood {
		s.Write(Event{Type: TypeDeny, SandboxID: "a", Verdict: "deny", Reason: "blocked_range", DstPort: uint16(i)})
	}
	s.Write(Event{Type: TypeDeny, SandboxID: "a", Verdict: "deny", Reason: "dns_bypass"})
	s.Write(Event{Type: TypeQuarantine, SandboxID: "a", Verdict: "quarantined"})
	if err := s.Close("a"); err != nil {
		t.Fatal(err)
	}
	var logged, suppressed uint64
	other := 0
	for _, e := range readEvents(t, Path(dir, "a")) {
		switch {
		case e.Type == TypeSuppressed:
			if e.OfType != TypeDeny || e.Reason != "blocked_range" || !e.IsDenial() {
				t.Errorf("event %+v", e)
			}
			suppressed += e.Count
		case e.Reason == "blocked_range":
			logged++
		default:
			other++
		}
	}
	if logged+suppressed != flood || logged < kindBurst || logged > kindBurst+10*kindRate {
		t.Errorf("%d logged and %d suppressed of %d", logged, suppressed, flood)
	}
	if other != 2 || seen != flood+2 {
		t.Errorf("%d other events, %d observed", other, seen)
	}
}

// The line that says what is missing comes by itself.
func TestSuppressedIsReportedAfterTheFlood(t *testing.T) {
	dir := t.TempDir()
	s, _ := NewSink(dir)
	if err := s.Open("a"); err != nil {
		t.Fatal(err)
	}
	defer s.CloseAll()
	for range kindBurst * 2 {
		s.Write(Event{Type: TypeDNS, SandboxID: "a", Verdict: "refused", Reason: "not_allowlisted"})
	}
	time.Sleep(1500 * time.Millisecond)
	evs := readEvents(t, Path(dir, "a"))
	if last := evs[len(evs)-1]; last.Type != TypeSuppressed || last.Count == 0 {
		t.Errorf("last event %+v", last)
	}
}

func TestSinkCutsLongFields(t *testing.T) {
	dir := t.TempDir()
	s, _ := NewSink(dir)
	if err := s.Open("a"); err != nil {
		t.Fatal(err)
	}
	long := strings.Repeat("<é", 1<<20)
	s.Write(Event{Type: TypeRelay, SandboxID: "a", Verdict: "deny", HTTPHost: long, SNI: long, Answers: make([]string, 5000)})
	s.CloseAll()
	st, err := os.Stat(Path(dir, "a"))
	if err != nil || st.Size() > 8<<10 {
		t.Errorf("a line of %d bytes, %v", st.Size(), err)
	}
	if e := readEvents(t, Path(dir, "a"))[0]; !strings.HasPrefix(e.HTTPHost, "<é<é") || !strings.HasSuffix(e.HTTPHost, "...") {
		t.Errorf("host %q", e.HTTPHost)
	}
}

// Something that keeps the file small writes its newest part back. Those
// events were seen already.
func TestFollowDoesNotRepeatWhatWasKept(t *testing.T) {
	path := filepath.Join(t.TempDir(), "s.jsonl")
	line := func(name string, ts time.Time) string {
		b, _ := json.Marshal(Event{TS: ts, Type: TypeDNS, QName: name})
		return string(b) + "\n"
	}
	now := time.Now()
	old := line("before.", now.Add(-time.Hour))
	if err := os.WriteFile(path, []byte(strings.Repeat(old, 50)), 0o600); err != nil {
		t.Fatal(err)
	}
	got := make(chan string, 100)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go Follow(ctx, path, func(e Event) { got <- e.QName })
	time.Sleep(3 * followPoll)

	// Cut before anything new was seen, then with something new behind it.
	if err := os.WriteFile(path, []byte(strings.Repeat(old, 5)), 0o600); err != nil {
		t.Fatal(err)
	}
	time.Sleep(3 * followPoll)
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	f.WriteString(line("new.", time.Now()))
	select {
	case q := <-got:
		if q != "new." {
			t.Fatalf("got %q again", q)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("nothing after the cut")
	}
	select {
	case q := <-got:
		t.Fatalf("got %q as well", q)
	case <-time.After(2 * followPoll):
	}
}
