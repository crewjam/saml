package artifact

import (
	"context"
	"strconv"
	"sync"
	"testing"
	"time"
)

// fakeTimers records the timers a MemoryStore starts, so that a test can
// fire them.
type fakeTimers struct {
	mu     sync.Mutex
	delays []time.Duration
	fns    []func()
}

func (f *fakeTimers) afterFunc(d time.Duration, fn func()) func() bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.delays = append(f.delays, d)
	f.fns = append(f.fns, fn)
	return func() bool { return true }
}

// fireLast fires the last timer started and returns its delay.
func (f *fakeTimers) fireLast(t *testing.T) time.Duration {
	f.mu.Lock()
	if len(f.fns) == 0 {
		f.mu.Unlock()
		t.Fatal("no timer was started")
	}
	d, fn := f.delays[len(f.delays)-1], f.fns[len(f.fns)-1]
	f.mu.Unlock()
	fn()
	return d
}

// TestMemoryStoreTimerFollowsNow checks that a message's timer waits at
// most maxTimerDelay, and that the message is forgotten by Now, not by
// the system clock: kept while Now has not passed its expiry, however
// often the timer fires, and forgotten once Now has.
func TestMemoryStoreTimerFollowsNow(t *testing.T) {
	now := time.Date(2000, 1, 1, 0, 0, 0, 0, time.UTC)
	timers := &fakeTimers{}
	s := &MemoryStore{Now: func() time.Time { return now }, afterFunc: timers.afterFunc}
	ctx := context.Background()
	if err := s.Save(ctx, "a", StoredMessage{Recipient: "idp", ExpiresAt: now.Add(time.Hour)}); err != nil {
		t.Fatal(err)
	}
	if d := timers.fireLast(t); d != maxTimerDelay {
		t.Errorf("the timer waits %s, not %s", d, maxTimerDelay)
	}
	if s.Len() != 1 {
		t.Fatal("the message was forgotten before it expired by Now")
	}

	now = now.Add(2 * time.Hour)
	timers.fireLast(t)
	if s.Len() != 0 {
		t.Error("the message was kept after it expired by Now")
	}
}

// TestMemoryStoreFullForgetsExpired checks that Save into a full store
// first forgets the messages that have expired by Now, before any that
// has not, however recently the expired ones were saved.
func TestMemoryStoreFullForgetsExpired(t *testing.T) {
	now := time.Date(2000, 1, 1, 0, 0, 0, 0, time.UTC)
	s := &MemoryStore{MaxEntries: 2, Now: func() time.Time { return now }, afterFunc: (&fakeTimers{}).afterFunc}
	ctx := context.Background()
	if err := s.Save(ctx, "a", StoredMessage{Recipient: "idp", ExpiresAt: now.Add(time.Hour)}); err != nil {
		t.Fatal(err)
	}
	if err := s.Save(ctx, "b", StoredMessage{Recipient: "idp", ExpiresAt: now.Add(time.Minute)}); err != nil {
		t.Fatal(err)
	}
	now = now.Add(2 * time.Minute)
	if err := s.Save(ctx, "c", StoredMessage{Recipient: "idp", ExpiresAt: now.Add(time.Minute)}); err != nil {
		t.Fatalf("Save into a full store: %v", err)
	}
	if got, _ := s.Take(ctx, "a", "idp"); got == nil {
		t.Error("the oldest message was forgotten rather than the expired one")
	}
	if got, _ := s.Take(ctx, "b", "idp"); got != nil {
		t.Error("the expired message was kept")
	}
}

// TestMemoryStoreEvictsOldest checks that Save into a full store forgets
// the message saved longest ago, in the order they were saved, that
// saving under an artifact again counts as saving it anew, and that the
// store never keeps more than MaxEntries.
func TestMemoryStoreEvictsOldest(t *testing.T) {
	now := time.Date(2000, 1, 1, 0, 0, 0, 0, time.UTC)
	s := &MemoryStore{MaxEntries: 3, Now: func() time.Time { return now }, afterFunc: (&fakeTimers{}).afterFunc}
	ctx := context.Background()
	save := func(art string) {
		t.Helper()
		if err := s.Save(ctx, art, StoredMessage{Recipient: "idp", ExpiresAt: now.Add(time.Minute)}); err != nil {
			t.Fatalf("Save(%s): %v", art, err)
		}
		if s.Len() > 3 {
			t.Fatalf("Len = %d after Save(%s), more than MaxEntries", s.Len(), art)
		}
	}
	// a b c; saving a again makes it the newest: b c a.
	for _, art := range []string{"a", "b", "c", "a"} {
		save(art)
	}
	save("d") // forgets b: c a d
	save("e") // forgets c: a d e
	for art, want := range map[string]bool{"a": true, "b": false, "c": false, "d": true, "e": true} {
		got, err := s.Take(ctx, art, "idp")
		if err != nil {
			t.Fatal(err)
		}
		if (got != nil) != want {
			t.Errorf("Take(%s) found the message: %v, want %v", art, got != nil, want)
		}
	}
	if s.Len() != 0 || s.order.Len() != 0 {
		t.Errorf("Len = %d, order has %d, after taking every message", s.Len(), s.order.Len())
	}
}

// TestMemoryStoreExpiryKeepsOrder checks that a message forgotten by its
// timer leaves the eviction order too.
func TestMemoryStoreExpiryKeepsOrder(t *testing.T) {
	now := time.Date(2000, 1, 1, 0, 0, 0, 0, time.UTC)
	timers := &fakeTimers{}
	s := &MemoryStore{MaxEntries: 2, Now: func() time.Time { return now }, afterFunc: timers.afterFunc}
	ctx := context.Background()
	if err := s.Save(ctx, "a", StoredMessage{Recipient: "idp", ExpiresAt: now.Add(time.Second)}); err != nil {
		t.Fatal(err)
	}
	now = now.Add(time.Minute)
	timers.fireLast(t)
	if s.Len() != 0 || s.order.Len() != 0 {
		t.Fatalf("Len = %d, order has %d, after the message expired", s.Len(), s.order.Len())
	}
	for _, art := range []string{"b", "c", "d"} {
		if err := s.Save(ctx, art, StoredMessage{Recipient: "idp", ExpiresAt: now.Add(time.Minute)}); err != nil {
			t.Fatal(err)
		}
	}
	if got, _ := s.Take(ctx, "d", "idp"); got == nil {
		t.Error("the newest message was forgotten")
	}
}

// checkQueue checks that the expiry queue and the store hold the same
// messages, each at the index it records, none expiring before the front.
func checkQueue(t *testing.T, s *MemoryStore) {
	t.Helper()
	if len(s.queue) != len(s.messages) || s.order.Len() != len(s.messages) {
		t.Fatalf("%d messages, %d in the queue, %d in the order", len(s.messages), len(s.queue), s.order.Len())
	}
	for i, q := range s.queue {
		if e, ok := s.messages[q.artifact]; !ok || e.queued != q || q.index != i || !q.expiresAt.Equal(e.message.ExpiresAt) {
			t.Fatalf("queue[%d] is not the message under %q", i, q.artifact)
		}
		if q.expiresAt.Before(s.queue[0].expiresAt) {
			t.Fatalf("queue[%d] expires before queue[0]", i)
		}
	}
}

// TestMemoryStoreExpiryQueue checks that Save into a full store forgets
// the expired messages and no others, whatever the order they expire in,
// and that a message leaves the expiry queue however it is forgotten.
func TestMemoryStoreExpiryQueue(t *testing.T) {
	start := time.Date(2000, 1, 1, 0, 0, 0, 0, time.UTC)
	now := start
	timers := &fakeTimers{}
	s := &MemoryStore{MaxEntries: 6, Now: func() time.Time { return now }, afterFunc: timers.afterFunc}
	ctx := context.Background()
	save := func(art string, minutes int) {
		t.Helper()
		if err := s.Save(ctx, art, StoredMessage{Recipient: "idp", ExpiresAt: start.Add(time.Duration(minutes) * time.Minute)}); err != nil {
			t.Fatalf("Save(%s): %v", art, err)
		}
		checkQueue(t, s)
	}
	kept := func(want ...string) {
		t.Helper()
		if len(s.messages) != len(want) {
			t.Errorf("%d messages kept, want %v", len(s.messages), want)
		}
		for _, art := range want {
			if _, ok := s.messages[art]; !ok {
				t.Errorf("the message under %s was forgotten", art)
			}
		}
	}
	for _, m := range []struct {
		art     string
		minutes int
	}{{"a", 50}, {"b", 10}, {"c", 40}, {"d", 20}, {"e", 60}, {"f", 30}} {
		save(m.art, m.minutes)
	}
	save("c", 5) // replaced: it is now the first to expire
	if got, _ := s.Take(ctx, "d", "idp"); got == nil {
		t.Error("Take(d): no message")
	}
	checkQueue(t, s)
	save("g", 25)
	kept("a", "b", "c", "e", "f", "g")

	// With b, c and g expired there is room for h, so a, the oldest, stays.
	now = start.Add(27 * time.Minute)
	save("h", 70)
	kept("a", "e", "f", "h")

	// The timer of h forgets only h: a, e and f have expired as well, but
	// are kept until the store is full.
	now = start.Add(80 * time.Minute)
	timers.fireLast(t)
	checkQueue(t, s)
	kept("a", "e", "f")
	save("i", 90)
	save("j", 91)
	save("k", 92)
	kept("a", "e", "f", "i", "j", "k")
	save("l", 95)
	kept("i", "j", "k", "l")

	// No message has expired, so the oldest is forgotten.
	s.MaxEntries = 4
	save("m", 85)
	kept("j", "k", "l", "m")
}

// TestMemoryStoreFullSaveCost checks that the cost of Save into a full
// store does not grow with the number of messages in it: anyone who can
// start a login can keep the store full, and Save holds its lock.
func TestMemoryStoreFullSaveCost(t *testing.T) {
	const saves, tries = 200, 5
	now := time.Date(2000, 1, 1, 0, 0, 0, 0, time.UTC)
	ctx := context.Background()
	noTimer := func(time.Duration, func()) func() bool { return func() bool { return true } }
	// savesTake returns how long saves Saves into a full store of
	// maxEntries messages take, as the least of several tries.
	savesTake := func(maxEntries int) time.Duration {
		s := &MemoryStore{MaxEntries: maxEntries, Now: func() time.Time { return now }, afterFunc: noTimer}
		n := 0
		save := func(count int) {
			for range count {
				n++
				m := StoredMessage{Recipient: "idp", ExpiresAt: now.Add(time.Minute + time.Duration(n))}
				if err := s.Save(ctx, strconv.Itoa(n), m); err != nil {
					t.Fatal(err)
				}
			}
		}
		save(maxEntries)
		var least time.Duration
		for try := range tries {
			began := time.Now()
			save(saves)
			if took := time.Since(began); try == 0 || took < least {
				least = took
			}
		}
		return least
	}
	small, large := savesTake(1000), savesTake(100_000)
	if large > 20*small {
		t.Errorf("%d Saves into a full store take %s with 1000 messages, %s with 100000", saves, small, large)
	}
}
