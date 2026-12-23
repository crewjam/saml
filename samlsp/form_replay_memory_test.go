package samlsp

import (
	"errors"
	"net/url"
	"runtime"
	"strconv"
	"strings"
	"testing"

	"gotest.tools/v3/assert"
	is "gotest.tools/v3/assert/cmp"
)

// liveHeap returns the bytes of heap in use after a garbage collection.
func liveHeap() uint64 {
	runtime.GC()
	var m runtime.MemStats
	runtime.ReadMemStats(&m)
	return m.HeapAlloc
}

// A form of many short fields is small as a body and large as url.Values.
// MaxFormSize and MaxEntries bound the memory the store holds only if it
// keeps the form as the bytes that MaxFormSize counts.
func TestFormReplayStoreMemory(t *testing.T) {
	form := url.Values{"a": {"b c", "d"}}
	for i := range 5000 {
		form.Set(strconv.FormatInt(int64(i), 36), "")
	}
	assert.Assert(t, len(form.Encode()) <= DefaultFormReplayMaxFormSize)

	for name, parsed := range map[string]bool{
		"body":                      false,
		"parsed by the application": true,
	} {
		t.Run(name, func(t *testing.T) {
			const forms = 50
			store := &MemoryFormReplayStore{}
			before := liveHeap()
			for i := range forms {
				req := formPost("/frob?q=1", form)
				if parsed {
					assert.NilError(t, req.ParseForm())
				}
				ok, err := store.SaveForm(req, strconv.Itoa(i))
				assert.NilError(t, err)
				assert.Assert(t, ok)
			}
			after := liveHeap()
			assert.Check(t, after <= before+forms*DefaultFormReplayMaxFormSize,
				"%d forms of %d bytes hold %d bytes", forms, len(form.Encode()), after-before)

			// the form is replayed as it was posted
			saved, ok, err := store.TakeForm(nil, "0")
			assert.NilError(t, err)
			assert.Assert(t, ok)
			assert.Check(t, is.Equal("/frob?q=1", saved.URI))
			assert.Check(t, is.DeepEqual(form, saved.Form))
		})
	}
}

// The URI is kept with the form, and counts against the same limit.
func TestFormReplayTooLargeWithURI(t *testing.T) {
	for name, tc := range map[string]struct {
		uri      string
		form     url.Values
		tooLarge bool
	}{
		"at the limit":   {uri: "/frob?q=1", form: url.Values{"a": {"bcdef"}}},
		"over the limit": {uri: "/frob?q=12", form: url.Values{"a": {"bcdef"}}, tooLarge: true},
		"uri alone":      {uri: "/frob?q=" + strings.Repeat("x", 32), form: url.Values{}, tooLarge: true},
	} {
		t.Run(name, func(t *testing.T) {
			store := &MemoryFormReplayStore{MaxFormSize: 16}
			ok, err := store.SaveForm(formPost(tc.uri, tc.form), "1")
			if tc.tooLarge {
				assert.Check(t, errors.Is(err, ErrFormTooLarge))
				assert.Check(t, !ok)
				return
			}
			assert.NilError(t, err)
			assert.Check(t, ok)
		})
	}
}
