package bomhort

import (
	"context"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"
)

// newTestClient returns a client for srv that records sleeps instead of sleeping.
func newTestClient(srv *httptest.Server, slept *[]time.Duration) *Client {
	c := New(srv.URL)
	c.MinInterval = 0
	c.sleep = func(_ context.Context, d time.Duration) error {
		if slept != nil {
			*slept = append(*slept, d)
		}
		return nil
	}
	return c
}

func TestGetRetriesThenSucceeds(t *testing.T) {
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch calls.Add(1) {
		case 1:
			w.Header().Set("Retry-After", "7")
			w.WriteHeader(http.StatusTooManyRequests)
		case 2:
			w.WriteHeader(http.StatusServiceUnavailable)
		default:
			w.Write([]byte(`{"ok":true}`))
		}
	}))
	defer srv.Close()
	var slept []time.Duration
	var v struct{ OK bool }
	if err := newTestClient(srv, &slept).GetJSON(context.Background(), "/x", &v); err != nil || !v.OK {
		t.Fatalf("GetJSON = %+v, %v", v, err)
	}
	if len(slept) != 2 || slept[0] != 7*time.Second || slept[1] != 2*time.Second {
		t.Fatalf("slept %v, want [7s (Retry-After) 2s (backoff)]", slept)
	}
}

func TestGetGivesUp(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusServiceUnavailable)
		w.Write([]byte("down"))
	}))
	defer srv.Close()
	c := newTestClient(srv, nil)
	c.MaxRetries = 2
	_, err := c.Get(context.Background(), "/x")
	se, ok := err.(*StatusError)
	if !ok || se.Status != 503 || se.Body != "down" {
		t.Fatalf("err = %v", err)
	}
}

func TestGetDoesNotRetry404(t *testing.T) {
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		http.Error(w, `{"error":"SBOM not found"}`, http.StatusNotFound)
	}))
	defer srv.Close()
	_, err := newTestClient(srv, nil).Get(context.Background(), "/x")
	if !IsNotFound(err) || calls.Load() != 1 {
		t.Fatalf("err = %v after %d calls", err, calls.Load())
	}
}

func TestThrottleSpacesRequests(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.Write([]byte("{}")) }))
	defer srv.Close()
	c := New(srv.URL)
	c.MinInterval = 30 * time.Millisecond
	start := time.Now()
	for i := 0; i < 4; i++ {
		if _, err := c.Get(context.Background(), "/"); err != nil {
			t.Fatal(err)
		}
	}
	if elapsed := time.Since(start); elapsed < 90*time.Millisecond {
		t.Fatalf("4 requests took %v, want at least 3 intervals of 30ms", elapsed)
	}
}
