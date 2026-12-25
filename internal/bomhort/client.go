// Package bomhort is a small read-only client for the BOMHort REST API.
// It only uses GET endpoints and needs no credentials.
package bomhort

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Client talks to one BOMHort API gateway.
type Client struct {
	Base        string        // e.g. http://localhost:8080
	HTTP        *http.Client  // defaults to a client with a 60 s timeout
	MinInterval time.Duration // minimum gap between requests (client-side throttle)
	MaxRetries  int           // retries for 429 and 5xx answers

	sleep func(context.Context, time.Duration) error // replaced in tests
	mu    sync.Mutex
	last  time.Time
}

// New returns a client that sends at most 8 requests a second and retries 5 times.
func New(base string) *Client {
	return &Client{
		Base:        strings.TrimRight(base, "/"),
		HTTP:        &http.Client{Timeout: 60 * time.Second},
		MinInterval: 125 * time.Millisecond,
		MaxRetries:  5,
	}
}

// StatusError is a non-2xx answer that was not retried or ran out of retries.
type StatusError struct {
	Path   string
	Status int
	Body   string
}

func (e *StatusError) Error() string {
	return fmt.Sprintf("GET %s: HTTP %d: %s", e.Path, e.Status, e.Body)
}

// GetJSON fetches path (starting with /) and decodes the JSON answer into v.
func (c *Client) GetJSON(ctx context.Context, path string, v any) error {
	raw, err := c.Get(ctx, path)
	if err != nil {
		return err
	}
	if err := json.Unmarshal(raw, v); err != nil {
		return fmt.Errorf("GET %s: decode: %w", path, err)
	}
	return nil
}

// Get fetches path and returns the raw body of a 2xx answer.
func (c *Client) Get(ctx context.Context, path string) ([]byte, error) {
	backoff := time.Second
	for attempt := 0; ; attempt++ {
		if err := c.throttle(ctx); err != nil {
			return nil, err
		}
		status, body, retryAfter, err := c.once(ctx, path)
		switch {
		case err != nil && ctx.Err() != nil:
			return nil, ctx.Err()
		case err == nil && status/100 == 2:
			return body, nil
		case attempt >= c.MaxRetries || (err == nil && !retryable(status)):
			if err != nil {
				return nil, fmt.Errorf("GET %s: %w", path, err)
			}
			return nil, &StatusError{Path: path, Status: status, Body: snippet(body)}
		}
		wait := backoff
		if retryAfter > 0 {
			wait = retryAfter
		}
		if err := c.pause(ctx, wait); err != nil {
			return nil, err
		}
		backoff = min(2*backoff, 30*time.Second)
	}
}

func (c *Client) once(ctx context.Context, path string) (int, []byte, time.Duration, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.Base+path, nil)
	if err != nil {
		return 0, nil, 0, err
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", "bomscope")
	hc := c.HTTP
	if hc == nil {
		hc = http.DefaultClient
	}
	resp, err := hc.Do(req)
	if err != nil {
		return 0, nil, 0, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 256<<20))
	if err != nil {
		return 0, nil, 0, err
	}
	var ra time.Duration
	if s, err := strconv.Atoi(resp.Header.Get("Retry-After")); err == nil && s > 0 {
		ra = time.Duration(min(s, 120)) * time.Second
	}
	return resp.StatusCode, body, ra, nil
}

func retryable(status int) bool {
	return status == http.StatusTooManyRequests || status == http.StatusBadGateway ||
		status == http.StatusServiceUnavailable || status == http.StatusGatewayTimeout
}

// throttle keeps at least MinInterval between the starts of two requests.
func (c *Client) throttle(ctx context.Context) error {
	c.mu.Lock()
	wait := time.Until(c.last.Add(c.MinInterval))
	c.last = time.Now().Add(max(wait, 0))
	c.mu.Unlock()
	if wait <= 0 {
		return nil
	}
	return c.pause(ctx, wait)
}

func (c *Client) pause(ctx context.Context, d time.Duration) error {
	if c.sleep != nil {
		return c.sleep(ctx, d)
	}
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}

func snippet(b []byte) string {
	s := strings.TrimSpace(string(b))
	if len(s) > 200 {
		s = s[:200] + "..."
	}
	return s
}

// IsNotFound reports whether err is an HTTP 404 from the API.
func IsNotFound(err error) bool {
	var se *StatusError
	return errors.As(err, &se) && se.Status == http.StatusNotFound
}
