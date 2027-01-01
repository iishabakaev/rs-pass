package rspass

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"
)

// Options configures transport security and the whole-request timeout.
type Options struct {
	// Timeout defaults to 30 seconds. Negative durations are refused.
	Timeout time.Duration
	// RootCAs replaces system roots when non-nil; New clones it.
	RootCAs *x509.CertPool
	// AllowHTTP permits plaintext HTTP on a trusted local or cluster network.
	AllowHTTP bool
}

// Client is safe for concurrent reads and Close. Copies share the same lifecycle.
// Create it with New; the zero value is closed.
type Client struct {
	state *clientState
}

type clientState struct {
	mu       sync.RWMutex
	closed   bool
	endpoint url.URL
	token    string
	http     *http.Client
}

// Format hides credentials, endpoint and transport internals for every fmt verb.
func (Client) Format(state fmt.State, _ rune) {
	_, _ = io.WriteString(state, "rspass.Client{redacted}")
}

// New accepts an HTTPS origin and a connect client token, not a service-account
// token. It never reads credentials or proxy settings from the environment.
func New(endpoint, token string, options Options) (*Client, error) {
	origin, err := url.Parse(endpoint)
	if err != nil || strings.ContainsAny(endpoint, "?#") || !validOrigin(origin, options.AllowHTTP) || options.Timeout < 0 {
		return nil, ErrConfig
	}
	if !validToken(token) {
		return nil, ErrToken
	}
	timeout := options.Timeout
	if timeout == 0 {
		timeout = 30 * time.Second
	}
	var roots *x509.CertPool
	if options.RootCAs != nil {
		roots = options.RootCAs.Clone()
	}
	transport := &http.Transport{
		DialContext:         (&net.Dialer{Timeout: timeout, KeepAlive: 30 * time.Second}).DialContext,
		ForceAttemptHTTP2:   true,
		MaxIdleConns:        10,
		MaxIdleConnsPerHost: 2,
		IdleConnTimeout:     90 * time.Second,
		TLSHandshakeTimeout: 10 * time.Second,
		TLSClientConfig: &tls.Config{
			RootCAs:          roots,
			MinVersion:       tls.VersionTLS13,
			CurvePreferences: []tls.CurveID{tls.X25519MLKEM768},
		},
		DisableCompression:     true,
		MaxResponseHeaderBytes: 64 << 10,
	}
	return &Client{state: &clientState{
		endpoint: *origin,
		token:    token,
		http: &http.Client{
			Transport: transport,
			Timeout:   timeout,
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		},
	}}, nil
}

func validOrigin(origin *url.URL, allowHTTP bool) bool {
	return origin != nil && (origin.Scheme == "https" || allowHTTP && origin.Scheme == "http") &&
		origin.Hostname() != "" && origin.User == nil && origin.Opaque == "" &&
		(origin.Path == "" || origin.Path == "/") && origin.RawPath == "" &&
		origin.RawQuery == "" && !origin.ForceQuery && origin.Fragment == "" &&
		!strings.ContainsAny(origin.Host, "\\ \t\r\n")
}

func validToken(token string) bool {
	if len(token) < 16 || len(token) > 65536 || strings.HasPrefix(token, "rsst1-") {
		return false
	}
	for _, b := range []byte(token) {
		if b < 0x21 || b > 0x7e {
			return false
		}
	}
	return true
}

// Read returns one exact field string, including an empty value or whitespace.
// Pass literal segments, not percent-encoded references. No partial value is
// returned on failure. HTTP statuses use HTTPError; cancellation and timeout use
// context.Canceled and context.DeadlineExceeded. Other failures use fixed errors.
func (c *Client) Read(ctx context.Context, vault, item, field string) (string, error) {
	value, _, err := c.read(ctx, false, vault, item, field)
	return value, err
}

// Fields returns all fields with values for one item. It does not cache the map.
// Its lookup, transport and error behavior is the same as Read.
func (c *Client) Fields(ctx context.Context, vault, item string) (map[string]string, error) {
	_, fields, err := c.read(ctx, true, vault, item)
	return fields, err
}

// Close releases idle connections and refuses future reads. It is idempotent and
// does not cancel calls already in progress; use their contexts for cancellation.
func (c *Client) Close() {
	if c == nil || c.state == nil {
		return
	}
	c.state.mu.Lock()
	c.state.closed = true
	c.state.token = ""
	c.state.http.CloseIdleConnections()
	c.state.mu.Unlock()
}

func (c *Client) request(ctx context.Context, segments []string) (*http.Request, *http.Client, error) {
	if ctx == nil || !validSegments(segments) {
		return nil, nil, ErrReference
	}
	if c == nil || c.state == nil {
		return nil, nil, ErrClosed
	}
	c.state.mu.RLock()
	defer c.state.mu.RUnlock()
	if c.state.closed {
		return nil, nil, ErrClosed
	}
	endpoint := c.state.endpoint
	path := "/v1/secrets"
	for _, segment := range segments {
		path += "/" + url.PathEscape(segment)
	}
	endpoint.Path, _ = url.PathUnescape(path)
	endpoint.RawPath = path
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint.String(), nil)
	if err != nil {
		return nil, nil, ErrReference
	}
	request.Header.Set("Authorization", "Bearer "+c.state.token)
	request.Header.Set("Accept", "application/json")
	return request, c.state.http, nil
}

func validSegments(segments []string) bool {
	total := 0
	for _, segment := range segments {
		total += len(segment)
		if total > 4096 || segment == "" || segment == "." || segment == ".." || !utf8.ValidString(segment) {
			return false
		}
		for _, r := range segment {
			if unicode.IsControl(r) {
				return false
			}
		}
	}
	return true
}

func transportError(ctx context.Context, err error) error {
	if ctx.Err() != nil {
		return ctx.Err()
	}
	var netError net.Error
	if errors.Is(err, context.DeadlineExceeded) || errors.As(err, &netError) && netError.Timeout() {
		return context.DeadlineExceeded
	}
	return ErrTransport
}
