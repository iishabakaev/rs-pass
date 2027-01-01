package rspass_test

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	rspass "github.com/iishabakaev/rs-pass/sdk/go"
)

const clientToken = "test-connect-client-token-only"

func httpClient(t *testing.T, handler http.HandlerFunc) (*rspass.Client, *httptest.Server) {
	t.Helper()
	server := httptest.NewServer(handler)
	t.Cleanup(server.Close)
	client, err := rspass.New(server.URL, clientToken, rspass.Options{AllowHTTP: true})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(client.Close)
	return client, server
}

func tlsServer(t *testing.T, handler http.HandlerFunc) *httptest.Server {
	t.Helper()
	server := httptest.NewUnstartedServer(handler)
	server.Config.ErrorLog = log.New(io.Discard, "", 0)
	server.StartTLS()
	t.Cleanup(server.Close)
	return server
}

func TestReadAndFieldsEncodeLiteralSegmentsAndPreserveValues(t *testing.T) {
	var requests atomic.Int32
	client, _ := httpClient(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet || r.Header.Get("Authorization") != "Bearer "+clientToken ||
			r.Header.Get("Accept") != "application/json" {
			t.Error("request did not use authenticated JSON GET")
		}
		w.Header().Set("Content-Type", "application/json")
		switch requests.Add(1) {
		case 1:
			if r.RequestURI != "/v1/secrets/vault/DB%2Fprod%20%252F%3F%23/password%2F%25" {
				t.Error("literal reference segments were changed or decoded more than once")
			}
			_, _ = io.WriteString(w, `{"value":" \nпароль\t "}`)
		case 2:
			if r.RequestURI != "/v1/secrets/vault/DB%2Fprod%20%252F%3F%23" {
				t.Error("item request path did not preserve literal segments")
			}
			_, _ = io.WriteString(w, `{"fields":{"password":" \nпароль\t ","empty":"","custom / %":"literal"}}`)
		default:
			t.Error("unexpected extra request")
		}
	})
	value, err := client.Read(context.Background(), "vault", "DB/prod %2F?#", "password/%")
	if err != nil || value != " \nпароль\t " {
		t.Fatal("Read did not preserve exact field text", err)
	}
	fields, err := client.Fields(context.Background(), "vault", "DB/prod %2F?#")
	want := map[string]string{"password": value, "empty": "", "custom / %": "literal"}
	if err != nil || !reflect.DeepEqual(fields, want) || requests.Load() != 2 {
		t.Fatal("Fields did not return the complete exact map", err)
	}
}

func TestEveryReadUsesCurrentResponseAndNeverReturnsStaleValue(t *testing.T) {
	var requests atomic.Int32
	client, _ := httpClient(t, func(w http.ResponseWriter, _ *http.Request) {
		switch requests.Add(1) {
		case 1:
			_, _ = io.WriteString(w, `{"value":"old"}`)
		case 2:
			_, _ = io.WriteString(w, `{"value":"changed"}`)
		default:
			w.WriteHeader(http.StatusServiceUnavailable)
			_, _ = io.WriteString(w, `{"value":"must-not-be-returned"}`)
		}
	})
	for _, want := range []string{"old", "changed"} {
		got, err := client.Read(context.Background(), "vault", "item", "password")
		if err != nil || got != want {
			t.Fatal("read did not use current response", err)
		}
	}
	got, err := client.Read(context.Background(), "vault", "item", "password")
	var status *rspass.HTTPError
	if got != "" || !errors.As(err, &status) || status.StatusCode != 503 || requests.Load() != 3 {
		t.Fatal("failed refresh returned a stale value or retried the HTTP status", err)
	}
}

func TestTLSRequiresTrustedCAAndSnapshotsCallerPool(t *testing.T) {
	var requests atomic.Int32
	server := tlsServer(t, func(w http.ResponseWriter, r *http.Request) {
		if r.TLS.Version != tls.VersionTLS13 || r.TLS.CurveID != tls.X25519MLKEM768 {
			t.Error("unexpected TLS profile")
		}
		requests.Add(1)
		_, _ = io.WriteString(w, `{"value":"trusted"}`)
	})
	pool := x509.NewCertPool()
	beforeTrust, err := rspass.New(server.URL, clientToken, rspass.Options{RootCAs: pool})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(beforeTrust.Close)
	pool.AddCert(server.Certificate())
	if value, err := beforeTrust.Read(context.Background(), "vault", "item", "password"); value != "" || !errors.Is(err, rspass.ErrTransport) {
		t.Fatal("client used a later mutation of caller CA pool", err)
	}
	defaultRoots, err := rspass.New(server.URL, clientToken, rspass.Options{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(defaultRoots.Close)
	if value, err := defaultRoots.Read(context.Background(), "vault", "item", "password"); value != "" || !errors.Is(err, rspass.ErrTransport) {
		t.Fatal("untrusted TLS certificate was accepted", err)
	}
	trusted, err := rspass.New(server.URL, clientToken, rspass.Options{RootCAs: pool})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(trusted.Close)
	if value, err := trusted.Read(context.Background(), "vault", "item", "password"); err != nil || value != "trusted" {
		t.Fatal("caller-supplied CA did not authorize TLS server", err)
	}
	if requests.Load() != 1 {
		t.Fatal("an untrusted connection reached the HTTP handler")
	}
}

func TestClassicalTLSCannotReceiveCredentials(t *testing.T) {
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		t.Error("request reached a classical-only server")
	}))
	server.TLS = &tls.Config{CurvePreferences: []tls.CurveID{tls.X25519}}
	server.Config.ErrorLog = log.New(io.Discard, "", 0)
	server.StartTLS()
	t.Cleanup(server.Close)
	pool := x509.NewCertPool()
	pool.AddCert(server.Certificate())
	client, err := rspass.New(server.URL, clientToken, rspass.Options{RootCAs: pool})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(client.Close)
	if _, err := client.Read(context.Background(), "v", "i", "f"); !errors.Is(err, rspass.ErrTransport) {
		t.Fatal("expected a TLS failure", err)
	}
}

func TestInvalidConfigurationAndServiceTokenFailWithoutNetwork(t *testing.T) {
	var requests atomic.Int32
	_, server := httpClient(t, func(http.ResponseWriter, *http.Request) { requests.Add(1) })
	for _, endpoint := range []string{
		server.URL, "https://user:password@connect.invalid", "https://connect.invalid/path",
		"https://connect.invalid?token=value", "https://connect.invalid?", "https://connect.invalid#fragment", "https://connect.invalid#",
		"ftp://connect.invalid", "https:///missing-host", "not-a-url",
	} {
		if client, err := rspass.New(endpoint, clientToken, rspass.Options{}); client != nil || !errors.Is(err, rspass.ErrConfig) {
			t.Fatal("invalid endpoint was accepted", err)
		}
	}
	if client, err := rspass.New(server.URL, clientToken, rspass.Options{AllowHTTP: true, Timeout: -time.Second}); client != nil || !errors.Is(err, rspass.ErrConfig) {
		t.Fatal("negative request timeout was accepted", err)
	}
	for _, token := range []string{"short", "rsst1-sensitive-service-account-token", clientToken + "\r\nX-Header: bad", " contains whitespace", "non-ascii-пароль", strings.Repeat("a", 65537)} {
		if client, err := rspass.New(server.URL, token, rspass.Options{AllowHTTP: true}); client != nil || !errors.Is(err, rspass.ErrToken) {
			t.Fatal("invalid or service-account token was accepted", err)
		}
	}
	if requests.Load() != 0 {
		t.Fatal("configuration validation made a network request")
	}
}

func TestInvalidReferencesFailBeforeRequests(t *testing.T) {
	var requests atomic.Int32
	client, _ := httpClient(t, func(http.ResponseWriter, *http.Request) { requests.Add(1) })
	for _, segments := range [][3]string{
		{"", "item", "password"}, {"vault", "", "password"}, {"vault", "item", ""},
		{"vault", ".", "password"}, {"vault", "..", "password"}, {"vault", "item", "\x00"},
		{"vault", "item\n", "password"}, {"vault", "item", "\x7f"}, {"vault", "item", string([]byte{0xff})},
		{"vault", strings.Repeat("a", 4096), "password"},
	} {
		value, err := client.Read(context.Background(), segments[0], segments[1], segments[2])
		if value != "" || !errors.Is(err, rspass.ErrReference) {
			t.Fatal("invalid reference did not fail as a complete request", err)
		}
	}
	if fields, err := client.Fields(context.Background(), "vault", ".."); fields != nil || !errors.Is(err, rspass.ErrReference) {
		t.Fatal("invalid all-fields reference was accepted", err)
	}
	if value, err := client.Read(nil, "vault", "item", "password"); value != "" || !errors.Is(err, rspass.ErrReference) {
		t.Fatal("nil context was accepted", err)
	}
	if requests.Load() != 0 {
		t.Fatal("invalid reference reached the server")
	}
}

func TestErrorsAndClientFormattingOmitCredentialsAndRequestData(t *testing.T) {
	const privateItem = "private-item-reference"
	const privateBody = "private-response-value"
	client, server := httpClient(t, func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusForbidden)
		_ = json.NewEncoder(w).Encode(map[string]string{"value": privateBody, "token": clientToken})
	})
	_, err := client.Read(context.Background(), "private-vault-reference", privateItem, "password")
	var status *rspass.HTTPError
	if !errors.As(err, &status) || status.StatusCode != 403 {
		t.Fatal("HTTP error lost its status", err)
	}
	for _, format := range []string{"%v", "%+v", "%#v", "%s", "%q", "%x"} {
		for _, value := range []any{client, *client, err} {
			text := fmt.Sprintf(format, value)
			for _, private := range []string{clientToken, server.URL, privateItem, privateBody, "private-vault-reference"} {
				if strings.Contains(text, private) {
					t.Fatal("formatted client or error exposed private data")
				}
			}
		}
	}
}
