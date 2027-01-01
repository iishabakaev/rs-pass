package rspass_test

import (
	"context"
	"crypto/x509"
	"errors"
	"io"
	"net/http"
	"sync/atomic"
	"testing"
	"time"

	rspass "github.com/iishabakaev/rs-pass/sdk/go"
)

func await[T any](t *testing.T, channel <-chan T) T {
	t.Helper()
	select {
	case value := <-channel:
		return value
	case <-time.After(5 * time.Second):
		t.Fatal("test event did not arrive")
		var zero T
		return zero
	}
}

func TestRedirectsNeverForwardTokenOrFollowSameOrigin(t *testing.T) {
	var forwarded atomic.Int32
	_, target := httpClient(t, func(http.ResponseWriter, *http.Request) { forwarded.Add(1) })
	for _, status := range []int{301, 302, 303, 307, 308} {
		for _, sameOrigin := range []bool{false, true} {
			var requests atomic.Int32
			origin := tlsServer(t, func(w http.ResponseWriter, r *http.Request) {
				requests.Add(1)
				location := target.URL + "/stolen"
				if sameOrigin {
					location = "/stolen"
				}
				w.Header().Set("Location", location)
				w.WriteHeader(status)
			})
			pool := x509.NewCertPool()
			pool.AddCert(origin.Certificate())
			client, err := rspass.New(origin.URL, clientToken, rspass.Options{RootCAs: pool})
			if err != nil {
				t.Fatal(err)
			}
			value, err := client.Read(context.Background(), "vault", "item", "password")
			client.Close()
			var httpError *rspass.HTTPError
			if value != "" || !errors.As(err, &httpError) || httpError.StatusCode != status || requests.Load() != 1 || forwarded.Load() != 0 {
				t.Fatal("redirect was followed or did not preserve its status", err)
			}
		}
	}
}

func TestContextCancellationStopsHeaderAndBodyReads(t *testing.T) {
	for _, sendHeaders := range []bool{false, true} {
		t.Run(map[bool]string{false: "headers", true: "body"}[sendHeaders], func(t *testing.T) {
			started := make(chan struct{}, 1)
			finished := make(chan struct{}, 1)
			client, _ := httpClient(t, func(w http.ResponseWriter, r *http.Request) {
				if sendHeaders {
					w.WriteHeader(http.StatusOK)
					_, _ = io.WriteString(w, `{"value":"partial`)
					w.(http.Flusher).Flush()
				}
				started <- struct{}{}
				<-r.Context().Done()
				finished <- struct{}{}
			})
			ctx, cancel := context.WithCancel(context.Background())
			t.Cleanup(cancel)
			result := make(chan error, 1)
			go func() {
				value, err := client.Read(ctx, "vault", "item", "password")
				if value != "" {
					result <- errors.New("cancelled request returned partial plaintext")
					return
				}
				result <- err
			}()
			await(t, started)
			cancel()
			if err := await(t, result); !errors.Is(err, context.Canceled) {
				t.Fatal("context cancellation was lost", err)
			}
			await(t, finished)
		})
	}
}

func TestWholeRequestTimeoutIncludesResponseBody(t *testing.T) {
	started := make(chan struct{}, 1)
	client, server := httpClient(t, func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, `{"value":"partial`)
		w.(http.Flusher).Flush()
		started <- struct{}{}
		<-r.Context().Done()
	})
	client.Close()
	client, err := rspass.New(server.URL, clientToken, rspass.Options{AllowHTTP: true, Timeout: 100 * time.Millisecond})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(client.Close)
	result := make(chan error, 1)
	go func() {
		value, err := client.Read(context.Background(), "vault", "item", "password")
		if value != "" {
			result <- errors.New("timed-out request returned partial plaintext")
			return
		}
		result <- err
	}()
	await(t, started)
	if err := await(t, result); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatal("whole-request timeout did not cover stalled body", err)
	}
}

func TestCloseRefusesFutureCallsWithoutCancellingExistingRead(t *testing.T) {
	started := make(chan struct{}, 1)
	release := make(chan struct{})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	client, _ := httpClient(t, func(w http.ResponseWriter, r *http.Request) {
		started <- struct{}{}
		select {
		case <-release:
			_, _ = io.WriteString(w, `{"value":"complete"}`)
		case <-r.Context().Done():
		}
	})
	copy := *client
	result := make(chan error, 1)
	go func() {
		value, err := client.Read(ctx, "vault", "item", "password")
		if err == nil && value != "complete" {
			err = errors.New("in-flight request returned incomplete value")
		}
		result <- err
	}()
	await(t, started)
	client.Close()
	copy.Close()
	if value, err := copy.Read(ctx, "vault", "item", "password"); value != "" || !errors.Is(err, rspass.ErrClosed) {
		t.Fatal("copied client stayed open after Close", err)
	}
	if fields, err := client.Fields(ctx, "vault", "item"); fields != nil || !errors.Is(err, rspass.ErrClosed) {
		t.Fatal("closed client accepted an all-fields request", err)
	}
	close(release)
	if err := await(t, result); err != nil {
		t.Fatal("Close cancelled an already running request", err)
	}
}

func TestCancelledContextAndTransportFailureReturnNoValueOrRequestDetails(t *testing.T) {
	var requests atomic.Int32
	client, server := httpClient(t, func(http.ResponseWriter, *http.Request) { requests.Add(1) })
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if value, err := client.Read(ctx, "private-vault", "private-item", "password"); value != "" || !errors.Is(err, context.Canceled) {
		t.Fatal("already-cancelled context did not fail", err)
	}
	if requests.Load() != 0 {
		t.Fatal("already-cancelled call reached the server")
	}
	server.Close()
	if value, err := client.Read(context.Background(), "private-vault", "private-item", "password"); value != "" || !errors.Is(err, rspass.ErrTransport) || err.Error() != rspass.ErrTransport.Error() {
		t.Fatal("transport failure retained request details or a value", err)
	}
}
