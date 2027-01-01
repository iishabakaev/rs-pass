package provider_test

import (
	"context"
	"encoding/pem"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/hashicorp/terraform-plugin-go/tfprotov6"
)

func TestProtocolTLSUsesVerifiedSystemOrExplicitRoots(t *testing.T) {
	t.Setenv("RS_PASS_CONNECT_TOKEN", token)
	var requests atomic.Int32
	service := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		_, _ = fmt.Fprint(w, `{"value":"trusted-tls-value"}`)
	}))
	service.Config.ErrorLog = log.New(io.Discard, "", 0)
	service.StartTLS()
	defer service.Close()
	ca := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: service.Certificate().Raw}))
	for _, scenario := range []struct {
		name    string
		ca      any
		success bool
	}{
		{"untrusted-local-certificate", nil, false},
		{"explicit-private-ca", ca, true},
	} {
		t.Run(scenario.name, func(t *testing.T) {
			p := newProtocol(t)
			if diagnostics := p.configure(t, map[string]any{"endpoint": service.URL, "ca_pem": scenario.ca}); len(diagnostics) != 0 {
				t.Fatal(diagnosticsText(diagnostics))
			}
			reply := p.read(t, context.Background(), reference())
			if scenario.success {
				if len(reply.Diagnostics) != 0 {
					t.Fatal(diagnosticsText(reply.Diagnostics))
				}
				var value string
				if err := p.state(t, reply)["value"].As(&value); err != nil || value != "trusted-tls-value" {
					t.Fatal("trusted TLS value was not read")
				}
			} else {
				text := privateError(t, reply.Diagnostics, token, service.URL, "private-item-reference", ca)
				if !strings.Contains(text, "request transport failed") {
					t.Fatalf("unexpected TLS failure classification: %s", text)
				}
				p.noValue(t, reply)
			}
		})
	}
	if requests.Load() != 1 {
		t.Fatal("untrusted TLS request reached the credential endpoint")
	}
}

func TestProtocolCancellationAndConfiguredTimeoutPublishNoValue(t *testing.T) {
	t.Setenv("RS_PASS_CONNECT_TOKEN", token)
	for _, cancellation := range []bool{true, false} {
		name := "provider-request-timeout"
		if cancellation {
			name = "terraform-context-cancellation"
		}
		t.Run(name, func(t *testing.T) {
			started := make(chan struct{}, 1)
			abandoned := make(chan struct{}, 1)
			service := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				started <- struct{}{}
				<-r.Context().Done()
				abandoned <- struct{}{}
			}))
			defer service.Close()
			p := newProtocol(t)
			if diagnostics := p.configure(t, map[string]any{"endpoint": service.URL, "allow_http": true, "timeout_seconds": int64(1)}); len(diagnostics) != 0 {
				t.Fatal(diagnosticsText(diagnostics))
			}
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			done := make(chan *tfprotov6.ReadDataSourceResponse, 1)
			go func() { done <- p.read(t, ctx, reference()) }()
			select {
			case <-started:
			case <-time.After(5 * time.Second):
				t.Fatal("read did not reach the service")
			}
			if cancellation {
				cancel()
			}
			var reply *tfprotov6.ReadDataSourceResponse
			select {
			case reply = <-done:
			case <-time.After(5 * time.Second):
				t.Fatal("request did not honor cancellation or configured timeout")
			}
			text := privateError(t, reply.Diagnostics, token, service.URL, "private-item-reference")
			expected := "context deadline exceeded"
			if cancellation {
				expected = "context canceled"
			}
			if !strings.Contains(text, expected) {
				t.Fatalf("request lost cancellation classification: %s", text)
			}
			p.noValue(t, reply)
			select {
			case <-abandoned:
			case <-time.After(5 * time.Second):
				t.Fatal("cancelled read retained its HTTP request")
			}
		})
	}
}
