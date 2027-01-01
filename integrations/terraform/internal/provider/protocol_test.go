package provider_test

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/hashicorp/terraform-plugin-framework/providerserver"
	"github.com/hashicorp/terraform-plugin-go/tfprotov6"
	"github.com/hashicorp/terraform-plugin-go/tftypes"
	"github.com/iishabakaev/rs-pass/integrations/terraform/internal/provider"
)

const token = "connect-client-token-private-fixture"

type protocol struct {
	server tfprotov6.ProviderServer
	schema *tfprotov6.GetProviderSchemaResponse
}

func newProtocol(t *testing.T) protocol {
	t.Helper()
	server := providerserver.NewProtocol6(provider.New())()
	schema, err := server.GetProviderSchema(context.Background(), &tfprotov6.GetProviderSchemaRequest{})
	if err != nil {
		t.Fatal(err)
	}
	if diagnosticsText(schema.Diagnostics) != "" {
		t.Fatal(diagnosticsText(schema.Diagnostics))
	}
	return protocol{server: server, schema: schema}
}

func dynamic(t *testing.T, schema *tfprotov6.Schema, overrides map[string]any) *tfprotov6.DynamicValue {
	t.Helper()
	values := make(map[string]tftypes.Value)
	for _, attribute := range schema.Block.Attributes {
		values[attribute.Name] = tftypes.NewValue(attribute.ValueType(), overrides[attribute.Name])
	}
	value, err := tfprotov6.NewDynamicValue(schema.ValueType(), tftypes.NewValue(schema.ValueType(), values))
	if err != nil {
		t.Fatal(err)
	}
	return &value
}

func (p protocol) configure(t *testing.T, config map[string]any) []*tfprotov6.Diagnostic {
	t.Helper()
	reply, err := p.server.ConfigureProvider(context.Background(), &tfprotov6.ConfigureProviderRequest{
		Config: dynamic(t, p.schema.Provider, config),
	})
	if err != nil {
		t.Fatal(err)
	}
	return reply.Diagnostics
}

func (p protocol) read(t *testing.T, ctx context.Context, reference map[string]any) *tfprotov6.ReadDataSourceResponse {
	t.Helper()
	reply, err := p.server.ReadDataSource(ctx, &tfprotov6.ReadDataSourceRequest{
		TypeName: "rspass_secret",
		Config:   dynamic(t, p.schema.DataSourceSchemas["rspass_secret"], reference),
	})
	if err != nil {
		t.Fatal(err)
	}
	return reply
}

func (p protocol) state(t *testing.T, reply *tfprotov6.ReadDataSourceResponse) map[string]tftypes.Value {
	t.Helper()
	if reply.State == nil {
		return nil
	}
	value, err := reply.State.Unmarshal(p.schema.DataSourceSchemas["rspass_secret"].ValueType())
	if err != nil {
		t.Fatal(err)
	}
	if value.IsNull() {
		return nil
	}
	var attributes map[string]tftypes.Value
	if err := value.As(&attributes); err != nil {
		t.Fatal(err)
	}
	return attributes
}

func (p protocol) noValue(t *testing.T, reply *tfprotov6.ReadDataSourceResponse) {
	t.Helper()
	if state := p.state(t, reply); state != nil && !state["value"].IsNull() {
		t.Fatal("failed read published a value")
	}
}

func diagnosticsText(diagnostics []*tfprotov6.Diagnostic) string {
	var text strings.Builder
	for _, diagnostic := range diagnostics {
		text.WriteString(diagnostic.Summary)
		text.WriteByte('\n')
		text.WriteString(diagnostic.Detail)
		text.WriteByte('\n')
	}
	return text.String()
}

func privateError(t *testing.T, diagnostics []*tfprotov6.Diagnostic, forbidden ...string) string {
	t.Helper()
	if len(diagnostics) == 0 {
		t.Fatal("expected a diagnostic error")
	}
	text := diagnosticsText(diagnostics)
	for _, diagnostic := range diagnostics {
		if diagnostic.Severity != tfprotov6.DiagnosticSeverityError {
			t.Fatal("expected only error diagnostics")
		}
	}
	for i, value := range forbidden {
		if value != "" && strings.Contains(text, value) {
			t.Fatalf("diagnostic disclosed forbidden fixture %d", i)
		}
	}
	return text
}

func reference() map[string]any {
	return map[string]any{"vault": "private-vault-reference", "item": "private-item-reference", "field": "private-field-reference"}
}

func TestProtocolReadsFreshLiteralFieldsIntoSensitiveState(t *testing.T) {
	t.Setenv("RS_PASS_CONNECT_TOKEN", token)
	values := []string{" \tsecret-α\n", "", "new-value-after-refresh"}
	type request struct{ method, uri, authorization string }
	requests := make(chan request, len(values))
	var reads atomic.Int32
	service := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests <- request{r.Method, r.RequestURI, r.Header.Get("Authorization")}
		index := int(reads.Add(1)) - 1
		if index >= len(values) {
			http.Error(w, "unexpected retry", http.StatusInternalServerError)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]string{"value": values[index]})
	}))
	defer service.Close()
	p := newProtocol(t)
	if len(p.schema.ResourceSchemas) != 0 || len(p.schema.DataSourceSchemas) != 1 {
		t.Fatal("provider must expose only its read-only data source")
	}
	for _, attribute := range p.schema.Provider.Block.Attributes {
		if attribute.Name == "token" {
			t.Fatal("connect token must not be an HCL attribute")
		}
	}
	var sensitive bool
	for _, attribute := range p.schema.DataSourceSchemas["rspass_secret"].Block.Attributes {
		if attribute.Name == "value" {
			sensitive = attribute.Sensitive && attribute.Computed && !attribute.Optional && !attribute.Required
		}
	}
	if !sensitive {
		t.Fatal("returned plaintext must be computed and sensitive")
	}
	if diagnostics := p.configure(t, map[string]any{"endpoint": service.URL, "allow_http": true}); len(diagnostics) != 0 {
		t.Fatal(diagnosticsText(diagnostics))
	}
	ref := map[string]any{"vault": "vault /%α", "item": "item /%β", "field": "field /%γ"}
	for _, expected := range values {
		reply := p.read(t, context.Background(), ref)
		if len(reply.Diagnostics) != 0 {
			t.Fatal(diagnosticsText(reply.Diagnostics))
		}
		state := p.state(t, reply)
		var got string
		if err := state["value"].As(&got); err != nil || got != expected {
			t.Fatal("returned value lost whitespace, empty content or freshness")
		}
		for name, expected := range ref {
			var got string
			if err := state[name].As(&got); err != nil || got != expected {
				t.Fatalf("reference %s changed in state", name)
			}
		}
		request := <-requests
		if request.method != "GET" || request.authorization != "Bearer "+token {
			t.Fatal("read did not use the connect client token")
		}
		if request.uri != "/v1/secrets/vault%20%2F%25%CE%B1/item%20%2F%25%CE%B2/field%20%2F%25%CE%B3" {
			t.Fatalf("reference was not encoded as literal segments: %s", request.uri)
		}
	}
	if reads.Load() != int32(len(values)) {
		t.Fatal("each protocol read must make one current connect request")
	}
}

func TestProtocolReadFailuresKeepPayloadsOutOfDiagnosticsAndState(t *testing.T) {
	t.Setenv("RS_PASS_CONNECT_TOKEN", token)
	const body = "private-upstream-body-value"
	for _, scenario := range []struct {
		name, response, expected string
		status                   int
	}{
		{"unauthorized", body, "HTTP status 401", 401},
		{"forbidden", body, "HTTP status 403", 403},
		{"missing", body, "HTTP status 404", 404},
		{"unavailable", body, "HTTP status 503", 503},
		{"invalid-json", body, "invalid response", 200},
		{"duplicate-value", `{"value":"private-upstream-body-value","value":"other"}`, "invalid response", 200},
		{"redirect", body, "HTTP status 302", 302},
	} {
		t.Run(scenario.name, func(t *testing.T) {
			var requests atomic.Int32
			service := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				requests.Add(1)
				w.Header().Set("Location", "/followed?secret="+body)
				w.WriteHeader(scenario.status)
				_, _ = fmt.Fprint(w, scenario.response)
			}))
			defer service.Close()
			p := newProtocol(t)
			if diagnostics := p.configure(t, map[string]any{"endpoint": service.URL, "allow_http": true}); len(diagnostics) != 0 {
				t.Fatal(diagnosticsText(diagnostics))
			}
			reply := p.read(t, context.Background(), reference())
			text := privateError(t, reply.Diagnostics, token, body, service.URL,
				"private-vault-reference", "private-item-reference", "private-field-reference")
			if !strings.Contains(text, scenario.expected) {
				t.Fatalf("missing fixed failure classification: %s", text)
			}
			p.noValue(t, reply)
			if requests.Load() != 1 {
				t.Fatal("failed read or redirect was retried")
			}
		})
	}
}

func TestInvalidOrUnknownProviderConfigurationNeverReads(t *testing.T) {
	var requests atomic.Int32
	service := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		_, _ = fmt.Fprint(w, `{"value":"must-not-be-fetched"}`)
	}))
	defer service.Close()
	for _, scenario := range []struct {
		name  string
		token string
		set   map[string]any
	}{
		{"missing-token", "", nil},
		{"service-account-token", "rsst1-private-service-account-token", nil},
		{"unknown-endpoint", token, map[string]any{"endpoint": tftypes.UnknownValue}},
		{"unknown-http-choice", token, map[string]any{"allow_http": tftypes.UnknownValue}},
		{"unknown-timeout", token, map[string]any{"timeout_seconds": tftypes.UnknownValue}},
		{"unknown-ca", token, map[string]any{"ca_pem": tftypes.UnknownValue}},
		{"plaintext-default-off", token, map[string]any{"allow_http": nil}},
		{"endpoint-path", token, map[string]any{"endpoint": service.URL + "/private-path"}},
		{"invalid-ca", token, map[string]any{"ca_pem": "private-invalid-pem"}},
		{"oversized-ca", token, map[string]any{"ca_pem": strings.Repeat("P", 1024*1024+1)}},
		{"zero-timeout", token, map[string]any{"timeout_seconds": int64(0)}},
		{"excessive-timeout", token, map[string]any{"timeout_seconds": int64(601)}},
		{"fractional-timeout", token, map[string]any{"timeout_seconds": 1.5}},
	} {
		t.Run(scenario.name, func(t *testing.T) {
			t.Setenv("RS_PASS_CONNECT_TOKEN", scenario.token)
			p := newProtocol(t)
			config := map[string]any{"endpoint": service.URL, "allow_http": true}
			for name, value := range scenario.set {
				config[name] = value
			}
			privateError(t, p.configure(t, config), token, scenario.token, service.URL, "private-invalid-pem", "private-path")
			if requests.Load() != 0 {
				t.Fatal("invalid provider configuration accessed the service")
			}
		})
	}
}

func TestUnknownOrInvalidReferencesNeverPublishAValue(t *testing.T) {
	t.Setenv("RS_PASS_CONNECT_TOKEN", token)
	var requests atomic.Int32
	service := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		_, _ = fmt.Fprint(w, `{"value":"must-not-be-fetched"}`)
	}))
	defer service.Close()
	p := newProtocol(t)
	if diagnostics := p.configure(t, map[string]any{"endpoint": service.URL, "allow_http": true}); len(diagnostics) != 0 {
		t.Fatal(diagnosticsText(diagnostics))
	}
	for _, scenario := range []struct {
		name, attribute string
		value           any
	}{
		{"unknown-vault", "vault", tftypes.UnknownValue},
		{"null-item", "item", nil},
		{"empty-field", "field", ""},
		{"dot-item", "item", "."},
	} {
		t.Run(scenario.name, func(t *testing.T) {
			ref := reference()
			ref[scenario.attribute] = scenario.value
			reply := p.read(t, context.Background(), ref)
			privateError(t, reply.Diagnostics, token, service.URL, "private-vault-reference", "private-item-reference", "private-field-reference")
			p.noValue(t, reply)
		})
	}
	if requests.Load() != 0 {
		t.Fatal("invalid or unresolved reference reached connect")
	}
}
