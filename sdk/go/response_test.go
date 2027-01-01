package rspass_test

import (
	"context"
	"errors"
	"io"
	"net/http"
	"strconv"
	"strings"
	"testing"

	rspass "github.com/iishabakaev/rs-pass/sdk/go"
)

func TestMalformedResponsesNeverReturnPartialValuesOrMaps(t *testing.T) {
	for _, test := range []struct {
		name   string
		body   string
		fields bool
	}{
		{"missing value", `{}`, false},
		{"null value", `{"value":null}`, false},
		{"numeric value", `{"value":12}`, false},
		{"nested value", `{"value":{"password":"secret"}}`, false},
		{"array root", `[{"value":"secret"}]`, false},
		{"duplicate value", `{"value":"secret","value":"other"}`, false},
		{"extra key", `{"value":"secret","extra":"other"}`, false},
		{"trailing document", `{"value":"secret"}{"value":"other"}`, false},
		{"trailing garbage", `{"value":"secret"}garbage`, false},
		{"truncated value", `{"value":"secret`, false},
		{"invalid utf8", "{\"value\":\"\xff\"}", false},
		{"wrong response kind", `{"fields":{"password":"secret"}}`, false},
		{"null fields", `{"fields":null}`, true},
		{"array fields", `{"fields":["secret"]}`, true},
		{"partial fields with null", `{"fields":{"password":"secret","bad":null}}`, true},
		{"partial fields with number", `{"fields":{"password":"secret","bad":2}}`, true},
		{"nested fields", `{"fields":{"password":"secret","bad":{"nested":"secret"}}}`, true},
		{"duplicate field", `{"fields":{"password":"secret","password":"other"}}`, true},
		{"escaped duplicate field", `{"fields":{"password":"secret","pass\u0077ord":"other"}}`, true},
		{"duplicate fields object", `{"fields":{"password":"secret"},"fields":{}}`, true},
		{"truncated fields", `{"fields":{"password":"secret"}`, true},
		{"trailing fields document", `{"fields":{"password":"secret"}}[]`, true},
	} {
		t.Run(test.name, func(t *testing.T) {
			client, _ := httpClient(t, func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, test.body) })
			var err error
			if test.fields {
				var fields map[string]string
				fields, err = client.Fields(context.Background(), "vault", "item")
				if fields != nil {
					t.Fatal("malformed response returned a partial field map")
				}
			} else {
				var value string
				value, err = client.Read(context.Background(), "vault", "item", "password")
				if value != "" {
					t.Fatal("malformed response returned a field value")
				}
			}
			if !errors.Is(err, rspass.ErrResponse) || strings.Contains(err.Error(), "secret") {
				t.Fatal("response parse error was not fixed safe text", err)
			}
		})
	}
}

func TestEmptyValuesAndMapRemainValid(t *testing.T) {
	client, _ := httpClient(t, func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/password") {
			_, _ = io.WriteString(w, " \n {\"value\":\"\"}\t ")
		} else {
			_, _ = io.WriteString(w, `{"fields":{}}`)
		}
	})
	if value, err := client.Read(context.Background(), "vault", "item", "password"); err != nil || value != "" {
		t.Fatal("valid empty value was refused", err)
	}
	if fields, err := client.Fields(context.Background(), "vault", "item"); err != nil || fields == nil || len(fields) != 0 {
		t.Fatal("valid empty field map was refused", err)
	}
}

func TestHTTPStatusesAreDistinctWithoutReturningBodies(t *testing.T) {
	for _, status := range []int{204, 400, 401, 403, 404, 429, 500, 503} {
		t.Run(strconv.Itoa(status), func(t *testing.T) {
			client, _ := httpClient(t, func(w http.ResponseWriter, _ *http.Request) {
				w.WriteHeader(status)
				_, _ = io.WriteString(w, `{"value":"private-body"}`)
			})
			value, err := client.Read(context.Background(), "vault", "item", "password")
			var statusError *rspass.HTTPError
			if value != "" || !errors.As(err, &statusError) || statusError.StatusCode != status || strings.Contains(err.Error(), "private-body") {
				t.Fatal("HTTP status or body isolation was lost", err)
			}
		})
	}
}

func TestEncodedResponseLimitIncludesJSONAndWorksWithoutContentLength(t *testing.T) {
	const limit = 16 << 20
	const envelope = len(`{"value":""}`)
	for _, test := range []struct {
		name     string
		extra    int
		chunked  bool
		declared bool
	}{
		{"exact limit", 0, false, false},
		{"declared oversized", 1, false, true},
		{"chunked oversized", 1, true, false},
	} {
		t.Run(test.name, func(t *testing.T) {
			client, _ := httpClient(t, func(w http.ResponseWriter, _ *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				if test.declared {
					w.Header().Set("Content-Length", strconv.Itoa(limit+test.extra))
					w.WriteHeader(http.StatusOK)
					return
				}
				if test.chunked {
					w.WriteHeader(http.StatusOK)
					w.(http.Flusher).Flush()
				} else {
					w.Header().Set("Content-Length", strconv.Itoa(limit+test.extra))
				}
				_, _ = io.WriteString(w, `{"value":"`)
				_, _ = io.WriteString(w, strings.Repeat("x", limit-envelope+test.extra))
				_, _ = io.WriteString(w, `"}`)
			})
			value, err := client.Read(context.Background(), "vault", "item", "password")
			if test.extra == 0 {
				if err != nil || len(value) != limit-envelope || strings.Trim(value, "x") != "" {
					t.Fatal("exact encoded response limit was refused or changed", err)
				}
			} else if value != "" || !errors.Is(err, rspass.ErrTooLarge) {
				t.Fatal("oversized response returned a value or wrong error", err)
			}
		})
	}
}
