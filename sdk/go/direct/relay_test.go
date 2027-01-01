//go:build cgo && rspass_direct

package direct

import (
	"errors"
	"fmt"
	"os"
	"strings"
	"testing"
)

func TestLocalRelay(t *testing.T) {
	file := os.Getenv("RS_PASS_TEST_TOKEN_FILE")
	if file == "" {
		t.Skip("use mise run sdk:machine:check for a real loopback relay")
	}
	vault, item := os.Getenv("RS_PASS_TEST_VAULT"), os.Getenv("RS_PASS_TEST_ITEM")
	expected := os.Getenv("RS_PASS_TEST_EXPECT")
	token, err := os.ReadFile(file)
	if err != nil {
		t.Fatal("cannot read synthetic token")
	}
	client, err := New(strings.TrimSpace(string(token)))
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	if fmt.Sprintf("%#v", client) != "rspass.DirectClient{redacted}" {
		t.Fatal("client representation is not redacted")
	}
	ids, err := client.Vaults()
	if err != nil || len(ids) != 1 || ids[0] != vault {
		t.Fatal("unexpected token scope")
	}
	if _, err := client.Read(vault, item, "missing"); expected != "#failure" && !errors.Is(err, ErrReference) {
		t.Fatalf("missing field returned %v", err)
	}
	value, err := client.Read(vault, item, "password")
	if expected == "#failure" {
		if value != "" || !errors.Is(err, ErrRelay) {
			t.Fatal("unverified relay read returned a value")
		}
	} else if value != expected || err != nil {
		t.Fatalf("verified read failed: %v", err)
	}
	client.Close()
	if _, err := client.Vaults(); !errors.Is(err, ErrClosed) {
		t.Fatal("closed client remained open")
	}
}
