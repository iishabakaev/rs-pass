// SPDX-License-Identifier: MPL-2.0
//go:build linux || darwin

package main

import (
	"context"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	rspass "github.com/iishabakaev/rs-pass/sdk/go"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/status"
	csi "sigs.k8s.io/secrets-store-csi-driver/provider/v1alpha1"
)

func TestDriverMountAndRepublish(t *testing.T) {
	const token = "local-csi-token-0000"
	var updated atomic.Bool
	var reads atomic.Int32
	connect := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		reads.Add(1)
		if r.Header.Get("Authorization") != "Bearer "+token {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		if r.URL.EscapedPath() != "/v1/secrets/vault/Build%2F100%25/password" {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		value := " first \n"
		if updated.Load() {
			value = "second"
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]string{"value": value})
	}))
	defer connect.Close()
	shortDir, err := os.MkdirTemp("/tmp", "rsp-csi-")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(shortDir)
	socket := filepath.Join(shortDir, "provider.sock")
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	serveDone := make(chan error, 1)
	go func() {
		serveDone <- serve(ctx, socket, &provider{endpoint: connect.URL, options: rspass.Options{AllowHTTP: true}})
	}()
	defer func() {
		cancel()
		if err := <-serveDone; err != nil {
			t.Error(err)
		}
	}()
	conn, err := grpc.NewClient("passthrough:///rs-pass", grpc.WithTransportCredentials(insecure.NewCredentials()),
		grpc.WithContextDialer(func(ctx context.Context, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "unix", socket)
		}))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	client := csi.NewCSIDriverProviderClient(conn)
	version, err := client.Version(ctx, &csi.VersionRequest{}, grpc.WaitForReady(true))
	if err != nil || version.GetRuntimeName() != "rs-pass" {
		t.Fatalf("version failed: %v", err)
	}
	if err := serve(ctx, socket, &provider{}); err == nil {
		t.Fatal("a second provider replaced the active socket")
	}

	attributes := func(objects ...object) string {
		data, _ := json.Marshal(objects)
		value, _ := json.Marshal(map[string]string{"objects": string(data), "csi.storage.k8s.io/pod.name": "fixture"})
		return string(value)
	}
	secret := object{Path: "db-password", Vault: "vault", Item: "Build/100%", Field: "password"}
	request := &csi.MountRequest{Attributes: attributes(secret), Secrets: `{"token":"` + token + `"}`, Permission: "420"}
	first, err := client.Mount(ctx, request)
	if err != nil || len(first.GetFiles()) != 1 || string(first.Files[0].Contents) != " first \n" || first.Files[0].Mode != 0o644 {
		t.Fatalf("initial mount failed: %v", err)
	}
	request.CurrentObjectVersion = first.ObjectVersion
	repeat, err := client.Mount(ctx, request)
	if err != nil || len(repeat.GetObjectVersion()) != 1 || first.ObjectVersion[0].Version != repeat.ObjectVersion[0].Version {
		t.Fatalf("unchanged mount version failed: %v", err)
	}
	updated.Store(true)
	second, err := client.Mount(ctx, request)
	if err != nil || len(second.GetFiles()) != 1 || len(second.GetObjectVersion()) != 1 ||
		string(second.Files[0].Contents) != "second" || first.ObjectVersion[0].Version == second.ObjectVersion[0].Version {
		t.Fatalf("republish failed: %v", err)
	}
	calls := reads.Load()
	request.Attributes = attributes(secret, object{Path: "../escape", Vault: "vault", Item: "item", Field: "x"})
	if result, err := client.Mount(ctx, request); result != nil || status.Code(err) != codes.InvalidArgument || calls != reads.Load() {
		t.Fatalf("invalid path contacted connect: %v", err)
	}
	request.Attributes = attributes(secret, object{Path: "missing", Vault: "vault", Item: "missing", Field: "x"})
	if result, err := client.Mount(ctx, request); result != nil || status.Code(err) != codes.NotFound {
		t.Fatalf("partial mount escaped a failed request: %v", err)
	}
	request.Attributes = attributes(secret)
	request.Secrets = `{"token":"incorrect-token-0000"}`
	if result, err := client.Mount(ctx, request); result != nil || status.Code(err) != codes.Unauthenticated {
		t.Fatalf("unauthenticated mount: %v", err)
	}
}
