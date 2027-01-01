//go:build rspass || all_providers

// SPDX-License-Identifier: MPL-2.0

package register

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"

	esv1 "github.com/external-secrets/external-secrets/apis/externalsecrets/v1"
	esmeta "github.com/external-secrets/external-secrets/apis/meta/v1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
)

func TestRsPassRegistrationAndRefresh(t *testing.T) {
	const token = "local-eso-client-0000"
	var updated atomic.Bool
	connect := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+token {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		value := "fixture-first"
		if updated.Load() {
			value = "fixture-next"
		}
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.EscapedPath() {
		case "/v1/secrets/vault/Build%2F100%25/password":
			_ = json.NewEncoder(w).Encode(map[string]string{"value": value})
		case "/v1/secrets/vault/Build%2F100%25":
			_ = json.NewEncoder(w).Encode(map[string]any{"fields": map[string]string{"password": value, "empty": ""}})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer connect.Close()
	scheme := runtime.NewScheme()
	if err := corev1.AddToScheme(scheme); err != nil {
		t.Fatal(err)
	}
	kube := fake.NewClientBuilder().WithScheme(scheme).WithObjects(&corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{Namespace: "app", Name: "rs-pass-client"},
		Data:       map[string][]byte{"token": []byte(token)},
	}).Build()
	spec := &esv1.SecretStoreProvider{RsPass: &esv1.RsPassProvider{
		Endpoint: connect.URL, AllowHTTP: true,
		TokenSecretRef: esmeta.SecretKeySelector{Name: "rs-pass-client", Key: "token"},
	}}
	store := &esv1.SecretStore{
		ObjectMeta: metav1.ObjectMeta{Namespace: "app"},
		Spec:       esv1.SecretStoreSpec{Provider: spec},
	}
	p, err := esv1.GetProvider(store)
	if err != nil || p.Capabilities() != esv1.SecretStoreReadOnly {
		t.Fatalf("registration failed: %v", err)
	}
	ctx := t.Context()
	reader, err := p.NewClient(ctx, store, kube, "foreign")
	if err != nil {
		t.Fatal(err)
	}
	defer reader.Close(ctx)
	ref := esv1.ExternalSecretDataRemoteRef{Key: "vault/Build%2F100%25", Property: "password"}
	if actual, err := reader.GetSecret(ctx, ref); err != nil || string(actual) != "fixture-first" {
		t.Fatalf("exact read failed: %v", err)
	}
	updated.Store(true)
	ref.Property = ""
	if actual, err := reader.GetSecretMap(ctx, ref); err != nil || len(actual) != 2 ||
		string(actual["password"]) != "fixture-next" || actual["empty"] == nil {
		t.Fatalf("map refresh failed: %v", err)
	}
	ref.Property = "absent"
	if _, err := reader.GetSecret(ctx, ref); !errors.Is(err, esv1.NoSecretErr) {
		t.Fatalf("missing secret was not classified: %v", err)
	}
	ref.Version = "old"
	if _, err := reader.GetSecret(ctx, ref); err == nil {
		t.Fatal("unsupported historical read was accepted")
	}
	foreign := "foreign"
	spec.RsPass.TokenSecretRef.Namespace = &foreign
	if _, err := p.NewClient(ctx, store, kube, "app"); err == nil {
		t.Fatal("namespaced store accepted a foreign token namespace")
	}
	cluster := &esv1.ClusterSecretStore{Spec: store.Spec}
	spec.RsPass.TokenSecretRef.Namespace = nil
	if _, err := p.NewClient(ctx, cluster, kube, "app"); err == nil {
		t.Fatal("cluster store accepted an implicit token namespace")
	}
	app := "app"
	spec.RsPass.TokenSecretRef.Namespace = &app
	clusterReader, err := p.NewClient(ctx, cluster, kube, "foreign")
	if err != nil {
		t.Fatal(err)
	}
	defer clusterReader.Close(ctx)
	ref.Version, ref.Property = "", "password"
	if actual, err := clusterReader.GetSecret(ctx, ref); err != nil || string(actual) != "fixture-next" {
		t.Fatalf("cluster store read failed: %v", err)
	}
}
