// SPDX-License-Identifier: MPL-2.0

package rspass

import (
	"context"
	"crypto/x509"
	"errors"
	"net/http"
	"net/url"
	"strings"

	esv1 "github.com/external-secrets/external-secrets/apis/externalsecrets/v1"
	"github.com/external-secrets/external-secrets/runtime/esutils/resolvers"
	rspass "github.com/iishabakaev/rs-pass/sdk/go"
	corev1 "k8s.io/api/core/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/webhook/admission"
)

var (
	errConfig      = errors.New("invalid rs-pass store configuration")
	errReference   = errors.New("invalid rs-pass reference")
	errUnavailable = errors.New("rs-pass connect read failed")
	errUnsupported = errors.New("operation is not supported by the rs-pass provider")
)

type Provider struct{}

type secretsClient struct{ connect *rspass.Client }

var (
	_ esv1.Provider      = (*Provider)(nil)
	_ esv1.SecretsClient = (*secretsClient)(nil)
)

func (*Provider) Capabilities() esv1.SecretStoreCapabilities { return esv1.SecretStoreReadOnly }

func (*Provider) ValidateStore(store esv1.GenericStore) (admission.Warnings, error) {
	_, _, err := configuration(store)
	return nil, err
}

func (*Provider) NewClient(ctx context.Context, store esv1.GenericStore, kube client.Client, namespace string) (esv1.SecretsClient, error) {
	cfg, options, err := configuration(store)
	if err != nil {
		return nil, err
	}
	if store.GetKind() == esv1.SecretStoreKind {
		namespace = store.GetNamespace()
	}
	token, err := resolvers.SecretKeyRef(ctx, kube, store.GetKind(), namespace, &cfg.TokenSecretRef)
	if err != nil {
		return nil, errors.New("rs-pass token Secret is unavailable")
	}
	connect, err := rspass.New(cfg.Endpoint, strings.TrimSpace(token), options)
	if err != nil {
		return nil, errConfig
	}
	return &secretsClient{connect}, nil
}

func configuration(store esv1.GenericStore) (*esv1.RsPassProvider, rspass.Options, error) {
	var options rspass.Options
	if store == nil || store.GetSpec() == nil || store.GetSpec().Provider == nil {
		return nil, options, errConfig
	}
	cfg := store.GetSpec().Provider.RsPass
	if cfg == nil || cfg.TokenSecretRef.Name == "" || cfg.TokenSecretRef.Key == "" {
		return nil, options, errConfig
	}
	namespace := cfg.TokenSecretRef.Namespace
	if store.GetKind() == esv1.ClusterSecretStoreKind {
		if namespace == nil || *namespace == "" {
			return nil, options, errConfig
		}
	} else if (namespace != nil && *namespace != store.GetNamespace()) || store.GetNamespace() == "" {
		return nil, options, errConfig
	}
	options.AllowHTTP = cfg.AllowHTTP
	if len(cfg.CABundle) != 0 {
		options.RootCAs = x509.NewCertPool()
		if len(cfg.CABundle) > 1<<20 || !options.RootCAs.AppendCertsFromPEM(cfg.CABundle) {
			return nil, options, errConfig
		}
	}
	probe, err := rspass.New(cfg.Endpoint, "configuration-check", options)
	if err != nil {
		return nil, options, errConfig
	}
	probe.Close()
	return cfg, options, nil
}

func (s *secretsClient) GetSecret(ctx context.Context, ref esv1.ExternalSecretDataRemoteRef) ([]byte, error) {
	vault, item, err := itemRef(ref)
	if err != nil || ref.Property == "" {
		return nil, errReference
	}
	value, err := s.connect.Read(ctx, vault, item, ref.Property)
	if err != nil {
		return nil, readError(err)
	}
	return []byte(value), nil
}

func (s *secretsClient) GetSecretMap(ctx context.Context, ref esv1.ExternalSecretDataRemoteRef) (map[string][]byte, error) {
	vault, item, err := itemRef(ref)
	if err != nil || ref.Property != "" {
		return nil, errReference
	}
	values, err := s.connect.Fields(ctx, vault, item)
	if err != nil {
		return nil, readError(err)
	}
	result := make(map[string][]byte, len(values))
	for key, value := range values {
		result[key] = []byte(value)
	}
	return result, nil
}

func itemRef(ref esv1.ExternalSecretDataRemoteRef) (string, string, error) {
	vault, escaped, split := strings.Cut(ref.Key, "/")
	if !split || vault == "" || escaped == "" || strings.Contains(escaped, "/") ||
		ref.Version != "" || ref.MetadataPolicy == esv1.ExternalSecretMetadataPolicyFetch {
		return "", "", errReference
	}
	item, err := url.PathUnescape(escaped)
	if err != nil {
		return "", "", errReference
	}
	return vault, item, nil
}

func readError(err error) error {
	var response *rspass.HTTPError
	if errors.As(err, &response) && response.StatusCode == http.StatusNotFound {
		return esv1.NoSecretErr
	}
	if errors.Is(err, rspass.ErrReference) {
		return errReference
	}
	return errUnavailable
}

func (*secretsClient) Validate() (esv1.ValidationResult, error) {
	return esv1.ValidationResultUnknown, nil
}

func (s *secretsClient) Close(context.Context) error {
	s.connect.Close()
	return nil
}

func (*secretsClient) GetAllSecrets(context.Context, esv1.ExternalSecretFind) (map[string][]byte, error) {
	return nil, errUnsupported
}

func (*secretsClient) PushSecret(context.Context, *corev1.Secret, esv1.PushSecretData) error {
	return errUnsupported
}

func (*secretsClient) DeleteSecret(context.Context, esv1.PushSecretRemoteRef) error {
	return errUnsupported
}

func (*secretsClient) SecretExists(context.Context, esv1.PushSecretRemoteRef) (bool, error) {
	return false, errUnsupported
}
