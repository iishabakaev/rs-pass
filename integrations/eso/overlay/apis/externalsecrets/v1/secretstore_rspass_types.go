// SPDX-License-Identifier: MPL-2.0

package v1

import esmeta "github.com/external-secrets/external-secrets/apis/meta/v1"

// RsPassProvider reads fields using a scoped rs-pass connect client token.
type RsPassProvider struct {
	// Endpoint is the connect origin, without a path, query or fragment.
	Endpoint string `json:"endpoint"`

	// TokenSecretRef selects the Kubernetes Secret containing the connect client token.
	TokenSecretRef esmeta.SecretKeySelector `json:"tokenSecretRef"`

	// CABundle is a base64-encoded PEM CA bundle for a private connect TLS endpoint.
	// +optional
	CABundle []byte `json:"caBundle,omitempty"`

	// AllowHTTP opts into plaintext HTTP on a trusted network.
	// +optional
	AllowHTTP bool `json:"allowHTTP,omitempty"`
}
