//go:build rspass || all_providers

// SPDX-License-Identifier: MPL-2.0

package register

import (
	esv1 "github.com/external-secrets/external-secrets/apis/externalsecrets/v1"
	"github.com/external-secrets/external-secrets/providers/v1/rspass"
)

func init() {
	esv1.Register(&rspass.Provider{}, &esv1.SecretStoreProvider{RsPass: &esv1.RsPassProvider{}}, esv1.MaintenanceStatusMaintained)
}
