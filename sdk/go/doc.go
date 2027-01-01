// Package rspass reads secrets from an rs-pass connect endpoint using a connect
// client token. The connect process owns the service account and decrypts records;
// this package does not open a local vault or decrypt relay logs.
//
// Returned strings contain plaintext. The package does not log or cache them, but
// Go's garbage collector and HTTP/JSON buffers do not guarantee zeroization.
// See docs/product/machine-secrets.md and docs/tech/machine-secrets.md in the
// repository for deployment, source-module setup and revocation limits.
package rspass
