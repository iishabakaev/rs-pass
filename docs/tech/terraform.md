# Terraform connect provider

Product contract and state exposure: [machine secrets](../product/machine-secrets.md#terraform-connect-data-source).

`integrations/terraform` is a separate Go module using HashiCorp Plugin Framework 1.19.0 and the repository's [Go connect SDK](machine-secrets.md#go-sdk) through a local module replacement. It serves Terraform provider protocol 6 at `registry.terraform.io/iishabakaev/rspass`; this address identifies the local development provider, not a published Registry package. No Rust, relay protocol or connect route changes are needed.

## Local use

From a complete reviewed checkout:

```sh
mise run integration:terraform:check
mise run integration:terraform:build
```

The build writes `target/terraform/terraform-provider-rspass` (`.exe` on Windows), the project `LICENSE` and dependency `THIRD_PARTY_NOTICES.txt`. Keep both notice files when distributing the binary. No global Go installation or provider publication occurs.

Set a separate Terraform CLI configuration file, referenced by `TF_CLI_CONFIG_FILE`, using the actual absolute output directory:

```hcl
provider_installation {
  dev_overrides {
    "registry.terraform.io/iishabakaev/rspass" = "/absolute/path/to/rs-pass/target/terraform"
  }
  direct {}
}
```

Development overrides bypass normal version and checksum selection for that provider. Other commands use the local binary; `terraform init` can still try Registry installation and is not the installation path for this unpublished provider. Scope this configuration to the intended working directory/process; do not change the user's global CLI configuration. See [HashiCorp development overrides](https://developer.hashicorp.com/terraform/cli/config/config-file#development-overrides-for-provider-developers).

Provision a connect client token through `RS_PASS_CONNECT_TOKEN` in the trusted Terraform process environment. The provider has no HCL token argument or implicit service-account credentials. Example configuration:

```hcl
terraform {
  required_providers {
    rspass = { source = "iishabakaev/rspass" }
  }
}

provider "rspass" {
  endpoint = "https://connect.internal.example"
  # ca_pem          = file("/private/ca.pem")
  # timeout_seconds = 30
}

data "rspass_secret" "database" {
  vault = "3f2a9c1e-03b2-4fa8-a51c-a927546f504b"
  item  = "c46afc31-0337-41f1-8c47-6b06c7d11b6b"
  field = "password"
}
```

Pass `data.rspass_secret.database.value` only to a trusted consumer. It is a sensitive **stateful** value: protect state and saved plans, and expect consuming resources to retain it. Neither this example nor the sensitive schema makes it ephemeral. Framework policy: [sensitive state](https://developer.hashicorp.com/terraform/plugin/best-practices/sensitive-state).

## Implementation and checks

The provider validates configuration without network access, then passes it to the data source through framework `DataSourceData`. Each read owns one SDK client and closes its idle connections after success or failure. Framework cancellation reaches the SDK's request context. The SDK owns token validation, literal reference encoding, TLS, redirect refusal, whole-request timeout, strict response parsing and size limits. The provider adds no application logs, retries, plaintext cache, refresh loop or writes. Configuration diagnostics use fixed text, and read errors preserve only the SDK's fixed description and numeric HTTP status. Framework protocol/debug logs and the Terraform host remain trusted plaintext consumers.

`integration:terraform:check`, included in root `check`, verifies formatting, module sums, tidy metadata, exact module/version coverage in the bundled notices, vet and Go tests. Protocol fixtures invoke the actual framework protocol-6 server against local HTTP/TLS servers, including schema sensitivity, literal reads, refresh, configuration refusal and failed reads. These checks do not run a Terraform/OpenTofu executable, install from a Registry, validate a deployed connect service or establish cross-platform release behavior. The build task compiles the real provider entry point independently.

2026-11-19 macOS smoke: Terraform 1.17.1 and OpenTofu 1.13.9 loaded a fresh local provider build through `dev_overrides`. Both ran `plan` and `apply` against actual rs-pass relay and connect processes behind a loopback TLS reverse proxy. Both refused the proxy without its test CA and exited after SIGINT during a delayed request. Normal plan and apply output masked the synthetic value. `show -json` confirmed that state and the saved plan retained it. The vault, proxy certificate, state and plans lived in an owner-only temporary directory. A target deployment and cross-platform release checks remain open.

Dependencies and their upstream license/notice text are shipped in `integrations/terraform/THIRD_PARTY_NOTICES.txt`; the same allow-list applies as in [licensing](licensing.md). The local SDK stays MPL-2.0 under the repository license. On dependency changes, review the complete module graph and refresh the bundled notices before distribution.
