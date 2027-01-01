# Contributing to rs-pass

We welcome code, tests and documentation for the [MPL-2.0](LICENSE) project, including both free self-hosted server modes. Builds and tests must work from this repository alone. Keep private services, credentials and local data out of contributions and attachments.

Read the [community guidelines](.github/CODE_OF_CONDUCT.md). For a bug or proposal, follow [Support](.github/SUPPORT.md). Discuss substantial changes before writing code. For a potential vulnerability, follow the [security policy](SECURITY.md) before opening any issue or pull request.

## Work locally

Create a topic branch from `main`. From the repository root with [mise](https://mise.jdx.dev/) activated, run

```sh
mise install
pnpm install --frozen-lockfile
```

See [tooling](docs/tech/tooling.md) for prerequisites and tasks. Use `mise run dev` for desktop development.

- Keep each change focused. Update the relevant [product documentation](docs/product/README.md) alongside behavior changes.
- Reproduce bugs with synthetic data. Start with a focused regression test or product scenario. Describe what you verified and any gaps.
- Keep the core independent of Tauri. Explain each unsafe block with a `// SAFETY:` comment. Follow the [size guidelines](docs/tech/code-size.md).
- Follow the [cryptographic design](docs/tech/crypto.md). Zeroize secrets and keep them out of logs, errors and debug output.
- Check the [license allow-list and attribution rules](docs/tech/licensing.md) before adding dependencies. Dependency changes must pass `cargo deny check`.

Run `mise run fmt`, review the diff for unrelated edits and run `mise run check` before pushing.

## Sign off and submit

Contributions to the open-source project are licensed under MPL-2.0. No CLA is required. Read the [Developer Certificate of Origin](https://developercertificate.org/) and sign off every commit to certify that you have the right to contribute it.

```sh
git commit -s
```

This adds a `Signed-off-by` trailer using your configured Git name and email. Check those details before committing because they become public with the commit.

Open a pull request against `main` with the problem, proposed change, relevant issue and verification results. Review the diff and attachments for private data first.
