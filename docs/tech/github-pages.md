# Project website

The GitHub Pages workflow stages selected files from `apps/site/public/` under
`https://iishabakaev.github.io/rs-pass/`. Publication requires the owner's approval.
The site requires no build. Before the first public release, direct both
languages to [source and preview instructions](../../README.md#downloads).
On the first release, update the README, both locales and the navigation
checks together. Verify the project's **Releases** list, including
pre-releases. Direct visitors to the platform links in the
selected release notes, with **Assets** as the fallback. Older releases can
omit the download menu or a package. Never assume a latest release or a
particular asset exists. Match the package table to [Install](../product/install.md)
and verify the links, files and SHA-256 checksums before each deployment.
Distinguish the universal Android APK from the Wear OS generator. Neither
ships in release candidates. Check store availability separately. Point
iPhone, iPad and Apple Watch users to the App Store or an active TestFlight
build when available. Do not promise invitations or link to a device IPA.
Keep temporary CI artifacts out of the release package list. The page makes no API calls
to discover releases or identify the visitor's device. The app privacy policy
applies to the software. [GitHub Pages](https://docs.github.com/en/pages/getting-started-with-github-pages/what-is-github-pages#data-collection)
logs visitor IP addresses.

Run `mise run site:check` with a POSIX shell, UI E2E dependencies and
Playwright Chromium installed. To save screenshots and optionally use an
existing headless Chromium, run
`mise run site:check /path/to/screenshots [/path/to/chromium]`.
The check compares the public files with the Pages staging list, serves them
at the project prefix on loopback and resolves documentation links locally.
Both JavaScript and static cases reject requests outside that prefix, including
external resources. All WebSocket connections fail the check. It checks
the source installation commands with `sh -n` without executing them.
It cannot establish which releases are public or which installers work.

The test covers both languages from 320 to 1440 px, including doubled text,
mobile touch emulation, keyboard focus, axe accessibility checks and recovery
from a nested 404. It checks keyboard access to downloads, source, help,
self-hosting and contributions without visiting external destinations.
The sample vault uses fictional records only. At 390 px with normal text
all four choices fit in one row.
Without JavaScript the first record, download instructions and all links
remain usable. The item selector stays hidden.
Update the explicit file list in [.github/workflows/pages.yml](../../.github/workflows/pages.yml)
when adding or renaming public assets. The workflow rejects symbolic links
in the site and in the path to its root.

Keep the English and Russian pages in sync. Each has its own canonical URL
and the same [language links](https://developers.google.com/search/docs/specialty/international/localized-versions).
English is the fallback. Include only canonical pages in `sitemap.xml`.
The source and app in JSON-LD both link to the repository's MPL-2.0 license.
[Regenerate the site graphics](brand.md#regenerate)
when the project tile or social card layout changes.

## Manual release

### First publication

Prepare an independent snapshot before the first release. Keep the original
repository private. Changing its visibility would expose history even if
the current files passed review.

1. Get the owner's approval for the [source manifest and exclusions](licensing.md#source-snapshot).
   Review the exact bytes for private data, confirm publication rights for fixtures and assets,
   and agree on public contacts and authorship. Preserve license texts, copyright notices and
   required attribution. The closed-source managed service is outside this repository.
2. Copy only approved files and links into an empty directory, preserving modes and link targets.
   Reject links outside the snapshot. Initialize a new repository there without shared object
   storage or any connection to the private remote. Create a new root with an
   [authorized DCO sign-off](../../CONTRIBUTING.md#sign-off-and-submit).
3. Before any upload, inspect the candidate and an isolated local clone. Require one approved
   parentless commit on `main`, only expected refs and only objects reachable from that root.
   Neither the private HEAD nor old tags, their commits or signatures may be present.
   Compare the tree and archive against the manifest and its archive exclusions,
   check every local README link and verify the MPL build independently.
4. Require separate approval to publish this snapshot to a new, empty upstream. Only then
   follow the [release process](tooling.md#release) on its reviewed public branch.
   Verify the separate release artifact manifest before distributing binaries.

### Deploy the site

1. Check that the public, non-fork upstream is `iishabakaev/rs-pass`. Verify the workflow,
   site and linked files on `main` and run the local check above on that revision.
   If the upstream or site path differs, stop and review the workflow guard and all URLs.
2. Check [CI availability](tooling.md#ci) in Settings → Actions → General. If Actions is
   disabled, **stop**. Manual runs are disabled too. Enabling Actions for the repository
   requires a separate owner decision covering the other workflows as well.
3. With authorization for Pages, select GitHub Actions in Settings → Pages. Restrict
   the `github-pages` environment to `main` and check its required reviewers. The workflow
   names the environment. Its protection rules determine whether GitHub enforces review.
4. Obtain approval for this deployment, then run **Project website** manually from `main`.
   Check anonymous HTTPS access to [English](https://iishabakaev.github.io/rs-pass/) and
   [Russian](https://iishabakaev.github.io/rs-pass/ru/), assets, sitemap and GitHub links.
   Expect 200 for both pages and 404 for a missing nested path. Follow both recovery links.
   Inspect the host's `/robots.txt` for conflicting rules. A [robots file](https://developers.google.com/crawling/docs/robots-txt/create-robots-txt)
   under `/rs-pass/` cannot control crawling. Coordinate any host changes with its owner.

## Discovery after release

With approval, activate the website link in README and set the repository About fields.
[Topics](https://docs.github.com/en/repositories/managing-your-repositorys-settings-and-features/customizing-your-repository/classifying-your-repository-with-topics) have public names even on private repositories.

- **Description** — Offline-first password manager in Rust with encrypted local vaults, a CLI and optional direct, folder or self-hosted sync.
- **Homepage** — https://iishabakaev.github.io/rs-pass/
- **Topics** — `password-manager`, `offline-first`, `rust`, `tauri`, `cli`, `browser-extension`, `self-hosted`

Only after approval to register the published site, add the exact homepage URL
including the trailing slash as a URL-prefix property in Google Search Console
and as a site branch in Bing Webmaster Tools. Choose HTML tag verification in
[Google](https://support.google.com/webmasters/answer/9008080?hl=en) and
[Bing](https://www.bing.com/webmasters/help/add-and-verify-site-12184f8b).
Add only the owner-issued public meta tags to the English homepage head,
repeat the local check and authorized manual release, then verify in both tools.
Keep the tags in place for subsequent checks.

Submit `https://iishabakaev.github.io/rs-pass/sitemap.xml` in each Sitemaps
report ([Google](https://developers.google.com/search/docs/crawling-indexing/sitemaps/build-sitemap),
[Bing](https://www.bing.com/webmasters/help/sitemaps-3b5cf6ed)).
Inspect both URLs and monitor crawl errors. Submission does not guarantee
indexing, ranking or a rich result.
