# Security policy

## Report a vulnerability privately

Keep suspected vulnerabilities out of public issues, pull requests, comments and discussions, including requests for help that reveal the problem.

1. In GitHub, open this repository’s **Security → Advisories** page. Use **Report a vulnerability** only if it appears. [GitHub’s private reporting instructions](https://docs.github.com/en/code-security/how-tos/report-and-fix-vulnerabilities/report-privately) explain the process.
2. If the button is missing, use an existing verified private channel with a maintainer if you have one. Otherwise, keep the details private. If you need help reaching the project, you can [request coordination from CERT/CC](https://www.kb.cert.org/vuls/report/). CERT/CC is independent and chooses which reports to coordinate.

Include the affected component, version or commit, platform, impact and minimal steps using synthetic data. Never send real credentials, keys, Emergency Kits, vault files, exports or full diagnostics. Coordinate disclosure privately so affected users have time to protect themselves.

## Coverage

During pre-release, the target for fixes is the latest commit on `main`. There is no independent audit or backport commitment.

Report issues affecting any part of this repository, including vault storage, sync, clients, extensions, both self-hosted server modes, builds and release artifacts. Report dependency issues upstream privately and let us know if rs-pass is affected. Only test on systems and data you control. This policy grants no permission to test a service run by someone else.

[Threat model](docs/tech/threat-model.md) · [Security requirements](docs/tech/security.md)
