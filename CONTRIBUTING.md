# Contributing

**English** | [Türkçe](CONTRIBUTING.tr.md)

Open an issue or pull request for a small, reviewable change. Describe the new behavior, the synthetic data used and the checks you ran. Do not include real logs or access credentials. See the [development guide](docs/development.md) for verification and build commands; report vulnerabilities through the [security reporting process](SECURITY.md).

Contributions are accepted under Apache-2.0. When adding a component with a separate license, preserve its source attribution and existing notices. Clarify redistribution terms before adding a provider SDK or commercial files.

Installation, storage operations and privileged workers need more than success-path tests. Cover changed identities, lost permissions, interrupted operations and repeated calls. Tests must not access real disks, services, databases or external services by default. Clearly mark acceptance tests that run on a separate target.

The public source repository has an independent Git history. Shared core changes are applied as reviewable public diffs; private development history and installation backups are not merged. File-by-file three-way comparisons preserve public contributions during later exports.

English is the primary documentation language. Keep the corresponding `.tr.md` document in step when changing behavior, commands or support limits. Commands, paths and CLI flags must have the same meaning in both versions. Start from the [documentation index](README.md#documentation-and-contributing).
