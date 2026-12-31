# swkzGuard Audit

A zero-dependency static security scanner for Node.js and TypeScript repositories. Designed for pre-commit checks and CI/CD pipelines to detect exposed credentials, API tokens, private keys, and overly permissive configuration file modes (`chmod`).

## Features
- **Secret Detection:** Scans source files and configuration templates for leaked API keys, database URIs, and cryptographic headers.
- **File Permission Auditing:** Flags `.env` and key files that are readable by group or other system users on POSIX systems.
- **Inline Suppression:** Supports `// envguard-ignore` comments for safe test fixtures.
- **Zero Dependencies:** Uses native Node.js `fs` and `path` modules for minimal supply-chain attack surface.

## Usage
Run directly inside any project directory:

```bash
node index.js /path/to/target-project
