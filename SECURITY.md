# Security policy

## Design stance

Scop3 performs **static, passive** analysis only. By design it does not:

- execute macros, scripts, or any attachment payload;
- submit forms or send credentials anywhere;
- download active content when resolving URLs (redirect resolution, when explicitly
  enabled, is HEAD‑only with strict timeouts, no JavaScript, and no body download).

Untrusted email content is treated as hostile input throughout: reports HTML‑escape all
rendered values, extracted URLs are **defanged** before display, and network egress is
**off by default** and gated behind explicit config toggles and (optionally) an allowlist.

Secrets are read only from environment variables; they are never stored in `config.yaml`,
never logged, and `.env`/`*.key`/`*.pem` are git‑ignored.

## Reporting a vulnerability

Please open a private report via GitHub Security Advisories on the repository, or contact
the maintainer directly. Do not open a public issue for a suspected vulnerability.
