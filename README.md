# agentic-guardrails-egress-checker

[![CI](https://github.com/nazaa-arch/agentic-guardrails-egress-checker/actions/workflows/ci.yml/badge.svg)](https://github.com/nazaa-arch/agentic-guardrails-egress-checker/actions/workflows/ci.yml) ![Update](https://img.shields.io/badge/label-update%20%7C%202026--12--19-2ea44f) ![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)

> **Agentic Guardrails & Egress Policy Checker** — Zero-dependency Python CLI auditing coding-agent configurations for MCP secret isolation, outbound firewall allowlists, and CI/CD anti-auto-merge branch protection.

## Tujuan

Melindungi repositori dari risiko background coding agents (seperti secret leak pada konfigurasi MCP, eksfiltrasi data lewat egress tanpa allowlist, dan agen yang menggabungkan PR sendiri secara otomatis tanpa review manusia).

## Fitur Utama

- **MCP Secret Isolation Audit (`MCP-001..003`)**: Mendeteksi hardcoded API key/token (`ghp_`, `sk-`, `AIza`, `xox*`), wildcard env passthrough (`*`), dan endpoint MCP HTTP non-TLS.
- **CI/CD Anti-Auto-Merge Guard (`CI-001..003`)**: Memindai `.github/workflows/*.yml` untuk celah `pull_request_target`, perintah `gh pr merge --auto`, dan izin `write-all`.
- **Egress & Branch Protection Validator (`EGR-001..003`, `BR-001..003`)**: Memvalidasi mode `allowlist` ketat (tanpa wildcard `*` / `0.0.0.0/0`), `allow_auto_merge: false`, serta minimal 1 human reviewer.
- **Baseline Policy Generator (`init-policy`)**: Membuat file kebijakan standar `.github/egress-allowlist.json` dan `.github/branch-protection.json`.

## Cara Instalasi & Penggunaan

Membutuhkan Python 3.10+ (tanpa dependensi eksternal).

```bash
# Inisialisasi baseline policy di repositori target
python -m agentic_guardrails.cli init-policy ./my-repo

# Jalankan audit guardrails
python -m agentic_guardrails.cli audit ./my-repo

# Output JSON untuk CI/CD gate (gagal jika ada temuan >= high)
python -m agentic_guardrails.cli audit ./my-repo --format json --fail-on high
```

### Menjalankan Unit Tests

```bash
python -m unittest discover -s tests -v
```

## Lisensi

Proyek ini menggunakan lisensi [MIT](LICENSE).
