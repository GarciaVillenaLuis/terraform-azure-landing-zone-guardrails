# Azure Landing Zone Guardrails (Terraform)

[![CI](https://github.com/GarciaVillenaLuis/terraform-azure-landing-zone-guardrails/actions/workflows/ci.yml/badge.svg)](https://github.com/GarciaVillenaLuis/terraform-azure-landing-zone-guardrails/actions/workflows/ci.yml) [![License: Apache 2.0](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](LICENSE)

> Governance you can diff: Azure landing-zone guardrails as code, validated in CI.

Terraform for an Azure landing-zone baseline aligned with the Cloud Adoption
Framework: management groups, Azure Policy definitions with assignments
(deny public storage, forbid custom Owner assignments, require Key Vault
diagnostic logs), a Log Analytics workspace and network security group
baselines — plus a Python validator that checks the guardrail definitions
offline.

## Quick start

```bash
git clone https://github.com/GarciaVillenaLuis/terraform-azure-landing-zone-guardrails.git
cd terraform-azure-landing-zone-guardrails
terraform fmt -check
terraform init -backend=false
terraform validate
python3 guardrail_validator.py --format table
```

## How it works

- `main.tf` / `variables.tf` / `outputs.tf` — the landing-zone resources
  (azurerm provider). CI runs `terraform fmt -check`, `init -backend=false`
  and `validate` on every push; no Azure credentials are used in CI.
- `policies/` — guardrail definitions as JSON; `guardrail_validator.py`
  checks them offline and is covered by the test suite.

## Limitations — read before relying on it

- `terraform validate` proves the configuration is well-formed, not that a
  `plan`/`apply` against a real subscription will succeed: that needs your
  tenant, permissions and naming conventions.
- This is a baseline to adapt, not a turnkey enterprise landing zone: no
  remote backend, modules or environment split are included.
- Review policy effects (Deny vs Audit) before assigning in production.

## Release notes — v0.1.0 (prepared)

First honest baseline: landing-zone guardrails as code, Terraform validation
in CI, offline policy validator with tests, documented limitations.

## Author

**Luis García Villena** — Security Transformation Analyst at Accenture, focused on
cybersecurity GRC and transformation (ISO 27001, NIST CSF 2.0, DORA, IAM,
third-party risk and cloud security). [LinkedIn](https://www.linkedin.com/in/luis-garcia-villena/)

Personal project, built and maintained outside work. No client or employer material.
Licensed under the [Apache License 2.0](LICENSE).
