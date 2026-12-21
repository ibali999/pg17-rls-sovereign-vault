[![Go Reference](https://pkg.go.dev/badge/github.com/ibali999/pg17-rls-sovereign-vault.svg)](https://pkg.go.dev/github.com/ibali999/pg17-rls-sovereign-vault)

# `pg17-rls-sovereign-vault` — PostgreSQL 17 `FORCE RLS` & Tenant-AAD Bound `AES-256-GCM` Financial Vault

**Author:** [Eng. Ibrahim Ali Al-Saeedi (المهندس إبراهيم علي السعيدي)](https://alsaeedisoft.com/ibrahim-alsaeedi/) — *Principal Distributed Systems & Cloud/Mobile Software Architect · 2x Cisco Cybersecurity Certified · Founder of [Al-Saeedi Soft](https://alsaeedisoft.com/)*  
**Companion Monograph:** [Paper 02 — Sovereign Multi-Tenant Isolation with PostgreSQL 17 FORCE Row-Level Security (RLS) & Physically Separated AES-256-GCM Financial Vaults](https://alsaeedisoft.com/engineering/multi-tenant-rls-cryptography/)

---

## Defense-in-Depth Architecture

Multi-tenant enterprise SaaS platforms in healthcare (**CarePoint Multi-Tenant Medical SaaS**) and pharmaceutical distribution (**Nabdh Warehouses**) require mathematical guarantees that one tenant can never read or substitute another tenant's operational or financial records—even under application-layer query bugs.

1. **Database-Kernel Isolation (`PostgreSQL 17 FORCE ROW LEVEL SECURITY`):** [`sql/001_pg17_force_rls.sql`](./sql/001_pg17_force_rls.sql) enforces `AS RESTRICTIVE` fail-closed policies scoped to transaction-local `current_setting('app.tenant_id', true)::uuid`.
2. **Cryptographic Tenant-AAD Binding (`AES-256-GCM`):** [`vault/aead.go`](./vault/aead.go) binds `tenant_id` and `vault_scope` directly into GCM `AdditionalData` (`AAD`), preventing cross-tenant ciphertext substitution attacks, paired with RFC 6238 `TOTP` 2FA verification.

## Run Unit Tests & Cryptographic Benchmarks

```bash
go test -v -bench=. ./...
```

---

## Author & Principal Systems Architect

**Eng. Ibrahim Ali Al-Saeedi** (**ابراهيم السعيدي** / **إبراهيم السعيدي** / **المهندس ابراهيم علي السعيدي** — *Ibrahim Al-Saeedi*)
- **Role:** Principal Distributed Systems & Cloud/Mobile Software Architect · Founder of [Al-Saeedi Soft](https://alsaeedisoft.com/) & Owner of [MedSoft Software](https://alsaeedisoft.com/systems/medsoft/)
- **Companion Systems Monograph (EN):** [https://alsaeedisoft.com/en/engineering/multi-tenant-rls-cryptography/](https://alsaeedisoft.com/en/engineering/multi-tenant-rls-cryptography/)
- **الورقة المعمارية الكاملة (AR):** [https://alsaeedisoft.com/engineering/multi-tenant-rls-cryptography/](https://alsaeedisoft.com/engineering/multi-tenant-rls-cryptography/)
- **Official Entity Verification (`ابراهيم علي` / `Eng. Ibrahim Ali`):** [alsaeedisoft.com/ibrahim-ali](https://alsaeedisoft.com/ibrahim-ali/) · [Full Biography](https://alsaeedisoft.com/ibrahim-alsaeedi/)
- **Official Apple App Store Publisher (`ibrahim ali`):** [https://apps.apple.com/us/developer/ibrahim-ali/id1875806035](https://apps.apple.com/us/developer/ibrahim-ali/id1875806035)

