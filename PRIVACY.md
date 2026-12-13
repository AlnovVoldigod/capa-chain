# Privacy Policy — CAPA-Chain (v4.1.0)

**Effective Date:** December 13, 2026  
**Maintainer:** Moch Noval Eka Saputra (`https://github.com/AlnovVoldigod`)

## 1. Zero External Egress ("Runs on Atlassian")
CAPA-Chain runs **100% natively on Atlassian Forge** (`nodejs22.x`). The application does **not** transmit, mirror, log, or export any Jira, Confluence, or user data to any external server, third-party cloud, or external analytics service (**zero external egress**).

## 2. Zero Third-Party LLM Processing ($0 / No `@forge/llm`)
CAPA-Chain does **not** use `@forge/llm` or send any customer data to external AI/LLM APIs. All SHA-256 lineage sealing, SOP safety invariant checks, and Line Confidence calculations execute deterministically in TypeScript inside Atlassian's Forge runtime. When invoked via Rovo (`rovo:agent` / `rovo:mcp`), only read-only structured safety telemetry is returned within the customer's Atlassian tenant after enforcing per-user permissions (`asUser()`).

## 3. Data Stored & Where It Lives
All application state stays strictly inside your Atlassian Cloud site:
- **Jira Issue Properties (`capa-chain-state`):** Stores bounded CAPA stage metadata, SHA-256 seals, locked SOP invariant definitions, active regression alerts, and a bounded append-only audit ledger (`< 22 KB` per issue).
- **Atlassian Forge Storage (`@forge/kvs`):** Stores lightweight `pageId -> issueKey` bindings for Confluence SOP monitoring.
- **Personal Data:** CAPA-Chain stores only opaque Atlassian `accountId` identifiers (no names, emails, passwords, or personal contact records) for audit trail attribution.

## 4. Access Control & Data Deletion
- Every user-initiated read/write verifies Jira (`BROWSE_PROJECTS`, `EDIT_ISSUES`) and Confluence page permissions via `asUser()`.
- Uninstalling CAPA-Chain removes Forge Storage data under Atlassian's platform retention lifecycle, and individual Jira Issue Properties can be cleared at any time by site administrators.

## 5. Support & Privacy Contact
For privacy questions or data removal assistance, open an issue at `https://github.com/AlnovVoldigod/capa-chain/issues` or contact the maintainer via GitHub (`https://github.com/AlnovVoldigod`).
