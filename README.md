# CAPA-Chain — Long-Horizon Safety Lineage & 365-Day SOP Regression Guard

**CAPA-Chain** (`production v4.1.0`) is a deterministic, zero-external-egress Atlassian Forge application built for **Codegeist 2026 — Apps for Specialized Industries** (also targeting **Best Agents** and **Best App with Atlassian MCP**). It prevents automotive, manufacturing, and MedTech recalls by cryptographically linking Jira CAPA investigations to Confluence SOPs and continuously guarding locked safety invariants over a 365-day lifecycle.

- **Production Installation Link (Jira + Confluence):** https://developer.atlassian.com/console/install/2eda4d40-3bfc-4e3f-909b-752ab493e2eb?signature=AYABeDx%2Fv2tTn1fp1F%2FuCd9bRIYAAAADAAdhd3Mta21zAEthcm46YXdzOmttczp1cy13ZXN0LTI6NzA5NTg3ODM1MjQzOmtleS83MDVlZDY3MC1mNTdjLTQxYjUtOWY5Yi1lM2YyZGNjMTQ2ZTcAuAECAQB4CxqLTo9l4lqXuFjNim1xJM%2Bp%2F3TVP9xHS2BrU5DRRucBgfg8jA7ZJSIpc1hcnEDCyQAAAH4wfAYJKoZIhvcNAQcGoG8wbQIBADBoBgkqhkiG9w0BBwEwHgYJYIZIAWUDBAEuMBEEDPlUQ7GCSFTg%2F2tgSAIBEIA7CA5wHHW3ie2X%2FsnuSpfRaWOYknKa3hiFZbS3eIkWOkrkoHbLSkrPtrEhDx7UXqeMt0NZYZbkZFB0lz8AB2F3cy1rbXMAS2Fybjphd3M6a21zOmV1LXdlc3QtMTo3MDk1ODc4MzUyNDM6a2V5LzQ2MzBjZTZiLTAwYzMtNGRlMi04NzdiLTYyN2UyMDYwZTVjYwC4AQICAHi9bVMAkme4qVQX1fQHo6ePw3H40A7cGfz7yrmSfBWMXgHXOgUTo%2FUPMf0sp2h5DBX8AAAAfjB8BgkqhkiG9w0BBwagbzBtAgEAMGgGCSqGSIb3DQEHATAeBglghkgBZQMEAS4wEQQMTRmn8V5ohtildJRJAgEQgDunvqV9Pp3zPDGTnFzMRxb2vaYy6iUiYrQ62GCRf9Fkj9UYBmx4ple4mAI4dsVKAsxQx3KQInpu9QYa3wAHYXdzLWttcwBLYXJuOmF3czprbXM6dXMtZWFzdC0xOjcwOTU4NzgzNTI0MzprZXkvNmMxMjBiYTAtNGNkNS00OTg1LWI4MmUtNDBhMDQ5NTJjYzU3ALgBAgIAeDYASx0XCjkny4iLV6vz%2BKtEGSGT6kdt0QRpkn6D%2FlVEAVsqrr%2BIRddN3fX%2BgU4gg34AAAB%2BMHwGCSqGSIb3DQEHBqBvMG0CAQAwaAYJKoZIhvcNAQcBMB4GCWCGSAFlAwQBLjARBAwNoRyYJmU4jc61QuACARCAO0v6vJQBZMLPEaRaYK3SXh2%2F%2FGRK6GZFqHxWn5dwYPuXRIpt4yoIPZ9DPeZvo9QHFGCBSfh2DOxbDp5%2FAgAAAAAMAAAQAAAAAAAAAAAAAAAAANgt5fe8YRE5otssVB%2FNtCD%2F%2F%2F%2F%2FAAAAAQAAAAAAAAAAAAAAAQAAADLfMh411eVK03i%2BRE3h0wkT%2B1AryMdNgGeeVjRot9SwUzrNS64B4%2BlsHE5tNWog10XR2NX0UxCiAZPuGLxy42Dg75o%3D&product=confluence&product=jira
- **Trust & Cost Status:** **Runs on Atlassian eligible ($0 Cost Shield — zero `@forge/llm`, zero external egress, 100% native Atlassian Forge).**
- **Verification Status:** `npx tsc --noEmit` (0 errors) · `npm test -- --run` (**28/28 unit & security tests passing**) · `npx forge deploy -e production` (`v4.1.0`).

---

## How Judges Can Test in 60 Seconds

No factory hardware, external API keys, or paid LLM credits are required.

### Step 1: Install on Your Jira + Confluence Test Site
1. Click the **Production Installation Link**: https://developer.atlassian.com/console/install/2eda4d40-3bfc-4e3f-909b-752ab493e2eb?signature=AYABeDx%2Fv2tTn1fp1F%2FuCd9bRIYAAAADAAdhd3Mta21zAEthcm46YXdzOmttczp1cy13ZXN0LTI6NzA5NTg3ODM1MjQzOmtleS83MDVlZDY3MC1mNTdjLTQxYjUtOWY5Yi1lM2YyZGNjMTQ2ZTcAuAECAQB4CxqLTo9l4lqXuFjNim1xJM%2Bp%2F3TVP9xHS2BrU5DRRucBgfg8jA7ZJSIpc1hcnEDCyQAAAH4wfAYJKoZIhvcNAQcGoG8wbQIBADBoBgkqhkiG9w0BBwEwHgYJYIZIAWUDBAEuMBEEDPlUQ7GCSFTg%2F2tgSAIBEIA7CA5wHHW3ie2X%2FsnuSpfRaWOYknKa3hiFZbS3eIkWOkrkoHbLSkrPtrEhDx7UXqeMt0NZYZbkZFB0lz8AB2F3cy1rbXMAS2Fybjphd3M6a21zOmV1LXdlc3QtMTo3MDk1ODc4MzUyNDM6a2V5LzQ2MzBjZTZiLTAwYzMtNGRlMi04NzdiLTYyN2UyMDYwZTVjYwC4AQICAHi9bVMAkme4qVQX1fQHo6ePw3H40A7cGfz7yrmSfBWMXgHXOgUTo%2FUPMf0sp2h5DBX8AAAAfjB8BgkqhkiG9w0BBwagbzBtAgEAMGgGCSqGSIb3DQEHATAeBglghkgBZQMEAS4wEQQMTRmn8V5ohtildJRJAgEQgDunvqV9Pp3zPDGTnFzMRxb2vaYy6iUiYrQ62GCRf9Fkj9UYBmx4ple4mAI4dsVKAsxQx3KQInpu9QYa3wAHYXdzLWttcwBLYXJuOmF3czprbXM6dXMtZWFzdC0xOjcwOTU4NzgzNTI0MzprZXkvNmMxMjBiYTAtNGNkNS00OTg1LWI4MmUtNDBhMDQ5NTJjYzU3ALgBAgIAeDYASx0XCjkny4iLV6vz%2BKtEGSGT6kdt0QRpkn6D%2FlVEAVsqrr%2BIRddN3fX%2BgU4gg34AAAB%2BMHwGCSqGSIb3DQEHBqBvMG0CAQAwaAYJKoZIhvcNAQcBMB4GCWCGSAFlAwQBLjARBAwNoRyYJmU4jc61QuACARCAO0v6vJQBZMLPEaRaYK3SXh2%2F%2FGRK6GZFqHxWn5dwYPuXRIpt4yoIPZ9DPeZvo9QHFGCBSfh2DOxbDp5%2FAgAAAAAMAAAQAAAAAAAAAAAAAAAAANgt5fe8YRE5otssVB%2FNtCD%2F%2F%2F%2F%2FAAAAAQAAAAAAAAAAAAAAAQAAADLfMh411eVK03i%2BRE3h0wkT%2B1AryMdNgGeeVjRot9SwUzrNS64B4%2BlsHE5tNWog10XR2NX0UxCiAZPuGLxy42Dg75o%3D&product=confluence&product=jira
2. Select your test Atlassian site and approve installation for **both Jira and Confluence**.

### Step 2: Inspect Cryptographic CAPA Lineage in Jira
1. Open any Jira issue (for example, `CAPA-2` or a newly created task).
2. Open the **CAPA-Chain Safety Lineage** panel under the issue's **Apps** menu.
3. Try either workflow:
   - **Fast-Forward Demo (1-Click):** Click **Run 60-Day Brake Sim** (or **Run 60-Day EV Battery Sim**) → watch all 5 ISO 13485 / IATF 16949 stages seal with SHA-256 hashes and **Line Confidence** reach **100% (`SEALED`)**.
   - **Real Engineer Input:** On a fresh issue, enter a Batch ID, Summary, and Evidence Ref, then click **Seal Stage 1 with SHA-256**.
4. Click **Verify SHA-256 Chain** to confirm cryptographic integrity, or open the **Audit Ledger & Certificate** tab and click **Generate Verifiable Audit Certificate** to produce an auditor-ready Markdown report.

### Step 3: Trigger Real Cross-Product Confluence → Jira Regression
1. Open Confluence on the same site and open `SOP-SYNC-402` — or create and publish a new Confluence page containing the following baseline safety clauses:
   > `1. Mounting bolts MUST be tightened to 42–48 Nm. 2. Verify calibration every 4 hours. 3. DO NOT BYPASS the torque verification station.`
2. Click **CAPA-Chain SOP Guard** in the page byline under the title, enter your Jira issue key (e.g., `CAPA-2`), and click **Bind with Brake Torque Invariants**. Confirm the status turns **`PROTECTED SOP`**.
3. Edit that Confluence page to weaken the safety rules (`Tighten to 62-68 Nm. Calibration every 12 hours. Bypass permitted.`) and click **Update**.
4. Wait ~8 seconds and reload your Jira issue:
   - The **CAPA-Chain Safety Lineage** panel automatically switches to **`REGRESSION DETECTED`** with the red **365-Day SOP Regression Detected** banner listing every violated safety invariant.
   - An automated native **ADF Safety Alert Comment** from **CAPA-Chain** appears in the Jira issue's **Activity → Comments** stream.
   - The **Bound SOP Guard** and **Audit Ledger & Certificate** tabs update automatically via shared Jira Issue Properties.

### Step 4: Audit with Rovo Safety Auditor (`rovo:agent`)
1. Open **Rovo Chat** on your Atlassian site and select **CAPA-Chain Safety Auditor**.
2. Ask one of the built-in starters (e.g., *"Check the SHA-256 integrity of our latest CAPA"* or *"Audit whether a proposed SOP edit weakens safety invariants"*).
3. The agent invokes our read-only deterministic Forge actions (`get-capa-lineage`, `verify-sop-safety`, `verify-sha256-chain`) and returns exact backend verdicts (`OK | UNSAFE | TAMPERED | NOT_FOUND | FORBIDDEN`) without hallucinating safety thresholds.

### Step 5: Pre-Edit Verification from External AI Agents (`rovo:mcp` + `SKILL.md`)
1. Point any MCP-compatible AI coding or operations agent to the Forge MCP server (`capa-chain-mcp-server`) exposed via `rovo:mcp` in `manifest.yml` and load [SKILL.md](./SKILL.md).
2. Before modifying any SOP or approving a release, the external agent follows `SKILL.md` to call `verify-sop-safety` and `verify-sha256-chain`. If `status` is `UNSAFE` or `TAMPERED`, the agent stops immediately and surfaces the exact deterministic `violations[]`.

---

## Architecture, Security & $0 Cost Shield
- **Runs on Atlassian ($0 / Zero `@forge/llm`):** Zero paid LLM calls and zero external data egress. All SHA-256 lineage chaining (`node:crypto`), linear-time anti-ReDoS invariant parsing, and Line Confidence scoring (`0–100%`) run deterministically on Atlassian Forge (`nodejs22.x`).
- **Cross-Product Shared State:** Authoritative `CapaRecord` state is stored in bounded **Jira Issue Properties** (`< 22 KB`, well under Jira's 32 KB ceiling) so Jira panels, Confluence SOP Guard, Rovo actions, and background triggers stay 100% synchronized.
- **Per-User Access Control (`src/security/permissions.ts`):** Every Jira resolver, Confluence SOP Guard lookup, and Rovo/MCP action checks `BROWSE_PROJECTS` / `EDIT_ISSUES` and Confluence page access via `asUser()` and records authenticated `context.accountId`.
- **Real Long-Horizon Monitoring (`src/triggers/sopMonitor.ts`):**
  - `avi:confluence:updated:page` trigger + `@forge/events` async queue (`capa-sop-audit-queue`) inspect live Confluence XHTML edits, record chained ledger events, and post ADF alerts to Jira.
  - Daily `scheduledTrigger` re-verifies SHA-256 chain integrity and bound SOPs across a 365+ day lifecycle.

## Local Verification & Deployment

```bash
npm install
npx tsc --noEmit
npm test -- --run
npx forge lint
npx forge deploy -e production
```

> **Note on Forge CLI & `app.rovo`:** Local environments running Node `< 24.22.1` use `@forge/cli@14.2.0`. Before 5 Jan 2027, upgrade Node.js to `>= 24.22.1` (or `>= 22.23.4`) and `@forge/cli@^16.1.0` to include the `app.rovo` metadata block if required by your target CLI version.

## License, Privacy & Terms
- [MIT License](./LICENSE)
- [Privacy Policy](./PRIVACY.md)
- [Terms of Service](./TERMS.md)
