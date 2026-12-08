# Agent Skills Catalog

A curated collection of reusable skills, runbooks, schemas, and helper scripts for AI coding and operations agents. Each skill is structured for **progressive disclosure**—keeping the main instructions concise while providing deep reference documentation and automation scripts on demand.

---

## Available Skills

| Skill | Description | Prerequisites |
| :--- | :--- | :--- |
| **[`cf-zero-trust-troubleshooter`](./cf-zero-trust-troubleshooter/SKILL.md)** | Troubleshoot Cloudflare Zero Trust issues (WARP connectivity, Gateway DNS/HTTP/Network blocks, Network Session TLS/certificate errors, Device Posture failures, Access logins, DEX telemetry, and BISO events) for a specific user or device using **either** the Cloudflare `cf` CLI **or** the Cloudflare Client v4 REST API (`curl`). | • Either Cloudflare `cf` CLI (`cf auth`) **or** `CLOUDFLARE_API_TOKEN` + `curl`<br>• `python3` (for JSON parsing in helper script) |
| **[`cf1-device-metrics`](./cf1-device-metrics/SKILL.md)** | Collect, analyze, and visualize Cloudflare One (WARP / DEX) client telemetry from `dex_device_state_events`—enriched with Physical Device metadata, `dex_application_tests` (HTTP waterfalls & traceroute hops), `warp_toggle_changes`, `warp_config_changes`, and `device_posture_results`—into both a terminal/Markdown sparkline summary and an offline-ready interactive HTML dashboard using **either** `cf` CLI **or** Client v4 REST API. | • Either Cloudflare `cf` CLI (`cf auth`) **or** `CLOUDFLARE_API_TOKEN`<br>• `python3` (stdlib only — zero external packages) |
| **[`cf-zero-trust-best-practices`](./cf-zero-trust-best-practices/SKILL.md)** | Audit, design, standardize, and harden Cloudflare Zero Trust configurations against codified best practices covering Gateway (naming convention, DNS/Network/HTTP policy blueprints, TLS decryption, AV, Sandboxing, Browser Isolation, TCP/UDP/ICMP proxy), Access apps & WARP Login hygiene, WARP Device Profiles & split tunnels, Device Posture, Cloudflared Tunnels, CASB, and Organization settings—using **either** `cf` CLI **or** Client v4 REST API. | • Either Cloudflare `cf` CLI (`cf auth`) **or** `CLOUDFLARE_API_TOKEN`<br>• `python3` (stdlib only — zero external packages) |

---

## Skill Details

### 1. Cloudflare Zero Trust Troubleshooter (`cf-zero-trust-troubleshooter`)

Designed to help agents and engineers rapidly investigate user-reported connectivity, certificate/TLS inspection, or security policy issues in Cloudflare Zero Trust—working seamlessly with **either** the `cf` CLI or direct **Cloudflare Client v4 REST API** calls when `cf` is not installed.

- **[`SKILL.md`](./cf-zero-trust-troubleshooter/SKILL.md):** Core troubleshooting playbook supporting both `cf` CLI and `curl` REST API execution, guardrails (account scoping, raw SQL vs. JSON bodies, response envelope unwrapping, lowercase column enforcement, timeout prevention), TLS/certificate failure interpretation (`CLIENT_TLS_ERROR` vs. `ORIGIN_TLS_ERROR` & `origintlscertificatevalidationresult`), and targeted diagnostic queries.
- **[`references/datasets-reference.md`](./cf-zero-trust-troubleshooter/references/datasets-reference.md):** Quick-lookup schema table mapping every Zero Trust Log Explorer dataset (`gateway_dns`, `gateway_http`, `gateway_network`, `zero_trust_network_sessions`, `device_posture_results`, `access_requests`, `warp_toggle_changes`, `warp_config_changes`, `dex_*`, `biso_user_actions`, `audit_logs_v2`), TLS diagnostic enum values, `cf` CLI ↔ Client v4 REST API endpoint mappings, and required API Token permissions.
- **[`scripts/investigate-user.sh`](./cf-zero-trust-troubleshooter/scripts/investigate-user.sh):** Standalone one-command 8-step triage script that auto-detects `cf` CLI or falls back to the Client v4 REST API (`CLOUDFLARE_API_TOKEN`) to query a user's active WARP devices, DNS blocks, L4 network blocks, Network Session TLS/certificate errors, posture evaluations, WARP toggles, HTTP inspection, and Access requests.

### 2. Cloudflare One Client Device Metrics (`cf1-device-metrics`)

Designed for deep single-device observability on Cloudflare One / WARP clients—working with **either** the `cf` CLI or direct **Cloudflare Client v4 REST API** calls—and rendering correlated metrics both in the terminal and as a self-contained interactive browser dashboard.

- **[`SKILL.md`](./cf1-device-metrics/SKILL.md):** Dual-mode collection and visualization runbook, verified `dex_device_state_events` schema guardrails (exact lowercase columns, nested JSON string parsing, unit normalizations, desktop battery handling), and manual enrichment SQL queries.
- **[`references/dex-schema-reference.md`](./cf1-device-metrics/references/dex-schema-reference.md):** Complete 59-column `dex_device_state_events` catalog, enrichment schemas (`dex_application_tests`, `warp_toggle_changes`, `warp_config_changes`, `device_posture_results`), MASQUE `tunnelstats*` & `*byapp` JSON formats, health thresholds, and `cf` CLI ↔ Client v4 REST API endpoint mappings.
- **[`scripts/device-metrics.py`](./cf1-device-metrics/scripts/device-metrics.py):** Zero-dependency Python 3 collector and visualizer that fetches and normalizes device telemetry, runs automated health checks, prints a CLI/Markdown report with Unicode sparklines, and generates a zero-CDN interactive HTML dashboard (`--html`) with synchronized hover crosshairs, HTTP timing waterfalls, expandable traceroute hop tables, and offline `--from-json` rendering.

### 3. Cloudflare Zero Trust Best Practices (`cf-zero-trust-best-practices`)

Codifies end-to-end Cloudflare Zero Trust (Cloudflare One) best practices verified against 2026 Cloudflare Developer Docs, changelogs, and `cf` CLI APIs—covering Gateway, DLP, Access & BeyondCorp migration, IdP/SCIM, Cloudflare One Client (WARP) & MDM, Device Posture, Cloudflare Tunnel (`cloudflared`) sizing & OS tuning, CASB, Logging/SIEM views, and Organization hygiene—supporting **either** `cf` CLI or direct Client v4 REST API calls.

- **[`SKILL.md`](./cf-zero-trust-best-practices/SKILL.md):** Dual-mode audit and remediation playbook, the 8 Zero Trust best-practice pillars, production guardrails (`PUT` full-object safety, Access binding-cookie compatibility, De Morgan's Law traps, Gateway rule precedence, 2026 API retirements), and repeatable workflows for auditing, renaming, and deploying baseline rulesets.
- **[`references/gateway-policy-blueprints.md`](./cf-zero-trust-best-practices/references/gateway-policy-blueprints.md):** Complete codified Gateway & DLP Best Practices—`<Source>-<Component>-<Destination>-<Purpose>` naming specification, 2026 global settings (TLS decryption, TCP/UDP/ICMP proxy, HTTP/3 inspection, Protocol Detection, Enhanced File Detection, AV with `fail_closed: false`, File Sandboxing, Max DNS TTL, Custom Block Page, Clientless Browser Isolation), ordered DNS (1–9), Network (1–Bottom), HTTP (1–16), DLP, and Egress blueprints with corrected Wirefilter/regex patterns, AI Prompt Protection, MCP detection, Package Registry Security, and Advanced Header Controls.
- **[`references/zt-hardening-checklist.md`](./cf-zero-trust-best-practices/references/zt-hardening-checklist.md):** Deep hardening guide for Organization hygiene (`strict_service_token_auth`, `service_token_inactivity`), IdP/SCIM (Okta >100 groups, Entra/SAML `force_authn`, SAML encryption & metadata cert discovery), Access & BeyondCorp migration (Access for Infrastructure, Browser-Based RDP, MCP Portals), Cloudflare One Client / WARP (MASQUE, Uninstall Protection, Aug 2026 auto-routed `172.64.128.0/20`, Managed Networks `IP:Port`, 12h re-auth, MDM), Cloudflare Tunnel (`cloudflared` QUIC, DMZ firewall, HA capacity sizing, Linux `sysctl`/`LimitNOFILE`, URL normalization, Private Load Balancer affinity), CASB, Logging/SIEM views, and the verified `cf` CLI ↔ Client v4 REST API mapping table.
- **[`scripts/zt-audit.py`](./cf-zero-trust-best-practices/scripts/zt-audit.py):** Zero-dependency Python 3 read-only auditor (50 checks across 8 domains) covering Gateway naming & De Morgan traps, `strict_service_token_auth`, IdP/SCIM, Access cookies & WARP Login MFA, WARP MASQUE/Uninstall Protection/`use_zt_virtual_ip`/Managed Networks `IP:Port`, DLP account settings, Tunnel replica HA & `cloudflared` version freshness via the dedicated `/cfd_tunnel/{id}/connections` endpoint, and CASB health.

---

## Installation & Usage

### Option A: Workspace Installation (Project-Scoped)
Clone this repository directly into your project's `.agents/skills` directory so agents automatically discover the skills when working in that workspace:

```bash
mkdir -p .agents
git clone <repo-url> .agents/skills
```

### Option B: Global Installation (Machine-Wide)
Copy or symlink individual skill folders into your global configuration directory (`~/.gemini/config/skills/`) to make them available across all workspaces:

```bash
mkdir -p ~/.gemini/config/skills
ln -s "$(pwd)/cf-zero-trust-troubleshooter" ~/.gemini/config/skills/cf-zero-trust-troubleshooter
```

### Invoking a Skill
Once installed, agents will automatically activate a skill when your request matches its description, or you can invoke it explicitly via slash command in chat:

```text
/cf-zero-trust-troubleshooter investigate user@example.com for the last 24h
```

---

## Repository Structure & Conventions

Each skill lives in its own top-level directory and follows a standard layout:

```text
<skill-name>/
├── SKILL.md          # Required: YAML frontmatter (name, description) + step-by-step runbook
├── references/       # Optional: Detailed schemas, API cheat sheets, and reference manuals
├── scripts/          # Optional: Executable helper scripts for common multi-step workflows
└── examples/         # Optional: Sample inputs, outputs, or reference configurations
```

### Guidelines for Adding New Skills
1. **Clear Frontmatter:** Always include `name` (lowercase, hyphenated) and a specific third-person `description` in `SKILL.md` stating *what* the skill does and *when* to activate it.
2. **Progressive Disclosure:** Keep `SKILL.md` focused on workflow and guardrails; offload large tables or schemas into `references/` and link to them relatively.
3. **No Secrets or PII:** Use generic placeholders (`user@example.com`, `00000000-0000-0000-0000-000000000000`, `<ACCOUNT_ID>`) in all examples and scripts.
