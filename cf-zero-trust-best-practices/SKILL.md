---
name: cf-zero-trust-best-practices
description: >-
  Audit, design, harden, rename, and deploy Cloudflare Zero Trust (Cloudflare
  One) configurations against codified best practices verified against current
  Cloudflare Developer Docs and changelogs—covering Gateway (DNS, Network/L4,
  HTTP, Egress, Resolver, DLP, naming conventions, TLS decryption, AV,
  Sandboxing, Browser Isolation, TCP/UDP/ICMP proxy, Max DNS TTL), Access
  (cookie hardening, binding cookies, strict service token auth, session
  lifetimes, WARP Login App, Access for Infrastructure, Browser-based RDP, MCP
  portals), IdP/SCIM integration, Cloudflare One Client / WARP profiles
  (MASQUE, mode-switch lock, uninstall protection, split tunnels, Managed
  Networks IP:Port), Device Posture, Cloudflared Tunnels (QUIC, HA sizing, OS
  tuning, connector versions), CASB, Logging, and Organization hygiene—using
  either the Cloudflare `cf` CLI or the Cloudflare Client v4 REST API.
---

# Cloudflare Zero Trust Best Practices Skill

Use this skill to **audit**, **design**, **standardize**, and **harden** Cloudflare Zero Trust (Cloudflare One) deployments across Gateway, Access, IdP/SCIM, Cloudflare One Client (WARP), Device Posture, Cloudflare Tunnel, DLP, CASB, Logging, and Organization settings—working seamlessly with **either** the Cloudflare `cf` CLI **or** the **Cloudflare Client v4 REST API** directly.

---

## Execution Mode Selection (`cf` CLI vs. Direct Client API)

Check whether the Cloudflare `cf` CLI is installed:
```bash
command -v cf
```
- **Mode A — `cf` CLI Available:** Always set `CLOUDFLARE_ACCOUNT_ID="<ACCOUNT_ID>"` (and optional `--profile <PROFILE>`) so commands run non-interactively.
- **Mode B — No `cf` CLI (Direct Client v4 REST API):** Query `https://api.cloudflare.com/client/v4` with:
  - **API Token (Recommended):** `CLOUDFLARE_API_TOKEN` (`-H "Authorization: Bearer $CLOUDFLARE_API_TOKEN"`)
    - *Read-Only Audit Permissions:* `Account > Zero Trust > Read`, `Account > Access: Organizations, Identity Providers, and Groups > Read`, `Account > Access: Apps and Policies > Read`, `Account > Access: Service Tokens > Read`, `Account > Cloudflare Tunnel > Read`, `Account > DLP > Read` (included in Zero Trust Read), `Account > Account Settings > Read`.
    - *Remediation Permissions:* Upgrade the relevant scopes above to `Edit`.
  - **Legacy Global API Key:** `CLOUDFLARE_EMAIL` + `CLOUDFLARE_API_KEY`.

---

## Critical Guardrails (Avoid Breaking Production)

1. **Always Scope to an Account ID**:
   - **`cf` CLI:** Without `CLOUDFLARE_ACCOUNT_ID`, `cf` opens an interactive account picker and hangs in non-interactive shells. Always export `CLOUDFLARE_ACCOUNT_ID="<ACCOUNT_ID>"`.
   - **Client API:** Pass `{account_id}` in `/client/v4/accounts/{account_id}/...`.
2. **`PUT` Endpoints Replace Full Objects**:
   - `zero-trust organization update`, `zero-trust access applications update`, `zero-trust gateway rules update`, and `zero-trust devices networks update` are HTTP **`PUT`** calls. Always **GET first**, preserve untouched fields (existing domains, policies, MFA settings, custom lists, schedules, SHA-256 fingerprints), and submit the complete updated object.
   - `zero-trust devices profiles default/custom update` are **`PATCH`** calls, **except** replacing `exclude` / `include` arrays replaces the whole list—always preserve existing required split-tunnel entries (such as real-time media exclusions for Google Meet/Zoom/Teams) when updating RFC1918 ranges.
3. **Access `enable_binding_cookie` Compatibility**:
   - Enable `http_only_cookie_attribute: true` on all `self_hosted` and `ssh` apps.
   - Enable `enable_binding_cookie: true` **only on interactive browser web apps**. Keep `false` on `ssh`, `warp`, `vnc`, and non-identity mTLS/service-token-only endpoints.
4. **Watch for De Morgan's Law Traps in `not in` Gateway Rules**:
   - In "restrict unless whitelisted" Block rules (e.g., quarantined users or failed device posture), join multiple `not in` allowlist selectors with **`AND`**—never `OR`:
     - **Broken:** `dst_ip not in $IP_ALLOW or sni not in $HOST_ALLOW` (blocks whitelisted destinations).
     - **Correct:** `dst_ip not in $IP_ALLOW and sni not in $HOST_ALLOW and domain_sni not in $DOMAIN_ALLOW`.
5. **Gateway Rule Precedence (First Match Wins per Action Category)**:
   - Place **`Do Not Inspect`** (`off`) rules at the top of HTTP policies.
   - Place **Security Risks / Threat Intelligence `Block`** rules **above** general `Allow` rules so allowlists cannot accidentally permit compromised/malware hosts.
   - Place scoped identity **`Allow`** overrides **above** the corresponding `Block` rule they override, using the **same identity selector**.
   - In Network (L4) policies, place an explicit **Allow** for `Access Infrastructure Target` / `Self-hosted Access App with Private Address` above general denies, and an explicit **Internal Network Implicit Deny** at the **bottom**.
6. **Current API Deprecations & Enums (2026 Verified)**:
   - The Cloudflare One Client enrollment Access app API `type` is still **`"warp"`** and profile `service_mode_v2.mode` is still **`"warp"`**.
   - Tunnel connection details were retired from `GET /cfd_tunnel` list/get responses (Oct 5, 2026) — always query `GET /accounts/{id}/cfd_tunnel/{tunnel_id}/connections` (`cf tunnels connections list --tunnel-id <id>`).
   - CIDR-encoded `/teamnet/routes/network/{cidr}` endpoints were retired (Oct 5, 2026) — use `route_id`-based `/teamnet/routes` endpoints.
7. **Confirm Before Destructive or User-Impacting Changes**:
   - `scripts/zt-audit.py` is strictly read-only. Before deleting policies/integrations/posture rules, locking client switches, enabling `strict_service_token_auth`, or tightening Gateway blocks on a live account, present the proposed diff and confirm scope with the user.

---

## Fast Path: Automated Best-Practices Audit

Run [scripts/zt-audit.py](./scripts/zt-audit.py) (zero external dependencies; Python 3 stdlib only). It inspects the entire Zero Trust account in read-only mode across **8 domains** (40+ checks verified against 2026 APIs), checks Gateway policy naming compliance, detects rule-ordering and De Morgan logic traps, flags FQDN Managed Networks, checks Tunnel connector HA & `cloudflared` version freshness via the dedicated connections endpoint, and outputs a scored report:

```bash
# Full Zero Trust audit using cf CLI (default profile)
./cf-zero-trust-best-practices/scripts/zt-audit.py --account-id <ACCOUNT_ID>

# Full audit using a named cf CLI profile
./cf-zero-trust-best-practices/scripts/zt-audit.py --account-id <ACCOUNT_ID> --profile <PROFILE>

# Direct Client v4 REST API mode (when cf CLI is not installed)
CLOUDFLARE_API_TOKEN="<TOKEN>" ./cf-zero-trust-best-practices/scripts/zt-audit.py \
  --mode api --account-id <ACCOUNT_ID>

# Audit specific sections or emit machine-readable JSON
./cf-zero-trust-best-practices/scripts/zt-audit.py --account-id <ACCOUNT_ID> --sections gateway-settings,gateway-rules
./cf-zero-trust-best-practices/scripts/zt-audit.py --account-id <ACCOUNT_ID> --json
```

---

## The Eight Pillars of Cloudflare Zero Trust Best Practices

Use this summary to audit an existing account or architect a greenfield rollout. Complete blueprints, Wirefilter expressions, OS tuning commands, and API mappings live in `references/`.

### Pillar 1: Gateway Policy Naming Convention
Every Gateway policy (DNS, HTTP, Network, Egress, Resolver) should be **unique**, **descriptive**, **≤ 100 characters**, and follow:

```text
<Source-Name>-<CF-Component/Protocol>-<Destination-Selector>-<Purpose>
```

| Token | Standard Examples |
| :--- | :--- |
| `<Source-Name>` | `All`, `FinanceUsers`, `PrivilegedUsers`, `QuarantinedUsers`, `PostureFail`, `Android`, `Contractors` |
| `<CF-Component/Protocol>` | `DNS`, `HTTP`, `NET`, `EGRESS`, `RESOLVER` |
| `<Destination-Selector>` | `Domain`, `Host`, `SecurityRisks`, `SecurityCategories`, `ContentCategories`, `Application`, `GeoCountryIP`, `DomainTopLevel`, `DomainPhishing`, `ResolvedIP`, `InternalNetwork`, `ChatGPT`, `SSH`, `TCPUDP` |
| `<Purpose>` | `Whitelist`, `Blacklist`, `InspectBypass`, `Isolate`, `RestrictedAccess`, `ImplicitDeny`, `TenantControl`, `SharingRestriction`, `FileUploadRestriction`, `StaticIP` |

### Pillar 2: Gateway Global Settings & DLP
- **Proxy & Inspection:** TCP (`gateway_proxy_enabled`), UDP (`gateway_udp_proxy_enabled`), ICMP (`icmp_proxy_enabled`), TLS Decryption (`tls_decrypt.enabled`, required for HTTP/3 inspection alongside UDP proxy), Root CA auto-install, Protocol Detection (`protocol_detection.enabled`), Enhanced File Detection (`body_scanning.inspection_mode: deep`), and Maximum DNS TTL (60–36,000s).
- **Threat & Malware Defense:** AV Inspection (`enabled_upload_phase` + `enabled_download_phase`, **`fail_closed: false`** so encrypted archives don't break), File Sandboxing (`sandbox.enabled`), Custom Block Page, DNS Block Page on DNS block rules, and Clientless Browser Isolation (`url_browser_isolation_enabled`).
- **FIPS 140-2 TLS:** Keep **Off by default** (`fips.tls: false`) unless required by compliance and tested against origins.
- **DLP:** Configure account-level DLP settings (`ocr`, `ai_context_analysis`, encrypted payload logging with length-preserving `Full Mask`), validate with **Passive Detection** & **Test Scan** before blocking, and scope exfiltration rules with `Body Phase: Request Body`.

### Pillar 3: Gateway Policy Architecture (DNS, Network, HTTP, Egress, Resolver)
See **[references/gateway-policy-blueprints.md](./references/gateway-policy-blueprints.md)** for complete ordered blueprints:
- **DNS (1–9) & Internal DNS:** Corporate Domain Whitelist → All Security Categories Block → Content Categories (Audit → Block) → Shadow IT/AI App Block → High-Risk Geo Resolved-IP Block → High-Risk TLD Regex Block → Brand/Auth Phishing Keyword Regex Block → Threat-Intel Resolved-IP Block → Custom Domain/Host Block. Prefer **Resolver Policies** (and **Internal DNS**) over Local Domain Fallback.
- **Network / L4 (1–Bottom):** Quarantined Users Restricted Access (`AND` logic) → Posture-Fail Restricted Access (`AND` logic) → Access Infrastructure Target / Self-Hosted Private App Enforcement → Least-Privilege Internal Allow Rules → Internet Malicious IP/SNI Block → Approved Non-Web Protocol Whitelist (SSH) → Non-HTTP/HTTPS Internet Deny (excluding InternalNetwork + CBI IPs/`net.onramp.type != "agentless_biso"`/`net.is_isolated == false`) → Bottom `InternalNetwork` Implicit Deny.
- **HTTP (1–14) & Modern AI/Supply Chain:** Cert-Pinned Apps `Do Not Inspect` → Android Cert-Pinned Bypass → Custom Domain Inspect Bypass → Low-Risk Category Bypass (never bypass Security Risks or IT/dev platforms without care) → Internal Network Inspect Bypass → Security Risks Blacklist → Corporate Domain Whitelist → Content Categories → Custom Domain/Host Blacklist → Unapproved/Shadow IT Apps (`App Library` statuses + custom apps) → Privileged Users Isolate → New/Newly Seen Domains Isolate → AI/SaaS Controls (Granular App Controls, AI Prompt Protection topics, SaaS Tenant Control headers with `set_headers`/`@{identity.email}`, MCP detection `experimental.is_mcp`, Package Registry `pkg.*`, and ChatGPT sharing/file-upload controls).
- **Egress:** User-selectable regional Dedicated Egress IPs via Virtual Networks + Egress Policies (regional IP Primary, Default Cloudflare Egress Secondary).

### Pillar 4: Organization, Identity & IdP/SCIM Hygiene
- Enable **`strict_service_token_auth: true`** (recommended for all existing orgs; mandatory default on orgs created on/after Oct 5, 2026) and **`service_token_inactivity`** (30–365 days, `disable`/`delete`).
- Configure `user_seat_expiration_inactive_time`, short default `session_duration`, and strong `mfa_config` authenticators (`security_key`, `biometrics`, `ssh_fido2_key`, `piv_key`, `totp`, or Passkeys).
- **IdP/SCIM:** Enable SCIM provisioning (`user_deprovision`, `seat_deprovision`, `identity_update_behavior`), SAML assertion encryption, automatic IdP metadata cert discovery (`metadata_url`), and SAML `force_authn` / Entra Conditional Access session lifetimes for real re-authentication. For Okta tenants >100 groups, configure both an Okta read-only API token and SCIM Push Groups.

### Pillar 5: Access Applications & BeyondCorp Migration
- **`http_only_cookie_attribute: true`** on all `self_hosted` and `ssh` apps; **`enable_binding_cookie: true`** on browser web apps (`false` on SSH/mTLS). Keep `session_duration ≤ 24h` (shorter for admin apps).
- **WARP Login App (`type: "warp"`):** Restrict to active IdP groups + require MFA; remove stale individual emails, expired service tokens, and deleted IdPs.
- **BeyondCorp Phased Migration:** Move web apps to self-hosted Access with origin JWT validation → migrate SSH to **Access for Infrastructure** (with tagged targets, configurable `session_duration`, and PIV/FIDO2 Independent MFA) or browser-rendered SSH → migrate RDP to **native Browser-Based RDP** (with clipboard/file-transfer controls) → govern AI agents via **MCP Server Portals** → isolate critical apps via RBI for BYOD/contractors.

### Pillar 6: Cloudflare One Client (WARP) Profiles, Split Tunnels & Posture
- **Lock Client Tampering:** `allow_mode_switch: false`, `switch_locked: true`, `allowed_to_leave: false`, `auto_connect` configured, `service_mode_v2.mode: "warp"`, `tunnel_protocol: "masque"`, `use_zt_virtual_ip: true`, and evaluate Windows **Uninstall Protection** (`uninstall_protection: true`).
- **MDM Fleets:** Set `allow_updates: false`, `onboarding: false`, and `multi_user: true` (disable Windows Fast User Switching).
- **Split Tunnels (2026 Verified):** In Exclude mode, maintain clean RFC1918 coverage (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`) minus routed private subnets. Default Initial Resolved IPs (**`172.64.128.0/20`**) and IPv6 (**`2606:4700:0cf1::/48`**) are **automatically routed**—only carve `100.64.0.0/10` (for `100.96.0.0/12`) when enabling WARP-to-WARP/Mesh (after creating an L4 default-deny rule first!).
- **Managed Networks:** Always configure the TLS endpoint as **`IP:Port`**, never `FQDN:Port`.
- **Client Re-authentication (12h):** Apply uniform session timeout across internal-resource policies while **excluding** Internal DNS, `<team>.cloudflareaccess.com`, IdP FQDNs, MDM/EMS, and Domain Controllers.
- **Device Posture:** Enforce OS version, disk encryption, and MDM/EDR posture checks; delete unused/stale posture rules.

### Pillar 7: Cloudflare Tunnel (`cloudflared`) Hardening & HA Sizing
- Deploy in an isolated DMZ; block all inbound internet traffic; allow outbound **`TCP/UDP 7844`** to `region1.v2.argotunnel.com` & `region2.v2.argotunnel.com` (**QUIC over UDP/7844 is required for UDP/ICMP proxying & post-quantum key exchange**; `http2` cannot route UDP/ICMP).
- Run **≥ 2 replicas** per production tunnel on separate hosts/hypervisors (up to 25 replicas / 100 connections per tunnel); right-size capacity using Prometheus metrics (`cloudflared_tcp_total_sessions`, `cloudflared_udp_total_sessions`, private DNS RPS) and Cloudflare's Tunnel sizing calculator; isolate critical services (DNS, AD, SSO) onto dedicated tunnels; keep `cloudflared` updated (`2026.5.2+` runs startup connectivity pre-checks; test `--disable-path-normalization=false` before Feb 2027 default).
- Tune Linux hosts (`fs.file-max`, systemd `LimitNOFILE`, ephemeral port range, and `net.ipv4.ping_group_range` via `/etc/sysctl.d/99-cloudflared.conf` + `sysctl --system`); use **Private Load Balancers** with `Hash` steering / `ip_cookie` session affinity when sticky sessions are required.

### Pillar 8: CASB & Observability / Logging
- Keep all **CASB integrations** `healthy` (including GenAI SaaS: ChatGPT, Claude Compliance API, Gemini); configure CASB Remediation Policies (M365/Google Workspace), webhooks, and weekly digests.
- Keep Gateway `activity_log.enabled: true` and `log_all: true` across DNS, HTTP, and L4, and build SIEM/Log Explorer views covering `gateway_dns` (including custom resolver latency), `gateway_http` (including AV/Sandbox `quarantined` & `blockedfilereason`), `gateway_network`, `zero_trust_network_sessions` (all on-ramps + `DestinationReplicaID`), `access_requests`, `device_posture_results`, `dex_*`, and `audit_logs_v2`.

---

## Standard Workflows

### Workflow A: Full Zero Trust Posture Review & Remediation
1. Run `scripts/zt-audit.py --account-id <ACCOUNT_ID>` (add `--profile <PROFILE>` if needed).
2. Group findings by severity (**FAIL / WARN / INFO**) and map each finding to the exact resource ID.
3. Present the prioritized remediation plan to the user and confirm which items to change.
4. Apply changes carefully (respecting `PUT` full-body preservation and cookie compatibility rules from [references/zt-hardening-checklist.md](./references/zt-hardening-checklist.md)).
5. Re-run `scripts/zt-audit.py` to verify all remediated checks now report `PASS`.

### Workflow B: Rename Existing Gateway Policies to Standard Convention
1. Export current rules (`cf zero-trust gateway rules list` or `GET /accounts/{id}/gateway/rules`).
2. Map each rule's `identity`, `device_posture`, `filters[0]`, `traffic`, and `action` into `<Source-Name>-<CF-Component/Protocol>-<Destination-Selector>-<Purpose>` (≤ 100 chars, unique across the account).
3. Update each rule via `PUT /accounts/{id}/gateway/rules/{rule_id}` preserving all other fields (`description`, `precedence`, `enabled`, `action`, `filters`, `identity`, `device_posture`, `traffic`, `rule_settings`, `schedule`, `expiration`).

### Workflow C: Deploy Baseline Gateway Policies
1. Create required **Gateway Lists** first (`Corporate-Trusted-Domains`, `Host-Domain-Blacklist`, `IP-Blacklist`, `Internal-Networks`, `Inspection-Bypass-Domains`, `Domain-Isolation`, `SSH-Whitelist`).
2. Follow [references/gateway-policy-blueprints.md](./references/gateway-policy-blueprints.md) for ordered DNS, Network, HTTP, DLP, and Egress rules.
3. Roll out restrictive content-category, DLP, or non-HTTP/HTTPS deny rules in **audit/monitor mode first** (or DLP **Passive Detection** / **Test Scan**) before enforcing `block`.

---

## Reference Documentation

- **[references/gateway-policy-blueprints.md](./references/gateway-policy-blueprints.md):** Complete codified Gateway Best Practices—naming convention, 2026 global settings, ordered DNS (1–9), Network (1–Bottom), HTTP (1–14), DLP, Egress, Resolver/Internal DNS, modern AI/MCP/package-registry controls, and logic-trap fixes.
- **[references/zt-hardening-checklist.md](./references/zt-hardening-checklist.md):** End-to-end hardening guide for Organization & IdP/SCIM, Access & BeyondCorp migration, Cloudflare One Client (WARP) & MDM, Device Posture, Cloudflare Tunnel (`cloudflared`) sizing/OS tuning, CASB, Logging/SIEM views, and the verified `cf` CLI ↔ Client v4 REST API mapping table.
- **[scripts/zt-audit.py](./scripts/zt-audit.py):** Standalone zero-dependency Python 3 Zero Trust best-practices auditor supporting both `cf` CLI and Client v4 REST API.
