# Cloudflare Zero Trust Hardening Checklist & API Reference

Beyond Gateway policies, a resilient Cloudflare Zero Trust (Cloudflare One) deployment requires hardening **Organization & Identity / IdP / SCIM**, **Access Applications & BeyondCorp Architecture**, **Cloudflare One Client (WARP) & MDM**, **Device Posture**, **Cloudflare Tunnel (`cloudflared`)**, **CASB**, and **Logging / Observability**—verified against current 2026 Cloudflare Developer Docs, changelogs, and `cf` CLI schemas.

---

## 1. Organization, Identity & IdP / SCIM Hygiene

### Zero Trust Organization Controls
| Control | Best Practice | Why It Matters |
| :--- | :--- | :--- |
| **Strict Service Token Auth** | `strict_service_token_auth: true` | Returns `401`/`403` (never `302` login redirects) on failed service-token requests, enforces Service Auth policies only, prevents `CF_Authorization` cookie issuance, and logs failed token attempts. Mandatory default on orgs created on/after Oct 5, 2026; Cloudflare recommends enabling on all existing orgs. |
| **Service Token Inactivity Cleanup** | `service_token_inactivity.enabled: true`, `inactivity_threshold_days: 90` (30–365), `action: "disable"` or `"delete"` | Automatically neutralizes forgotten/stale machine credentials. |
| **Service Token Lifecycle** | Audit `expires_at`; use **Rotation Grace Periods** (1h–30d) for zero-downtime rotation, **Service Token Tags** (`service_token_tag`) for policy grouping, and temporary disable on incident. | Secrets created on/after Aug 26, 2026 use scannable `cfast_` format with GitHub Secret Scanning auto-disable; leaked tokens must be rotated before re-enabling. |
| **User Seat Expiration** | `user_seat_expiration_inactive_time` set (e.g., `1460h` = 60 days or `2160h` = 90 days) | Reclaims licenses and clears dormant sessions automatically. |
| **Org Default Session Duration** | Short default (`15m`–`12h`, max `24h`) | Prevents inherited multi-day sessions on newly created apps. |
| **MFA Configuration** | Configure `mfa_config.allowed_authenticators` (prefer phishing-resistant `security_key`, `biometrics`, `ssh_fido2_key`, `piv_key`, plus `totp`) and consider **Passkeys** (Nov 2026). | Enforces strong step-up authentication across web and infrastructure apps. |
| **Access Groups over Raw Emails** | Group users via IdP/SCIM groups or Access Groups rather than hardcoding individual emails | Ensures offboarding in the IdP revokes access everywhere automatically. |

> **CLI Note (`PUT /access/organizations`):** `cf zero-trust organization update` is a `PUT` call—always pass `name`, `auth_domain`, `login_design`, `session_duration`, `mfa_config` (including `allowed_authenticators` whenever `mfa_config.session_duration` is set), and existing boolean flags. For toggling `strict_service_token_auth` via REST API, `PATCH /accounts/{id}/access/organizations` is also supported.

### Identity Provider (IdP) & SCIM Best Practices
- **SCIM Provisioning:** Enable `scim_config` (`enabled: true`, `user_deprovision: true`, `seat_deprovision: true`, `identity_update_behavior: "automatic"` or `"reauth"`) so offboarded users lose active Access and client sessions immediately. Verify synced identities via the **SCIM Population Viewer** (Oct 2026).
  - *Important distinction:* Gateway and Device Profiles evaluate the SCIM-updated User Registry immediately; Access evaluates SAML assertions / OIDC tokens at login (so enable `user_deprovision` / `reauth` to revoke active Access sessions on offboarding or group changes).
- **Okta >100 Groups Limitation:** Okta caps OIDC token `groups` claims at 100 groups. Configure **both**: (1) an optional read-only Okta API token on the IdP so Cloudflare fetches full group membership at auth time, and (2) **SCIM Push Groups** so group names appear in the Access policy builder (and narrow the Okta OIDC groups claim filter regex to Cloudflare-relevant groups).
- **Entra ID (Azure AD) & SAML Re-authentication:** Configure Entra ID Conditional Access session lifetime policies **and/or** enable SAML **`force_authn: true`** (Sep 2026) so WARP/Access re-authentication actually challenges the user instead of silently reusing an existing IdP session.
- **SAML Hardening (2026):** Enable **SAML Assertion Encryption** (Jun 2026) and **Automatic Signing Certificate Discovery (`metadata_url`)** (Nov 2026) for zero-touch IdP cert rotation.
- **Multi-Account Orgs:** Use **IdP Federation** (Jun 2026) to configure your corporate IdP once and share it across accounts in a Cloudflare Organization.
- **Google Workspace SCIM:** Requires Generic SAML + SCIM (Oct 2026); the dedicated Google Workspace OIDC integration does not yet support SCIM.
- **Disable OTP for Corporate Enrollment** unless explicitly required; keep no dead/deleted IdP references in Access policies.

---

## 2. Access Applications & BeyondCorp Architecture

### Application Hardening Controls
| Control | Best Practice | Compatibility / Caveats |
| :--- | :--- | :--- |
| **`http_only_cookie_attribute`** | **`true`** on all `self_hosted` and `ssh` applications | Blocks JavaScript (XSS) access to `CF_Authorization` JWT cookies. |
| **`enable_binding_cookie`** | **`true`** on **browser-interactive `self_hosted` web apps** | Binds the JWT to the browser session to defeat stolen-JWT replay. **Keep `false`** on `ssh`, `warp`, `vnc`, and non-identity mTLS / service-token-only apps. |
| **`eager_redirect_cookie`** | Tune on multi-domain apps (Aug 2026) | Turn `false` on apps with many hostnames if eager redirect chains cause sign-in loops. |
| **Session Duration** | `≤ 24h` standard; `15m`–`8h` for admin consoles (WordPress Admin, Kubernetes, SSH, dashboards) | Never leave admin portals at `168h` (7 days) or `730h`. |
| **Origin-Layer JWT Validation** | Validate `CF_Authorization` JWT on the origin (or `ctx.access.getIdentity()` on Access-protected Workers, Aug 2026) | Prevents direct-to-origin bypasses and passes SAML/OIDC group claims safely to legacy apps. |
| **App Path Scoping** | Restrict apps to exact subdomains/paths rather than exposing entire apex domains unnecessarily | Shrinks blast radius per Access policy. |
| **Device Posture in Access** | Require corporate Device Posture checks on critical apps (`Device Information Only` mode can verify posture without full traffic tunneling) | Ensures only compliant/managed devices reach sensitive apps. |
| **Isolate Critical Apps (RBI)** | Use Access + Remote Browser Isolation for unmanaged/BYOD/contractor access to sensitive internal web apps | Enforces Gateway HTTP/DLP controls without requiring client installation. |
| **WARP Login App (`type: "warp"`)** | Include active IdP Groups + **Require MFA**; remove hardcoded individual emails, expired service tokens, and deleted IdPs | Controls who can enroll devices into your Zero Trust org and private network. |
| **Custom Access Pages** | Configure branded login / identity-denied / forbidden pages (supports HTML + Liquid templates, Oct 2026) | Explains failed policy checks clearly and reduces support tickets. |

### BeyondCorp Phased Migration Model (VPN → Zero Trust)
1. **Catalog Internal Web Apps:** Inventory internal/external URLs, auth methods, user counts, and owning IdP groups.
2. **Start with High-Usage Web Apps:** Expose Jira, Wiki, SSO, and core intranet tools via Access self-hosted public hostnames (with origin JWT validation) first.
3. **Migrate Remaining Web Apps:** Move remaining internal web apps behind Access so on-prem and remote users receive identical authentication, posture, and RBI controls.
4. **Migrate SSH → Access for Infrastructure / Browser-Rendered SSH:** Use **Access for Infrastructure** (replaces legacy short-lived SSH certs) with **tagged targets**, **configurable `session_duration`** (Oct 2026), and **Independent MFA with PIV or FIDO2 keys** (Jul–Aug 2026)—or **Browser-Rendered SSH** with short session timeouts—to eliminate persistent SSH tunnels and credential reuse.
5. **Migrate RDP → Native Browser-Based RDP:** Use **Cloudflare Access Browser-Based RDP** with per-policy clipboard restrictions, **file transfer controls** (Jul 2026), and bulk PDF printing instead of exposing port 3389 or maintaining third-party Guacamole gateways.
6. **Govern AI Agents → MCP Server Portals (GA Sep 2026):** Front internal and SaaS MCP servers behind Cloudflare MCP Server Portals with Gateway routing, DLP scanning, and OAuth/service-token auth.
7. **Minimize VPN-Style Private Routing:** Reserve full private-network routing over the Cloudflare One Client for legacy thick-client apps that require dynamic TCP/UDP ports.

---

## 3. Cloudflare One Client (WARP) & MDM Hardening

Check **both** the **Default** profile (`default: true`) and **all Custom** profiles (`default: false`):

| Setting | Best Practice | API Field / Notes |
| :--- | :--- | :--- |
| **Mode Switch** | **Disabled** (`false`) | `allow_mode_switch: false` — prevents users downgrading to DNS-only mode and bypassing HTTP/L4 Gateway filtering. |
| **Lock Client Switch** | **Enabled** (`true`) | `switch_locked: true` — prevents disconnecting without Admin Override code (pair with `auto_connect` if unlocked). |
| **Allow Device to Leave Org** | **Disabled** (`false`) | `allowed_to_leave: false` — blocks self-unenrollment. |
| **Uninstall Protection** | **Evaluate Enabling** (`true`, Windows `2026.9+`) | `uninstall_protection: true` — blocks unauthorized modification/uninstall/service stop even by local Windows admins without an admin code (Nov 2026). |
| **Auto Connect** | **Enabled** (`180`–`600` seconds) | `auto_connect` — automatically reconnects if paused or after captive portal. |
| **Captive Portal Detection** | **Enabled** (`180`–`300` seconds) | `captive_portal` — lets users authenticate on hotel/airport Wi-Fi cleanly. |
| **Service Mode** | **Gateway with WARP** (`"warp"`) | `service_mode_v2.mode: "warp"` — tunnels DNS, L4, and HTTP through Gateway. |
| **Tunnel Protocol** | **MASQUE** (`"masque"`) | `tunnel_protocol: "masque"` — modern HTTP/3-based transport with post-quantum encryption and better firewall traversal than WireGuard. |
| **Allow Updates** | **`false`** for MDM fleets (`true` only if unmanaged) | `allow_updates` — enterprise fleets should manage client versions via MDM (Intune, Jamf, SCCM) rather than user popups. |
| **Override Local Interface IP** | **Enabled** (`true`) | `devices/settings` → `use_zt_virtual_ip: true` — assigns virtual IP (`100.96.0.x`) instead of `172.16.0.2`, fixing WARP-to-WARP internal DNS resolution. |
| **Directly Route M365 Traffic** | `exclude_office_ips: true` *(unless inspecting M365)* | Disable (`false`) if using Gateway TLS inspection, DLP, or Entra Conditional Access / Tenant Control header injection for Microsoft 365. |
| **Support URL** | Corporate helpdesk URL/email | `support_url` — displayed in client UI for user self-service. |

### Split Tunnels & Automatically Managed Ranges (Aug 2026 Verified)
- **Exclude Mode (Recommended Full Tunnel):**
  - Keep Cloudflare's default exclusions and maintain clean RFC1918 coverage (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`)—removing **only** the specific RFC1918 subnets routed through Cloudflare Tunnel / Cloudflare WAN. (High-security zero-LAN-trust profiles may intentionally remove all RFC1918 to block local Wi-Fi lateral movement.)
  - **Automatically Managed Ranges (Aug 2026 Hostname Routing GA):** The client automatically routes **`172.64.128.0/20`** (default Gateway Initial Resolved IPs for Hostname Routing — moved out of CGNAT to avoid Chrome 142+ Local Network Access blocks) and **`2606:4700:0cf1::/48`** (IPv6) without manual Split Tunnel entries. Only add an explicit entry if you configured a *custom* Initial Resolved IP subnet.
  - **WARP-to-WARP / Mesh (`100.96.0.0/12`):** In Exclude mode, `100.64.0.0/10` is excluded by default. If enabling WARP-to-WARP, **first add an L4 Network default-deny rule** (`100.96.0.0/12`), then carve `100.64.0.0/10` into `100.64.0.0/12`, `100.112.0.0/12`, `100.81.0.0/16`, `100.82.0.0/15`, `100.84.0.0/14`, `100.88.0.0/13` (leaving `100.96.0.0/12` routed).
  - **Prefer IP/CIDR over Domain Split Tunnels** (consistent across desktop & mobile, faster client parsing, avoids CDN IP-sharing side effects).
- **Include Mode (Split Tunnel by Default):** Must manually include `<your-team-name>.cloudflareaccess.com`, your IdP, `edge.browser.run` (if using RBI), and DNS Block Page IPs (`162.159.36.12`, `162.159.46.12`).

### Managed Networks, Resolver Policies & Client Re-authentication
- **Managed Networks (`IP:Port` ONLY):** Always configure the Managed Network TLS endpoint as a **private `IP:Port`** (never `FQDN:Port`). The client automatically excludes IP:Port endpoints from all profiles and avoids DNS resolution loops. On `2026.9+` clients, tune `managed_network_probe_count` / `managed_network_probe_interval_secs` so transient Wi-Fi delays don't stick devices on the Default profile.
- **Resolver Policies > Local Domain Fallback:** Use Gateway **Resolver Policies** (and **Internal DNS**) for private DNS; reserve Local Domain Fallback strictly for rare edge cases.
- **Client Session Re-authentication (12h Recommended):**
  - Set a uniform session timeout (e.g., `12h`) across Network/HTTP policies governing **internal resources** (so users authenticate once per workday).
  - **Never enforce session timeout** on policies permitting **Internal DNS**, **`<your-team-name>.cloudflareaccess.com`**, **IdP FQDNs**, **MDM/EMS** (Intune/Jamf/SCCM), or **Domain Controllers** (otherwise locked-out users cannot re-authenticate or sign into Windows).
  - *Known limitation:* Active TCP connections (e.g., already-open SSH/RDP sessions) are not torn down on timeout; enforcement applies to new sessions.

### MDM Deployment Best Practices
- `<key>allow_updates</key><false/>` (disables update popups even pre-enrollment)
- `<key>onboarding</key><false/>` (suppresses first-launch privacy screens)
- `<key>multi_user</key><true/>` (enable day-1 on Windows + **disable Windows Fast User Switching** to avoid multi-user traffic attribution collisions)
- `mdm_file_debounce_secs` / `mdm_file_unavailable_debounce_secs` (prevents transient MDM file locks from un-registering devices, `2026.9+`)
- `persistent_tunnel_device: true` (reduces Windows `WcmSvc`/`netprofm` CPU load on large split-tunnel configs)
- Evaluate **macOS NetworkExtension** mode on macOS 15+ (`2026.9+`).

---

## 4. Device Posture Rules

- **Baseline Checks:** Deploy and enforce OS minimum version, Disk Encryption (`disk_encryption`), Domain Join / Firewall (where applicable), and EDR/MDM posture providers (CrowdStrike, Intune, Jamf, SentinelOne, Kolide, Tanium) in Access & Gateway policies.
- **Prune Stale Rules:** Delete unused or perpetually failing test rules (e.g., abandoned file checks) that are not referenced by any Access or Gateway policy.

---

## 5. Cloudflare Tunnel (`cloudflared`) Hardening & HA Sizing

| Area | Best Practice | Details |
| :--- | :--- | :--- |
| **Network Isolation & Firewall** | Deploy `cloudflared` in an isolated DMZ/segment with IDS/IPS & logging. **Block all inbound internet ingress.** Allow outbound **`TCP/UDP 7844`** to `region1.v2.argotunnel.com` & `region2.v2.argotunnel.com` (or `us-region*.v2` / `fed-region*.v2`). | Optional `TCP/443`: `api.cloudflare.com`, `update.argotunnel.com`, `github.com`, `<team>.cloudflareaccess.com` (origin JWT), `pqtunnels.cloudflareresearch.com`, plus DNS TXT `cfd-features.argotunnel.com`. |
| **QUIC Protocol Required** | Confirm connectors register via **`quic`** (`UDP/7844`), not `http2`. | **`http2` cannot route UDP or ICMP** and does not support post-quantum key exchange. `cloudflared 2026.5.2+` automatically runs startup connectivity pre-checks. |
| **HA & Anti-Affinity** | **≥ 2 `cloudflared` replicas** per production tunnel on **separate hosts/hypervisors/AZs** (up to 25 replicas / 100 connections per tunnel). | Never place all replicas on a single hypervisor or network segment. Isolate critical infrastructure services (**DNS, AD, SSO, RADIUS**) onto dedicated tunnels so application traffic bursts cannot starve them. |
| **Capacity Sizing (Prometheus)** | Enable `--metrics` and size replicas from observed **`cloudflared_tcp_total_sessions`**, **`cloudflared_udp_total_sessions`**, and private DNS RPS using Cloudflare's Tunnel sizing calculator. | After ≥1 week of representative traffic, compute average TCP and non-DNS UDP sessions/sec plus private DNS queries/sec, then scale horizontally by adding identical `cloudflared` replicas as needed. |
| **Linux OS & Systemd Tuning** | Persist via `/etc/sysctl.d/99-cloudflared.conf` + `sudo sysctl --system`:<br>• `net.ipv4.ping_group_range = 0 <cloudflared_gid>` *(Docker `nonroot` GID = `65532`)*<br>• Expand ephemeral ports (`net.ipv4.ip_local_port_range`) & file descriptors (`fs.file-max`) for high-concurrency hosts | Also raise `LimitNOFILE` (and optional `MemoryMax=`) in a `systemd` override (`sudo systemctl edit cloudflared.service`), because `fs.file-max` alone does not raise the per-process FD limit. |
| **URL Normalization (2026–2027)** | Upgrade to `cloudflared 2026.11.0+` and test `--disable-path-normalization=false` before Feb 8, 2027. | Normalizes URLs (including semicolon path params) before matching Access-validated ingress rules; becomes default Feb 8, 2027. |
| **Session Affinity** | Use **Cloudflare Private Load Balancers** with **`Hash` endpoint steering** or **`ip_cookie` session affinity** (GA Nov 2026). | Pins each user/device to the same origin endpoint across Tunnel, Mesh, and Cloudflare WAN without needing fragile single-replica workarounds. |
| **Operations & Incident Response** | Set `--loglevel warn` in production; enable **Tunnel Health Alerts**; monitor CPU, RAM, TCP/UDP sessions, FDs, and ephemeral ports via Prometheus/Grafana (`--metrics`); use multi-replica live log streaming (`cloudflared tail --connector-id`). | On token compromise, use **Rotate Tunnel Token + Also disconnect existing replicas** (Dec 2026) so hijacked connectors cannot stay attached. Prefer `remote_config: true`. |

---

## 6. CASB & Logging / Observability Best Practices

### CASB Integrations
- Keep every configured CASB integration **`healthy`**; re-authenticate or delete `unhealthy` integrations.
- Connect core SaaS & GenAI platforms (M365, Google Workspace, GitHub, Salesforce, Atlassian, Zoom, **ChatGPT, Claude Compliance API, Google Gemini**).
- Enable **CASB Remediation Policies** (auto-revoke public sharing in M365/Google Workspace), **Webhooks** to Slack/ServiceNow/SIEM, **Custom Rego Finding Types**, and the **CASB Weekly Digest** notification.

### Recommended Observability / SIEM & Log Explorer Views
| Dataset | Key Views & Fields (All-Lowercase in Log Explorer SQL) |
| :--- | :--- |
| **`gateway_dns`** | Top categories (`matchedcategorynames`), hosts (`queryname`), users (`email`), policy (`policyname`), query types (`querytype`), locations (`location`), source/resolved countries (`srcipcountrycode`, `resolvedipcountrycodes`), **Internal DNS resolver latency** (`customresolveraddress`, `customresolvedurationms`), and Max TTL (`upstream_record_ttls`, `applied_max_ttl`). |
| **`gateway_http`** | Top categories (`categorynames`), hosts (`httphost`), users (`email`), blocked URLs (`url`), policies (`policyname`), countries, **AV & Sandbox detections** (`blockedfilename`, `quarantined`, `blockedfilereason` = `avscan`/`sandboxScan`, `action`). |
| **`gateway_network`** | Internal destination IPs/ports (`destinationip`, `destinationport`), users (`email`), posture matches (`devicename` by `policyid`), protocols (`detectedprotocol`), SNI (`sni`), policies (`policyname`), countries (`srcipcountrycode`, `destinationipcountrycode`). |
| **`zero_trust_network_sessions`** | Covers **all on-ramps** (CF1 Client, PAC/Proxy Endpoints, Browser Isolation, Mesh, Workers VPC — Apr/Sep 2026). Track `onramptype`, `offramp`, `connectionclosereason`, `origintlscertificatevalidationresult`, `destinationtunnelid`, and **`destinationreplicaid`** (exact `cloudflared` replica). |
| **Other ZT Datasets** | `access_requests`, `device_posture_results`, `warp_toggle_changes`, `warp_config_changes`, `dex_device_state_events`, `dex_application_tests`, `biso_user_actions`, `audit_logs_v2`. |

---

## 7. Verified `cf` CLI ↔ Client v4 REST API Reference (2026)

All REST paths are prefixed with `https://api.cloudflare.com/client/v4`. Always export `CLOUDFLARE_ACCOUNT_ID="<ACCOUNT_ID>"` when running `cf`.

| Resource | `cf` CLI Command | Client v4 REST API Endpoint |
| :--- | :--- | :--- |
| **Zero Trust Organization** | `cf zero-trust organization get` / `update` | `GET` / `PUT` / `PATCH /accounts/{account_id}/access/organizations` |
| **Access Applications** | `cf zero-trust access applications list` / `update <app_id>` | `GET /accounts/{account_id}/access/apps` · `PUT .../access/apps/{app_id}` |
| **Access Service Tokens** | `cf zero-trust access service-tokens list` | `GET /accounts/{account_id}/access/service_tokens` |
| **Access Identity Providers** | `cf zero-trust identity-providers list` | `GET /accounts/{account_id}/access/identity_providers` |
| **WARP Default Profile** | `cf zero-trust devices profiles default get` / `update` | `GET` / `PATCH /accounts/{account_id}/devices/policy` |
| **WARP Custom Profiles** | `cf zero-trust devices profiles custom list` / `update <policy_id>` | `GET /accounts/{account_id}/devices/policies` · `PATCH .../devices/policy/{policy_id}` |
| **Device Settings (TCP/UDP/CA/VIP)** | `cf zero-trust devices settings get` / `update` | `GET` / `PUT /accounts/{account_id}/devices/settings` |
| **Connectivity Settings (ICMP)** | `cf zero-trust connectivity-settings get` / `edit` | `GET` / `PATCH /accounts/{account_id}/zerotrust/connectivity_settings` |
| **Managed Networks** | `cf zero-trust devices networks list` / `create` | `GET` / `POST /accounts/{account_id}/devices/networks` |
| **Device Posture Rules** | `cf zero-trust devices posture rules list` / `delete <id> --force` | `GET` / `DELETE /accounts/{account_id}/devices/posture/{rule_id}` |
| **Gateway Global Config** | `cf zero-trust gateway configurations get` / `edit` | `GET` / `PUT` / `PATCH /accounts/{account_id}/gateway/configuration` |
| **Gateway Logging** | `cf zero-trust gateway logging get` / `update` | `GET` / `PUT /accounts/{account_id}/gateway/logging` |
| **Gateway Rules** | `cf zero-trust gateway rules list` / `update <rule_id>` | `GET /accounts/{account_id}/gateway/rules` · `PUT .../gateway/rules/{rule_id}` |
| **Gateway Lists** | `cf zero-trust gateway lists list` | `GET /accounts/{account_id}/gateway/lists` |
| **DLP Account Settings** | `cf zero-trust dlp settings get` | `GET /accounts/{account_id}/dlp/settings` |
| **Cloudflared Tunnels** | `cf tunnels list --is-deleted=false` | `GET /accounts/{account_id}/tunnels?is_deleted=false` |
| **Tunnel Connections (Replicas)** | `cf tunnels connections list --tunnel-id <id>` | `GET /accounts/{account_id}/cfd_tunnel/{tunnel_id}/connections` *(Required after Oct 5, 2026 retirement of inline `connections`)* |
| **Tunnel Private Routes** | `cf zero-trust networks routes list` | `GET` / `POST /accounts/{account_id}/teamnet/routes` *(Use `route_id` endpoints; CIDR-encoded path endpoints retired Oct 5, 2026)* |
| **CASB Integrations** | `cf zero-trust casb integrations list` / `delete <id> --force` | `GET` / `DELETE /accounts/{account_id}/casb/integrations/{id}` |
