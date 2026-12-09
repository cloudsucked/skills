# Cloudflare Gateway Best Practices & Policy Blueprints

This reference codifies Cloudflare Gateway Best Practices across **Policy Naming**, **Global Settings**, **DNS / Internal DNS**, **Network (L4)**, **HTTP**, **DLP**, and **Egress** policies—verified against current Cloudflare Developer Docs and changelogs (including 2025–2026 capabilities such as Protocol Detection, File Sandboxing, Enhanced File Detection, Maximum DNS TTL, Internal DNS, Application Library custom apps, Advanced Header Controls, AI Prompt Protection, MCP detection, and Package Registry Security).

---

## 1. Policy Naming Convention

Standardize every Gateway policy name across the account so security engineers and incident responders can immediately understand who a rule affects, which layer it runs at, what it targets, and what it does.

### Rules
- **Unique** across the entire Cloudflare Account.
- **Consistent 4-part structure** with no spaces.
- **Descriptive yet concise** (**maximum 100 characters**).

### Model
```text
<Source-Name>-<CF-Component/Protocol>-<Destination-Selector>-<Purpose>
```

### Standard Token Vocabulary
- **`<Source-Name>`**: `All`, `<IdPGroup>` (e.g., `FinanceUsers`, `PrivilegedUsers`, `QuarantinedUsers`, `Contractors`), `<PostureGroup>` (e.g., `PostureFail`, `Android`, `CorpManaged`), or `<Location/Runner>`.
- **`<CF-Component/Protocol>`**: `DNS`, `HTTP`, `NET`, `EGRESS`, `RESOLVER`.
- **`<Destination-Selector>`**: `Domain`, `Host`, `DomainHost`, `DomainTopLevel`, `DomainPhishing`, `SecurityRisks`, `SecurityCategories`, `ContentCategories`, `Application`, `UnapprovedApps`, `UnreviewedApps`, `ApprovedApps`, `GeoCountryIP`, `ResolvedIP`, `InternalNetwork`, `Internet`, `SSH`, `NO-HTTP-HTTPS`, `ChatGPT`, `MCP`, `Packages`, `TCPUDP`, `Any`.
- **`<Purpose>`**: `Whitelist`, `Blacklist`, `InspectBypass`, `Isolate`, `RestrictedAccess`, `ImplicitDeny`, `TenantControl`, `SharingRestriction`, `FileUploadRestriction`, `StaticIP`, `Monitor`.

### Examples
- `All-DNS-Domain-Whitelist`
- `FinanceUsers-NET-HTTPs-FinanceServers`
- `All-HTTP-SecurityRisks-Blacklist`
- `All-NET-InternalNetwork-ImplicitDeny`
- `All-EGRESS-TCPUDP-RegionalStaticIP`

---

## 2. Recommended Gateway Global Settings

Enable these account-level settings to unlock the full protection of Cloudflare Gateway:

| Setting | Recommended Value | API / CLI Path | Rationale |
| :--- | :--- | :--- | :--- |
| **TCP Proxy** | `enabled: true` | `devices/settings` → `gateway_proxy_enabled` | Routes L4 TCP traffic through Gateway for filtering & inspection. |
| **UDP Proxy** | `enabled: true` | `devices/settings` → `gateway_udp_proxy_enabled` | Needed for UDP apps (VoIP, internal DNS) and **HTTP/3 (QUIC) inspection** (requires both TLS Decryption + UDP Proxy). |
| **ICMP Proxy** | `enabled: true` | `zerotrust/connectivity_settings` → `icmp_proxy_enabled` | Enables `ping`/`traceroute` to private networks. *(Note: Gateway cannot log or filter ICMP traffic; `cloudflared` host requires `ping_group_range` tuning.)* |
| **Root CA Auto-Install** | `enabled: true` *(or MDM-managed)* | `devices/settings` → `root_certificate_installation_enabled` | Installs the Cloudflare Root CA on endpoints for TLS decryption. |
| **TLS Decryption** | `enabled: true` | `gateway/configuration` → `settings.tls_decrypt.enabled` | Required for HTTP URL/path inspection, content categorization, AV, DLP, Package Registry Security, and Tenant Controls. |
| **FIPS 140-2 TLS Only** | **Optional (`false` by default)** | `gateway/configuration` → `settings.fips.tls` | Compliance-driven only — restricting cipher suites to FIPS 140-2 can break connectivity to non-FIPS Internet origins. Test before enabling. |
| **Protocol Detection** | `enabled: true` | `gateway/configuration` → `settings.protocol_detection.enabled` | Required for Network rules using `Detected Protocol` (e.g., SSH or HTTP/HTTPS on non-standard ports). |
| **Enhanced File Detection** | `inspection_mode: "deep"` | `gateway/configuration` → `settings.body_scanning.inspection_mode` | Infers true file type from HTTP payload rather than trusting MIME headers (recommended when using upload/download file-type policies). |
| **AV Inspection** | Upload + Download `enabled: true`, **`fail_closed: false`** | `gateway/configuration` → `settings.antivirus` | Scans uploaded and downloaded files for malware. Leave *Block requests for files that cannot be scanned* (`fail_closed`) **unchecked** to avoid breaking password-protected/encrypted files (block encrypted files explicitly via HTTP file-type selectors where desired). |
| **File Sandboxing** | `enabled: true` | `gateway/configuration` → `settings.sandbox` | Detonates suspicious/unknown executables and documents in an isolated sandbox before delivery. |
| **Maximum DNS TTL** | Configured (e.g., `300`–`3600`s) | Account / DNS Location settings (60–36,000s) | Caps upstream DNS TTLs so newly blocked malicious domains take effect rapidly across all clients. |
| **Custom Block Page** | Configured (logo, corporate text, support URL/email) | `gateway/configuration` → `settings.block_page` | Improves end-user experience and reduces helpdesk tickets. |
| **DNS Block Page** | `block_page_enabled: true` on DNS `block` rules | Per-rule `rule_settings.block_page_enabled` | Explains *why* a domain was blocked instead of returning an opaque `NXDOMAIN`/`0.0.0.0`. |
| **Clientless Browser Isolation** | `url_browser_isolation_enabled: true` | `gateway/configuration` → `settings.browser_isolation` | Lets users open risky URLs safely via `https://<your-team-name>.cloudflareaccess.com/browser/<URL>`. |
| **Activity Logging** | `activity_log.enabled: true`, `log_all: true` (DNS/HTTP/L4), `redact_pii: false` | `gateway/configuration` & `gateway/logging` | Essential for threat hunting, troubleshooting, and compliance audit trails. |
| **Granular Gateway RBAC** | Use scoped roles (`Zero Trust Gateway DNS/HTTP/Network/Egress/Resolver Policies Admin`, `Read Only`) | Account Members / Permission Policies | Least-privilege administration across network, security, and SOC teams (available account-wide or per-policy/per-list). |

---

## 3. Prerequisite Gateway Lists

Create reusable Zero Trust Lists (`cf zero-trust gateway lists create`) before deploying the blueprints:

| List Name (Suggested) | Type | Purpose |
| :--- | :--- | :--- |
| `Corporate-Trusted-Domains` | `DOMAIN` | Verified corporate domains & false-positive overrides |
| `Host-Domain-Blacklist` | `DOMAIN` | Custom/TI-fed malicious domains & hosts (API-automatable by IR) |
| `IP-Blacklist` | `IP` | Custom/TI/CERT-fed malicious IPs & CIDRs (API-automatable by IR) |
| `Internal-Networks` | `IP` | All corporate RFC1918 / private internal IP ranges |
| `Inspection-Bypass-Domains` | `DOMAIN` | Domains confirmed incompatible with TLS inspection |
| `Domain-Isolation` | `DOMAIN` | High-risk domains targeted for Remote Browser Isolation |
| `SSH-Whitelist-IPs` / `SSH-Whitelist-FQDN` | `IP` / `DOMAIN` | Approved external SSH destinations |
| `Quarantined-Allow-*` / `PostureFail-Allow-*` | `IP` / `DOMAIN` | Minimal remediation endpoints (MDM, IdP, helpdesk, OS updates) |

---

## 4. DNS Policies & Internal DNS Blueprint (Ordered Top → Bottom)

Protects both Cloudflare One Client endpoints and clientless on-prem endpoints using DNS Locations. Prefer **Resolver Policies** (and **Internal DNS** views, GA July 2026) over Local Domain Fallback for private DNS resolution.

> **Tip:** Enable `block_page_enabled: true` on all DNS `Block` policies so users receive a clear corporate block page.

| Order | Policy Name | Source Selector | Traffic Selector (Destination) | Action | Purpose & Notes |
| :-: | :--- | :--- | :--- | :-: | :--- |
| **1** | `All-DNS-Domain-Whitelist` | No filter | `any(dns.domains[*] in $<Corporate-Trusted-Domains>)` | **Allow** | Ensures employees can always reach trusted corporate domains even if miscategorized (e.g., *Newly Seen Domains*). Keep tightly scoped and audited. |
| **2** | `All-DNS-SecurityCategories-Blacklist` | No filter | `any(dns.security_category[*] in {68 80 83 117 131 134 151 153 175 176 178 187 188 191})` *(All Security Risks)* | **Block** | Blocks Malware, Phishing, C2/Botnet, Cryptomining, DGA, Spam, Compromised Domains, etc. |
| **3** | `All-DNS-ContentCategories-Blacklist` | No filter | `dns.content_category` in `Questionable Content`, `Security Risks`, `Miscellaneous` | **Allow → Block** | Roll out as **Allow** first to measure matches and whitelist false positives in Rule 1; then switch to **Block**. |
| **4** | `All-DNS-Application-Blacklist` | No filter | `any(app.ids[*] in {<Unauthorized-AI-or-ShadowIT-App-IDs>})` *(e.g., unapproved GenAI tools such as ChatGPT / Google Gemini or custom Application Library apps)* | **Block** | Limits Shadow IT and unapproved SaaS/AI usage. Prefer **Application Library statuses** (`Unapproved`) and **Custom Applications** where available. |
| **5** | `All-DNS-GeoCountryIP-Blacklist` | No filter | `any(dns.resolved_ip.geo.country[*] in {"AF" "BY" "CD" "CU" "IR" "IQ" "KP" "MM" "RU" "SD" "SY" "UA" "ZW"})` | **Block** | Blocks domains resolving to high-risk/sanctioned countries (EAR, OFAC, ITAR, or organizational risk policy). Adjust per regulatory requirements. |
| **6** | `All-DNS-DomainTopLevel-Blacklist` | No filter | `dns.fqdn matches "[.](cn\|ru)$" or dns.fqdn matches "[.](rest\|hair\|top\|live\|cfd\|boats\|beauty\|mom\|skin\|okinawa)$" or dns.fqdn matches "[.](zip\|mobi)$"` | **Block** | Blocks frequently abused TLDs and regulated ccTLDs with minimal business need. |
| **7** | `All-DNS-DomainPhishing-Blacklist` | No filter | `not(any(dns.domains[*] in $<Corporate-Trusted-Domains>)) and dns.fqdn matches "(?i)(.*okta.*\|.*cloudflare.*\|.*mfa.*\|.*sso.*\|.*<company-brand>.*)"` | **Block** | Defends against lookalike/credential-harvesting phishing domains targeting your brand or IdP/SSO. *(Corrected regex: `.*sso.*`, not `.sso.*`.)* |
| **8** | `All-DNS-ResolvedIP-Blacklist` | No filter | `any(dns.resolved_ip[*] in $<IP-Blacklist>)` | **Block** | Blocks domains resolving to known-malicious IPs fed by Threat Intel / CERTs / IR API automation. |
| **9** | `All-DNS-DomainHost-Blacklist` | No filter | `any(dns.domains[*] in $<Host-Domain-Blacklist>) or dns.fqdn in $<Host-Domain-Blacklist> or dns.fqdn matches ".*example\\.com"` | **Block** | Blocks custom/IR-fed malicious domains, hosts, or regex patterns. |

---

## 5. Network (L4) Policies Blueprint (Ordered Top → Bottom)

Protects endpoints and corporate private networks against compromised devices, lateral movement, and unauthorized non-web protocols.

> **Critical De Morgan's Law Rule (Rules 1 & 2):** When restricting access to *only* whitelisted IPs/SNIs/Domains using negated `not in` selectors, combine them with **`AND`**—never `OR`. With `OR`, traffic matching the IP whitelist fails the SNI whitelist (`false OR true = true`) and gets blocked unintentionally.

| Order | Policy Name | Source Selector | Traffic Selector (Destination) | Action | Purpose & Notes |
| :-: | :--- | :--- | :--- | :-: | :--- |
| **1** | `QuarantinedUsers-NET-RestrictedAccess` | `any(identity.groups.name[*] in {"Quarantined Users"})` | `not(net.dst.ip in $<Quarantined-IP-Whitelist>) and not(net.sni.host in $<Quarantined-Host-Whitelist>) and not(any(net.sni.domains[*] in $<Quarantined-Domain-Whitelist>))` | **Block** | Isolates compromised users/devices to remediation endpoints only (IdP, MDM, helpdesk). Uses **`AND`** across negated whitelists. |
| **2** | `PostureFail-NET-RestrictedAccess` | `not(any(device_posture.checks.passed[*] in {<OS-Version>, <Domain-Joined>, <Disk-Encryption>}))` | `not(net.dst.ip in $<PostureFail-IP-Whitelist>) and not(net.sni.host in $<PostureFail-Host-Whitelist>) and not(any(net.sni.domains[*] in $<PostureFail-Domain-Whitelist>))` | **Block** | Dynamically restricts non-compliant devices (CrowdStrike/Intune/OS/encryption posture failures) to remediation endpoints only. Uses **`AND`** across negated whitelists. |
| **3** | `All-NET-PrivateAccessApps-Enforcement` | No filter | `Access Infrastructure Target is Present` **OR** `Self-hosted Access App with Private Address is Present` | **Allow** | Required in hybrid deployments so Access Infrastructure targets and Access Private Apps are evaluated by Access policies instead of being blocked by Gateway Network rules below. |
| **4–N** | `<IdPGroup>-NET-<Proto>-<App>` *(e.g., `FinanceUsers-NET-HTTPs-FinanceServers`)* | `any(identity.groups.name[*] in {"Finance-Users"})` | `net.dst.ip in $<Finance-Servers> and net.dst.port == 443` | **Allow** | Least-privilege ZTNA rules permitting specific IdP groups to reach specific internal apps/ports. *(Enforce uniform 12h client session re-auth here, excluding DNS/IdP/MDM/AD.)* |
| **N+1** | `All-NET-Internet-Blacklist` | No filter | `net.dst.ip in $<IP-Blacklist> or net.sni.host in $<Host-Domain-Blacklist> or any(net.sni.domains[*] in $<Host-Domain-Blacklist>)` | **Block** | Blocks direct-to-IP and SNI connections to threat-intel malicious destinations (catches traffic bypassing DNS). |
| **N+2** | `SSHAllowedUsers-NET-SSH-InternetWhitelist` | `any(identity.groups.name[*] in {"SSH-Allowed-Users"})` | `(net.dst.ip in $<SSH-Whitelist-IPs> or net.sni.host in $<SSH-Whitelist-FQDN>) and net.detected_protocol == "ssh"` | **Allow** | Explicitly permits approved non-web protocols (SSH, etc.) to vetted external hosts for authorized users. Requires **Protocol Detection** enabled. |
| **N+3** | `All-NET-NO-HTTP-HTTPS-InternetDeny` | No filter | `not(net.detected_protocol in {"http" "https"}) and not(net.dst.ip in $<Internal-Networks>) and not(net.dst.ip in {162.159.201.0/24 2606:4700:f2::/48}) and net.onramp.type != "agentless_biso" and net.is_isolated == false` | **Block** | Blocks unauthorized non-web egress regardless of port using **Protocol Detection**. Excludes Internal Networks, Clientless Browser Isolation IPs, and isolated/clientless RBI traffic (`net.onramp.type` & `net.is_isolated`, Aug 2026). Pilot in scoped/audit mode first to catch legitimate non-web apps (VPNs, Git SSH, VoIP). |
| **Bottom** | `All-NET-InternalNetwork-ImplicitDeny` | No filter | `net.dst.ip in $<Internal-Networks>` *(plus `100.96.0.0/12` before enabling WARP-to-WARP)* | **Block** | **Zero Trust Implicit Deny** at the bottom: blocks all private/internal (and WARP-to-WARP) access not explicitly allowed above. |

---

## 6. HTTP Policies Blueprint (Ordered Top → Bottom)

Protects Cloudflare One Client, Cloudflare WAN (Magic WAN), Proxy Endpoints (Authorization Proxy / Hosted PAC), Browser Isolation, and Workers VPC egress traffic. Requires **TLS Decryption** enabled.

> **Ordering Note (Security Block vs. Domain Whitelist):**
> - **Security-First (Recommended Default):** Place `All-HTTP-SecurityRisks-Blacklist` **above** general `Allow` rules so an allowlisted domain cannot serve malware/C2 if compromised.
> - **Explicit Override Model:** Only place `All-HTTP-Domain-Whitelist` above `SecurityRisks-Blacklist` if it contains exclusively tightly controlled, security-reviewed corporate domains.

| Order | Policy Name | Source Selector | Traffic Selector (Destination) | Action | Purpose & Notes |
| :-: | :--- | :--- | :--- | :-: | :--- |
| **1** | `All-HTTP-Application-InspectBypass` | No filter | `any(app.type.ids[*] in {16})` *(Predefined "Do Not Inspect" cert-pinned app group)* | **Do Not Inspect** | Bypasses TLS inspection for certificate-pinned apps (OS updaters, Apple/Microsoft/cloud agents) to prevent TLS breakage. |
| **2** | `Android-HTTP-GoogleDrive-InspectBypass` | `any(device_posture.checks.passed[*] in {<OS-Version-Android>})` | `any(app.ids[*] in {<Google-Drive-App-ID>})` | **Do Not Inspect** | Bypasses TLS inspection for Android apps (e.g., Google Drive) that use certificate pinning. |
| **3** | `All-HTTP-DomainWhitelist-InspectBypass` | No filter | `any(http.request.domains[*] in $<Inspection-Bypass-Domains>) or http.request.host in $<Inspection-Bypass-Domains>` | **Do Not Inspect** | Custom bypass list for specific hosts verified to break under TLS inspection (e.g., mTLS/pinned SaaS clients). |
| **4** | `All-HTTP-Categories-InspectBypass` | No filter | `any(http.request.uri.content_category[*] in {<Health, Personal Finance, Brokerage, Government/Legal>}) and not(any(http.request.domains[*] in $<Host-Domain-Blacklist>)) and not(http.request.host in $<Host-Domain-Blacklist>) and not(any(http.request.uri.security_category[*] in {<All-Security-Risks>}))` | **Do Not Inspect** | Optional privacy bypass for sensitive/regulated personal categories while **never** bypassing Security Risks or custom blocklists. **Do not** blindly bypass `Information Technology`—doing so blinds visibility into GitHub, cloud consoles, paste sites, and AI/dev platforms. |
| **5** | `All-HTTP-InternalNetwork-InspectBypass` | No filter | `http.dst_ip in $<Internal-Networks>` *(or `net.offramp.type == "cloudflare_tunnel"` where internal PKI/Access governs trust)* | **Do Not Inspect** | Optional bypass for internal private-network endpoints when internal PKI or Access handles trust. *(Keep inspected if using Gateway DLP/AV on internal apps.)* |
| **6** | `All-HTTP-SecurityRisks-Blacklist` | No filter | `any(http.request.uri.security_category[*] in {68 80 83 117 131 134 151 153 175 176 178 187 188 191})` | **Block** | Blocks known threats (Malware, Phishing, C2/Botnet, Cryptomining, Anonymizers, etc.). |
| **7** | `All-HTTP-Domain-Whitelist` | No filter | `any(http.request.domains[*] in $<Corporate-Trusted-Domains>) or http.request.host in $<Corporate-Trusted-Domains>` | **Allow** | Allows trusted corporate domains so they are unaffected by Acceptable-Use content blocks or Newly Seen Domain isolation below. |
| **8** | `All-HTTP-ContentCategories-Blacklist` | No filter | `http.request.uri.content_category` in `Questionable Content`, `Adult Themes`, `Gambling`, `Miscellaneous` | **Allow → Block / Isolate** | Enforces Acceptable Use Policy. Start with **Allow** (log-only) to find false positives, add exceptions to Rule 7, then switch to **Block** or **Isolate**. |
| **9** | `All-HTTP-DomainHost-Blacklist` | No filter | `any(http.request.domains[*] in $<Host-Domain-Blacklist>) or http.request.host in $<Host-Domain-Blacklist> or http.request.host matches ".*example\\.com"` | **Block** | Blocks custom/TI/IR-fed malicious domains, hosts, or regexes. |
| **10** | `All-HTTP-UnapprovedApps-Blacklist` | No filter | `app.status == "unapproved"` *(or specific `app.ids` like unauthorized GenAI tools ChatGPT / Google Gemini or custom Application Library apps)* | **Block** | Blocks unapproved Shadow IT apps. Pair with **App Library statuses** (`Unapproved` → Block, `Unreviewed` → Isolate, `Approved` → Allow). |
| **11** | `PrivilegedUsers-HTTP-Any-Isolate` | `any(identity.groups.name[*] in {"Privileged Users" "SecurityTeam"})` | *(No traffic filter — all web traffic)* | **Isolate** | Runs browsing for admins and SOC/threat-hunting teams inside Remote Browser Isolation to neutralize drive-by exploits. |
| **12** | `All-HTTP-NewDomains-Isolate` | No filter | `any(http.request.uri.content_category[*] in {169 177})` *(New Domains, Newly Seen Domains)* `or any(http.request.domains[*] in $<Domain-Isolation>)` | **Isolate** | Isolates newly registered/seen domains (a top phishing/malware vector) and custom high-risk domains via RBI. |
| **13** | `All-HTTP-SaaS-TenantControl` | No filter | SaaS app / domain match (M365, Google Workspace, ChatGPT Enterprise, Claude, Jira/Atlassian) | **Allow (Header Control) / Block** | Use **Advanced Header Control** (`set_headers`/`add_headers`/`delete_headers` + dynamic `@{identity.email}` variables, Jul 2026) or hostname/cloudId restrictions to block personal SaaS tenants. |
| **14** | `All-HTTP-AI-GranularControls` | No filter | **Preferred (2025–2026):** Application Granular Controls (`ChatGPT`/`Google Gemini`/`Claude`/`Perplexity` + `SendPrompt`/`Upload`) paired with **AI Prompt Protection** DLP profiles (predefined or custom natural-language topics).<br>**Fallback regexes (ChatGPT):**<br>• Sharing: `http.request.host == "chatgpt.com" and http.request.method == "POST" and http.request.uri.path matches "(?i)/[^?#]*\\bshare\\b[^?#]*"`<br>• File Upload: `http.request.host matches "(?i)(^\|\\.)oaiusercontent\\.com$" and any(http.request.upload.mime_types[*] in {<All-Supported-File-Types>})` | **Block** | Prevents public ChatGPT link sharing, unauthorized file uploads, and sensitive prompt leaks (covers logged-in and anonymous users). |
| **15** | `All-HTTP-UnknownMCP-Blacklist` | No filter | `experimental.is_mcp == true and net.onramp.type != "mcp_portal"` | **Block** | Blocks Shadow AI / unapproved Model Context Protocol (MCP) connections that bypass approved **Cloudflare MCP Server Portals** (Aug 2026). |
| **16** | `All-HTTP-RiskyInstallers-Blacklist` | No filter | `Upload/Download File Types` in `dmg`, `msix`, `appx`, `pkg` *(+ `Unscannable` for >100 MB MSIX)* or Package Registry selectors (`pkg.ecosystem`, `pkg.name`, `pkg.version`, `pkg.namespace`) | **Block** | Prevents unauthorized installer downloads and enforces software supply-chain controls across npm, PyPI, Cargo, Go, Maven, NuGet, and RubyGems (Aug 2026). |

---

## 7. DLP Policies Best Practices

1. **Account-Level DLP Settings (`cf zero-trust dlp settings get`):**
   - Enable **OCR** (`ocr: true`) to catch sensitive data in screenshots/images (JPEG/PNG).
   - Enable **AI Context Analysis** (`ai_context_analysis: true`) and tune **Profile Confidence Levels** (Low/Medium/High) to cut false positives.
   - Upload a **DLP Payload Encryption Public Key** (`payload_logging.public_key`) and choose the appropriate **Payload Log Masking** level (`Full Mask` preserving length is default; `Partial Mask` or `Clear Text` only for strict IR workflows).
2. **Discover & Test Before Blocking:**
   - Enable **Passive Detection** (Sep 2026) to see where sensitive data flows across sampled HTTP traffic before writing rules.
   - Validate profiles with **Test Scan** (Aug 2026) on sample text, files, or HAR captures without impacting production traffic.
3. **High-Value Starter DLP HTTP Rules:**
   - **Scope direction with `Body Phase: Request Body`** (Sep 2025) on outbound exfiltration rules so benign web pages in responses don't trigger false positives.
   - **Credentials & Secrets** (includes Cloudflare `cfat_`/`cfut_`/`cfk_` tokens, GitHub PATs, OpenAI API keys, Slack/Discord webhooks).
   - **Unsanitized HAR** (Mar 2026): Block or redirect to `https://har-sanitizer.pages.dev/` to prevent leaking session cookies/auth headers in support uploads.
   - **PII Record** (Apr 2026): Triggers only when ≥3 distinct PII fields appear in proximity, dramatically reducing false positives.
   - **Source Code** (whole-file ≥500 chars) & **Document Matching** (fingerprinted `.docx`/`.txt` templates for both Gateway inline and CASB data-at-rest).
   - **AI Prompt Protection:** Block PII, source code, secrets, jailbreaks, or custom natural-language confidential topics sent to ChatGPT, Gemini, Claude, and Perplexity, with `conversation_id` prompt logging.

---

## 8. Egress Policies Blueprint

- **User-Selectable Regional Dedicated Egress IPs:**
  1. Create one **Virtual Network (VNet)** per country where Dedicated Egress IPs are allocated.
  2. Create one **Egress Policy** per country matching `Virtual Network == <Country-VNet>`, setting that country's Dedicated Egress IP as **Primary** and **Default Cloudflare Egress** as **Secondary**.
  3. End users can switch VNets in the Cloudflare One Client GUI when localized web content is required.
- **Public Hostname Egress via Cloudflare Tunnel:** Use **Hostname Routing** (GA Aug 2026) + Egress through Cloudflare Tunnel (`egress-cloudflared`) to anchor specific partner/banking hostnames to a dedicated exit node.

---

## 9. Common Gateway Misconfigurations & Logic Traps

| Pitfall | Symptom / Risk | Fix |
| :--- | :--- | :--- |
| **`OR` with multiple `not in` whitelists** (De Morgan's bug) | Whitelisted destinations still get blocked because matching one list fails the others. | Always join negated allowlist checks with **`AND`**. |
| **Broad `Allow` above Security Category `Block`** | Malware/phishing/C2 hosted on or redirected via an allowed domain bypasses threat blocking. | Place `All-HTTP-SecurityRisks-Blacklist` above general `Allow` rules; keep break-glass domain whitelists minimal. |
| **Allowlist override placed *below* its Blocklist** | User-specific exceptions never fire because the block rule matches first. | Move the scoped `Allow` override above its corresponding `Block` rule, matching the **same identity filter** on both. |
| **Bypassing TLS inspection on `Information Technology`** | Blinds Gateway/DLP to GitHub, cloud consoles, paste sites, and AI/dev uploads. | Restrict Category Inspect Bypass to genuinely regulated/sensitive categories (banking, healthcare, legal) and keep `Security Risks` excluded from bypasses. |
| **Duplicate security categories across two Block rules** | Hard-to-maintain overlapping rules; partial updates cause drift. | Consolidate all Security Categories into a single `All-HTTP-SecurityRisks-Blacklist` rule. |
| **AV `fail_closed: true`** | Password-protected ZIPs, PDFs, and encrypted business files fail to upload/download. | Keep `antivirus.fail_closed: false` and block encrypted file types selectively via HTTP file-type selectors if needed. |
| **DNS `block` rules without `block_page_enabled`** | Users see generic `NXDOMAIN` instead of a corporate explanation. | Enable `rule_settings.block_page_enabled: true` on DNS block rules and configure the global Custom Block Page. |
| **Missing CBI/isolated exclusion in Non-HTTP/HTTPS Deny** | Clientless Browser Isolation sessions fail when L4 blocks non-web egress. | Exclude `162.159.201.0/24`, `2606:4700:f2::/48`, `net.onramp.type != "agentless_biso"`, and `net.is_isolated == false`. |
| **Missing `*` quantifiers or anchors in regexes** | `.sso.*` misses `sso.evil.com`; `/[^?#]\bshare\b[^?#]` misses `/backend-api/share/create`. | Always test regexes with `.*` / `[^?#]*` quantifiers and anchors before enforcing. |
