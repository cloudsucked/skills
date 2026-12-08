#!/usr/bin/env python3
"""Cloudflare Zero Trust Best Practices Auditor (2026 API-Verified).

Read-only posture checker supporting BOTH the Cloudflare `cf` CLI and direct
Cloudflare Client v4 REST API calls (Python 3 standard library only — zero
external dependencies).

Evaluates 8 domains (45+ checks):
  - org:              Service token inactivity cleanup, strict_service_token_auth,
                      seat expiration, default session duration, MFA, expired
                      service tokens, IdP/SCIM/SAML security
  - access:           HttpOnly & binding cookies, session lifetimes, WARP Login
                      App hygiene & MFA enrollment, broad consumer/everyone allows
  - warp:             Mode-switch lock, switch lock, allowed_to_leave, auto_connect,
                      full WARP mode, MASQUE protocol, uninstall protection,
                      RFC1918 split-tunnel consistency, Override Local Interface IP
                      (`use_zt_virtual_ip`), Managed Networks IP:Port validation
  - posture:          Baseline Device Posture presence & unreferenced rules
  - gateway-settings: TLS decryption, Protocol Detection, AV upload/download &
                      fail_closed, File Sandboxing, Custom Block Page, Clientless
                      Browser Isolation, Activity Logging, TCP/UDP/ICMP Proxy,
                      log_all, Enhanced File Detection (deep body scanning),
                      FIPS 140-2 TLS check, DLP account settings
  - gateway-rules:    Naming convention compliance, DNS security blocks & block
                      pages, HTTP Do Not Inspect, Security Block precedence,
                      duplicate categories, scoped allowlist shadowing, De Morgan
                      `not in ... OR ... not in` traps, CBI exclusions
  - tunnels:          Tunnel health, connector HA redundancy (via dedicated
                      `/cfd_tunnel/{id}/connections` endpoint), `cloudflared`
                      version freshness, remote_config management
  - casb:             CASB integration health
"""

from __future__ import annotations

import argparse
import ipaddress
import json
import os
import re
import shutil
import subprocess
import sys
import urllib.error
import urllib.parse
import urllib.request
from collections import Counter
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Optional, Set, Tuple

CF_API_BASE = os.environ.get("CF_API_BASE", "https://api.cloudflare.com/client/v4").rstrip("/")

ALL_SECTIONS = [
    "org",
    "access",
    "warp",
    "posture",
    "gateway-settings",
    "gateway-rules",
    "tunnels",
    "casb",
]

FILTER_TO_COMPONENT = {
    "dns": "DNS",
    "http": "HTTP",
    "l4": "NET",
    "egress": "EGRESS",
    "dns_resolver": "RESOLVER",
}

NAMING_RE = re.compile(
    r"^[A-Za-z0-9]+(?:-[A-Za-z0-9]+)*-(DNS|HTTP|NET|EGRESS|RESOLVER)-[A-Za-z0-9]+(?:-[A-Za-z0-9]+)+$"
)

RFC1918_FULL = {"10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"}
CONSUMER_DOMAINS = {"gmail.com", "yahoo.com", "hotmail.com", "outlook.com", "live.com", "aol.com"}


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def parse_json_loose(raw: str) -> Any:
    """Parse JSON from `cf` CLI output that may include non-JSON banner lines."""
    text = (raw or "").strip()
    if not text:
        return None
    try:
        return json.loads(text)
    except json.JSONDecodeError:
        pass
    decoder = json.JSONDecoder()
    for idx, ch in enumerate(text):
        if ch in "[{":
            try:
                obj, _ = decoder.raw_decode(text[idx:])
                return obj
            except json.JSONDecodeError:
                continue
    return None


def parse_duration_hours(duration: Optional[str]) -> Optional[float]:
    """Parse Cloudflare duration strings like '15m', '24h', '168h', '1h30m' into hours."""
    if not duration or not isinstance(duration, str):
        return None
    total_hours = 0.0
    matched = False
    for val, unit in re.findall(r"(\d+(?:\.\d+)?)\s*(ms|s|m|h|d)", duration.strip().lower()):
        matched = True
        num = float(val)
        if unit == "d":
            total_hours += num * 24.0
        elif unit == "h":
            total_hours += num
        elif unit == "m":
            total_hours += num / 60.0
        elif unit == "s":
            total_hours += num / 3600.0
        elif unit == "ms":
            total_hours += num / 3600000.0
    return total_hours if matched else None


def parse_iso_dt(value: Optional[str]) -> Optional[datetime]:
    if not value or not isinstance(value, str):
        return None
    cleaned = value.strip()
    if cleaned.endswith("Z"):
        cleaned = cleaned[:-1] + "+00:00"
    try:
        dt = datetime.fromisoformat(cleaned)
        return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)
    except ValueError:
        return None


def parse_calver_date(version: Optional[str]) -> Optional[datetime]:
    """Parse Cloudflare CalVer versions like '2026.10.5' into an approximate UTC date."""
    if not version or not isinstance(version, str):
        return None
    m = re.match(r"^\s*(20\d{2})\.(\d{1,2})\.", version)
    if not m:
        return None
    year, month = int(m.group(1)), int(m.group(2))
    if not (1 <= month <= 12):
        return None
    return datetime(year, month, 1, tzinfo=timezone.utc)


def extract_host_from_sockaddr(sockaddr: str) -> str:
    s = (sockaddr or "").strip()
    if s.startswith("["):
        end = s.find("]")
        return s[1:end] if end != -1 else s
    if s.count(":") == 1:
        return s.rsplit(":", 1)[0]
    return s


def is_ip_sockaddr(sockaddr: str) -> bool:
    host = extract_host_from_sockaddr(sockaddr)
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return False


def extract_security_categories(traffic: str) -> Set[int]:
    cats: Set[int] = set()
    for block in re.findall(r"security_category(?:\[\*\])?\s+in\s+\{([^}]+)\}", traffic or ""):
        for num in re.findall(r"\d+", block):
            cats.add(int(num))
    for num in re.findall(r"security_category(?:\[\*\])?\s*==\s*(\d+)", traffic or ""):
        cats.add(int(num))
    return cats


def has_demorgan_not_in_or(traffic: str) -> bool:
    """Detect suspicious `not(... in ...) or not(... in ...)` patterns."""
    t = re.sub(r"\s+", " ", (traffic or "").lower())
    return bool(
        re.search(r"not\s*\([^)]+\bin\b[^)]+\)\s+or\s+not\s*\([^)]+\bin\b", t)
        or re.search(r"\bnot\s+in\b[^&|]+\bor\b[^&|]+\bnot\s+in\b", t)
    )


# ---------------------------------------------------------------------------
# Dual-Mode Client (`cf` CLI or Direct Client v4 REST API)
# ---------------------------------------------------------------------------

class CFClient:
    def __init__(self, account_id: str, mode: str = "auto", profile: Optional[str] = None) -> None:
        self.account_id = account_id
        self.profile = profile
        if mode == "auto":
            self.mode = "cli" if shutil.which("cf") else "api"
        else:
            self.mode = mode

        if self.mode == "cli" and not shutil.which("cf"):
            raise RuntimeError("Mode 'cli' requested, but `cf` CLI was not found on PATH.")

        self.token = os.environ.get("CLOUDFLARE_API_TOKEN")
        self.email = os.environ.get("CLOUDFLARE_EMAIL")
        self.api_key = os.environ.get("CLOUDFLARE_API_KEY")
        if self.mode == "api" and not self.token and not (self.email and self.api_key):
            raise RuntimeError(
                "API mode requires CLOUDFLARE_API_TOKEN (or CLOUDFLARE_EMAIL + CLOUDFLARE_API_KEY)."
            )

    def _run_cli(self, args: List[str]) -> Tuple[Optional[Any], Optional[str]]:
        cmd = ["cf"]
        if self.profile:
            cmd.extend(["--profile", self.profile])
        cmd.extend(args)
        env = dict(os.environ, CLOUDFLARE_ACCOUNT_ID=self.account_id)
        try:
            proc = subprocess.run(cmd, env=env, capture_output=True, text=True, timeout=45)
        except subprocess.TimeoutExpired:
            return None, f"CLI timeout: {' '.join(args)}"
        if proc.returncode != 0:
            err = (proc.stderr or proc.stdout or f"exit {proc.returncode}").strip()
            err = " ".join(err.splitlines()[:3])
            return None, err
        data = parse_json_loose(proc.stdout)
        return data, None

    def _run_api(self, path: str, params: Optional[Dict[str, str]] = None) -> Tuple[Optional[Any], Optional[str]]:
        url = f"{CF_API_BASE}{path}"
        if params:
            url = f"{url}?{urllib.parse.urlencode(params)}"
        headers = {"Accept": "application/json"}
        if self.token:
            headers["Authorization"] = f"Bearer {self.token}"
        else:
            headers["X-Auth-Email"] = self.email or ""
            headers["X-Auth-Key"] = self.api_key or ""
        req = urllib.request.Request(url, headers=headers, method="GET")
        try:
            with urllib.request.urlopen(req, timeout=30) as resp:
                payload = json.loads(resp.read().decode("utf-8"))
        except urllib.error.HTTPError as exc:
            body = exc.read().decode("utf-8", errors="replace")[:250]
            return None, f"HTTP {exc.code}: {body}"
        except Exception as exc:
            return None, str(exc)

        if isinstance(payload, dict) and payload.get("success") is False:
            errs = payload.get("errors") or []
            return None, f"API error: {errs[:2]}"
        return payload.get("result") if isinstance(payload, dict) and "result" in payload else payload, None

    def fetch(
        self,
        cli_args: List[str],
        api_path: str,
        api_params: Optional[Dict[str, str]] = None,
    ) -> Tuple[Optional[Any], Optional[str]]:
        if self.mode == "cli":
            return self._run_cli(cli_args)
        return self._run_api(api_path.format(account_id=self.account_id), api_params)


# ---------------------------------------------------------------------------
# Finding Model & Auditor
# ---------------------------------------------------------------------------

class Finding:
    def __init__(
        self,
        section: str,
        check_id: str,
        status: str,  # PASS | WARN | FAIL | INFO | SKIP
        title: str,
        detail: str,
        recommendation: str = "",
        resources: Optional[List[str]] = None,
    ) -> None:
        self.section = section
        self.check_id = check_id
        self.status = status
        self.title = title
        self.detail = detail
        self.recommendation = recommendation
        self.resources = resources or []

    def to_dict(self) -> Dict[str, Any]:
        return {
            "section": self.section,
            "id": self.check_id,
            "status": self.status,
            "title": self.title,
            "detail": self.detail,
            "recommendation": self.recommendation,
            "resources": self.resources,
        }


class ZeroTrustAuditor:
    def __init__(self, client: CFClient, sections: Set[str]) -> None:
        self.client = client
        self.sections = sections
        self.findings: List[Finding] = []
        self.cache: Dict[str, Tuple[Optional[Any], Optional[str]]] = {}

    def add(
        self,
        section: str,
        check_id: str,
        status: str,
        title: str,
        detail: str,
        recommendation: str = "",
        resources: Optional[List[str]] = None,
    ) -> None:
        self.findings.append(
            Finding(section, check_id, status, title, detail, recommendation, resources)
        )

    def get_resource(
        self,
        key: str,
        cli_args: List[str],
        api_path: str,
        api_params: Optional[Dict[str, str]] = None,
    ) -> Tuple[Optional[Any], Optional[str]]:
        if key not in self.cache:
            self.cache[key] = self.client.fetch(cli_args, api_path, api_params)
        return self.cache[key]

    # ---- Section 1: Org & Identity Hygiene ---------------------------------
    def audit_org(self) -> None:
        org, err = self.get_resource(
            "org",
            ["zero-trust", "organization", "get"],
            "/accounts/{account_id}/access/organizations",
        )
        if err or not isinstance(org, dict):
            self.add("org", "ORG-00", "SKIP", "Zero Trust Organization", f"Could not read org settings: {err}")
        else:
            sti = org.get("service_token_inactivity") or {}
            if sti.get("enabled"):
                self.add(
                    "org",
                    "ORG-01",
                    "PASS",
                    "Service token inactivity auto-cleanup enabled",
                    f"Action={sti.get('action')}, threshold={sti.get('inactivity_threshold_days')} days.",
                )
            else:
                self.add(
                    "org",
                    "ORG-01",
                    "WARN",
                    "Service token inactivity auto-cleanup disabled",
                    "Stale/unused service tokens are not automatically disabled or deleted.",
                    "Enable `service_token_inactivity` (30–365 days, e.g., 90 days, action: `disable`).",
                )

            seat_exp = org.get("user_seat_expiration_inactive_time")
            if seat_exp:
                self.add(
                    "org",
                    "ORG-02",
                    "PASS",
                    "Inactive user seat expiration configured",
                    f"user_seat_expiration_inactive_time={seat_exp}.",
                )
            else:
                self.add(
                    "org",
                    "ORG-02",
                    "WARN",
                    "Inactive user seat expiration not configured",
                    "Dormant user seats are not reclaimed automatically.",
                    "Set `user_seat_expiration_inactive_time` (e.g., `1460h` for 60 days or `2160h` for 90 days).",
                )

            sess = org.get("session_duration")
            sess_h = parse_duration_hours(sess)
            if sess_h is not None and sess_h <= 24:
                self.add("org", "ORG-03", "PASS", "Org default session duration", f"session_duration={sess}.")
            else:
                self.add(
                    "org",
                    "ORG-03",
                    "WARN",
                    "Org default session duration is long or unset",
                    f"session_duration={sess}.",
                    "Keep org default `session_duration` at `24h` or shorter (12h recommended).",
                )

            mfa = org.get("mfa_config") or {}
            auths = mfa.get("allowed_authenticators") or []
            if auths:
                self.add(
                    "org",
                    "ORG-04",
                    "PASS",
                    "Organization MFA authenticators configured",
                    f"allowed_authenticators={', '.join(auths)}.",
                )
            else:
                self.add(
                    "org",
                    "ORG-04",
                    "INFO",
                    "Organization MFA config not explicitly set",
                    "Consider configuring `mfa_config` with phishing-resistant authenticators (security_key, biometrics, ssh_fido2_key, piv_key).",
                )

            # Strict service token auth (Oct 2, 2026 best practice)
            strict_st = org.get("strict_service_token_auth")
            if strict_st is True:
                self.add(
                    "org",
                    "ORG-06",
                    "PASS",
                    "Strict service token authentication enabled",
                    "strict_service_token_auth=true (returns 401/403 on failure, enforces Service Auth policies only, no CF_Authorization cookie).",
                )
            elif strict_st is False:
                self.add(
                    "org",
                    "ORG-06",
                    "WARN",
                    "Strict service token authentication disabled",
                    "strict_service_token_auth=false. Failed service-token calls may redirect to login (302) instead of returning 401/403.",
                    "Enable `strict_service_token_auth: true` (Cloudflare recommends enabling on all existing orgs; default on orgs created on/after Oct 5, 2026).",
                )

        # Service tokens expiry check
        tokens, terr = self.get_resource(
            "service_tokens",
            ["zero-trust", "access", "service-tokens", "list"],
            "/accounts/{account_id}/access/service_tokens",
        )
        if terr or not isinstance(tokens, list):
            self.add("org", "ORG-05", "SKIP", "Access Service Tokens", f"Could not list service tokens: {terr}")
        else:
            now = datetime.now(timezone.utc)
            expired: List[str] = []
            expiring: List[str] = []
            for tok in tokens:
                exp_dt = parse_iso_dt(tok.get("expires_at"))
                label = f"{tok.get('name', 'unnamed')} ({tok.get('id', '?')})"
                if exp_dt and exp_dt < now:
                    expired.append(f"{label} expired {tok.get('expires_at')}")
                elif exp_dt and exp_dt < now + timedelta(days=30):
                    expiring.append(f"{label} expires {tok.get('expires_at')}")
            if expired:
                self.add(
                    "org",
                    "ORG-05",
                    "WARN",
                    f"{len(expired)} expired Access service token(s) found",
                    "; ".join(expired[:5]),
                    "Delete unused expired service tokens or rotate (using grace period) if still required.",
                    expired,
                )
            elif expiring:
                self.add(
                    "org",
                    "ORG-05",
                    "WARN",
                    f"{len(expiring)} Access service token(s) expiring within 30 days",
                    "; ".join(expiring[:5]),
                    "Rotate expiring tokens before automation breaks.",
                    expiring,
                )
            else:
                self.add(
                    "org",
                    "ORG-05",
                    "PASS",
                    "Service token expiration hygiene",
                    f"Checked {len(tokens)} service token(s); none expired or expiring within 30 days.",
                )

        # IdP & SCIM hygiene
        idps, ierr = self.get_resource(
            "idps",
            ["zero-trust", "identity-providers", "list"],
            "/accounts/{account_id}/access/identity_providers",
        )
        if ierr or not isinstance(idps, list):
            self.add("org", "ORG-07", "SKIP", "Identity Providers & SCIM", f"Could not list IdPs: {ierr}")
        else:
            non_otp = [i for i in idps if isinstance(i, dict) and i.get("type") not in {"onetimepin", ""}]
            scim_supported_types = {"okta", "azureAD", "saml", "centrify", "onelogin", "pingone"}
            no_scim = [
                f"{i.get('name', '?')} ({i.get('type')})"
                for i in non_otp
                if i.get("type") in scim_supported_types and not (i.get("scim_config") or {}).get("enabled")
            ]
            if not non_otp:
                self.add(
                    "org",
                    "ORG-07",
                    "INFO",
                    "Only One-Time PIN (OTP) IdP configured",
                    "No enterprise IdP (Okta, Entra ID, Google Workspace, SAML/OIDC) or Passkeys configured.",
                    "Connect an enterprise IdP with SCIM deprovisioning or enable Passkeys for stronger identity assurance.",
                )
            elif no_scim:
                self.add(
                    "org",
                    "ORG-07",
                    "INFO",
                    f"{len(no_scim)} enterprise IdP(s) without SCIM provisioning enabled",
                    "; ".join(no_scim[:5]),
                    "Enable SCIM (`user_deprovision`, `seat_deprovision`, `identity_update_behavior`) so offboarded users lose sessions immediately.",
                    no_scim,
                )
            else:
                idp_names = ", ".join(f"{i.get('name') or 'unnamed'} ({i.get('type')})" for i in non_otp[:6])
                self.add(
                    "org",
                    "ORG-07",
                    "PASS",
                    "Enterprise IdP & SCIM configuration",
                    f"Found {len(non_otp)} non-OTP IdP(s): {idp_names}.",
                )

    # ---- Section 2: Access Applications & WARP Login App -------------------
    def audit_access(self) -> None:
        apps, err = self.get_resource(
            "access_apps",
            ["zero-trust", "access", "applications", "list"],
            "/accounts/{account_id}/access/apps",
        )
        if err or not isinstance(apps, list):
            self.add("access", "ACC-00", "SKIP", "Access Applications", f"Could not list apps: {err}")
            return

        idps, _ = self.get_resource(
            "idps",
            ["zero-trust", "identity-providers", "list"],
            "/accounts/{account_id}/access/identity_providers",
        )
        valid_idp_ids = {i.get("id") for i in (idps or []) if isinstance(i, dict) and i.get("id")}

        tokens, _ = self.get_resource(
            "service_tokens",
            ["zero-trust", "access", "service-tokens", "list"],
            "/accounts/{account_id}/access/service_tokens",
        )
        now = datetime.now(timezone.utc)
        expired_tok_ids = {
            t.get("id")
            for t in (tokens or [])
            if isinstance(t, dict) and parse_iso_dt(t.get("expires_at")) and parse_iso_dt(t.get("expires_at")) < now
        }

        missing_httponly: List[str] = []
        missing_binding: List[str] = []
        long_sessions: List[str] = []
        broad_policies: List[str] = []
        warp_issues: List[str] = []
        warp_app_found = False
        warp_requires_mfa = False

        for app in apps:
            if not isinstance(app, dict):
                continue
            atype = app.get("type", "")
            name = app.get("name") or app.get("domain") or app.get("id", "?")
            aid = app.get("id", "?")
            label = f"{name} ({atype}, {aid})"
            policies = app.get("policies") or []

            if atype == "warp":
                warp_app_found = True

            # 1. Cookie hardening on self_hosted & ssh
            if atype in {"self_hosted", "ssh"}:
                if app.get("http_only_cookie_attribute") is not True:
                    missing_httponly.append(label)

                if atype == "self_hosted":
                    is_non_identity_only = bool(policies) and all(
                        p.get("decision") == "non_identity" for p in policies if isinstance(p, dict)
                    )
                    if not is_non_identity_only and app.get("enable_binding_cookie") is not True:
                        missing_binding.append(label)

            # 2. Session duration check
            sd = app.get("session_duration")
            sd_h = parse_duration_hours(sd)
            if sd_h is not None and sd_h > 24:
                long_sessions.append(f"{label}: {sd}")

            # 3. Inspect policies
            for pol in policies:
                if not isinstance(pol, dict):
                    continue
                pname = pol.get("name", "unnamed")
                decision = pol.get("decision", "")
                includes = pol.get("include") or []
                requires = pol.get("require") or []
                if atype == "warp":
                    if pol.get("mfa_config") or any(
                        isinstance(req, dict) and any(k in req for k in ("auth_method", "auth_context", "okta", "azureAD"))
                        for req in requires
                    ):
                        warp_requires_mfa = True

                for inc in includes:
                    if not isinstance(inc, dict):
                        continue
                    if "everyone" in inc and decision == "allow":
                        broad_policies.append(f"{name} / {pname}: allows everyone")
                    ed = (inc.get("email_domain") or {}).get("domain", "").lower()
                    if ed in CONSUMER_DOMAINS and decision == "allow":
                        broad_policies.append(f"{name} / {pname}: allows consumer domain @{ed}")

                    if atype == "warp":
                        if "email" in inc:
                            warp_issues.append(f"Policy '{pname}' has hardcoded individual email (prefer IdP/Access group)")
                        st_id = (inc.get("service_token") or {}).get("token_id")
                        if st_id and st_id in expired_tok_ids:
                            warp_issues.append(f"Policy '{pname}' references expired service token {st_id}")
                        lm = (inc.get("login_method") or {}).get("id")
                        if lm and valid_idp_ids and lm not in valid_idp_ids:
                            warp_issues.append(f"Policy '{pname}' references missing/deleted IdP {lm}")

        if missing_httponly:
            self.add(
                "access",
                "ACC-01",
                "FAIL",
                f"{len(missing_httponly)} Access app(s) missing HttpOnly cookie attribute",
                "; ".join(missing_httponly[:6]),
                "Set `http_only_cookie_attribute: true` on all `self_hosted` and `ssh` Access apps.",
                missing_httponly,
            )
        else:
            self.add("access", "ACC-01", "PASS", "HttpOnly cookie enabled on self-hosted & SSH apps", f"Checked {len(apps)} apps.")

        if missing_binding:
            self.add(
                "access",
                "ACC-02",
                "WARN",
                f"{len(missing_binding)} browser web app(s) without binding cookie",
                "; ".join(missing_binding[:6]),
                "Enable `enable_binding_cookie: true` on browser web apps (keep `false` on SSH & non-identity mTLS apps).",
                missing_binding,
            )
        else:
            self.add("access", "ACC-02", "PASS", "Binding cookie enabled on browser web apps", "All interactive self-hosted web apps have binding cookies enabled.")

        if long_sessions:
            sev = "FAIL" if any((parse_duration_hours(x.split(": ")[-1]) or 0) >= 168 for x in long_sessions) else "WARN"
            self.add(
                "access",
                "ACC-03",
                sev,
                f"{len(long_sessions)} Access app(s) have session_duration > 24h",
                "; ".join(long_sessions[:6]),
                "Shorten `session_duration` to `24h` or less (shorter for admin apps).",
                long_sessions,
            )
        else:
            self.add("access", "ACC-03", "PASS", "Access application session lifetimes <= 24h", "No multi-day session durations found.")

        if warp_issues:
            self.add(
                "access",
                "ACC-04",
                "FAIL",
                f"WARP Login App has {len(warp_issues)} hygiene issue(s)",
                "; ".join(warp_issues[:6]),
                "Restrict WARP Login App (`type: warp`) to active IdP/Access groups and remove stale emails, expired service tokens, or deleted IdPs.",
                warp_issues,
            )
        else:
            self.add("access", "ACC-04", "PASS", "WARP Login App policy hygiene", "No stale emails, expired tokens, or deleted IdPs detected on WARP Login App.")

        if warp_app_found and not warp_requires_mfa:
            self.add(
                "access",
                "ACC-06",
                "INFO",
                "WARP Login App does not explicitly require MFA in Access policy",
                "Device enrollment policy relies solely on IdP-side MFA without an Access-layer Require MFA rule.",
                "Add a `Require -> Authentication Method: MFA` (or Access MFA config) rule on the WARP Login App for defense in depth.",
            )
        elif warp_app_found:
            self.add("access", "ACC-06", "PASS", "WARP Login App enforces Access-layer MFA", "Require MFA / auth method check detected on WARP enrollment policy.")

        if broad_policies:
            self.add(
                "access",
                "ACC-05",
                "WARN",
                f"{len(broad_policies)} overly broad Access policy rule(s)",
                "; ".join(broad_policies[:6]),
                "Review consumer email domain (`@gmail.com`) or `everyone` allows and restrict to least-privilege groups/identities.",
                broad_policies,
            )
        else:
            self.add("access", "ACC-05", "PASS", "No overly broad consumer-domain or `everyone` Access allows", "All inspected apps use scoped allow selectors.")

    # ---- Section 3: WARP / Cloudflare One Client Profiles ------------------
    def audit_warp(self) -> None:
        profiles, err = self.get_resource(
            "warp_profiles",
            ["zero-trust", "devices", "profiles", "custom", "list"],
            "/accounts/{account_id}/devices/policies",
        )
        if err or not isinstance(profiles, list):
            self.add("warp", "WRP-00", "SKIP", "WARP Device Profiles", f"Could not list WARP profiles: {err}")
        else:
            if not any(isinstance(p, dict) and p.get("default") for p in profiles):
                default_prof, derr = self.get_resource(
                    "warp_default_profile",
                    ["zero-trust", "devices", "profiles", "default", "get"],
                    "/accounts/{account_id}/devices/policy",
                )
                if not derr and isinstance(default_prof, dict):
                    profiles = [default_prof] + profiles

            mode_switch_open: List[str] = []
            switch_unlocked: List[str] = []
            can_leave: List[str] = []
            no_autoconnect: List[str] = []
            non_warp_mode: List[str] = []
            rfc1918_gaps: List[str] = []
            non_masque: List[str] = []
            no_uninstall_prot: List[str] = []

            active_profiles = [p for p in profiles if isinstance(p, dict) and p.get("enabled", True)]
            for p in active_profiles:
                pname = p.get("name") or ("Default" if p.get("default") else p.get("policy_id", "?"))
                if p.get("allow_mode_switch") is True:
                    mode_switch_open.append(pname)
                if p.get("switch_locked") is False:
                    switch_unlocked.append(pname)
                if p.get("allowed_to_leave") is True:
                    can_leave.append(pname)
                ac = p.get("auto_connect")
                if not ac or ac <= 0:
                    no_autoconnect.append(f"{pname} (auto_connect={ac})")
                sm = (p.get("service_mode_v2") or {}).get("mode")
                if sm and sm != "warp":
                    non_warp_mode.append(f"{pname} (mode={sm})")
                tp = p.get("tunnel_protocol")
                if tp and tp.lower() != "masque":
                    non_masque.append(f"{pname} (tunnel_protocol={tp})")
                if p.get("uninstall_protection") is False:
                    no_uninstall_prot.append(pname)

                excludes = p.get("exclude")
                if isinstance(excludes, list) and len(excludes) > 0:
                    addrs = {e.get("address") for e in excludes if isinstance(e, dict) and e.get("address")}
                    missing = sorted(RFC1918_FULL - addrs)
                    if missing:
                        rfc1918_gaps.append(f"{pname}: missing {', '.join(missing)}")

            if mode_switch_open:
                self.add(
                    "warp",
                    "WRP-01",
                    "FAIL",
                    f"WARP mode switching allowed on {len(mode_switch_open)} profile(s)",
                    ", ".join(mode_switch_open),
                    "Set `allow_mode_switch: false` so users cannot downgrade to DNS-only mode.",
                    mode_switch_open,
                )
            else:
                self.add("warp", "WRP-01", "PASS", "WARP mode switching locked", f"allow_mode_switch=false on all {len(active_profiles)} active profile(s).")

            if switch_unlocked:
                self.add(
                    "warp",
                    "WRP-02",
                    "WARN",
                    f"WARP toggle switch unlocked on {len(switch_unlocked)} profile(s)",
                    ", ".join(switch_unlocked),
                    "Set `switch_locked: true` to prevent users from disconnecting without admin override.",
                    switch_unlocked,
                )
            else:
                self.add("warp", "WRP-02", "PASS", "WARP toggle switch locked", f"switch_locked=true on all {len(active_profiles)} active profile(s).")

            if can_leave:
                self.add(
                    "warp",
                    "WRP-03",
                    "FAIL",
                    f"Users allowed to leave organization on {len(can_leave)} profile(s)",
                    ", ".join(can_leave),
                    "Set `allowed_to_leave: false` to prevent self-unenrollment.",
                    can_leave,
                )
            else:
                self.add("warp", "WRP-03", "PASS", "Device unenrollment blocked", f"allowed_to_leave=false on all {len(active_profiles)} active profile(s).")

            if no_autoconnect:
                self.add("warp", "WRP-04", "WARN", "WARP auto_connect disabled", ", ".join(no_autoconnect), "Set `auto_connect` (e.g., 180–600 seconds).")
            else:
                self.add("warp", "WRP-04", "PASS", "WARP auto_connect enabled", f"Configured on all {len(active_profiles)} active profile(s).")

            if non_warp_mode:
                self.add("warp", "WRP-05", "WARN", "Profile not in full WARP tunnel mode", ", ".join(non_warp_mode), "Use `service_mode_v2.mode = warp` for full L4/HTTP protection.")
            else:
                self.add("warp", "WRP-05", "PASS", "Full WARP tunnel mode active", f"service_mode_v2.mode='warp' on all {len(active_profiles)} active profile(s).")

            if rfc1918_gaps:
                self.add(
                    "warp",
                    "WRP-06",
                    "WARN",
                    f"Incomplete RFC1918 split-tunnel exclusions on {len(rfc1918_gaps)} profile(s)",
                    "; ".join(rfc1918_gaps),
                    "Exclude RFC1918 CIDRs (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`) cleanly unless intentionally routing specific private subnets over Cloudflare Tunnels.",
                    rfc1918_gaps,
                )
            else:
                self.add("warp", "WRP-06", "PASS", "Split-tunnel RFC1918 exclusions consistent", "All Exclude-mode profiles cleanly cover 10.0.0.0/8, 172.16.0.0/12, and 192.168.0.0/16.")

            if non_masque:
                self.add(
                    "warp",
                    "WRP-07",
                    "INFO",
                    f"{len(non_masque)} profile(s) not using MASQUE tunnel protocol",
                    ", ".join(non_masque),
                    "Consider migrating `tunnel_protocol` to `masque` for post-quantum encryption and improved firewall traversal.",
                )
            else:
                self.add("warp", "WRP-07", "PASS", "MASQUE tunnel protocol enabled", f"tunnel_protocol='masque' on all {len(active_profiles)} active profile(s).")

            if no_uninstall_prot:
                self.add(
                    "warp",
                    "WRP-08",
                    "INFO",
                    f"Windows Uninstall Protection disabled on {len(no_uninstall_prot)} profile(s)",
                    ", ".join(no_uninstall_prot),
                    "For managed Windows fleets (client 2026.9+), evaluate enabling `uninstall_protection: true` to prevent unauthorized uninstall/service stop.",
                )
            else:
                self.add("warp", "WRP-08", "PASS", "Uninstall Protection enabled", "uninstall_protection=true across active profiles.")

        # Override Local Interface IP (`use_zt_virtual_ip`)
        dev_set, derr = self.get_resource(
            "dev_settings",
            ["zero-trust", "devices", "settings", "get"],
            "/accounts/{account_id}/devices/settings",
        )
        if not derr and isinstance(dev_set, dict):
            vip = dev_set.get("use_zt_virtual_ip")
            self.add(
                "warp",
                "WRP-09",
                "PASS" if vip else "WARN",
                "Override Local Interface IP (`use_zt_virtual_ip`)",
                f"use_zt_virtual_ip={vip}.",
                "" if vip else "Enable `use_zt_virtual_ip: true` so endpoints use virtual IP (`100.96.0.x`) instead of `172.16.0.2` (improves WARP-to-WARP internal DNS).",
            )

        # Managed Networks IP:Port validation
        nets, nerr = self.get_resource(
            "managed_networks",
            ["zero-trust", "devices", "networks", "list"],
            "/accounts/{account_id}/devices/networks",
        )
        if nerr or not isinstance(nets, list):
            self.add("warp", "WRP-10", "SKIP", "Managed Networks", f"Could not list managed networks: {nerr}")
        elif nets:
            fqdn_nets = []
            for n in nets:
                if not isinstance(n, dict):
                    continue
                sock = (n.get("config") or {}).get("tls_sockaddr", "")
                if sock and not is_ip_sockaddr(sock):
                    fqdn_nets.append(f"{n.get('name', '?')} ({sock})")
            if fqdn_nets:
                self.add(
                    "warp",
                    "WRP-10",
                    "WARN",
                    f"{len(fqdn_nets)} Managed Network(s) configured with FQDN instead of IP:Port",
                    "; ".join(fqdn_nets[:6]),
                    "Configure Managed Network `tls_sockaddr` with a private `IP:Port` (not FQDN:Port) so the client auto-excludes the endpoint and avoids DNS lookup loops.",
                    fqdn_nets,
                )
            else:
                self.add("warp", "WRP-10", "PASS", "Managed Networks configured with IP:Port", f"All {len(nets)} Managed Network(s) use IP:Port.")

    # ---- Section 4: Device Posture Rules -----------------------------------
    def audit_posture(self) -> None:
        posture, err = self.get_resource(
            "posture_rules",
            ["zero-trust", "devices", "posture", "rules", "list"],
            "/accounts/{account_id}/devices/posture",
        )
        if err or not isinstance(posture, list):
            self.add("posture", "POS-00", "SKIP", "Device Posture Rules", f"Could not list posture rules: {err}")
            return

        if not posture:
            self.add(
                "posture",
                "POS-01",
                "INFO",
                "No Device Posture rules configured",
                "Zero device posture checks exist on this account.",
                "Add baseline OS version, disk encryption, or MDM/EDR posture checks and enforce them in Access/Gateway.",
            )
            return

        self.add("posture", "POS-01", "PASS", f"{len(posture)} Device Posture rule(s) configured", ", ".join(p.get("name", "?") for p in posture[:8]))

        gw_rules, _ = self.get_resource(
            "gw_rules",
            ["zero-trust", "gateway", "rules", "list"],
            "/accounts/{account_id}/gateway/rules",
        )
        apps, _ = self.get_resource(
            "access_apps",
            ["zero-trust", "access", "applications", "list"],
            "/accounts/{account_id}/access/apps",
        )
        blob = json.dumps({"gw": gw_rules or [], "apps": apps or []})
        unused = [
            f"{p.get('name', '?')} ({p.get('type', '?')}, {p.get('id', '?')})"
            for p in posture
            if isinstance(p, dict) and p.get("id") and p["id"] not in blob
        ]
        if unused:
            self.add(
                "posture",
                "POS-02",
                "WARN",
                f"{len(unused)} unused Device Posture rule(s) not referenced by Access or Gateway",
                "; ".join(unused[:6]),
                "Either enforce these posture checks in Access/Gateway policies or delete stale test rules.",
                unused,
            )
        else:
            self.add("posture", "POS-02", "PASS", "All Device Posture rules are actively referenced", "Every posture rule is referenced in Access or Gateway.")

    # ---- Section 5: Gateway Global Settings & DLP --------------------------
    def audit_gateway_settings(self) -> None:
        cfg, err = self.get_resource(
            "gw_config",
            ["zero-trust", "gateway", "configurations", "get"],
            "/accounts/{account_id}/gateway/configuration",
        )
        if err or not isinstance(cfg, dict):
            self.add("gateway-settings", "GWS-00", "SKIP", "Gateway Configuration", f"Could not read Gateway config: {err}")
        else:
            s = cfg.get("settings") if isinstance(cfg.get("settings"), dict) else cfg

            tls_on = bool((s.get("tls_decrypt") or {}).get("enabled"))
            self.add(
                "gateway-settings",
                "GWS-01",
                "PASS" if tls_on else "FAIL",
                "Gateway TLS Decryption",
                f"tls_decrypt.enabled={tls_on}.",
                "" if tls_on else "Enable TLS Decryption to unlock HTTP inspection, content categorization, AV, DLP, and Tenant Controls.",
            )

            pd_on = bool((s.get("protocol_detection") or {}).get("enabled"))
            self.add(
                "gateway-settings",
                "GWS-02",
                "PASS" if pd_on else "WARN",
                "Gateway Protocol Detection",
                f"protocol_detection.enabled={pd_on}.",
                "" if pd_on else "Enable Protocol Detection for L4 Detected Protocol rules (e.g., SSH / non-HTTP/HTTPS filtering).",
            )

            av = s.get("antivirus") or {}
            av_up = bool(av.get("enabled_upload_phase"))
            av_down = bool(av.get("enabled_download_phase"))
            av_fc = bool(av.get("fail_closed"))
            if av_up and av_down and not av_fc:
                self.add("gateway-settings", "GWS-03", "PASS", "AV Inspection (Upload & Download, fail_closed=false)", "Upload & download malware scanning enabled with fail_closed=false.")
            elif not (av_up and av_down):
                self.add(
                    "gateway-settings",
                    "GWS-03",
                    "FAIL",
                    "AV Inspection incomplete or disabled",
                    f"upload={av_up}, download={av_down}, fail_closed={av_fc}.",
                    "Enable both upload and download AV scanning and leave `fail_closed: false`.",
                )
            else:
                self.add(
                    "gateway-settings",
                    "GWS-03",
                    "WARN",
                    "AV Inspection has fail_closed=true",
                    "Encrypted/unscannable files (e.g., password-protected ZIPs/PDFs) will be blocked.",
                    "Leave `antivirus.fail_closed: false` unless strict compliance requires blocking unscannable files.",
                )

            sb_on = bool((s.get("sandbox") or {}).get("enabled"))
            self.add(
                "gateway-settings",
                "GWS-04",
                "PASS" if sb_on else "INFO",
                "Gateway File Sandboxing",
                f"sandbox.enabled={sb_on}.",
                "" if sb_on else "Enable File Sandboxing (where licensed) to detonate unknown executables/documents.",
            )

            bp = s.get("block_page")
            bp_ok = isinstance(bp, dict) and bool(bp.get("enabled", True)) and bool(bp.get("name") or bp.get("header_text") or bp.get("logo_path"))
            self.add(
                "gateway-settings",
                "GWS-05",
                "PASS" if bp_ok else "WARN",
                "Custom Block Page configured",
                "Custom corporate block page is configured." if bp_ok else "No custom block page configured (`block_page` is null/default).",
                "" if bp_ok else "Configure Gateway Custom Block Page with corporate logo, message, and support link.",
            )

            cbi_on = bool((s.get("browser_isolation") or {}).get("url_browser_isolation_enabled"))
            self.add(
                "gateway-settings",
                "GWS-06",
                "PASS" if cbi_on else "INFO",
                "Clientless Browser Isolation",
                f"url_browser_isolation_enabled={cbi_on}.",
                "" if cbi_on else "Enable Clientless Browser Isolation so users can safely browse risky URLs via `/browser/<URL>`.",
            )

            act_on = bool((s.get("activity_log") or {}).get("enabled"))
            self.add(
                "gateway-settings",
                "GWS-07",
                "PASS" if act_on else "FAIL",
                "Gateway Activity Logging",
                f"activity_log.enabled={act_on}.",
                "" if act_on else "Enable Gateway Activity Logging for visibility and incident response.",
            )

            # Enhanced File Detection (body_scanning.inspection_mode)
            bs_mode = (s.get("body_scanning") or {}).get("inspection_mode")
            self.add(
                "gateway-settings",
                "GWS-11",
                "PASS" if bs_mode == "deep" else "INFO",
                "Enhanced File Detection (`body_scanning`)",
                f"body_scanning.inspection_mode={bs_mode}.",
                "" if bs_mode == "deep" else "Set `body_scanning.inspection_mode = deep` if using upload/download file-type policies (infers file type from payload instead of MIME header).",
            )

            # FIPS 140-2 TLS cipher suite note
            fips_on = bool((s.get("fips") or {}).get("tls"))
            if fips_on:
                self.add(
                    "gateway-settings",
                    "GWS-12",
                    "INFO",
                    "FIPS 140-2 TLS cipher restriction enabled",
                    "fips.tls=true — confirm this is intentionally required by compliance, as non-FIPS origins may fail TLS handshakes.",
                )

        dev_set, derr = self.get_resource(
            "dev_settings",
            ["zero-trust", "devices", "settings", "get"],
            "/accounts/{account_id}/devices/settings",
        )
        if derr or not isinstance(dev_set, dict):
            self.add("gateway-settings", "GWS-08", "SKIP", "Gateway TCP/UDP Proxy Settings", f"Could not read device settings: {derr}")
        else:
            tcp_on = bool(dev_set.get("gateway_proxy_enabled"))
            udp_on = bool(dev_set.get("gateway_udp_proxy_enabled"))
            ca_on = bool(dev_set.get("root_certificate_installation_enabled"))
            self.add(
                "gateway-settings",
                "GWS-08",
                "PASS" if (tcp_on and udp_on) else "WARN",
                "Gateway TCP & UDP Proxy (enables HTTP/3 inspection)",
                f"gateway_proxy_enabled={tcp_on}, gateway_udp_proxy_enabled={udp_on}, root_ca_auto_install={ca_on}.",
                "" if (tcp_on and udp_on) else "Enable both TCP (`gateway_proxy_enabled`) and UDP (`gateway_udp_proxy_enabled`) proxy.",
            )

        conn_set, cerr = self.get_resource(
            "conn_settings",
            ["zero-trust", "connectivity-settings", "get"],
            "/accounts/{account_id}/zerotrust/connectivity_settings",
        )
        if cerr or not isinstance(conn_set, dict):
            self.add("gateway-settings", "GWS-09", "SKIP", "Gateway ICMP Proxy", f"Could not read connectivity settings: {cerr}")
        else:
            icmp_on = bool(conn_set.get("icmp_proxy_enabled"))
            self.add(
                "gateway-settings",
                "GWS-09",
                "PASS" if icmp_on else "WARN",
                "Gateway ICMP Proxy",
                f"icmp_proxy_enabled={icmp_on}.",
                "" if icmp_on else "Enable `icmp_proxy_enabled` so ICMP diagnostics route through Gateway.",
            )

        log_set, lerr = self.get_resource(
            "gw_logging",
            ["zero-trust", "gateway", "logging", "get"],
            "/accounts/{account_id}/gateway/logging",
        )
        if lerr or not isinstance(log_set, dict):
            self.add("gateway-settings", "GWS-10", "SKIP", "Gateway Logging Settings", f"Could not read logging settings: {lerr}")
        else:
            by_type = log_set.get("settings_by_rule_type") or {}
            not_all = [
                k for k in ("dns", "http", "l4")
                if not bool((by_type.get(k) or {}).get("log_all"))
            ]
            self.add(
                "gateway-settings",
                "GWS-10",
                "PASS" if not not_all else "WARN",
                "Gateway log_all enabled across DNS/HTTP/L4",
                "log_all=true for dns, http, and l4." if not not_all else f"log_all is disabled for: {', '.join(not_all)}.",
                "" if not not_all else "Enable `log_all: true` on DNS, HTTP, and L4 for full forensic visibility.",
            )

        # DLP account-level settings (Apr 2026)
        dlp_set, dlperr = self.get_resource(
            "dlp_settings",
            ["zero-trust", "dlp", "settings", "get"],
            "/accounts/{account_id}/dlp/settings",
        )
        if dlperr or not isinstance(dlp_set, dict):
            self.add("gateway-settings", "GWS-13", "SKIP", "DLP Account-Level Settings", f"Could not read DLP settings: {dlperr}")
        else:
            ocr = bool(dlp_set.get("ocr"))
            aictx = bool(dlp_set.get("ai_context_analysis"))
            pl = dlp_set.get("payload_logging") or {}
            has_pk = bool(pl.get("public_key"))
            mask = pl.get("masking_level")
            self.add(
                "gateway-settings",
                "GWS-13",
                "PASS" if (ocr and aictx) else "INFO",
                "DLP Account-Level Settings (OCR, AI Context, Payload Logging)",
                f"ocr={ocr}, ai_context_analysis={aictx}, payload_logging_key={'set' if has_pk else 'unset'}, masking_level={mask}.",
                "" if (ocr and aictx and has_pk) else "Enable `ocr` & `ai_context_analysis`, and upload a DLP Payload Encryption Public Key if collecting DLP forensic payload logs.",
            )

    # ---- Section 6: Gateway Policies (Naming, Ordering, Traps, Coverage) ---
    def audit_gateway_rules(self) -> None:
        rules, err = self.get_resource(
            "gw_rules",
            ["zero-trust", "gateway", "rules", "list"],
            "/accounts/{account_id}/gateway/rules",
        )
        if err or not isinstance(rules, list):
            self.add("gateway-rules", "GWR-00", "SKIP", "Gateway Rules", f"Could not list Gateway rules: {err}")
            return

        active_rules = [r for r in rules if isinstance(r, dict) and r.get("enabled", True)]

        bad_names: List[str] = []
        too_long: List[str] = []
        name_counts = Counter(r.get("name", "") for r in rules if isinstance(r, dict))
        dup_names = [n for n, c in name_counts.items() if c > 1]

        for r in rules:
            if not isinstance(r, dict):
                continue
            rname = r.get("name", "")
            filt = (r.get("filters") or [""])[0]
            expected_comp = FILTER_TO_COMPONENT.get(filt)
            if len(rname) > 100:
                too_long.append(f"{rname[:40]}... ({len(rname)} chars)")
            m = NAMING_RE.match(rname)
            if not m:
                bad_names.append(f"[{r.get('precedence')}] ({filt}) '{rname}'")
            elif expected_comp and m.group(1) != expected_comp:
                bad_names.append(f"[{r.get('precedence')}] ({filt}) '{rname}' (component '{m.group(1)}' != '{expected_comp}')")

        if bad_names or too_long or dup_names:
            details = []
            if bad_names:
                details.append(f"{len(bad_names)} non-compliant name(s): " + "; ".join(bad_names[:5]))
            if too_long:
                details.append(f"{len(too_long)} over 100 chars")
            if dup_names:
                details.append(f"Duplicate names: {', '.join(dup_names)}")
            self.add(
                "gateway-rules",
                "GWR-01",
                "WARN",
                "Gateway policy naming convention compliance",
                " | ".join(details),
                "Rename policies to `<Source-Name>-<CF-Component/Protocol>-<Destination-Selector>-<Purpose>` (unique, <= 100 chars, no spaces).",
                bad_names + too_long + dup_names,
            )
        else:
            self.add(
                "gateway-rules",
                "GWR-01",
                "PASS",
                "Gateway policy naming convention compliance",
                f"All {len(rules)} Gateway policy name(s) match `<Source>-<Component>-<Destination>-<Purpose>` (unique, <= 100 chars).",
            )

        dns_rules = sorted([r for r in active_rules if "dns" in (r.get("filters") or [])], key=lambda x: x.get("precedence", 0))
        http_rules = sorted([r for r in active_rules if "http" in (r.get("filters") or [])], key=lambda x: x.get("precedence", 0))
        l4_rules = sorted([r for r in active_rules if "l4" in (r.get("filters") or [])], key=lambda x: x.get("precedence", 0))

        dns_sec_blocks = [r for r in dns_rules if r.get("action") == "block" and extract_security_categories(r.get("traffic", ""))]
        self.add(
            "gateway-rules",
            "GWR-02",
            "PASS" if dns_sec_blocks else "FAIL",
            "DNS Security Categories Block policy present",
            f"Found {len(dns_sec_blocks)} active DNS security-category block rule(s)." if dns_sec_blocks else "No active DNS rule blocks Security Categories.",
            "" if dns_sec_blocks else "Create `All-DNS-SecurityCategories-Blacklist` blocking All Security Risks.",
        )

        dns_blocks_no_bp = [
            f"[{r.get('precedence')}] {r.get('name')}"
            for r in dns_rules
            if r.get("action") == "block" and not (r.get("rule_settings") or {}).get("block_page_enabled")
        ]
        if dns_blocks_no_bp:
            self.add(
                "gateway-rules",
                "GWR-03",
                "WARN",
                f"{len(dns_blocks_no_bp)} DNS block rule(s) do not show Block Page",
                "; ".join(dns_blocks_no_bp[:6]),
                "Enable `rule_settings.block_page_enabled: true` on DNS block rules so users see why traffic was blocked.",
                dns_blocks_no_bp,
            )
        elif any(r.get("action") == "block" for r in dns_rules):
            self.add("gateway-rules", "GWR-03", "PASS", "DNS Block Page enabled on DNS block policies", "All active DNS block policies have block_page_enabled=true.")

        http_off = [r for r in http_rules if r.get("action") == "off"]
        http_sec_blocks = [r for r in http_rules if r.get("action") == "block" and extract_security_categories(r.get("traffic", ""))]
        http_broad_allows = [r for r in http_rules if r.get("action") == "allow" and not (r.get("identity") or "").strip()]

        self.add(
            "gateway-rules",
            "GWR-04",
            "PASS" if http_off else "WARN",
            "HTTP Do Not Inspect bypass rules present",
            f"Found {len(http_off)} active HTTP `off` (Do Not Inspect) rule(s)." if http_off else "No HTTP Do Not Inspect bypass rules configured for certificate-pinned apps.",
            "" if http_off else "Add `All-HTTP-Application-InspectBypass` for cert-pinned apps (`app.type.ids in {16}`).",
        )

        if not http_sec_blocks:
            self.add(
                "gateway-rules",
                "GWR-05",
                "FAIL",
                "HTTP Security Categories Block policy missing",
                "No active HTTP rule blocks Security Categories.",
                "Add `All-HTTP-SecurityRisks-Blacklist` above general HTTP Allow rules.",
            )
        else:
            first_sec_prec = http_sec_blocks[0].get("precedence", 0)
            allows_above = [
                f"[{r.get('precedence')}] {r.get('name')}"
                for r in http_broad_allows
                if r.get("precedence", 0) < first_sec_prec
            ]
            if allows_above:
                self.add(
                    "gateway-rules",
                    "GWR-05",
                    "WARN",
                    "HTTP Allow rule(s) evaluated above Security Categories Block",
                    f"Allow rule(s) above [{first_sec_prec}] {http_sec_blocks[0].get('name')}: " + "; ".join(allows_above),
                    "Move broad Allow rules below Security Risks blocking (or keep strictly scoped to verified corporate domains).",
                    allows_above,
                )
            else:
                self.add(
                    "gateway-rules",
                    "GWR-05",
                    "PASS",
                    "HTTP Security Categories Block evaluated before general Allow rules",
                    f"First HTTP security block is [{first_sec_prec}] {http_sec_blocks[0].get('name')}.",
                )

            if len(http_sec_blocks) > 1:
                seen: Dict[int, List[str]] = {}
                for r in http_sec_blocks:
                    for c in extract_security_categories(r.get("traffic", "")):
                        seen.setdefault(c, []).append(r.get("name", "?"))
                overlaps = {c: names for c, names in seen.items() if len(names) > 1}
                if overlaps:
                    self.add(
                        "gateway-rules",
                        "GWR-06",
                        "WARN",
                        f"{len(overlaps)} overlapping security category ID(s) across multiple HTTP block rules",
                        f"Example overlaps: {list(overlaps.items())[:3]}",
                        "Consolidate overlapping security categories into a single `All-HTTP-SecurityRisks-Blacklist` rule.",
                    )
                else:
                    self.add("gateway-rules", "GWR-06", "PASS", "No duplicate HTTP security categories across rules", "Security categories are cleanly partitioned.")
            else:
                self.add("gateway-rules", "GWR-06", "PASS", "No duplicate HTTP security categories across rules", "Single consolidated HTTP security-category block rule.")

        shadowed_allows: List[str] = []
        for allow_r in [r for r in http_rules if r.get("action") == "allow" and (r.get("identity") or "").strip()]:
            ident = allow_r.get("identity", "").strip()
            for block_r in [r for r in http_rules if r.get("action") == "block" and (r.get("identity") or "").strip() == ident]:
                if block_r.get("precedence", 0) < allow_r.get("precedence", 0):
                    shadowed_allows.append(
                        f"[{allow_r.get('precedence')}] {allow_r.get('name')} sits below [{block_r.get('precedence')}] {block_r.get('name')}"
                    )
        if shadowed_allows:
            self.add(
                "gateway-rules",
                "GWR-07",
                "WARN",
                "Scoped HTTP Allow rule sits below same-identity Block rule",
                "; ".join(shadowed_allows),
                "Move the scoped Allow override above the Block rule it is intended to override.",
                shadowed_allows,
            )

        demorgan_hits = [
            f"[{r.get('precedence')}] ({(r.get('filters') or ['?'])[0]}) {r.get('name')}"
            for r in active_rules
            if r.get("action") == "block" and has_demorgan_not_in_or(r.get("traffic", ""))
        ]
        if demorgan_hits:
            self.add(
                "gateway-rules",
                "GWR-08",
                "FAIL",
                f"Potential De Morgan's Law trap (`not in ... OR ... not in`) in {len(demorgan_hits)} block rule(s)",
                "; ".join(demorgan_hits),
                "Join multiple negated whitelist selectors (`not in`) with `AND` instead of `OR` so whitelisted traffic is not accidentally blocked.",
                demorgan_hits,
            )
        else:
            self.add("gateway-rules", "GWR-08", "PASS", "No De Morgan `not in ... OR ... not in` logic traps detected", f"Checked {len(active_rules)} active Gateway rules.")

        cbi_missing: List[str] = []
        for r in l4_rules:
            tr = (r.get("traffic") or "").lower()
            if r.get("action") == "block" and "detected_protocol" in tr and "not" in tr:
                if "162.159.201.0/24" not in tr and "agentless_biso" not in tr and "is_isolated" not in tr:
                    cbi_missing.append(f"[{r.get('precedence')}] {r.get('name')}")
        if cbi_missing:
            self.add(
                "gateway-rules",
                "GWR-09",
                "WARN",
                "Non-HTTP/HTTPS L4 block rule missing Clientless Browser Isolation exclusion",
                "; ".join(cbi_missing),
                "Exclude `162.159.201.0/24`, `2606:4700:f2::/48`, `net.onramp.type != \"agentless_biso\"`, and `net.is_isolated == false`.",
                cbi_missing,
            )

        has_new_domain_rbi = any(
            r.get("action") == "isolate" and re.search(r"\b(169|177)\b", r.get("traffic", ""))
            for r in http_rules
        )
        has_tld_dns = any(
            r.get("action") == "block" and "matches" in (r.get("traffic") or "").lower()
            for r in dns_rules
        )
        missing_optional: List[str] = []
        if not has_new_domain_rbi:
            missing_optional.append("HTTP Isolate for New/Newly Seen Domains (categories 169/177)")
        if not has_tld_dns:
            missing_optional.append("DNS High-Risk TLD / Phishing-Keyword regex blocks")
        if missing_optional:
            self.add(
                "gateway-rules",
                "GWR-10",
                "INFO",
                "Optional advanced Gateway blueprint controls not yet deployed",
                "; ".join(missing_optional),
                "Consider adding these recommended controls from `references/gateway-policy-blueprints.md`.",
            )
        else:
            self.add("gateway-rules", "GWR-10", "PASS", "Advanced Gateway blueprint controls present", "New-domain RBI and DNS regex protections detected.")

    # ---- Section 7: Cloudflared Tunnels (2026 dedicated connections API) ---
    def audit_tunnels(self) -> None:
        tunnels, err = self.get_resource(
            "tunnels",
            ["tunnels", "list", "--is-deleted=false"],
            "/accounts/{account_id}/tunnels",
            {"is_deleted": "false"},
        )
        if err or not isinstance(tunnels, list):
            self.add("tunnels", "TUN-00", "SKIP", "Cloudflared Tunnels", f"Could not list tunnels: {err}")
            return

        cfd = [t for t in tunnels if isinstance(t, dict) and t.get("tun_type", "cfd_tunnel") == "cfd_tunnel"]
        if not cfd:
            self.add("tunnels", "TUN-01", "INFO", "No active Cloudflared tunnels", "No `cfd_tunnel` tunnels found.")
            return

        down = [f"{t.get('name', '?')} ({t.get('status')})" for t in cfd if t.get("status") in {"down", "degraded"}]
        local_managed = [t.get("name", "?") for t in cfd if t.get("remote_config") is False]

        single_conn: List[str] = []
        stale_versions: List[str] = []
        cutoff = datetime.now(timezone.utc) - timedelta(days=180)

        for t in cfd:
            if t.get("status") != "healthy":
                continue
            tid = t.get("id")
            tname = t.get("name", "?")
            # Query dedicated connections endpoint (required after Oct 5, 2026 retirement of inline connections)
            connectors, cerr = self.client.fetch(
                ["tunnels", "connections", "list", "--tunnel-id", str(tid)],
                f"/accounts/{{account_id}}/cfd_tunnel/{tid}/connections",
            )
            if not cerr and isinstance(connectors, list):
                if len(connectors) == 1:
                    conns_count = len(connectors[0].get("conns") or []) if isinstance(connectors[0], dict) else 0
                    single_conn.append(f"{tname} (1 replica / {conns_count} conns)")
                for rep in connectors:
                    if not isinstance(rep, dict):
                        continue
                    ver = rep.get("version")
                    vdt = parse_calver_date(ver)
                    if vdt and vdt < cutoff:
                        stale_versions.append(f"{tname} ({ver}, {rep.get('arch', '?')})")
            else:
                # Fallback to inline connections if available
                conns = t.get("connections") or []
                client_ids = {c.get("client_id") for c in conns if isinstance(c, dict) and c.get("client_id")}
                if len(client_ids) == 1 or (not client_ids and 0 < len(conns) <= 4):
                    single_conn.append(f"{tname} (1 replica / {len(conns)} conns)")

        if down:
            self.add(
                "tunnels",
                "TUN-01",
                "WARN",
                f"{len(down)} Cloudflared tunnel(s) down or degraded",
                "; ".join(down[:8]),
                "Investigate degraded tunnels or delete decommissioned down tunnels.",
                down,
            )
        else:
            self.add("tunnels", "TUN-01", "PASS", "All Cloudflared tunnels healthy", f"All {len(cfd)} tunnel(s) report healthy.")

        if single_conn:
            self.add(
                "tunnels",
                "TUN-02",
                "INFO",
                f"{len(single_conn)} healthy tunnel(s) running a single replica (no HA redundancy)",
                "; ".join(single_conn[:8]),
                "For production tunnels, run >= 2 `cloudflared` replicas across separate hosts/hypervisors for HA.",
                single_conn,
            )
        else:
            self.add("tunnels", "TUN-02", "PASS", "Tunnel replica HA redundancy", "All healthy tunnels run multiple replicas.")

        if stale_versions:
            self.add(
                "tunnels",
                "TUN-03",
                "WARN",
                f"{len(stale_versions)} `cloudflared` connector(s) running outdated version (>6 months old)",
                "; ".join(stale_versions[:8]),
                "Upgrade `cloudflared` regularly (2026.5.2+ adds startup connectivity pre-checks; 2026.11.0+ supports URL normalization ahead of the Feb 2027 default).",
                stale_versions,
            )
        else:
            self.add("tunnels", "TUN-03", "PASS", "`cloudflared` connector versions up to date", "All inspected healthy tunnel replicas are within 6 months of current CalVer.")

        if local_managed:
            self.add(
                "tunnels",
                "TUN-04",
                "INFO",
                f"{len(local_managed)} locally-managed tunnel(s)",
                ", ".join(local_managed[:8]),
                "Prefer remotely-managed tunnels (`remote_config: true`) for centralized dashboard/IaC management and multi-replica log streaming.",
            )
        else:
            self.add("tunnels", "TUN-04", "PASS", "All tunnels remotely managed", f"remote_config=true on all {len(cfd)} tunnel(s).")

    # ---- Section 8: CASB Integrations --------------------------------------
    def audit_casb(self) -> None:
        casb, err = self.get_resource(
            "casb",
            ["zero-trust", "casb", "integrations", "list"],
            "/accounts/{account_id}/casb/integrations",
        )
        if err or not isinstance(casb, list):
            self.add("casb", "CSB-00", "SKIP", "CASB Integrations", f"Could not list CASB integrations (may not be enabled): {err}")
            return

        if not casb:
            self.add("casb", "CSB-01", "INFO", "No CASB integrations configured", "Consider connecting SaaS & GenAI apps (M365, Google Workspace, GitHub, ChatGPT, Claude, Gemini) for posture scanning.")
            return

        unhealthy = [
            f"{c.get('name', '?')} ({(c.get('application') or {}).get('display_name', '?')}): status={c.get('status')}"
            for c in casb
            if isinstance(c, dict) and str(c.get("status", "")).lower() != "healthy"
        ]
        if unhealthy:
            self.add(
                "casb",
                "CSB-01",
                "FAIL",
                f"{len(unhealthy)} unhealthy CASB integration(s)",
                "; ".join(unhealthy[:6]),
                "Re-authenticate broken CASB integrations or delete unused ones.",
                unhealthy,
            )
        else:
            self.add("casb", "CSB-01", "PASS", "All CASB integrations healthy", f"All {len(casb)} CASB integration(s) report healthy.")

    def run(self) -> None:
        dispatch = [
            ("org", self.audit_org),
            ("access", self.audit_access),
            ("warp", self.audit_warp),
            ("posture", self.audit_posture),
            ("gateway-settings", self.audit_gateway_settings),
            ("gateway-rules", self.audit_gateway_rules),
            ("tunnels", self.audit_tunnels),
            ("casb", self.audit_casb),
        ]
        for name, fn in dispatch:
            if name in self.sections:
                fn()


# ---------------------------------------------------------------------------
# Rendering
# ---------------------------------------------------------------------------

def compute_summary(findings: List[Finding]) -> Dict[str, Any]:
    counts = Counter(f.status for f in findings)
    scored = counts["PASS"] + counts["WARN"] + counts["FAIL"]
    score_pct = round(100.0 * (counts["PASS"] + 0.5 * counts["WARN"]) / scored, 1) if scored else 100.0
    return {
        "pass": counts["PASS"],
        "warn": counts["WARN"],
        "fail": counts["FAIL"],
        "info": counts["INFO"],
        "skip": counts["SKIP"],
        "score_pct": score_pct,
    }


def print_markdown_report(account_id: str, mode: str, findings: List[Finding]) -> None:
    summary = compute_summary(findings)
    print("# Cloudflare Zero Trust Best-Practices Audit")
    print(f"- **Account ID:** `{account_id}` | **Mode:** `{mode}` | **Timestamp (UTC):** {datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M:%SZ')}")
    print(
        f"- **Score:** **{summary['score_pct']}%** "
        f"(PASS: {summary['pass']} | WARN: {summary['warn']} | FAIL: {summary['fail']} | INFO: {summary['info']} | SKIP: {summary['skip']})"
    )
    print()

    icons = {"PASS": "[PASS]", "WARN": "[WARN]", "FAIL": "[FAIL]", "INFO": "[INFO]", "SKIP": "[SKIP]"}
    by_sec: Dict[str, List[Finding]] = {}
    for f in findings:
        by_sec.setdefault(f.section, []).append(f)

    for sec in ALL_SECTIONS:
        items = by_sec.get(sec)
        if not items:
            continue
        print(f"## {sec}")
        for f in items:
            print(f"- {icons.get(f.status, f.status)} **{f.check_id} — {f.title}**")
            print(f"  - {f.detail}")
            if f.recommendation:
                print(f"  - *Recommendation:* {f.recommendation}")
        print()


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Read-only Cloudflare Zero Trust Best-Practices Auditor (`cf` CLI or Client v4 REST API)."
    )
    parser.add_argument(
        "--account-id",
        default=os.environ.get("CLOUDFLARE_ACCOUNT_ID"),
        help="Cloudflare Account ID (or set CLOUDFLARE_ACCOUNT_ID).",
    )
    parser.add_argument(
        "--profile",
        default=os.environ.get("CF_PROFILE"),
        help="Named `cf` CLI auth profile (CLI mode only).",
    )
    parser.add_argument(
        "--mode",
        choices=["auto", "cli", "api"],
        default=os.environ.get("CF_MODE", "auto"),
        help="Execution mode: auto (prefer `cf` CLI, else REST API), cli, or api.",
    )
    parser.add_argument(
        "--sections",
        default=",".join(ALL_SECTIONS),
        help=f"Comma-separated sections to audit (choices: {','.join(ALL_SECTIONS)}).",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="Emit machine-readable JSON instead of Markdown report.",
    )
    args = parser.parse_args()

    if not args.account_id:
        parser.error("Provide --account-id or set CLOUDFLARE_ACCOUNT_ID.")

    selected = {s.strip() for s in args.sections.split(",") if s.strip()}
    unknown = selected - set(ALL_SECTIONS)
    if unknown:
        parser.error(f"Unknown section(s): {', '.join(sorted(unknown))}")

    try:
        client = CFClient(account_id=args.account_id, mode=args.mode, profile=args.profile)
    except RuntimeError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2

    auditor = ZeroTrustAuditor(client, selected)
    auditor.run()

    if args.json:
        out = {
            "account_id": args.account_id,
            "mode": client.mode,
            "generated_at": datetime.now(timezone.utc).isoformat(),
            "summary": compute_summary(auditor.findings),
            "findings": [f.to_dict() for f in auditor.findings],
        }
        print(json.dumps(out, indent=2))
    else:
        print_markdown_report(args.account_id, client.mode, auditor.findings)

    return 0


if __name__ == "__main__":
    sys.exit(main())
