# Vulnerability Assessment: Small-Business WordPress Site

**Type:** Non-intrusive vulnerability assessment (no exploitation)
**Date:** August 2025
**Authorisation:** Carried out by the site owner on their own website
**Tools:** WPScan, Nikto, manual review
**Author:** Logiksec
**Status:** Historic assessment. The site assessed here has since been decommissioned. Versions and findings are shown for reference only.

## 1. Summary

**Target:** a public-facing WordPress site for a UK small business (name and URL withheld).

The main risk was outdated plugins and an outdated theme with publicly documented vulnerabilities. Other findings were usernames that anyone could discover, missing security headers, server and PHP version disclosure, and an informational note on HTTP compression. Version-based findings are treated as potential issues, because they were not confirmed by exploitation.

| High | Medium | Informational | Outdated components |
|---|---|---|---|
| 1 | 3 | 1 | 5 |

## 2. Scope and method

| | |
|---|---|
| **In scope** | Public website over HTTPS (port 443) |
| **Out of scope** | Internal systems, hosting provider infrastructure, exploitation, denial-of-service testing |
| **Approach** | Automated scanning with WPScan (WordPress core, plugins, themes, users) and Nikto (web server configuration), followed by manual review of every result to remove false positives |

**Limitations:** the scans were short and non-intrusive. A component flagged as vulnerable by version does not mean it was exploitable in this configuration, and nothing was exploited. The site sat behind a CDN, so server-level details reflect the edge network rather than the origin.

## 3. Findings at a glance

| ID | Finding | Severity |
|---|---|---|
| F-01 | Outdated plugins and theme with known vulnerabilities | **High** |
| F-02 | Usernames discoverable through public endpoints | **Medium** |
| F-03 | Missing HTTP security headers | **Medium** |
| F-04 | Server and PHP version disclosure (unsupported PHP) | **Medium** |
| F-05 | HTTP compression enabled (possible BREACH exposure) | Info |

## 4. Detailed findings

### F-01 Outdated plugins and theme with known vulnerabilities (High)

WPScan found five components behind their current release, each with publicly documented vulnerabilities:

| Component | Type | Installed version | Severity |
|---|---|---|---|
| WooCommerce | Plugin | 7.4.0 | High |
| WPForms Lite | Plugin | 1.8.0.1 | High |
| Premium Addons for Elementor | Plugin | 4.9.49 | High |
| Yoast SEO | Plugin | 20.1 | Medium |
| Astra | Theme | 4.0.2 | Medium |

**Impact:** the documented issue types included cross-site scripting, CSRF, SQL injection and missing authorisation checks. Depending on the flaw, an attacker could hijack an administrator session, change site content or access stored data, including e-commerce and form submissions.

**Recommendation:** take a backup, update all five components to their latest releases, re-scan to confirm, and remove any plugins that are not needed.

### F-02 Usernames discoverable through public endpoints (Medium)

Three valid usernames could be found through several routes: the REST API users endpoint (`/wp-json/wp/v2/users`), oEmbed data, the RSS feed, the SEO plugin's author sitemap, and login error messages that confirmed whether an account existed.

**Impact:** with valid usernames, an attacker only needs to guess passwords, which makes brute-force and credential-stuffing attacks much more effective.

**Recommendation:** restrict the REST users endpoint to authenticated users, disable author archives and the author sitemap, make login error messages generic, enforce MFA on administrator accounts and rate-limit login attempts.

### F-03 Missing HTTP security headers (Medium)

The responses had no `X-Frame-Options` or `X-Content-Type-Options` header.

**Impact:** without these headers, the site could be framed by a malicious page (clickjacking), and browsers could misinterpret content types (MIME sniffing).

**Recommendation:** add `X-Frame-Options: SAMEORIGIN` and `X-Content-Type-Options: nosniff`, and introduce a Content-Security-Policy, starting in Report-Only mode so it does not break site functionality.

### F-04 Server and PHP version disclosure (Medium)

Response headers revealed the PHP version in use (`x-php-version: 8.0`) along with internal backend and cache headers (`x-backend`, `x-cache-hit`). PHP 8.0 had reached end of life and no longer received security updates.

**Impact:** the site was running on an unsupported runtime, and the headers told attackers exactly which version to target.

**Recommendation:** upgrade to a supported PHP version and stop sending version and backend headers in responses.

### F-05 HTTP compression enabled (Info)

Nikto noted that deflate compression was enabled. In theory, compression on pages that reflect user input alongside secrets can expose them to the BREACH attack. No such page was confirmed.

**Recommendation:** no immediate action. If pages that handle secrets (such as tokens or account data) are added, review compression on them.

## 5. Recommended remediation plan

| Priority | Timeframe | Actions |
|---|---|---|
| 1 | Within 7 days | Update all outdated components (F-01) and re-scan. Restrict user enumeration, enable admin MFA and login rate limiting (F-02). |
| 2 | Within 30 days | Add security headers (F-03). Upgrade to a supported PHP version and remove version headers (F-04). |
| 3 | Ongoing | Monthly vulnerability scans, tested backups, removal of unused plugins and themes, user role reviews, and CDN web application firewall rules. |

## 6. Conclusion

The site's main weakness was outdated components, a common and very fixable problem. Most of the risk could be removed within a week by updating plugins and the theme and tightening login exposure, followed by a re-scan to confirm each fix. Monthly scanning would stop the same drift happening again.

## Appendix: severity definitions

| Severity | Definition |
|---|---|
| **High** | Known vulnerabilities that could lead to site takeover or access to data |
| **Medium** | Weaknesses that help an attacker, or need specific conditions to exploit |
| **Low** | Minor issues with limited impact |
| **Info** | Observations that need no action unless the context changes |

---

*Carried out by the site owner on their own website. Identifying details have been removed, and the assessed site has since been decommissioned. Logiksec: Detect. Analyse. Defend.*
