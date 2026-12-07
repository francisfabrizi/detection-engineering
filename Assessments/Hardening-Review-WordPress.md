# Hardening Review: Small-Business WordPress Site

**Type:** Web hardening review (security-header grade F to A)
**Date:** December 2026
**Authorisation:** Owner-authorised self-assessment
**Time taken:** Approximately 1 hour
**Result:** 5 findings remediated
**Author:** Logiksec

## 1. Summary

**Scope:** one production WordPress site for a UK small business, on a managed WordPress host and built with a page builder. The work was done with the owner's authorisation and limited to configuration review and remediation: no exploitation and no load testing.

The work started with a routine HTTP security-header check that came back with an F. Fixing the headers was quick, but the investigation found more significant issues: a PHP runtime close to end of support that was blocking plugin security updates, unused premium plugins still on the server, and no brute-force protection on the login page.

| Measure | Before | After |
|---|---|---|
| Security-header grade | F | A |
| PHP runtime | 8.2 | 8.3 |
| Unused plugins | 5 inactive | 4 removed, 1 activated for login protection |
| Pending plugin updates | 1 (blocked) | 0 |

**Headers before:** none of the six recommended response headers were present.
**Headers after (about 35 minutes later):** five of six present. Content-Security-Policy is deliberately in Report-Only mode (see H-01).

## 2. Findings

| ID | Finding | Severity | Status |
|---|---|---|---|
| H-01 | Missing HTTP security response headers | Low | Fixed |
| H-02 | PHP runtime approaching end of security support | Medium | Fixed |
| H-03 | Plugin security update blocked by PHP version | Medium | Fixed |
| H-04 | Unused and unlicensed plugins left installed | Medium | Fixed |
| H-05 | No brute-force protection on the login page | Medium | Fixed |

## 3. Remediation detail

### H-01 Missing HTTP security response headers (Low)

**Observed:** the site sent none of HSTS, CSP, X-Frame-Options, X-Content-Type-Options, Referrer-Policy or Permissions-Policy. That leaves browsers without instructions that defend against clickjacking, MIME sniffing, protocol downgrade and some XSS.

**Constraint:** the managed host gives no web-server config access through its control panel, so the headers had to come from WordPress itself. A small PHP snippet hooked into `send_headers` does this, applied through a code-snippets plugin rather than by editing theme files, so it survives theme updates:

```php
add_action('send_headers', function () {
    header('Strict-Transport-Security: max-age=31536000; includeSubDomains');
    header('X-Content-Type-Options: nosniff');
    header('X-Frame-Options: SAMEORIGIN');
    header('Referrer-Policy: strict-origin-when-cross-origin');
    header('Permissions-Policy: camera=(), microphone=(), geolocation=(), payment=(), usb=()');
    header("Content-Security-Policy-Report-Only: default-src 'self'; ...; frame-ancestors 'self'; base-uri 'self'; form-action 'self'; upgrade-insecure-requests");
});
```

**Why the CSP is Report-Only:** page builders depend heavily on inline scripts and styles. Enforcing a CSP straight away risks breaking the site without anyone noticing, so the policy runs in report mode first. Violations are reviewed in the browser console before it is switched to enforcing.

### H-02 PHP runtime approaching end of security support (Medium)

**Observed:** the site ran PHP 8.2, which reaches the end of upstream security support on 31 December 2026. After that date, newly found PHP vulnerabilities would go unpatched.

**Fix:** upgraded to PHP 8.3 (supported until the end of 2027). 8.3 was chosen over 8.4 to reduce compatibility risk with an older premium theme. The rollback path was confirmed first (a host-level daily backup plus a one-click version revert), and key pages and the contact form were checked after the change.

### H-03 Plugin security update blocked by PHP version (Medium)

**Observed:** a public-facing contact-form plugin was a full minor version behind. WordPress refused the update because the new release needed a newer PHP version than the server ran. Auto-updates were enabled but silently could not apply.

**Fix:** resolved by H-02, after which the update went through normally. **Takeaway:** having "auto-updates enabled" does not guarantee updates are happening.

### H-04 Unused and unlicensed plugins left installed (Medium)

**Observed:** five inactive plugins remained on disk. They included two overlapping caching plugins (redundant with the host's own caching and CDN), a theme add-on and premium plugins with no active licence, which therefore receive no updates. Inactive plugins are not loaded by WordPress, but their files stay on the server, can still be reachable directly and are a common source of compromise.

**Fix:** four plugins were deleted after confirming nothing depended on them. The fifth was a login-protection plugin, which was activated to address H-05.

### H-05 No brute-force protection on the login page (Medium)

**Observed:** the WordPress login page had no rate limiting on failed attempts.

**Fix:** enabled login rate limiting, which locks out an IP address after repeated failed attempts. The default thresholds were kept.

## 4. Lessons learned

- **The header grade was the least important finding.** The scan was only a starting point. Following it into the admin panel showed the PHP and update problems, which mattered more.
- **"Auto-updates enabled" is not the same as "up to date".** A runtime dependency quietly blocked a security update on an internet-facing form.
- **Work within the platform's limits.** Managed hosting often removes server-level config, so the controls had to be applied at the application layer, in a way that survives theme and plugin updates.
- **Stage controls that can break things.** CSP in Report-Only mode and PHP upgraded one minor version with a tested rollback: grades improve without risking downtime.
- **Remove what you do not use.** Deleting four plugins took two minutes and permanently removed an entire class of future vulnerabilities.

## 5. Limitations

- The grade is a security-header grade only. It does not measure the overall security of the site.
- Only remediated findings are published here.
- The Content-Security-Policy was left in Report-Only mode, so it does not yet block anything.

---

*This write-up describes work on a site whose owner authorised the assessment. Identifying details have been removed. Logiksec: Detect. Analyse. Defend.*
