# Exposed Backups and Leftover Files: WordPress Site Review

**Type:** Non-intrusive security review and remediation of my own business website (I am the site owner; the site was built for me by an outside developer)
**Date:** December 2026
**Assessor:** Francis Fabrizi (Logiksec)
**Status:** All findings below remediated and verified

> The site is anonymised. Only remediated findings are published. Hostnames, file paths, usernames, account details and exact file sizes have been generalised or removed.

---

## Summary

The WordPress brochure site for my own small UK professional-services business was reviewed and hardened in a single day. The most serious issue was that **full-site backups, including the complete database, were publicly downloadable**. All exposures were removed and verified the same day.

Two root causes explained most of the findings:

1. **The host did not apply `.htaccess` deny rules.** Backup and logging plugins that rely on `.htaccess` to block access left their files reachable by anyone with the URL.
2. **The site had been built for me by an outside developer, by cloning another WordPress site, and was never cleaned up.** Leftovers included another site's full backup, server logs from the previous host, and an administrator account controlled by the original developer.

| # | Finding | Severity | Status |
|---|---------|----------|--------|
| 1 | Full-site backups (files + database) publicly downloadable | High | Fixed |
| 2 | Third-party site backup (about 2 GB) publicly downloadable | Medium | Fixed |
| 3 | Excess administrator accounts and a dormant application password | Medium | Fixed |
| 4 | DMARC not enforced (`p=none`) | Medium | Fixed |
| 5 | Unlicensed premium SEO plugin with a known vulnerability | Medium | Fixed |
| 6 | Backups stored only on the web server | Low | Fixed |
| 7 | Username enumeration via REST API and author archives | Low–Medium | Fixed |
| 8 | Server debug and error logs publicly readable | Low–Medium | Fixed |
| 9 | Leftover installer files and unused plugin data | Low | Fixed |

---

## Scope and approach

- **Target:** one WordPress site (page-builder theme, about twenty plugins) on shared managed WordPress hosting behind Cloudflare
- **Approach:** application-level testing only. No port scanning, as the server was shared with other customers. Scanners throttled.
- **Tools:** WPScan (with vulnerability API), Nikto, nuclei, `curl`, `dig`, manual review in WordPress admin and the file manager
- **Third-party data:** archives belonging to another organisation were confirmed as exposed with headers-only requests. They were **not downloaded or opened.**

---

## Findings

### 1. Full-site backups publicly downloadable (High)

A backup plugin stored three `.tar.gz` archives in a folder under `wp-content`. Each returned **HTTP 200** to an unauthenticated request; the newest was about 1 GB. Only the folder name was random – file names followed a predictable `domain_date_time` pattern.

- **Impact:** complete site files and database, including password hashes for every account.
- **Root cause:** the plugin relied on an `.htaccess` deny rule that the host ignores.
- **Fix:** latest backup downloaded for offline storage; all server-side archives deleted; all account passwords changed and sessions ended.
- **Verified:** all archive paths return 404 at origin (cache-bypass request) and at the CDN.

### 2. Third-party site backup publicly downloadable (Medium)

An All-in-One WP Migration (`.wpress`) backup of *another* website, about 2 GB, remained from the original build. The plugin's placeholder page blocked directory listing, but not direct file download.

- **Assessment:** rated Medium rather than High after checks showed it was most likely a developer template site, not live customer data. The archive was not opened.
- **Fix:** deleted. **Verified:** 404 at origin and CDN (`cf-cache-status: MISS`).

### 3. Excess administrator accounts (Medium)

Three administrators existed where one was needed: the previous developer's account (owning all content, with an unused application password), and a dormant admin for a third-party reporting service.

- **Fix:** application password revoked; both accounts logged out, locked with random passwords, then deleted; content reassigned to a new low-privilege **Author** account so no administrator username is public.

### 4. DMARC not enforced (Medium)

`p=none` meant mail spoofing the domain was delivered normally – a real invoice-fraud risk for a business that bills clients by email.

- **Pre-change test:** mail from Microsoft 365 and from the website (WP Mail SMTP) both passed SPF, DKIM and DMARC alignment.
- **Fix:** policy moved to `p=quarantine`, with `p=reject` scheduled after a monitoring period.

### 5. Unlicensed premium plugin with a known vulnerability (Medium)

A premium SEO plugin was one version behind a missing-authorisation fix, and could not update because its licence had lapsed. WPScan could not read its version (plugin folders return 403), so this was confirmed from the admin dashboard.

- **Fix:** the plugin's two redirects were migrated to an existing redirect plugin, then the premium plugin was removed. The free version kept all SEO metadata.
- **Verified:** both legacy URLs still 301 to the correct pages; homepage 200.

### 6. Backups stored only on the web server (Low)

The backup plugin's last run was almost a year old and kept its archives on the web server (see Finding 1). The host's own daily, off-server backups (30-day retention) were confirmed to be in place, and a fresh host backup was taken after clean-up.

### 7. Username enumeration (Low–Medium)

`/wp-json/wp/v2/users` and `/?author=1` revealed an administrator username. WPScan reported "No users found" because it was rate-limited at that point – the issue was found manually.

- **Fix:** users REST routes removed for anonymous visitors (small PHP snippet); author archives disabled.
- **Verified:** `/wp-json/wp/v2/users` → 404 `rest_no_route`; `?author=N` → 404 or 301 to homepage, no username disclosed.

### 8. Debug and error logs publicly readable (Low–Medium)

Two PHP log files carried over from the previous host disclosed full server paths and an old hosting account name. A keyword search found no credentials.

- **Fix:** deleted and CDN cache purged. **Verified:** 404 at origin and CDN.

### 9. Leftover installer files and plugin data (Low)

Five old plugin installer zips (including a passwordless-login plugin) and seven data folders from uninstalled plugins. Contents were checked before deletion; nothing sensitive was found.

---

## Positive controls

- Cloudflare WAF blocked `xmlrpc.php`, any path containing `wp-config`, and Nikto (TLS fingerprinting) after ~4% of its tests
- Host rate limiting throttled automated scanning (104 × HTTP 429)
- HSTS, X-Frame-Options, X-Content-Type-Options, Referrer-Policy and Permissions-Policy set
- Plugin folders return 403, preventing version fingerprinting
- Database credentials and salts held by the host outside the web root
- Inbound and outbound mail filtered; SPF and DKIM passing

---

## Scanner accuracy

WPScan listed ~90 plugin vulnerabilities. Manual comparison against installed versions confirmed **one**. The rest were:

- **Version not detectable** – WPScan listed every historical CVE for each plugin; all were fixed in the installed versions.
- **A phantom plugin** – a "WP Config File Editor" hit was a WAF artefact: a made-up path containing `wp-config` returned 403, while an ordinary made-up path returned 404.
- **A missed finding** – user enumeration was reported clean because of rate limiting.

The highest-impact findings (exposed backups and logs) were found by manual exploration of the file system, not by any scanner.

---

## Lessons

1. **Don't trust `.htaccess` on managed hosting.** Test that plugin-protected files actually return 403/404.
2. **Treat a cloned site as untrusted.** Audit users, files and backups inherited from the source site.
3. **Delete from the CDN, not just the server.** Several fixes only took effect after a cache purge.
4. **Verify scanner output manually.** Here, scanner noise outnumbered real findings ~90 to 1, and the worst issue was invisible to the scanners.

Detection follow-up: [Sigma rule: web access to WordPress backup archives](../Sigma-Rules/WordPress-Backup-Exposure/). The rule is experimental and has not yet been tested on log data.
