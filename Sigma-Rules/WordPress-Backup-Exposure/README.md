# WordPress Backup Archive Access Detection

## 1. Overview

Many WordPress backup and migration plugins store full-site archives and database dumps under the web root and rely on an `.htaccess` file to block downloads. Some hosts ignore `.htaccess`, which leaves the archives downloadable by anyone with the URL.

This project detects web requests for those archives, so that an exposure can be spotted in web server logs. It came out of a review of my own WordPress site where full-site backups were publicly downloadable. See the [review](../../Assessments/WordPress-Backup-Exposure-Review.md).

## 2. Rules

Both rules are in `sigma/web_wordpress_backup_archive_access.yml`.

| Rule | Level | Purpose |
|---|---|---|
| Web Access to WordPress Backup Archives | High | Any request for a backup archive, whatever the response code. Catches probing and attempts. |
| Successful Download of WordPress Backup Archive | Critical | Higher-confidence variant. Only responses with status 200 or 206, meaning the archive was actually served. |

The second rule is a derived variant of the first. It is not a correlation rule.

## 3. Detection logic

A request matches when both conditions are true:

1. The URL path contains a known backup folder: All-in-One WP Migration, Backuply, UpdraftPlus, WP File Manager, WP Staging or Duplicator.
2. The URL path ends in a backup file extension: `.wpress`, `.sql`, `.sql.gz`, `.sql.zip`, `.gz`, `.zip`, `.daf` or `.wpstg`.

Matching is case-insensitive. Query strings are ignored.

## 4. MITRE ATT&CK mapping

| Technique | Name | Relevance |
|---|---|---|
| T1005 | Data from Local System | Backup data taken from the web server |
| T1595.003 | Active Scanning: Wordlist Scanning | Requests probing for known backup paths |

Reference: https://attack.mitre.org/

## 5. Testing

The Sigma rules were turned into two Splunk searches by hand (not with a converter). They were run against a synthetic log of 18 access log lines loaded into a lab Splunk instance (sourcetype `access_combined`).

| Search | Expected rows | Observed rows |
|---|---:|---:|
| Rule 1: any status | 10 | 10 |
| Rule 2: status 200 or 206 | 8 | 8 |

The eight lines that should not match did not match. The full table of test lines and expected results is in `tests/expected_results.md`.

## 6. Validation status

| Component | Status | Notes |
|---|---|---|
| Sigma syntax | Validated | `sigma check`: 0 errors, 0 condition errors, 0 issues (both rules) |
| Splunk searches | Tested on synthetic logs | December 2026, 18 lines, expected rows matched |
| Live web traffic | Not tested | No real requests have been generated against a WordPress site |
| Microsoft Sentinel | Not implemented | |
| Elastic Security | Not implemented | |

## 7. Limitations

- The rules only cover the listed backup plugin folders. A backup stored in a custom or renamed path will not match.
- The test used synthetic log lines, not live traffic from a real web server.
- Field names differ between web servers and log pipelines. The Splunk searches assume `uri_path`, `status`, `clientip` and the `access_combined` sourcetype.
- Behind a CDN, the origin server may log nothing for a cached response, and the CDN log may be the only record. Check which log you are searching.
- Site owners downloading their own backups and authorised vulnerability scans will match and need to be excluded or reviewed.

## 8. Project structure

WordPress-Backup-Exposure/
├── README.md
├── sigma/
│   └── web_wordpress_backup_archive_access.yml
├── splunk/
│   └── web_wordpress_backup_archive_access.txt
└── tests/
    ├── wordpress-backup-access-sample.log
    └── expected_results.md
