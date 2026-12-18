# Expected results: WordPress backup archive access

The test log `wordpress-backup-access-sample.log` has 18 hand-written access log lines using fictional documentation IP addresses. The expected results below were worked out before running the searches.

| # | Request path | Status | Rule 1 should match | Rule 2 should match |
|---|---|---|---|---|
| 1 | `/wp-content/ai1wm-backups/site-20261201-a1b2c3.wpress` | 200 | Yes | Yes |
| 2 | `/wp-content/updraft/backup_2026-12-01-1200_Site_ab12cd-db.gz` | 200 | Yes | Yes |
| 3 | `/wp-content/updraft/backup_2026-12-01-1200_Site_ab12cd-plugins.zip` | 206 | Yes | Yes |
| 4 | `/wp-content/uploads/wp-staging/backups/site_abc.wpstg` | 200 | Yes | Yes |
| 5 | `/wp-content/backups-dup-abc123/site_archive.zip` | 200 | Yes | Yes |
| 6 | `/wp-content/backuply/backups/db_dump.sql` | 200 | Yes | Yes |
| 7 | `/wp-content/ai1wm-backups/site-20261201-a1b2c3.wpress` | 404 | Yes | No |
| 8 | `/wp-content/updraft/backup_2026-12-01-1200_Site_ab12cd-db.gz` | 403 | Yes | No |
| 9 | `/WP-CONTENT/UPDRAFT/Backup.ZIP` | 200 | Yes | Yes |
| 10 | `/wp-content/updraft/backup.zip?cache=1` | 200 | Yes | Yes |
| 11 | `/wp-content/uploads/2026/12/photo.jpg` | 200 | No | No |
| 12 | `/wp-content/ai1wm-backups/index.html` | 200 | No | No |
| 13 | `/wp-content/uploads/2026/12/brochure.zip` | 200 | No | No |
| 14 | `/backup.zip` | 200 | No | No |
| 15 | `/wp-content/updraft/` | 200 | No | No |
| 16 | `/wp-login.php` | 200 | No | No |
| 17 | `/xmlrpc.php` | 403 | No | No |
| 18 | `/index.php` | 200 | No | No |

## Totals

| Search | Expected rows | Observed in Splunk (December 2026) |
|---|---:|---:|
| Rule 1: any status | 10 | 10 |
| Rule 2: status 200 or 206 | 8 | 8 |

## What the test lines check

- Backup files from each plugin path return a match (lines 1 to 6).
- A 404 and a 403 match Rule 1 but not Rule 2 (lines 7 and 8).
- An upper-case path matches, so matching is case-insensitive (line 9).
- A query string on the URL is ignored and the path still matches (line 10).
- A database backup ending in `.gz` matches (line 2).
- Normal pages, an image, an `index.html` in a backup folder, a directory listing, a `.zip` outside the backup folders and a `/backup.zip` at the web root do not match (lines 11 to 18).
