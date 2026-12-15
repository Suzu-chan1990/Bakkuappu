# Changelog

## 2.0.8 – Interface for Other Plugins

- **`Bakkuappu\Integration\Api`** (version 1), the only part other plugins should use:
  - `status()`: version, key mode, schedules, newest database and files backup, number and size of the backups, running state and the last job (status, kind, trigger, time). No secrets and no paths.
  - `requestBackup($type, $reason, $source)`: starts `wp bakkuappu run` in the background with `--trigger=integration`; only `db` and `incremental` (never a full files backup), refused while a job runs, without a backup key, or within 10 minutes of the previous request.
  - Action `bakkuappu_request_backup` ($type, $reason, $source): the same as a hook.
  - Action `bakkuappu_job_finished` ($job): kind, detail, trigger, status, start, end, summary and file names of every finished backup, restore or verification (also when a scheduled job cannot be started).
- **Job log:** trigger "Other plugin" and a first line "Requested by <plugin>: <reason>" (`wp bakkuappu run --reason=…`).
- Restores stay in Bakkuappu's own admin page and WP-CLI commands.

## 2.0.7 – Offsite Copies (S3 and SFTP)

- **Built-in offsite targets**, configured in the secrets file (never in the database): `BAKKUAPPU_S3` for S3-compatible storage, `BAKKUAPPU_SFTP` for SSH servers. No other plugin, SDK or PHP extension needed.
- **S3:** AWS Signature Version 4 (checked against botocore), requests through the WordPress HTTP API, multipart uploads in 64 MB parts with Content-MD5 and signed SHA-256, resume after an interruption (state file next to the backup), object size checked after the upload, virtual-host or path-style addressing.
- **SSH:** rsync (`--partial`, checksum after transfer) or sftp (`put -a`) through the system tools; key file only (BatchMode), strict host key check against `known_hosts`, clear hints for missing host keys and folders.
- **Automatic upload** after every verified backup (Settings → Offsite copy), before the local retention: if the upload fails, the job reports an error, no local backup is deleted in that run, and the next job catches up. Backups already on the target (same size) are not uploaded again; safety backups before a restore are not uploaded.
- **Sidecar per backup** (`<name>.json`: kind, time, site, chain, key ID - no secrets), so a chain can be found on the target without downloading the large files.
- **WP-CLI:** `remote_test`, `remote_list`, `remote_upload`, `remote_fetch --file=<file>` (downloads an increment together with its full backup and earlier increments).
- **Admin:** Offsite copy card in Settings, offsite status in the Overview, cloud tag per backup in the list. The key check accepts `BAKKUAPPU_S3` / `BAKKUAPPU_SFTP` in the secrets file.
- **Clearer key error:** a wrong private key now shows the key ID the backup needs and the ID of the given key (post-quantum or X25519).
- **Append-only:** Bakkuappu never deletes anything on a target; use credentials without delete permission and set up retention on the target (lifecycle rules, Object Lock).

## 2.0.6 – Incremental Files Backups

- **Incremental files backups:** New backup type `incremental` (`wp bakkuappu run --type=incremental`, admin button "Files: changes only"). GNU tar (`--listed-incremental`, `--no-check-device`) packs only files that are new or changed since the previous files backup. A full files backup starts a chain (#0), every increment continues it (#1, #2, ...); chain id and position are stored in the authenticated header.
- **Snapshot handling:** The tar snapshot lives in the vault (`chain-<id>.snar`, 0600, file names and times only). Each run works on a copy that replaces the snapshot only after the new backup was verified, so a failed run never breaks the chain.
- **New chain automatically** when there is no chain yet, a backup of the chain was deleted, the site's folders changed, or the chain is older than the configured number of days (default 30).
- **Restore:** Restoring an increment verifies and extracts the full backup and every increment up to it, in order. Files deleted on the site are not removed by a restore (excluded folders such as cache or a vault in uploads stay untouched). An incomplete chain is refused.
- **Schedule:** Second, daily schedule for incremental backups with its own time; the Overview shows the next run and the current chain.
- **Retention:** A full backup with its increments counts as one files backup; chains are only deleted as a whole, the current chain never.
- **Disk space check:** The chain is planned before the check, so an incremental run that turns into a full files backup (no chain, chain too old or incomplete) is checked against the size of a full backup. Increments are estimated from the last increments.
- **Strict chain update:** The chain state is written atomically and every step is checked. If the snapshot or the state cannot be saved, the chain is reset and the job reports an error (the new backup itself is complete); the next files backup is a full one.

## 2.0.5 – Post-Quantum Keys and Recovery Shares

- **Post-quantum public key mode:** `wp bakkuappu generate_keypair --pq` creates an X-Wing key pair (X25519 + ML-KEM-768). With `BAKKUAPPU_PQ_PUBLIC_KEY`, every backup gets a fresh encapsulation; the stream key is derived with HKDF-SHA256 (bound to the KEM ciphertext). Same library (paragonie/pqcrypto_compat, bundled in `lib/pqcrypto-compat`) and construction as Tegatai Secure 2.3. Takes precedence over `BAKKUAPPU_PUBLIC_KEY`.
- **Format v3:** Post-quantum backups use the version byte `0x03` with `mode: pq`, `kem` and `kem_ct` in the authenticated header. Older Bakkuappu versions refuse them with a clear message. v2 and v1 stay unchanged and readable.
- **Recovery shares (2 of 3):** Shamir secret sharing for the master key, X25519 and post-quantum private keys (`--shares`, `wp bakkuappu key_shares`, `wp bakkuappu key_restore`). Check digits catch typing errors; look-alike characters are corrected.
- **Self test:** `wp bakkuappu pq_selftest` (known-answer test, round trip, tampered ciphertext, wrong key). The Keys tab and `wp bakkuappu keys` show whether the post-quantum code runs.
- **Admin:** Post-quantum backups are marked in the backups list; verify and restore ask for the private key as before. Keys tab with the new recommended option.
- **Memory:** Stream keys derived for a single backup are wiped after use.
- **Key check:** The Keys tab, the notice on every Bakkuappu page and `wp bakkuappu keys` say exactly why no key is found (BAKKUAPPU_SECRETS_FILE missing, file not found, outside open_basedir, not readable, no array, unknown names) and point to a secrets file still at the location used up to 2.0.3.
- **Keys:** Spaces and line breaks in copied keys are ignored. A syntax error in the secrets file is reported with its line.
- **Files backup with moved folders:** Plugin, MU-plugin and upload folders outside wp-content (`WP_PLUGIN_DIR`, `WPMU_PLUGIN_DIR`, `UPLOADS` / upload path) are now backed up too. The archive is then made from their common parent folder and the folder list is stored in the authenticated header; a restore writes every folder back to its place and refuses if the site's folder structure differs. Sites with everything in wp-content keep the previous archive layout. The Overview shows which folders the files backup covers.

## 2.0.4 – Stable Release

- **Out of testing:** Bakkuappu is now a stable release.
- **Secrets file:** No default location any more (before: `secrets/bakkuappu-secrets.php` one level above WordPress). The path is set with `BAKKUAPPU_SECRETS_FILE` in `wp-config.php`; the admin shows a notice while it is missing.
- **Vault:** Without `BAKKUAPPU_VAULT_PATH`, backups are stored in `wp-content/uploads/bakkuappu` (before: `bakkuappu_vault` one level above WordPress, fallback `wp-content/bakkuappu_vault`). The admin shows the nginx rule for a vault inside the web root.
- **Files backup:** The vault is always excluded, wherever it is (before only `./bakkuappu_vault`).
- **Database dump:** `--hex-blob` keeps binary columns unchanged; `--no-tablespaces` is added where supported, so MySQL 8 users without the PROCESS privilege can back up. The `--help` output of the dump tool is read once.
- **Uninstall:** New `uninstall.php` removes the settings and the scheduled event; backups and the secrets file are kept.
- **Plugin list:** "Settings" link.
- **Updates:** The GitHub version keeps the update checker for GitHub releases until Bakkuappu is on WordPress.org; the WordPress.org version has none.
- **Fixes:** A failed job wrote "FEHLER" instead of "ERROR" into the log; a missing file check when proving the key of an uploaded backup.
- No change to the backup format.

## 2.0.3 – Plugin Check

- **proc_open first:** Finding `tar`/`mariadb-dump`/`wp`, the option check of the dump tool, the disk space estimate (`du`) and starting jobs from the admin now use `proc_open()` and fall back to `exec()` only when `proc_open()` is blocked. Before, the tools were not found at all when `exec()` was disabled.
- **Files:** Deleting uses `wp_delete_file()`, writability checks use `wp_is_writable()`, the request method of the upload check is sanitized.
- **Documented exceptions:** The encrypted chunk streams, atomic renames, restrictive permissions (0600/0750), `proc_open` for `mariadb-dump`/`mysqldump`/`tar` without a shell, the upload into the vault and exception texts (escaped where they are shown) carry `phpcs:ignore` comments with the reason.
- **readme.txt:** New WordPress.org readme next to `README.md`, so Plugin Check reads the right header.
- No change to features or the backup format.

## 2.0.2 – Logo

- **Logo:** New Bakkuappu logo in the header of the plugin page and a colored icon in the admin menu (`assets/logo.png`, `assets/menu-icon.png`).

## 2.0.1 – English Interface

- **Language:** All texts in the admin (tabs, cards, dialogs, messages), the admin JavaScript, WP-CLI output, error messages and notification e-mails are now in English.
- **Dates:** Dates are shown as `YYYY-MM-DD HH:MM:SS`.
- No changes to features or the backup format.

## 2.0.0 – Encryption v2 and Keys

- **Backup format v2 (`BKP2`):** New file format with an authenticated JSON header (type, creation time, site, mode, key ID, compression, plugin version). The header is the additional data of every encrypted chunk, so a modified header, a backup of the wrong type or a truncated file is detected.
- **Compression:** Data is compressed with raw deflate before encryption (database level 6, files level 1).
- **Secrets file:** Keys are read from `secrets/bakkuappu-secrets.php` one level above the WordPress directory (other path via `BAKKUAPPU_SECRETS_FILE`). Constants in `wp-config.php` still work and take precedence.
- **Public key mode:** With `BAKKUAPPU_PUBLIC_KEY`, every backup gets a random stream key that is sealed with the public key. The server can create backups but cannot read them; the private key is only given for a restore and never stored. A private key found on the server is ignored and reported.
- **Key rotation:** `BAKKUAPPU_OLD_KEYS` holds previous keys for reading older backups. Every backup stores a non-secret key ID, so the right key is picked automatically.
- **Verification after backup:** Every new backup is verified with its own stream key, also in public key mode.
- **Restore checks:** The backup type is taken from the authenticated header; restoring a backup from another site logs a note.
- **Keys tab:** Shows the configured keys, their IDs and sources, the secrets file and how to create keys.
- **WP-CLI:** New commands `generate_keypair` and `keys`; `--private-key-file` for `restore`, `verify` and `decrypt`.
- **Compatibility:** Backups in format v1 and from 1.0.0 can still be read.

## 1.3.0 – Retention and Disk Space

- **Retention:** Keep the last *n* database, file and "Before restore" backups (0 = keep all). Old backups are only deleted after a successful new backup; uploaded backups are never deleted automatically.
- **Disk space check:** Before a backup, the free space in the vault is compared with the expected size (last backup of the same type + 20 %, otherwise database or `wp-content` size). The backup stops early if the space is clearly not enough.
- **Verification after backup:** Every new backup is fully decrypted and checked right after it was written.

## 1.2.0 – Restore and New Admin

- **Restore:** Database and `wp-content` restore from the admin and with `wp bakkuappu restore`. The backup is fully verified before anything is changed; a safety backup of the current state is created first (can be turned off).
- **New admin:** New design with the tabs Overview, Backups, Settings and Log.
- **Backups list:** Download, verify, restore and delete; upload of a Bakkuappu backup file.
- **Background jobs:** Jobs started from the admin run as WP-CLI processes in the background, with live log and status. Only one job runs at a time (job lock). Job logs are stored in the vault and survive a database restore.
- **Schedule:** Daily or weekly backups via WP-Cron (type, day and time).
- **Excludes:** `tar` exclude patterns for the file backup.
- **E-mail notifications:** Never, on error or always; custom recipient.
- **WP-CLI:** New commands `restore`, `verify`, `list` and `delete`.

## 1.1.0 – MariaDB and Fixes

- **MariaDB:** `mariadb-dump` is used when available, `mysqldump` as a fallback. `--column-statistics=0` is only passed to tools that support it.
- **Database credentials:** Read from `wp-config.php` (`DB_HOST` with port or socket, `DB_USER`, `DB_PASSWORD`, `DB_NAME`, `DB_CHARSET`) and passed in a temporary 0600 options file, so the password never appears in the process list.
- **File format v1 (`BKUP`):** Magic and version byte, length-prefixed frames and a final tag, so truncated files are detected. Backups from 1.0.0 can still be read.
- **Fix:** Starting a backup from the admin failed with "connection error" (fatal error in the AJAX request).
- **Vault:** `open_basedir` is respected when choosing the vault directory; a vault inside the web root is reported.
- **Code:** All comments in English.

## 1.0.0

- Initial release: encrypted database and `wp-content` backups with XChaCha20-Poly1305 (libsodium) and WP-CLI.
