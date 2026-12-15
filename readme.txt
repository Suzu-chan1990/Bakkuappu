=== Bakkuappu ===
Contributors: Saguya
Tags: backup, restore, encryption, database, wp-cli
Requires at least: 7.1
Tested up to: 7.3
Requires PHP: 8.4
Stable tag: 2.0.8
License: GPLv2 or later
License URI: https://www.gnu.org/licenses/gpl-2.0.html

Encrypted backup and restore of the database and wp-content with XChaCha20-Poly1305 stream encryption.

== Description ==

**Bakkuappu** (バックアップ) backs up the database and `wp-content`, encrypts everything on the fly with **XChaCha20-Poly1305** (libsodium) and stores the backups in a vault – ideally a folder outside the web root.

Nothing is ever written to disk unencrypted: the database dump and the file archive are streamed straight from `mariadb-dump`/`mysqldump` and `tar` into the encryption, and on restore the decrypted data is streamed straight back into the database client and `tar`.

= Key Features =

* **Streaming encryption:** XChaCha20-Poly1305 (libsodium secretstream) in 64 KB chunks. No temporary SQL or tar files.
* **Database, files or both:** Database and `wp-content` as separate encrypted files.
* **MariaDB and MySQL:** Uses `mariadb-dump`/`mariadb` when available and falls back to `mysqldump`/`mysql`. The password never shows up in the process list.
* **Restore with safety net:** Every backup is fully decrypted and verified before anything is changed. By default, a safety backup of the current state is created first.
* **Public key mode (optional):** The server can create backups but cannot read them.
* **Post-quantum keys (recommended):** X-Wing (X25519 + ML-KEM-768) for the public key mode, so backups copied today stay protected against future quantum computers.
* **Offsite copies:** to S3-compatible storage or an SSH server (rsync/sftp), built in, append-only.
* **Incremental files backups:** only new and changed files, ideal for large upload folders.
* **Recovery shares:** Any key can be split into three shares (2 of 3), e.g. for a drawer, a safe and a trusted person.
* **Key rotation:** Old keys stay usable for reading older backups.
* **Tamper protection:** A modified header, a truncated file or a wrong key is detected.
* **Background jobs:** Backups and restores started in the admin run as WP-CLI processes in the background, with live log and progress.
* **Schedule, retention, disk space check and e-mail notifications.**
* **WP-CLI first:** Everything the admin can do also works on the command line.

= Requirements =

* PHP 8.4 or newer with the `sodium` and `zlib` extensions
* `proc_open` (backup, restore, finding the tools, starting jobs from the admin); `exec` only as a fallback
* WP-CLI for jobs started from the admin and for scheduled backups
* `tar` and `mariadb-dump`/`mariadb` or `mysqldump`/`mysql`, available to the PHP user
* Linux/Unix server

== Installation ==

1. Upload the `bakkuappu` folder to `wp-content/plugins/` and activate the plugin.
2. Create a key pair with `wp bakkuappu generate_keypair --pq --shares` (recommended: only the public key goes onto the server) or a master key with `wp bakkuappu generate_key`.
3. Create a secrets file outside the web root (folder `0700`, file `0600`, owned by the PHP user):

    <?php
    return [
        'BAKKUAPPU_PQ_PUBLIC_KEY' => 'base64 from generate_keypair --pq',
        // or: 'BAKKUAPPU_MASTER_KEY' => '64 hex characters',
    ];

4. Set its path in `wp-config.php` – there is no default location:

    define( 'BAKKUAPPU_SECRETS_FILE', '/path/outside/webroot/bakkuappu-secrets.php' );

5. Recommended: set a vault folder outside the web root. Without it, backups are stored in `wp-content/uploads/bakkuappu` (protected by `.htaccess` and random file names; on nginx add the deny rule shown in the admin):

    define( 'BAKKUAPPU_VAULT_PATH', '/path/outside/webroot/bakkuappu_vault' );

6. Open **Bakkuappu → Overview** and check that the vault, the keys and the tools are found.

== Frequently Asked Questions ==

= Does Bakkuappu work on shared hosting? =

Only if PHP may start `tar` and `mariadb-dump`/`mysqldump` (`proc_open`) and WP-CLI is available. The Overview tab shows what was found.

= Where are the keys stored? =

In the secrets file set with `BAKKUAPPU_SECRETS_FILE`, or as constants in `wp-config.php`. Never in the database. Bakkuappu only reads the secrets file; it never creates or changes it.

= What happens when I delete the plugin? =

The settings and the scheduled event are removed. The vault with your backups and the secrets file are kept.

= Is the post-quantum code safe to use? =

It uses the bundled library paragonie/pqcrypto_compat (pure PHP, ISC license, not independently audited). X-Wing is a hybrid: it contains X25519, so the classical protection stays in place even if the post-quantum part had a flaw. `wp bakkuappu pq_selftest` checks the server.

= I lost my private key. =

With two of the three recovery shares, `wp bakkuappu key_restore` gives the key back. Without the key and without two shares, backups made in public key mode cannot be restored – nobody can.

= Where do offsite copies go? =

Only to the targets you configure in the secrets file (`BAKKUAPPU_S3`, `BAKKUAPPU_SFTP`). Without them, Bakkuappu sends nothing anywhere. The backups are encrypted before they leave the server.

= Can I restore without the admin? =

Yes: `wp bakkuappu restore --file=<file>`. A backup can also be decrypted to a plain SQL file or tar archive with `wp bakkuappu decrypt`.

== Changelog ==

= 2.0.8 =
* Interface for other plugins (e.g. Tegatai Secure): read-only status (no secrets, no paths), requested database or incremental backups in the background (at most one every 10 minutes, never while another job runs), and the action `bakkuappu_job_finished` when a job ends. Restores are not part of it.
* Jobs started by another plugin show "Other plugin" and the reason in the log.

= 2.0.7 =
* Offsite copies: every backup can be copied to S3-compatible storage (AWS S3, Backblaze B2, Wasabi, Hetzner Object Storage, MinIO, ...) and/or an SSH server (rsync or sftp). Built in, no other plugin or SDK needed.
* S3: multipart uploads with per-part checksums, resume after an interruption, size check after the upload.
* SSH: rsync (resumable, checksum after transfer) or sftp, key login only, strict host key check.
* Clearer messages: a wrong private key now shows which key the backup needs and which one was given.
* Missing uploads are caught up by the next job; backups already on the target are not uploaded again.
* `wp bakkuappu remote_test`, `remote_list`, `remote_upload`, `remote_fetch` (fetches a whole incremental chain).
* Bakkuappu never deletes anything on a target.

= 2.0.6 =
* Incremental files backups: `wp bakkuappu run --type=incremental` (or "Files: changes only" in the admin) backs up only files that are new or changed since the previous files backup. A full files backup starts a chain; a restore applies the full backup and every increment up to the chosen one.
* Own daily schedule for incremental backups, and a new full files backup after a set number of days.
* The disk space check knows whether an incremental run becomes a full files backup. If the chain state cannot be saved, the chain is reset and the next files backup is a full one.
* Retention counts a full backup with its increments as one; the current chain is never deleted. A chain with a missing backup is refused for restore, and the next incremental backup starts a new chain.

= 2.0.5 =
* Post-quantum keys: `wp bakkuappu generate_keypair --pq` creates an X-Wing key pair (X25519 + ML-KEM-768); with `BAKKUAPPU_PQ_PUBLIC_KEY` new backups use it (format v3). Same library and construction as Tegatai Secure.
* Recovery shares (2 of 3) for the master key and private keys: `--shares`, `wp bakkuappu key_shares`, `wp bakkuappu key_restore`.
* `wp bakkuappu pq_selftest`; the Keys tab shows whether the post-quantum code runs on the server.
* Keys derived for a single backup are wiped from memory after use.
* Key check: the admin and `wp bakkuappu keys` say exactly why no key is found.
* Spaces and line breaks in copied keys are ignored.
* Plugin and upload folders outside wp-content (WP_PLUGIN_DIR, UPLOADS) are backed up and restored as well.

= 2.0.4 =
* Stable release: Bakkuappu leaves the test phase.
* Secrets file: no default location any more. Set the path with `BAKKUAPPU_SECRETS_FILE` in `wp-config.php`.
* Vault: without `BAKKUAPPU_VAULT_PATH`, backups are stored in `wp-content/uploads/bakkuappu` (before: one level above WordPress). The vault is always excluded from the files backup, wherever it is.
* Database dump: `--hex-blob`, and `--no-tablespaces` where supported (MySQL 8 without the PROCESS privilege).
* New: `uninstall.php` (removes settings and schedule, keeps all backups), "Settings" link in the plugin list.
* GitHub version: updates still come from the GitHub releases (Plugin Update Checker) until Bakkuappu is on WordPress.org.

= 2.0.3 =
* `exec()` is no longer required: finding the tools, the disk space check and starting jobs from the admin use `proc_open()` first and fall back to `exec()` only when `proc_open()` is blocked.
* Code quality (Plugin Check): files are deleted with `wp_delete_file()` and checked with `wp_is_writable()`; the request method is sanitized. The encrypted streams, atomic renames, restrictive permissions, `proc_open` (mysqldump/tar without a shell) and exception texts are documented exceptions. New `readme.txt`. No change to features or the backup format.

The full changelog is in CHANGELOG.md.

== Upgrade Notice ==

= 2.0.8 =
Adds an interface for other plugins (status, requested database backups, job events). Nothing changes for existing setups.

= 2.0.5 =
Post-quantum backups are optional. Backups in format v3 can only be read by Bakkuappu 2.0.5 or newer.

= 2.0.4 =
Existing installations: add `BAKKUAPPU_SECRETS_FILE` (and, to keep the old vault, `BAKKUAPPU_VAULT_PATH`) to wp-config.php before updating. The old default paths are no longer used.

== Third-party libraries ==

* paragonie/pqcrypto_compat (`lib/pqcrypto-compat`), ISC license, Paragon Initiative Enterprises – X-Wing / ML-KEM-768.

== External services ==

Bakkuappu connects to external services only when you configure them yourself:

* **S3-compatible object storage** (e.g. Amazon S3, Backblaze B2, Wasabi, Hetzner Object Storage, MinIO), configured with `BAKKUAPPU_S3`: the encrypted backup files and a small JSON file per backup (type, time, site address, chain, key ID) are uploaded to the bucket you set, after every backup when "Offsite copy" is switched on, and downloaded when you run `wp bakkuappu remote_fetch`. The terms and privacy policy of the storage provider you choose apply (for Amazon S3: https://aws.amazon.com/service-terms/ and https://aws.amazon.com/privacy/).
* **Your own SSH server**, configured with `BAKKUAPPU_SFTP`: the same files are transferred with rsync or sftp.

Nothing is sent without such a configuration.
