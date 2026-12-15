<p align="center"><img src="assets/banner.webp" width="700" alt="Bakkuappu"></p>

![WordPress](https://img.shields.io/badge/WordPress-7.x%2B-blue)
![PHP](https://img.shields.io/badge/PHP-8.4%2B-purple)
![License](https://img.shields.io/badge/license-GPLv2%2B-green)
![Encryption](https://img.shields.io/badge/encryption-XChaCha20--Poly1305-red)
![Status](https://img.shields.io/badge/status-stable-brightgreen)

# <img src="assets/logo.png" width="48" align="center" alt=""> Bakkuappu (WordPress Backup & Restore)

**Bakkuappu** (バックアップ) is an encrypted backup and restore plugin for WordPress. It backs up the database and `wp-content`, encrypts everything on the fly with **XChaCha20-Poly1305** (libsodium) and stores the backups in a vault – ideally a folder outside the web root.

Nothing is ever written to disk unencrypted: the database dump and the file archive are streamed straight from `mariadb-dump`/`mysqldump` and `tar` into the encryption, and on restore the decrypted data is streamed straight back into the database client and `tar`.

---

# 🚀 Key Features

* **Streaming encryption:** XChaCha20-Poly1305 (libsodium secretstream) in 64 KB chunks. No temporary SQL or tar files – memory usage stays flat, even for large sites.
* **Database, files or both:** Database (`full`, `db`) and `wp-content` (`full`, `files`) as separate encrypted files.
* **MariaDB and MySQL:** Uses `mariadb-dump`/`mariadb` when available and falls back to `mysqldump`/`mysql`. The credentials are read from `wp-config.php` and passed in a temporary 0600 options file, so the password never shows up in the process list.
* **Restore with safety net:** Every backup is fully decrypted and verified before anything is changed. By default, a safety backup of the current state is created before a restore.
* **Public key mode (optional):** New backups can be encrypted with a public key. The server can create backups but cannot read them – only the private key, which never lives on the server, can restore them.
* **Post-quantum keys (recommended):** X-Wing (X25519 + ML-KEM-768) for the public key mode – backups copied today stay protected against future quantum computers.
* **Recovery shares:** Any key can be split into three shares; any two restore it, one alone reveals nothing.
* **Key rotation:** Old keys stay usable for reading older backups.
* **Tamper protection:** The backup header (type, site, key, compression) is authenticated with every chunk. A modified header, a truncated file or a wrong key is detected.
* **Compression:** Raw deflate before encryption (database level 6, files level 1).
* **Background jobs:** Backups and restores started in the admin run as WP-CLI processes in the background – no PHP timeouts. Live log and progress in the admin.
* **Schedule:** Daily or weekly backups via WP-Cron.
* **Retention:** Keep the last *n* backups per type; old backups are only deleted after a successful new backup.
* **Disk space check:** Stops before a backup if the vault clearly does not have enough free space.
* **E-mail notifications:** Never, on error, or always.
* **WP-CLI first:** Everything the admin can do also works on the command line.
* **Interface for other plugins:** read-only status, requested database backups and job events for plugins like Tegatai Secure (see [For Other Plugins](#-for-other-plugins)).

---

# 📋 Requirements

| Requirement | Notes |
|---|---|
| WordPress | 7.x |
| PHP | 8.4 or newer, with the `sodium` and `zlib` extensions |
| PHP functions | `proc_open` (backup, restore, finding the tools, starting jobs from the admin); `exec` is only used as a fallback when `proc_open` is blocked |
| WP-CLI | Needed for jobs started from the admin and for scheduled backups |
| System tools | `tar` and `mariadb-dump`/`mariadb` or `mysqldump`/`mysql`, available to the PHP user |
| OS | Linux/Unix servers |

If `exec()` is disabled, everything works through `proc_open()`. Backups and restores themselves always need `proc_open()`.

---

# 📦 Installation

1. Upload the `bakkuappu` folder to `wp-content/plugins/` and activate the plugin.
2. Create a key (see [Keys](#-keys)), put it into the secrets file and set the path with `BAKKUAPPU_SECRETS_FILE` in `wp-config.php`.
3. Recommended: set `BAKKUAPPU_VAULT_PATH` to a folder outside the web root (see [Vault](#️-vault)).
4. Open **Bakkuappu → Overview** and check that the vault, the keys and the tools are found.
5. If WP-CLI is not found automatically, set its path in `wp-config.php`:

```php
define('BAKKUAPPU_WP_CLI', '/usr/local/bin/wp');
```

---

# 🔐 Keys

Bakkuappu reads its keys from a **secrets file outside the web root**:

```
/path/to/site/
├── secrets/
│   └── bakkuappu-secrets.php   ← keys
└── public_html/                ← WordPress (ABSPATH)
```

The path is set in `wp-config.php` – there is **no default location**, because whether a folder lies outside the web root depends on the server:

```php
define('BAKKUAPPU_SECRETS_FILE', '/path/to/site/secrets/bakkuappu-secrets.php');
```

A constant with the same name in `wp-config.php` takes precedence over the secrets file. Bakkuappu only reads the secrets file; it never creates or changes it.

```php
<?php
// bakkuappu-secrets.php
return [
    'BAKKUAPPU_MASTER_KEY' => '64 hex characters',
    // Previous keys, only used to read older backups
    'BAKKUAPPU_OLD_KEYS'   => ['64 hex characters'],
    // Optional: public key mode, post-quantum (recommended) or classic
    // 'BAKKUAPPU_PQ_PUBLIC_KEY' => 'base64 from generate_keypair --pq',
    // 'BAKKUAPPU_PUBLIC_KEY'    => '64 hex characters',
];
```

Recommended permissions: directory `0700`, file `0600`, owned by the user PHP runs as.

> **Important:** If PHP runs with `open_basedir`, the `secrets` directory (and the vault) must be inside the allowed paths, otherwise PHP cannot read them. Add the directory in your PHP or hosting panel settings.

## Master key (symmetric mode)

```bash
wp bakkuappu generate_key
```

The server can create, verify and restore backups on its own.

## Public key mode – post-quantum (recommended)

```bash
wp bakkuappu generate_keypair --pq --shares
wp bakkuappu pq_selftest
wp bakkuappu remote_test
wp bakkuappu remote_list [--target=s3|sftp]
wp bakkuappu remote_upload
wp bakkuappu remote_fetch --file=<file> [--target=s3|sftp]
```

* The **public key** goes into the secrets file as `BAKKUAPPU_PQ_PUBLIC_KEY`.
* The **private key** (64 hex) does **not** go onto the server. Keep it in a password manager, and the three recovery shares in different places.

Each backup gets a fresh X-Wing encapsulation (X25519 + ML-KEM-768); the stream key is derived from the shared key with HKDF-SHA256. It is the same library (paragonie/pqcrypto_compat, bundled in `lib/`) and construction as in Tegatai Secure. X-Wing is a hybrid, so the X25519 protection stays even if the post-quantum part had a flaw. If both `BAKKUAPPU_PQ_PUBLIC_KEY` and `BAKKUAPPU_PUBLIC_KEY` are set, new backups use the post-quantum key.

## Public key mode – classic (X25519)

```bash
wp bakkuappu generate_keypair
```

For servers where the post-quantum code cannot run (32-bit PHP).

* The **public key** goes into the secrets file as `BAKKUAPPU_PUBLIC_KEY`.
* The **private key** does **not** go onto the server. Keep it in a password manager.

Each backup gets a random stream key, which is sealed with the public key (`crypto_box_seal`). An attacker who gets full access to the server cannot decrypt the backups. For a restore, the private key is entered in the admin (or passed with `--private-key-file`); it is used for this one job only and never stored.

> Without the private key, backups made in public key mode **cannot be restored**.

## Recovery shares (2 of 3)

```bash
wp bakkuappu generate_keypair --pq --shares      # shares of a new private key
wp bakkuappu key_shares                          # shares of the master key
wp bakkuappu key_shares --type=pq                # shares of a private key (asked for, never an argument)
wp bakkuappu key_restore                         # asks for two shares, prints the key
```

A share looks like `BKS1-P-89908F6F-1CD2-1-UFBN-…-E730`. Any two shares of the same sheet restore the key; one share alone reveals nothing. Check digits catch typing errors, and look-alike characters (0/O, 1/I/L, 8/B) are corrected.

## Key rotation

1. Create a new key.
2. Move the old key to `BAKKUAPPU_OLD_KEYS`.
3. Put the new key into `BAKKUAPPU_MASTER_KEY`.

Each backup stores a non-secret key ID, so Bakkuappu picks the right key automatically. `wp bakkuappu keys` shows all configured keys, their IDs and where they are loaded from.

A private key (`BAKKUAPPU_PRIVATE_KEY`) found on the server is ignored and reported as a warning.

---

# 🗃️ Vault

Backups are stored in the vault, in this order:

1. `BAKKUAPPU_VAULT_PATH` from `wp-config.php` (recommended: a folder outside the web root)
2. otherwise `wp-content/uploads/bakkuappu` – protected by `.htaccess` (Apache, LiteSpeed) and random file names. The admin shows a warning and the nginx rule to block the folder:

```nginx
location ^~ /wp-content/uploads/bakkuappu/ { deny all; }
```

The vault is always excluded from the files backup, wherever it is.

```php
define('BAKKUAPPU_VAULT_PATH', '/path/to/site/bakkuappu_vault');
```

The vault also holds the job logs, so they survive a database restore.

---

# 🖥️ Admin

**Bakkuappu** in the admin menu (administrators only):

| Tab | Content |
|---|---|
| **Overview** | Start a backup, status of vault, keys, tools, schedule and last job |
| **Backups** | All backups with type, source, size and key – download, verify, restore, delete; upload a backup |
| **Keys** | Configured keys, key IDs, secrets file, how to create keys |
| **Settings** | Schedule, excludes, retention, e-mail notifications |
| **Log** | Log of the current and the last jobs |

Uploads in the admin are limited by PHP's `upload_max_filesize`/`post_max_size`. Larger backups can be copied into the vault directly (e.g. via SFTP); they show up in the list as long as the file name follows the Bakkuappu naming scheme.

---

# ⌨️ WP-CLI

Run WP-CLI as the user that owns the site files (the user PHP runs as), **not as root**.

```bash
# Backups
wp bakkuappu run --type=full            # full | db | files
wp bakkuappu list
wp bakkuappu verify --file=<file>
wp bakkuappu delete --file=<file>

# Restore (database or files, detected from the backup)
wp bakkuappu restore --file=<file>
wp bakkuappu restore --file=<file> --no-safety-backup --yes
wp bakkuappu restore --file=<file> --private-key-file=/path/to/private.key

# Decrypt to a file (database: SQL, files: tar archive)
wp bakkuappu decrypt --file=<file> --out=/path/to/output

# Keys
wp bakkuappu generate_key
wp bakkuappu generate_keypair [--pq] [--shares]
wp bakkuappu keys
wp bakkuappu key_shares [--type=master|pq|x25519]
wp bakkuappu key_restore [--file=<file>]
wp bakkuappu pq_selftest
```

`--file` takes a file name from `wp bakkuappu list` or a path to a Bakkuappu `.enc` file.

---

# ⏰ Scheduled Backups

The schedule (Settings tab) uses WP-Cron, which only runs when the site gets visits. For reliable times, disable the WP-Cron page trigger and call it from a system cron job as the site user:

```php
define('DISABLE_WP_CRON', true);
```

```cron
*/5 * * * * cd /path/to/wordpress && wp cron event run --due-now --quiet
```

---

# ♻️ Restore Notes

* **Database:** The dump is imported into the current database. The site URL is not changed – when restoring a backup from another site, Bakkuappu logs a note.
* **Files:** Files from the backup overwrite existing files in `wp-content`. Files that are not in the backup are left alone.
* **Safety backup:** Created by default before every restore (marked as *Before restore*); it can be turned off per restore.
* Only one Bakkuappu job runs at a time.

---

# 📦 What a Files Backup Contains

* The whole `wp-content` folder (`WP_CONTENT_DIR`, also when it is renamed or moved), minus the exclusions from the settings and the vault.
* Plugin, MU-plugin and upload folders **outside** wp-content (`WP_PLUGIN_DIR`, `WPMU_PLUGIN_DIR`, `UPLOADS` / upload path). The archive is then made from their common parent folder, and the folder list is stored in the backup header; a restore writes every folder back to its place.
* Not included: `wp-config.php`, `.htaccess` and other files in the site root, WordPress core (`wp-admin`, `wp-includes`), the secrets file, other folders outside wp-content, and the targets of symlinks (only the link is stored).

The Overview tab shows which folders the files backup covers.

---

# ➕ Incremental Files Backups

For large upload folders, back up only what changed:

```bash
wp bakkuappu run --type=files         # full files backup, starts a new chain
wp bakkuappu run --type=incremental   # only new and changed files since the previous files backup
```

* The first incremental run without a chain is a full files backup.
* A new chain starts automatically after the number of days set in **Settings → Incremental files backup** (default 30), or when a backup of the chain was deleted or the site's folders changed.
* The same settings card has a separate **daily schedule** for incremental backups. Choose a time that does not overlap with the main schedule: only one job runs at a time.
* **Restore:** choose any backup of a chain; Bakkuappu verifies and extracts the full backup and every increment up to it. Files deleted on the site after the full backup are not removed by a restore.
* **Retention:** a full backup with its increments counts as one files backup. Chains are deleted only as a whole, the current chain never. Do not delete single backups of a chain by hand: later increments need every backup before them.
* GNU tar keeps a snapshot of the backed-up files in the vault (`chain-<id>.snar`): file names, sizes and times, no contents. It is not encrypted, because the server needs it for the next run also in public key mode.

---

# ☁️ Offsite Copies (S3 and SFTP)

Every backup can be copied to S3-compatible storage and/or an SSH server - built in, no other plugin needed. The files are already encrypted, so the target only stores opaque data.

Configure the targets in the secrets file (never in the database):

```php
'BAKKUAPPU_S3' => [
    'endpoint'   => 'https://s3.eu-central-003.backblazeb2.com',
    'region'     => 'eu-central-003',
    'bucket'     => 'my-backups',
    'prefix'     => 'example.com/',     // optional
    'key'        => 'access key id',
    'secret'     => 'secret access key',
    'path_style' => false,              // true for MinIO and similar
],
'BAKKUAPPU_SFTP' => [
    'host'        => 'u123456.your-storagebox.de',
    'port'        => 23,
    'user'        => 'u123456',
    'path'        => 'backups/example.com',   // must exist
    'key_file'    => '/path/outside/webroot/id_ed25519',
    'known_hosts' => '/path/outside/webroot/known_hosts',
    'method'      => 'rsync',                 // or 'sftp'
],
```

Then switch on **Settings → Offsite copy** and check the connection:

```bash
ssh-keyscan -p 23 u123456.your-storagebox.de >> /path/outside/webroot/known_hosts   # SFTP, once
wp bakkuappu remote_test
```

* **When:** after every verified backup, before the local retention. If an upload fails, the job reports an error, no local backup is deleted in that run, and the next job catches up.
* **S3:** 64 MB parts with checksums, resumes after an interruption, size check afterwards.
* **SSH:** rsync (resumable, checksum after transfer) or sftp; key login only, strict host key check.
* **Append-only:** Bakkuappu never deletes anything on a target. Use credentials without delete permission and set up retention on the target (S3 lifecycle rules, Object Lock). Then even a hacked server cannot remove the offsite copies.
* Next to every backup, a small `<name>.json` with its non-secret header data is stored, so chains can be found on the target.

**Restore from a target** (e.g. after losing the server):

```bash
wp bakkuappu remote_list
wp bakkuappu remote_fetch --file=<file>    # an increment brings its full backup and earlier increments along
wp bakkuappu restore --file=<file>
```

---

# 🔌 For Other Plugins

Other plugins (for example Tegatai Secure) talk to Bakkuappu only through `Bakkuappu\Integration\Api`:

```php
if (class_exists('Bakkuappu\Integration\Api') && \Bakkuappu\Integration\Api::VERSION >= 1) {
    $status = \Bakkuappu\Integration\Api::status();               // read-only, no secrets or paths
    [$ok, $msg] = \Bakkuappu\Integration\Api::requestBackup('db', 'File quarantined', 'My Plugin');
}

// The same as a hook
do_action('bakkuappu_request_backup', 'db', 'File quarantined', 'My Plugin');

// Every finished job (also in the WP-CLI process that ran it)
add_action('bakkuappu_job_finished', function (array $job) { /* kind, status, summary, files ... */ });
```

- Only `db` and `incremental` backups can be requested, never a full files backup.
- A request is refused while a job runs, without a backup key, or within 10 minutes of the previous one.
- Restores are not part of the interface: they stay in Bakkuappu's admin page and WP-CLI.

---

# 📄 Backup File Format (v2 / v3)

```
"BKP2" | 0x02 (v2) or 0x03 (v3, post-quantum) | header length (4 bytes, big endian) | header (JSON)
| secretstream header (24 bytes)
| frames: 4-byte length | XChaCha20-Poly1305 chunk (last chunk: TAG_FINAL)
```

The JSON header contains `kind` (db/files), `created`, `site`, `mode` (symmetric/sealed/pq), `key_id`, `wrapped_key` (sealed only), `kem` and `kem_ct` (pq only), `compression` and the plugin version. A hash of the header is the additional data of every chunk, so any change to the header makes decryption fail.

File names: `<db|files>_<YYYY-MM-DD>_<HH-MM-SS UTC>[_schedule|_prerestore|_upload]_<random>.enc`, e.g. `db_2026-11-04_07-18-09_5afe1787c13e79f5.enc`

Backups from older Bakkuappu versions (format v1 and 1.0.0) can still be read.

---

# ⬆️ Upgrading from 2.0.3 or older

Up to 2.0.3, Bakkuappu used default paths one level above the WordPress directory. Since 2.0.4 there are no defaults outside WordPress. Before updating, add to `wp-config.php`:

```php
define('BAKKUAPPU_SECRETS_FILE', '/path/to/site/secrets/bakkuappu-secrets.php');
define('BAKKUAPPU_VAULT_PATH', '/path/to/site/bakkuappu_vault'); // keeps the existing vault
```

---

# 🔄 Updates

Until Bakkuappu is available on WordPress.org, updates come from the [GitHub releases](https://github.com/Suzu-chan1990/Bakkuappu/releases): WordPress shows them like any other plugin update (bundled Plugin Update Checker). The WordPress.org version will not contain the update checker.

> **Updating from 2.0.3 or older:** add the `wp-config.php` lines from [Upgrading](#️-upgrading-from-203-or-older) **before** you install the update, otherwise Bakkuappu no longer finds its keys and the old vault.

---

# 🗑️ Uninstall

Deleting the plugin removes its settings and the scheduled event. The vault (backups, job logs) and the secrets file are kept.

---

# 🛡️ Security

Please report security issues privately – see [SECURITY.md](SECURITY.md).

# 📜 License

GPLv2 or later – see [LICENSE](LICENSE).

Bundled: [paragonie/pqcrypto_compat](https://github.com/paragonie/pqcrypto_compat) in `lib/pqcrypto-compat` (ISC license, see its LICENSE file).
