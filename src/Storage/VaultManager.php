<?php
declare(strict_types=1);

namespace Bakkuappu\Storage;

use RuntimeException;

/**
 * Manages the storage location of the backups (the vault).
 */
readonly class VaultManager
{
    /**
     * Vault directory:
     *  1. BAKKUAPPU_VAULT_PATH from wp-config.php (recommended: a folder outside the web root)
     *  2. otherwise uploads/bakkuappu, protected against web access (see ensureVaultExists())
     * There is no default outside the WordPress folders: whether a folder lies outside the web
     * root depends on the server, so the administrator chooses it.
     */
    public function getVaultPath(): string
    {
        if (defined('BAKKUAPPU_VAULT_PATH') && is_string(BAKKUAPPU_VAULT_PATH) && trim(BAKKUAPPU_VAULT_PATH) !== '') {
            return rtrim(trim(BAKKUAPPU_VAULT_PATH), '/\\');
        }
        $uploads = wp_upload_dir(null, false);
        return rtrim((string) $uploads['basedir'], '/\\') . DIRECTORY_SEPARATOR . 'bakkuappu';
    }

    /** True when the vault path comes from BAKKUAPPU_VAULT_PATH. */
    public static function isConfigured(): bool
    {
        return defined('BAKKUAPPU_VAULT_PATH') && is_string(BAKKUAPPU_VAULT_PATH) && trim(BAKKUAPPU_VAULT_PATH) !== '';
    }

    /**
     * True when the vault lies inside the WordPress directory and could be served by the web server.
     */
    public function isInsideWebRoot(?string $path = null): bool
    {
        $path = rtrim(str_replace('\\', '/', $path ?? $this->getVaultPath()), '/') . '/';
        $root = rtrim(str_replace('\\', '/', ABSPATH), '/') . '/';
        $content = rtrim(str_replace('\\', '/', WP_CONTENT_DIR), '/') . '/';
        return str_starts_with($path, $root) || str_starts_with($path, $content);
    }

    public function ensureVaultExists(): string
    {
        $path = $this->getVaultPath();

        if (!is_dir($path)) {
            // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_mkdir -- backup engine: chunked encrypted streams, atomic rename and restrictive permissions are not possible with WP_Filesystem
            if (!mkdir($path, 0750, true) && !is_dir($path)) {
                // phpcs:ignore WordPress.Security.EscapeOutput.ExceptionNotEscaped -- exception text, escaped where it is shown (esc_html in the admin, plain text in WP-CLI)
                throw new RuntimeException('Vault directory could not be created: ' . $path);
            }
        }
        if (!wp_is_writable($path)) {
            // phpcs:ignore WordPress.Security.EscapeOutput.ExceptionNotEscaped -- exception text, escaped where it is shown (esc_html in the admin, plain text in WP-CLI)
            throw new RuntimeException('Vault directory is not writable: ' . $path);
        }

        // Safety net for a vault inside the web root (default: uploads/bakkuappu). Apache 2.2 and
        // 2.4 syntax; nginx ignores .htaccess, therefore the file names also contain a random part
        // and the admin shows the matching nginx rule.
        $htaccess = $path . DIRECTORY_SEPARATOR . '.htaccess';
        if (!file_exists($htaccess)) {
            file_put_contents($htaccess, "<IfModule mod_authz_core.c>\n    Require all denied\n</IfModule>\n<IfModule !mod_authz_core.c>\n    Order allow,deny\n    Deny from all\n</IfModule>\n");
        }

        $index = $path . DIRECTORY_SEPARATOR . 'index.html';
        if (!file_exists($index)) {
            file_put_contents($index, '');
        }

        return $path;
    }
}
