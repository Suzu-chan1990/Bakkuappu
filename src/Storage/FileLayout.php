<?php
declare(strict_types=1);

namespace Bakkuappu\Storage;

use RuntimeException;

/**
 * Which folders the files backup covers.
 *
 * Normally everything lives in wp-content: then the archive holds wp-content itself, exactly
 * as before ("single" layout, no layout entry in the backup header).
 *
 * Sites can move folders out of wp-content (WP_PLUGIN_DIR, WPMU_PLUGIN_DIR, UPLOADS /
 * upload_path, e.g. plugins in <docroot>/puraguin and uploads in <docroot>/appurodo). Then the
 * archive is made from the nearest common parent folder and holds each folder by its relative
 * path ("multi" layout); the list goes into the authenticated backup header, so a restore
 * writes every folder back to its place.
 */
final class FileLayout
{
    /**
     * Folders of this site (real paths, existing ones only), wp-content first.
     *
     * @return array<string,string> label => absolute path
     */
    public static function folders(): array
    {
        $candidates = ['wp-content' => WP_CONTENT_DIR];
        if (defined('WP_PLUGIN_DIR')) $candidates['plugins'] = WP_PLUGIN_DIR;
        if (defined('WPMU_PLUGIN_DIR')) $candidates['mu-plugins'] = WPMU_PLUGIN_DIR;
        if (function_exists('wp_upload_dir')) {
            $uploads = wp_upload_dir(null, false);
            if (!empty($uploads['basedir'])) $candidates['uploads'] = (string) $uploads['basedir'];
        }
        $out = [];
        foreach ($candidates as $label => $path) {
            $real = @realpath((string) $path);
            if ($real !== false && is_dir($real)) $out[$label] = self::norm($real);
        }
        return $out;
    }

    /**
     * Archive layout for this site.
     *
     * @return array{root:string,members:list<string>,multi:bool}
     */
    public static function current(): array
    {
        $folders = self::folders();
        $content = $folders['wp-content'] ?? self::norm(WP_CONTENT_DIR);

        // Folders that are not inside wp-content (or inside each other)
        $tops = [$content];
        foreach ($folders as $path) {
            if (self::inside($path, $content)) continue;
            $tops[] = $path;
        }
        $tops = array_values(array_unique($tops));
        $tops = array_values(array_filter($tops, static function (string $p) use ($tops): bool {
            foreach ($tops as $other) {
                if ($other !== $p && self::inside($p, $other)) return false;
            }
            return true;
        }));

        if (count($tops) === 1) {
            return ['root' => $content, 'members' => ['.'], 'multi' => false];
        }

        $root = self::commonParent($tops);
        $members = array_map(static fn (string $p): string => './' . self::rel($p, $root), $tops);
        sort($members);
        return ['root' => $root, 'members' => $members, 'multi' => true];
    }

    /**
     * Folder where a backup with the given header has to be extracted. Old backups and
     * single-layout backups go into wp-content; multi-layout backups need the same folder
     * structure on this site.
     *
     * @param array<string,mixed> $header
     * @return array{root:string,members:list<string>}
     */
    public static function restoreTarget(array $header): array
    {
        $saved = $header['layout']['members'] ?? null;
        if (!is_array($saved) || $saved === []) {
            return ['root' => self::norm(WP_CONTENT_DIR), 'members' => ['.']];
        }
        $now = self::current();
        $savedSorted = array_map('strval', $saved);
        sort($savedSorted);
        if (!$now['multi'] || $now['members'] !== $savedSorted) {
            // phpcs:ignore WordPress.Security.EscapeOutput.ExceptionNotEscaped -- exception text, escaped where it is shown (esc_html in the admin, plain text in WP-CLI)
            throw new RuntimeException('The backup holds the folders ' . implode(', ', $savedSorted) . ', but this site uses ' . implode(', ', $now['members']) . ' (relative to ' . $now['root'] . '). Extract it by hand with "wp bakkuappu decrypt".');
        }
        return ['root' => $now['root'], 'members' => $now['members']];
    }

    /**
     * Exclusion patterns are written relative to wp-content. In the multi layout, patterns
     * that start with "./" are moved below the wp-content folder; patterns without a leading
     * "./" (e.g. "*.log", "cache") match everywhere as before.
     *
     * @param list<string> $excludes
     * @param array{root:string,members:list<string>,multi:bool} $layout
     * @return list<string>
     */
    public static function excludes(array $excludes, array $layout): array
    {
        if (!$layout['multi']) return $excludes;
        $content = self::norm((string) (@realpath(WP_CONTENT_DIR) ?: WP_CONTENT_DIR));
        $prefix = './' . self::rel($content, $layout['root']);
        return array_map(static fn (string $ex): string => str_starts_with($ex, './') ? $prefix . substr($ex, 1) : $ex, $excludes);
    }

    /**
     * @param array{root:string,members:list<string>} $layout
     * @return list<string> absolute paths of the archived folders
     */
    public static function paths(array $layout): array
    {
        return array_map(static fn (string $m): string => $m === '.' ? $layout['root'] : rtrim($layout['root'], '/') . '/' . substr($m, 2), $layout['members']);
    }

    /** $path relative to its parent folder $root (no leading slash). */
    private static function rel(string $path, string $root): string
    {
        return ltrim(substr($path, strlen(rtrim($root, '/'))), '/');
    }

    private static function norm(string $path): string
    {
        return rtrim(str_replace('\\', '/', $path), '/');
    }

    private static function inside(string $path, string $parent): bool
    {
        return $path === $parent || str_starts_with($path . '/', $parent . '/');
    }

    /**
     * @param list<string> $paths
     */
    private static function commonParent(array $paths): string
    {
        $parts = array_map(static fn (string $p): array => explode('/', $p), $paths);
        $common = [];
        foreach ($parts[0] as $i => $segment) {
            foreach ($parts as $p) {
                if (($p[$i] ?? null) !== $segment) break 2;
            }
            $common[] = $segment;
        }
        $root = implode('/', $common);
        // A folder can never be its own parent here (they are not nested), so $root is above all
        return $root === '' ? '/' : $root;
    }
}
