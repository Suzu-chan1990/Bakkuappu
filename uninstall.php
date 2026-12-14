<?php
/**
 * Runs when Bakkuappu is deleted in the plugin list.
 *
 * Removes the settings and the scheduled event. The vault (backups and job logs) and the
 * secrets file are kept on purpose: deleting the plugin must never delete backups.
 */

if (!defined('WP_UNINSTALL_PLUGIN')) {
    exit;
}

delete_option('bakkuappu_settings');
wp_clear_scheduled_hook('bakkuappu_scheduled_backup');
wp_clear_scheduled_hook('bakkuappu_scheduled_incremental');
