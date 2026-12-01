<?php
/**
 * Uninstall cleanup for Cokama Security Headers & SSL.
 *
 * @package Cokama\SecurityHeaders
 */

defined( 'WP_UNINSTALL_PLUGIN' ) || exit;

require_once __DIR__ . '/src/Support/Installer.php';

\Cokama\SecurityHeaders\Support\Installer::uninstall();
