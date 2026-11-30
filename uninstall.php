<?php
/**
 * Uninstall cleanup for iWorks.ie Security Headers & SSL.
 *
 * @package IWorksIE\SecurityHeaders
 */

defined( 'WP_UNINSTALL_PLUGIN' ) || exit;

require_once __DIR__ . '/src/Support/Installer.php';

\IWorksIE\SecurityHeaders\Support\Installer::uninstall();
