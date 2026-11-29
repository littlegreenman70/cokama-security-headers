# Decisions

| Date (Europe/Dublin) | Decision | Reason |
|----------------------|----------|--------|
| 2026-11-29 | Prefix `iwiesh` / `IWIESH`, namespace `IWorksIE\SecurityHeaders` | Prompt 12. |
| 2026-11-29 | Never send `preload` on HSTS | It is very hard to undo. Sanitiser strips the token if pasted. |
| 2026-11-29 | No `.htaccess` or server config in 1.0.0 | Deactivating the plugin must stop every header it sends. |
| 2026-11-29 | CSP only as Report-Only in 1.0.0 | Enforcing CSP from a first guess can blank the front end. |
| 2026-11-29 | Checks use `wp_remote_get` (not `wp_safe_remote_get`) | The target is the site itself; safe-remote blocks loopback. |
| 2026-11-29 | Capability is `manage_options` even on multisite | Prompt: every screen and AJAX handler checks `manage_options`; works per site. |
| 2026-11-29 | Rate link still points at wordpress.org/plugins/iworksie-security-headers/ | Matches the rest of the suite footer. Not submitted from this work. |
| 2026-11-29 | Tested up to 7.1 | Latest WordPress tag is 7.1.5. |
| 2026-11-29 | Network activation runs install for each site | Version option and default settings only; installing still sends nothing. |
| 2026-11-29 | Smoke test greps "Security Headers" not "Security Headers & SSL" | The page title is `esc_html()`'d, so the HTML has `&amp;`. Job 141474366638 failed on HTTP 200 because of that grep. Plugin output is unchanged. |
| 2026-11-29 | AJAX action is `iwiesh_do_check`, not `iwiesh_run_check` | tools-core already registers `wp_ajax_{prefix}_run_check` and verifies nonce `{prefix}_checks`. Using the same action made the core handler die with HTTP 403 `-1` before ours ran. |
