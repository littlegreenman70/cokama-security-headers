# Decisions

| Date (Europe/Dublin) | Decision | Reason |
|----------------------|----------|--------|
| 2026-12-01 | Rename to Cokama Security Headers 1.2.21 (`cokama-security-headers`). | wordpress.org pending review: iWorks.ie overlaps another publisher. |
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
| 2026-11-30 | HSTS is rebuilt from parsed directives only; preload is dropped; max-age is capped at 31536000 | Pasting `Preload` used to store and send it. |
| 2026-11-30 | A failed fetch grades every row from that URL as Couldn't test | Empty headers were looking like Missing and leaks like Good. |
| 2026-11-30 | Certificate check verifies the peer first, then reconnects unverified only to read dates | A self-signed cert must not grade Good. The second connection sends no data. |
| 2026-11-30 | Settings option autoloads | Sender reads it on every front-end request. |
| 2026-11-30 | Enforcing CSP is check-only | Sending a first-guess CSP can blank the front end. Report-Only is still sendable. |
| 2026-11-30 | HSTS warning stays under the field at all times | Visible before a long max-age is saved, not only after. Save still adds an admin notice when max-age is over 1 day or includeSubDomains is on. |
| 2026-11-30 | get_sites number 0 | WordPress treats 0 as no LIMIT, so every site is visited on network activate and uninstall. |
| 2026-11-30 | Smoke AJAX nonce comes from `iwieshAdmin` on the admin page | Logged-in nonces include the cookie session token. A WP-CLI nonce is a different session. A greedy `"nonce"` grep can pick WordPress's REST nonce instead and return HTTP 403. |
| 2026-11-30 | Bump plugin and `Installer::VERSION` to 1.2.19 | Align with the suite. No functional changes. |

## Prompt 15: translation pass (2026-12-15)

- Shipped draft translations for de_DE, fr_FR, es_ES, it_IT and nl_NL; Irish (ga_IE) excluded for v1. Every .po header carries `X-Generator: Cokama draft` and a translator comment asking for a native speaker review.
- Core text domain is the literal `cokama-tools-core` in `cokama-tools-core` source; the build/Strauss post-step rewrites it to the plugin slug in bundled `vendor-prefixed`, so the plugin POT includes core strings and core strings translate under the plugin domain.
- Free wordpress.org plugins do not call `load_plugin_textdomain()`; `Domain Path: /languages` is kept. JavaScript uses `wp.i18n`, `wp_set_script_translations()` and `wp i18n make-json --no-purge`.
- `bin/check-i18n.sh` skips `build/` artifacts so prebuilt bundles are not scanned as source.
- Version stays 1.2.21, Stable tag unchanged. No zip built or replaced, no SVN commit and no wordpress.org submission in this prompt.
