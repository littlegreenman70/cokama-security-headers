# Progress

## 2026-11-29

- Repo: https://github.com/littlegreenman70/iworksie-security-headers
- Branch `claude/iworksie-security-headers-1.0.0` from main (README + LICENSE only).
- Scaffolded from the suite layout. Leftover `iwiesa` / `SecurityAudit` / `iwielc` / `iwiedc`: zero.
- First draft in src/. Next: composer install, lint, analyse, test, build, PR.
- PR https://github.com/littlegreenman70/iworksie-security-headers/pull/1 open, not merged.
- Local lint/analyse/test/build/Plugin Check 0/0 green on `bb45aa6`.
- Smoke jobs failed: grep of "Security Headers & SSL" vs HTML `&amp;` (job 141474366638, HTTP 200). Fixed `bin/smoke-test.sh` only.
- After that, all 10 CI jobs green on `db8a5da`. Browser AJAX was HTTP 403 `-1` because tools-core already owns `wp_ajax_{prefix}_run_check`. Renamed to `iwiesh_do_check`.

## 2026-11-30 (1.0.1 review fixes)

- Starting code-review fix pass on branch `claude/iworksie-security-headers-1.0.0` / PR #1.
- Live iworks.ie will not be touched. Target version 1.0.1. PHP 7.4.
- Fixes 1-17 plus docs: HSTS sanitiser, failed loopback, cert verify, sslverify true, smoke body grep, max-age=0 forget, CSP check row, HSTS HTTPS-only, admin login redirect, header validation, mixed content, CSP hosts, suggest-policy AJAX, autoload, JS i18n, saved notices, multisite uninstall.
- Local: composer lint, analyse, 23 unit tests, 16 integration tests (1 skipped off-multisite). PHPCompatibilityWP 7.4- clean.

## 2026-11-30 (1.2.19)

- Version aligned to 1.2.19 with the rest of the iWorks.ie suite. No functional changes.
- Added `== Screenshots ==` captions for wordpress.org assets.

## v1.2.20 Cokama rename (2026-12-01 Europe/Dublin)

- Renamed to Cokama Security Headers (`cokama-security-headers`, `COKAMA_SH_`, `cokama_sh_`).
- Shared core 1.3.0 (`cokama/tools-core`).
- Path helpers use WordPress directory APIs. Output escaped late.

## 2026-12-01 (Prompt 15 follow-up)

- Require tagged `cokama/tools-core` ^1.3 so CI can resolve the renamed core on GitHub main.

## Prompt 15: translation pass (2026-12-15)

- Every PHP, JS and user-facing literal wrapped with gettext functions using the literal `cokama-security-headers` domain, with `/* translators: */` comments and numbered placeholders where needed.
- `languages/cokama-security-headers.pot` regenerated after the core domain rewrite so it includes bundled core strings.
- Draft `de_DE`, `fr_FR`, `es_ES`, `it_IT`, `nl_NL` `.po`, `.mo` and JS `.json` files added; `bin/build-i18n.sh` and `bin/build.php` include `languages/` in builds.
- `bin/check-i18n.sh` added and wired into CI; readme changelog and translate.wordpress.org FAQ entry added under 1.2.21.
- Translation proof PHPUnit integration test added; quick targeted run passed. Next: nightly review (full PHPUnit, Playwright, screenshots, local smoke, Plugin Check, zip build, CI checks).
