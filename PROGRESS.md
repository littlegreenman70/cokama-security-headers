# Progress

## 2026-11-29

- Repo: https://github.com/littlegreenman70/iworksie-security-headers
- Branch `claude/iworksie-security-headers-1.0.0` from main (README + LICENSE only).
- Scaffolded from the suite layout. Leftover `iwiesa` / `SecurityAudit` / `iwielc` / `iwiedc`: zero.
- SH1–SH8 drafted in src/. Next: composer install, lint, analyse, test, build, PR.
- PR https://github.com/littlegreenman70/iworksie-security-headers/pull/1 open, not merged.
- Local lint/analyse/test/build/Plugin Check 0/0 green on `bb45aa6`.
- Smoke jobs failed: grep of "Security Headers & SSL" vs HTML `&amp;` (job 141474366638, HTTP 200). Fixed `bin/smoke-test.sh` only.
- After that, all 10 CI jobs green on `db8a5da`. Browser AJAX was HTTP 403 `-1` because tools-core already owns `wp_ajax_{prefix}_run_check`. Renamed to `iwiesh_do_check`.
