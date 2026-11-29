=== iWorks.ie Security Headers & SSL ===
Contributors: littlegreenman
Tags: security, headers, hsts, csp, ssl
Requires at least: 6.5
Tested up to: 7.1
Requires PHP: 7.4
Stable tag: 1.0.0
License: GPLv2 or later
License URI: https://www.gnu.org/licenses/gpl-2.0.html

Checks your site's HTTP security headers and HTTPS setup, and can set the missing ones from WordPress.

== Description ==

iWorks.ie Security Headers & SSL checks the HTTP security headers on your home page, login page and admin, explains each in plain English, and can send the missing ones from WordPress.

**Nothing locked, no Pro version.** The full checker is in this plugin.

Installing it changes nothing. Each header is switched on by you. HSTS starts at max-age=300 with no includeSubDomains and no preload. CSP is offered in Report-Only. The plugin never writes .htaccess. Deactivating it stops every header it sends.

= What it checks =

* Strict-Transport-Security, Content-Security-Policy (and Report-Only), X-Content-Type-Options, X-Frame-Options / CSP frame-ancestors, Referrer-Policy, Permissions-Policy, Cross-Origin-Opener-Policy
* X-Powered-By and Server version leaks
* HTTPS on Home and Site URL, HTTP to HTTPS redirects (including the www twin), certificate dates, and mixed content on the home page

If a check cannot run (loopback blocked, OpenSSL missing, timeout), it shows Couldn't test with the reason. That is never shown as a pass.

More free plugins and help from iWorks: https://iworks.ie/wp-tools/

== Installation ==

1. Upload the `iworksie-security-headers` folder to `/wp-content/plugins/`, or install the zip from Plugins → Add New.
2. Activate the plugin.
3. Open **iWorks Tools → Security Headers**, run the check, then switch on only the headers you want.

== Frequently Asked Questions ==

= Does installing it change my headers? =

No. Every header starts off.

= Does this plugin contact other sites? =

No. It only requests your own site (home, login and admin) and, for the certificate check, opens a TLS connection to your own host.

= Why is preload not offered? =

HSTS preload is very hard to undo. This plugin will not add it in 1.0.0.

= Nothing locked, no Pro version? =

Yes. There is no paid upgrade inside this plugin.

== Changelog ==

= 1.0.0 =
* First public release.

== Upgrade Notice ==

= 1.0.0 =
First public release.
