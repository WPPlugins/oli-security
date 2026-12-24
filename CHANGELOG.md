# Changelog

Older releases are described in [`readme.txt`](readme.txt).

## 0.3.17

WordPress.org review of December 20, 2026 (review of 0.3.16).

- **Hosting passwordless sign-in compatibility removed** (the compatibility class and every reference): the class, its hooks, the setting, the admin checkbox, the bot protection exclusion, the activity log label, the readme FAQ and the related tests are gone. The private login address answers `wp-login.php` with the usual 404 again, and a session created by any other sign-in path is checked by the two-factor session enforcement like before.
- **Basic login sanitized on read** (`Olisec_Lockout::filter_app_password_request()`, `basic_login_exists()`): `PHP_AUTH_USER` is checked to be a string and sanitized with `sanitize_text_field()` when read. `get_user_by( 'login' )` receives `sanitize_user( ..., true )`, and `get_user_by( 'email' )` receives `sanitize_email()` checked with `is_email()`. The raw value is no longer passed to the email lookup.
- No database change (stays at 10).

## 0.3.16

WordPress.org review of December 14, 2026 (review of 0.3.14). Local only: not submitted, not pushed.

- **Basic login sanitized before lookup** (`Olisec_Lockout::filter_app_password_request()`, `basic_login_exists()`): `PHP_AUTH_USER` is checked to be a string, the login lookup uses `sanitize_user()` and the email lookup uses the raw value and then `sanitize_email()`. Previously the raw value went to `get_user_by()`, which is pluggable.
- **Executed script name sanitized** (`Olisec_Hide_Login::script_filename_basename()`): the basename of `SCRIPT_FILENAME` goes through `sanitize_file_name()`; a non-string value gives an empty name. Used by the registration-script check and the wp-admin check.
- **Password fields validated** (`Olisec_Password_Policy::posted_password()`): profile, reset and registration read `pass1` / `user_pass` only when the value is a string; an array counts as no password. Passwords are not sanitized, because sanitizing would change the password being checked.
- Tests: `tests/test-wporg-review-20261214.php`.
- No database change: the DB version stays at 10.

## 0.3.15

- **CSP report endpoint, flood protection** (`Olisec_Headers::early_gate()`, `receive_report()`, `oli-security.php`): on a Dimex test site, the CSP report POSTs sent by a browser saturated the server, because every report booted WordPress, the theme and the REST server, then read and wrote transients. Now, when the report endpoint is on:
  - An early gate runs when the plugin file loads, before the theme and the REST routing: a report whose announced `Content-Length` is over 8 KB, whose content type is not accepted, or whose IP (IPv6: its /64) already reached its per-minute cap, or when the site-wide per-minute cap is reached, gets an empty 204 and exit. Reads only, no write. The REST route applies the same checks again (real body size, content type, caps), for requests that carry no `Content-Length` or that reach the route another way.
  - Defaults: body 8192 bytes, 5 accepted reports per minute per IP, 20 per minute for the site, deduplication window 300 seconds, content types `application/csp-report`, `application/json`, `application/reports+json`. Previously: 10 per IP per hour and 30 per minute for the site, 64 KB body, no content type check.
  - Deduplication: directive (effective, else violated), blocked URI and document URI, without query string or fragment, stored once per window (fixed windows, the window number is part of the key).
  - The IP is hashed (HMAC of the IPv4 address or the IPv6 /64) in the counter key; no raw IP in the keys.
  - Counters are atomic: with a persistent object cache (Redis, Memcached), `wp_cache_add` + `wp_cache_incr`, no database access; without one, a single `UPDATE ... SET option_value = LAST_INSERT_ID(option_value + 1)` on a transient-shaped options row (autoload off, with a timeout row created the first time, so WordPress' expired-transient cleanup removes it). The 0.3.14 version read, then wrote, so simultaneous requests could all pass a limit that was still open. Measured on a private bench with 8 simultaneous connections and 200 reports from one IP: 0.3.14 stored 24 to 31 rows (its limits: 10 per IP per hour, 30 per minute), 0.3.15 stores 5 every time.
  - A report over a limit or a duplicate writes nothing. An accepted report costs two counter updates, one marker and one activity log row.
  - A body with none of the six fields stored (`document-uri`, `violated-directive`, `effective-directive`, `blocked-uri`, `disposition`, `status-code`) is dropped instead of being stored as an empty report.
- **New filter** `olisec_csp_report_limits` (array: `max_body`, `ip_per_minute`, `global_per_minute`, `dedupe_window`, `content_types`). Clamped: body 256 to 65536 bytes, 1 to 1000 per IP, 1 to 10000 for the site, window 0 (off) to one day.
- **Settings screen**: the help text under "CSP report endpoint" no longer says "at most 10 reports per IP address per hour"; it describes the new rules (`includes/admin/class-olisec-admin.php`). fr_CA and fr_FR updated, catalogs regenerated.
- No DB version change (stays at 10), no migration, the login address (slug) is untouched.
- Tests: `tests/test-headers.php` (default and clamped limits, per-IP cap and zero writes once over, site-wide cap, 200 reports from one IP store at most the cap with bounded writes, deduplication and its filter, oversized body, bad or missing content type, a body without known fields, early-gate reasons and route detection, gate off when the endpoint is off).
- Version 0.3.15 in the plugin header, `OLISEC_VERSION`, readme Stable tag; translation catalogs regenerated.

## 0.3.14

- **Bot protection, residual secret** (`Olisec_Antibot_Settings::sanitize()`, `Olisec_Antibot_Admin`): when a provider's site key is empty on save (and no constant sets it), its saved secret is cleared and a warning says so. A key saved without a site key (an option written by 0.3.13) shows a warning on the Bot protection screen. A Cloudflare test secret key (`1x`, `2x` or `3x` followed by zeros) typed into the form is refused, with an error, when `wp_get_environment_type()` is `production`; the screen warns about one already saved or set by a constant. Nothing changes on staging and development sites. Note: without the `WP_ENVIRONMENT_TYPE` constant (or environment variable), `wp_get_environment_type()` returns `production`, so a staging site that does not declare its environment is treated as production and a Cloudflare test secret key is refused there. Define `WP_ENVIRONMENT_TYPE` in `wp-config.php` (for example `staging`) or use the `olisec_antibot_environment_type` filter. New readme FAQ.
- **Bot protection, express payments (documentation)**: the bot protection of the WooCommerce checkout (`wc_checkout`) does not apply to express payment buttons (Stripe Express Checkout with Apple Pay or Google Pay, WooPayments, PayPal Payments), which skip the check by default, so the module does not protect against card testing. New readme FAQ ("Does the checkout bot protection stop card testing?") and a note next to the `wc_checkout` checkbox in the Bot protection tab; both recommend the payment gateway's own protections (for example Stripe Radar) and rate limiting at the gateway.
- Version 0.3.14 in the plugin header, `OLISEC_VERSION`, readme Stable tag; translation catalogs regenerated.

## 0.3.13

- **Bot protection** (`includes/antibot/`, `assets/js/antibot.js`, `assets/js/antibot-admin.js`, `assets/css/antibot.css`): new optional module, in a "Bot protection" tab. Cloudflare Turnstile by default, Google reCAPTCHA v2 or v3 as options, and a basic protection without keys (hidden field, minimum delay, signed single-use token). Why: stop bots on public forms without a separate plugin.
- **One switch per form**: wp-login.php login, registration and lost password; WooCommerce checkout (classic and block, Store API), account registration and lost password; Contact Form 7; Oli Contact Form; MailerLite custom forms. All off by default. Scripts load only on pages that show a protected form.
- **Keys**: encrypted with libsodium (`Olisec_Crypto`, context `antibot`), or read from the constants `OLISEC_TURNSTILE_*`, `OLISEC_RECAPTCHA_*` and `OLISEC_RECAPTCHA_V3_*`, which take priority. A secret key is never shown. Nothing is written to `wp-config.php` or under uploads.
- **Settings tab**: "Test the keys" button (secret key, then widget and server verification) and an eight-step setup guide.
- **Fail-open**: if the provider does not answer within 3 seconds, the form is accepted and an Activity log entry is written (`antibot_fail_open`). Refusals are logged (`antibot_blocked`, at most 30 entries per hour).
- **Express payments**: no exemption on a browser-sent value alone. The server first confirms a genuine checkout request (Store API route with a valid Store API nonce, or the classic checkout nonce) and a payment gateway that is registered and available for the cart. A dedicated express gateway skips the provider challenge. By default, a wallet payment (Apple Pay, Google Pay, PayPal) through Stripe, WooPayments or PayPal (`ppcp-gateway`) is never refused for lack of a token, on a product page, the cart or any page without a token field: a wallet flag inside that confirmed request is enough (`express_checkout_type`, `payment_request_type`, or a PayPal order id). Known limit: the flag is sent by the browser, so a bot that can build a real checkout request can imitate it; the gateway still has to authorise the payment. Strict mode, off by default: `add_filter( 'olisec_antibot_express_strict', '__return_true' )` requires the single-use signed token on those requests (no widget). Anything else gets the normal check. Filters: `olisec_antibot_express_strict`, `olisec_antibot_express_flag_gateway_ids`, `olisec_antibot_express_mode`, `olisec_antibot_available_gateway_ids`; `olisec_antibot_skip_express_payments` set to false checks every checkout.
- **Single-use time token**: format `timestamp.random.signature`, recorded as used when a check passes (atomic with a persistent object cache, a transient otherwise) and valid for two hours by default (`olisec_antibot_token_max_age`). A refused submission does not use it up. The script asks for a new token after each submission, on old cached pages, and before a long-open page expires.
- **Hook points**: one `require` line in `oli-security.php`, the `olisec_admin_tabs` filter and the `olisec_admin_render_tab_{tab}` action in `class-olisec-admin.php`, three Activity log events, option `olisec_antibot` removed on uninstall.
- **Hide login** (`includes/class-olisec-hide-login.php`): the account address given to logged-out visitors in `wcSettings.wpLoginUrl` now goes through the TranslatePress URL converter for the current language (for example `/en/my-account/` instead of `/en/mon-compte/`). No change without TranslatePress or for a signed-in user. Test: `tests/test-hide-login-translatepress.php` (simulated TranslatePress).
- **Translations**: template (.pot) regenerated, `fr_CA` and `fr_FR` completed (1064 strings each, including the strings of the previous 0.3.10 to 0.3.12 changes that were still untranslated); `tests/test-i18n-catalogs.php` checks that no string is left untranslated and that placeholders match.
- **readme.txt**: Cloudflare Turnstile and Google reCAPTCHA in External services (what is sent, when, links), two FAQ entries on the module; the Description stays under the 2500-word limit. Form identifiers are no longer translated at load time (`form_ids()`), which avoids the "translation loading triggered too early" notice.
- **Tests**: `tests/test-antibot.php` (56 tests, provider answers simulated) and `tests/js-antibot.test.js` (9 jsdom tests).
- **French refusal messages** (`oli-security.php`): the bundled `fr_CA` and `fr_FR` translations are now found by WordPress. The plugin registers its `languages/` folder in the WordPress textdomain registry, without `load_plugin_textdomain()` and without a "Domain Path" header (the wordpress.org package does not ship `languages/`). Before, the anti-bot refusal messages stayed in English on French pages, including TranslatePress `/fr/` pages. Language packs in `wp-content/languages/plugins` keep precedence. Test: `tests/test-antibot-i18n-messages.php`.

### Module roadmap

1. Official filter in Oli Contact Form to replace the pre-processing check.
2. Simple statistics of refused submissions per form in the tab.
3. Per-IP throttling of the token route used by the basic protection.
4. Browser QA of every form on a staging site with Cloudflare's public test keys.

### WordPress.org review of 2026-12-08

- `Olisec_Key_Setup` no longer writes, copies, stages or locks anything: no copy of `wp-config.php` and no PHP code under uploads, no direct overwrite of `wp-config.php` (so no risk of a truncated file). The Overview screen shows a `define( 'OLISEC_ENCRYPTION_KEY', … )` line once (POST, nonce, `manage_options`, current password or two-factor code, no-cache page, nothing stored; the activity log records only that the line was shown). After the administrator adds it by hand, "Re-encrypt the codes now" (`admin_post_olisec_rekey_secrets`) re-encrypts the TOTP secrets with the new key. `install()` is kept for the wizard and only re-encrypts.
- New `Olisec_Paths`: core directory resolved from the file of the core class `WP`, plugins directory from `plugin_dir_path( OLISEC_FILE )` (symlinks via `$wp_plugin_paths`, filter `olisec_plugins_dir`), `wp-config.php` located read-only for the file scanner. No more `ABSPATH`, `WP_PLUGIN_DIR` or `WPINC` paths in the plugin (only the `defined( 'ABSPATH' )` guards remain).
- Metadata: Office packages are cleaned in a `wp_tempnam()` file, refused if that file is inside uploads or the site folder, and deleted in `finally`.
- CI fixes (no change to the version number):
  - `Olisec_Installer::maybe_upgrade()` creates the tables first. The legacy range migration writes to the activity log, so a site that never ran the activation hook (files copied in, WP-CLI, the test suite on an empty database) got a "table `…olisec_log` doesn't exist" database error at boot.
  - `Olisec_Metadata::backup_dir( false )` returns the path of the batch backup folder, as documented, even when the protected `uploads/oli-security/` folder does not exist yet. It still creates nothing (new `Olisec_Storage::planned_dir()`). It used to return a `WP_Error` in that case. `backup_dir_is_web_accessible()` stays false while the folder does not exist.
  - Tests: the batch backup tests (`test_purge_and_uninstall_preserve_unrelated_parent_files`, `test_lossless_jpeg_drops_exif_keeps_file_valid`, the upload and unguessable-name checks) now look in the folder where backups really go, `uploads/oli-security/`, not in the temporary folder that stands for a location recorded by an older version. `test_backup_dir_lazy_no_create_when_disabled_path` uses its own empty uploads folder, so it no longer depends on the tests that ran before it.
  - Tests: the key setup page is compared once its HTML entities are decoded. WordPress 7 writes the apostrophes as `&#39;` where older versions wrote `&#039;`; the page itself is unchanged. PHPCS: single quotes in that test.
- Lockout fix (found on a staging site protected by htpasswd, 2026-12-10): a REST request with an `Authorization: Basic` header (a staging htpasswd, a scanner) is read by WordPress as an application password and answered with `invalid_username`. Oli Security counted that as a failed login. Anyone who sent fake Basic headers with an administrator's login could therefore lock that account from any number of IP addresses, because the username counter adds up all addresses.
  - `Olisec_Lockout::on_app_password_failed()` now counts only `incorrect_password` (a wrong password for an account that exists). Unknown logins and emails (`invalid_username`, `invalid_email`), disabled application passwords and locked or banned requests are not counted.
  - Those failures count toward the IP lockout only. The username is no longer recorded, so application password failures never add up toward a username lockout. Wrong passwords on wp-login.php, XML-RPC and the two-factor step still count toward it, with the same thresholds (5 per IP, 10 per username by default).
  - Double counting removed: one application password failure per request (WordPress fires `application_password_failed_authentication` again each time something clears the cached anonymous user and resolves it again), and none on XML-RPC, where the failed login is already counted through `wp_login_failed` (each bad XML-RPC login used to add two failures).
  - `Olisec_Lockout::filter_app_password_request()` treats a Basic login that is not a WordPress account (not a login, not an email) as an anonymous request instead of an application password attempt. Core answered 401 `invalid_username` to those requests even on public routes: with the staging htpasswd, the browser's `POST /wp-json/oli-consent/v1/log` and CSP reports were refused. Existing accounts are unchanged (`incorrect_password` 401, counted for the IP). Protected routes still refuse anonymous visitors.
  - Application password authentication now depends on the IP lockout only (`app_password_errors()`, `filter_app_password_request()`): a username lockout, which failed logins on XML-RPC or wp-login.php can still set, no longer refuses a client that holds a valid application password. The remote lockout of an account through failed XML-RPC or wp-login.php logins is not closed by this fix (limited by the 60-minute cap, the trusted-device cookie and the allowlist); XML-RPC can be limited or turned off under Hardening.
  - Measured on real HTTP requests (WordPress 6.8 and 7.1.5): before the fix a REST request with a wrong Basic password added two rows (core resolves the user twice: `wp_validate_application_password()` runs again after `rest_cookie_check_errors()`), more with plugins that resolve the user again (WooCommerce, TranslatePress): the IP was locked after one or two requests and the username after five. Now one row per request. The guard is keyed by the request time and also cleared on `shutdown`, so a persistent PHP worker does not carry it to the next request.
  - The unknown-login shortcut (`basic_login_exists()`) runs before the lockout setting is read, on purpose: core's 401 `invalid_username` on public routes does not depend on lockouts.
  - A WooCommerce key sent in a Basic header (`ck_...` as the login) is not an account either: it is no longer counted toward the IP lockout and WooCommerce keeps its own error. Integrations that send their WooCommerce keys in the request URL are not affected.
  - Accepted behaviour: unknown Basic logins are no longer limited. Before, an address probing logins that do not exist was locked after two or three requests, mainly because unknown logins (`invalid_username`) were counted as failures; the double count only made the lockout faster; now it can probe without limit, as on WordPress without this plugin, and no separate counter is added. Probing an existing login still costs 5 failures per window and per IP.
  - `on_login_success()` no longer clears `app_password` rows by username: they are recorded without a username.
  - Checked, no change: a lockout does not end a session that is already open, and a REST request authenticated by cookie and nonce is not refused because of a stray Basic header.
  - Tests: `tests/test-lockout-app-password.php` (user resolved again during authentication, request guard across requests, 20-login XML-RPC multicall, lockout disabled, application passwords and the IP lockout only).

## 0.3.12

- The private login address no longer appears in the HTML of WooCommerce pages. WooCommerce Blocks fills `wcSettings.wpLoginUrl` with `wp_login_url()` for every visitor, on any page that loads its `wc-settings` script (cart, block checkout, and product pages when another plugin such as an express checkout button loads that script). With the private login address on, that value was the private address. WooCommerce overwrites the value after its own `woocommerce_shared_settings` filter, so that filter cannot be used.
- When `wp_login_url()` is called from WooCommerce's asset data registry (read from the nearest 12 stack frames, only for a logged-out visitor on the front end), the login URL filter now returns the WooCommerce account page address in the visitor's language, or the home page when there is no account page. The checkout and Customer Account blocks use the account page address first and only use `wpLoginUrl` as a fallback, so nothing changes on screen. If the stack cannot be recognised, the previous behaviour applies.
- Unchanged: signed-in users, wp-admin, WP-CLI, every other caller of `wp_login_url()` and the private address itself. The slug is not changed.
- New `olisec_hide_login_public_login_url` filter and `OLISEC_WC_LOGIN_URL_FIX` constant (a temporary must-use file can detect it and turn itself off).

## 0.3.11

- WordPress.org review (pre-review of 2026-12-04): temporary copy of `wp-config.php` in the protected folder `wp_upload_dir()/oli-security/`, deleted at the end of the request (the staged new contents too, no temporary file beside `wp-config.php`); key-setup lock in the same folder; batch metadata backups in that folder (older backups outside uploads stay restorable); `sanitize_callback` declared in `register_setting()`; admin notices limited to the plugin screen and dismissible; external services (Have I Been Pwned, WordPress.org checksums) documented in the readme; translation files excluded from the wordpress.org package and `load_plugin_textdomain()` removed; form input sanitized; Description kept within the WordPress.org section limit.

## 0.3.10

- WP-CLI commands work again when the private login address or two-factor authentication is on. Since WP-CLI 3.0, commands such as `wp plugin list`, `wp plugin verify-checksums` or updates run in an emulated admin context: WP-CLI defines `WP_ADMIN`, signs in the first administrator with a session of its own and destroys that session at shutdown. Two-factor session enforcement closed that session as one that never passed the second step, the command became a logged-out admin request, and the private login address answered with its 404 page instead of the command's output.
- Web requests are unchanged: `wp-login.php` and a logged-out `wp-admin` are still 404 while the private address is on, and a browser session that skipped the second step is still closed and logged. A web request can never run under the CLI SAPI.
- New `olisec_is_cli` filter (used by the test suite).


## 0.3.9


## 0.3.8

- The dashboard no longer shows a notice when file and lockout alerts use the site administration email. Alerts still go to that address when that mode is selected. The File changes screen still lets you choose no email, the administration email, or a recipient list.

## 0.3.7

- The missing encryption key never appears as an admin notice on any screen. The information stays on the Overview screen of the plugin as one collapsed line that opens the same explanation and the button that creates the key. Site Health still reports it.
- The code of the old key notice is removed: its dismiss handler, its options and its per-user flag. Activation no longer stores a "pending" flag for it. Settings and user flags left by older versions are harmless and are removed on uninstall.
- Two-factor keeps working with no dedicated key: secrets stay encrypted with a key derived from the WordPress salts and are re-encrypted when a key is added later. Tests cover this.

## 0.3.6

- The comparison of approved packages with the official wordpress.org checksums, announced for 0.3.6, is not in this release.

## 0.3.5

- `wp oli-security expect` records a one-use installation before a deployment. A matching WP-CLI install of that plugin or theme is added to the baseline, logged, and not emailed. An install from the dashboard, a different slug, an expired expectation, or a second install still alerts. Recording the expectation after the install does not accept it. Updating a package that is already installed is unchanged.
- The File changes screen has an Approved plugins and themes list. A slug on that list is accepted with no email only when the package is downloaded from wordpress.org. The Author header is not read. Adding or removing a slug needs the settings capability, a nonce, and the current password (a two-factor code is accepted while two-factor is on). Each installed package has Accept, and Always trust.
- The new-package email links to the File changes screen with the words Review and accept. The link has no token and does not accept the installation.
- The activity log uses the singular when one upload executable was left open after the baseline was recreated.
- The readme description is shorter. The same detail is in its own sections.
- The missing encryption key is no longer a notice on every admin screen. On the Overview screen, an administrator can create `OLISEC_ENCRYPTION_KEY` in `wp-config.php`. The button is a POST with a nonce and the current password (a two-factor code is accepted while two-factor is on). Stored authenticator secrets are re-encrypted with that key in the same request. The key is never shown, logged or emailed. If `wp-config.php` cannot be written, the screen shows the WP-CLI steps instead. Two installs cannot write the file at the same time, and a failed write does not replace a `wp-config.php` that changed in the meantime.
- A real HTTP REST request from an account that still has to set up two-factor is refused. An internal `rest_do_request()` (a WooCommerce webhook payload, cron, or Action Scheduler) is not.
- Two-factor authentication is required only for roles that are checked. It is not inferred from capabilities, and the saved role list is left as it is. A grace period that already started for another role is removed on the next load and when settings are saved, without an email, and the activity log records it. A WooCommerce REST key is exempt only after WooCommerce has validated it, and only on `/wc/` routes. A cookie, an application password, or a `consumer_key` parameter is not exempt. The key's read or write permission still applies.
- While the private address is on, the login form is served after `init`, so password reset keeps working. A lost-password URL that is not `wp-login.php` (for example WooCommerce My Account) is left as it is. The activity log and its CSV export show the slug with the middle hidden, including older entries.
- The two-factor on/off email uses the alert recipients setting, even when scheduled scanning is off. It is never sent to the site administration email unless that mode is chosen.
- Prévu 0.3.6 : comparaison aux checksums officiels wordpress.org pour les paquets approuvés.

## 0.3.4

- Sites that already had a file baseline before 0.3.3 did not store `olisec_baseline_initialized`. Upgrading, or the next scan, now stores that option when the baseline table is not empty, and sends no email for that step. If the table is emptied afterwards, the next scan still emails that the baseline was recreated, and executable files in uploads stay open until an administrator accepts them.
- The recreated-baseline email asks you to review the files, and links to the File changes screen, only when it lists an executable file in uploads.

## 0.3.3

- The first file scan records files already on disk and sends no alert, except an executable file in uploads that is not an empty or comment-only `index.php` or a `.htaccess` that only denies access. The activity log records “Baseline created”. The option `olisec_baseline_initialized` is kept when the baseline table is emptied. A later empty table rebuilds the baseline and emails the alert recipients that it was recreated. Those upload files stay open findings until an administrator accepts them.
- An empty `index.php`, or one that PHP’s tokenizer accepts as only a full `<?php` tag (any case), comments and whitespace, is not reported. Short tags (`<?`, `<?=`) are not. A comment ended by a carriage return is handled the same way as one ended by a line feed. A `.htaccess` that only denies access is not reported either. The check reads the file (4 KB at most) and does not trust the folder name. PHP that can run, inline HTML, a closing tag, or any other Apache directive (`AddHandler`, `php_value`, …), is still reported.
- An alert-recipient line that is not an email address is rejected and shown in a settings notice. It is not rewritten into a different address.
- Lockout notifications use the same recipients as file alerts (`scan_alert_mode` and `scan_recipients` in `olisec_settings`). A new install with no migration preset keeps the site administration email, and the dashboard shows a notice while that choice is active. The `olisec_migration_preset` filter can store `scan_alert_mode=custom` and `scan_recipients` on activation or upgrade. An empty custom list is not replaced with the administration email. The plugin contains no recipient address.

## 0.3.2

- A trusted-proxy or allowlist entry added with force is part of the signature used by Site Health "Mark as seen". Acknowledging the current set hides that line. Adding another forced entry brings the Site Health line and the admin notice back. When the outstanding set is only forced entries, the Site Health label says those ranges changed since the last review. Each forced add and remove is written to the activity log with the person, the time, the source (WP-CLI or the dashboard) and the CIDR.
- The custom login screen no longer logs "Undefined variable $user_login" from wp-login.php. The globals that file expects are initialized in global scope before it is included.
