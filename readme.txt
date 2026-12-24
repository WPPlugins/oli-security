=== Oli Security & 2FA ===
Contributors: bigrat95
Tags: two-factor, 2fa, security, login, headers
Requires at least: 6.4
Tested up to: 7.2
Requires PHP: 7.4
Stable tag: 0.3.17
License: GPL-2.0-or-later
License URI: https://www.gnu.org/licenses/gpl-2.0.html

Two-factor auth, custom login URL, password policy, permanent bans, login limits, headers, file monitoring, metadata strip and hardening.

== Description ==

Oli Security & 2FA covers the application-level protections that a managed host's server firewall, malware scanning and backups do not: who can log in, what changed on disk, and what happened in the dashboard. Everything runs inside WordPress. Outbound checks (official core checksums, optional Have I Been Pwned) are off by default. There is no paid version and no telemetry.

The same detail is in the sections below: two-factor authentication, login security, the password policy, file change detection, the activity log, hardening, security headers, external services, media metadata, the user audit, and notes for developers and agencies.

== Two-factor authentication ==

* Authenticator apps (TOTP, RFC 6238). The QR code is generated locally; the secret never leaves your site.
* Ten single-use backup codes, stored as password hashes, with one-click regeneration.
* Adding or removing a method, generating new backup codes, or changing the account email or password asks for a current second factor, so an open session alone cannot weaken the account. The REST API and a changed email address are described in the FAQ.
* Backup codes only exist alongside an authenticator app or email codes. Each email code only works for what it was sent for (login, confirming a change, or late setup).
* Optional email codes (off by default). Only users who choose them receive them; they are never an automatic fallback, because the same mailbox receives password reset links.
* Two-factor is checked on every request, not only at login: a login session that did not pass the second step (for example one created by another plugin) is closed. Integrations that verify a second factor themselves can mark their sessions as verified with a filter.
* Require two-factor for selected roles, with a configurable grace period. When the grace period ends, the dashboard is limited to the profile screen until a method is set up.
* "Remember this device" for 30 days (configurable). The signed cookie is revoked when the password changes or when the user clicks "Forget all devices".
* Works with `wp-login.php`, interim (modal) logins and the WooCommerce My Account login form.
* XML-RPC and REST API: two-factor users can only use application passwords. XML-RPC can be blocked entirely for them.
* Brute force protection on codes: increasing delay after each wrong code, and failures count toward the IP lockout.

== Login security ==

* Optional custom login URL (off by default): replace `wp-login.php` with a private slug. Logged-out requests for `wp-login.php` and `wp-admin` return 404. Password-reset, registration and logout links use the new URL. Emergency recovery: `define( 'OLISEC_DISABLE_HIDE_LOGIN', true );` in `wp-config.php`, or `wp oli-security login-url disable`. The FAQ lists pages that still mention the slug.
* Lockouts per IP and per username, with configurable thresholds, window and duration. Locked requests are refused before the password is checked, including early gates on `wp-login.php` and `xmlrpc.php`.
* Username lockouts never apply to allowlisted IP addresses or to browsers the user trusted at a two-factor login, and are capped at 60 minutes by default. Repeat lockouts within 24 hours double in duration, up to a maximum.
* Optional immediate lockout for anyone trying the `admin` username when no such account exists.
* Generic login error messages so attackers cannot tell which usernames exist (on by default). Lost-password requests for unknown accounts still get the usual "check your email" answer.
* Allowlist of IP addresses and ranges (CIDR, IPv4 and IPv6). Allowlisted addresses bypass temporary lockouts only, not permanent bans. Prefix limits, `--force`, and confirmation are in the FAQ.
* Permanent IP / CIDR bans. Banned addresses cannot sign in (including XML-RPC and application passwords) and get 403 on login and `wp-admin`. Public `admin-ajax.php` stays available. Self-ban is refused unless you check “Add anyway”; recover with `wp oli-security bans remove <ip-or-cidr>`.
* Optional automatic ban after repeated IP lockouts (off by default). Allowlisted IPs never count.
* Trusted proxy support: the client IP is read from `REMOTE_ADDR` by default. `X-Forwarded-For`, `CF-Connecting-IP` or `X-Real-IP` are only used when the request comes from a proxy you list.
* Proxy detection: a private, loopback or carrier-grade NAT address pauses IP lockouts so one attacker cannot lock out every visitor. The notice appears only when that address matches no trusted proxy, or when the client IP source is a header and the trusted-proxy list is empty. `wp oli-security proxy forget` clears detection data stored by older versions.
* Optional email notification of lockouts (at most 10 per hour), using the same recipients as the file alerts.

== Password policy ==

* Minimum strength by role (on by default): Strong for administrators and editors, Medium for other roles, using the WordPress zxcvbn meter levels (server-side via the bundled [zxcvbn-php](https://github.com/bjeavons/zxcvbn-php) library, MIT). Applies when a password is set or changed; existing passwords are not rejected and nobody is signed out.
* Optional Have I Been Pwned check (off by default): when enabled, only the first 5 characters of a SHA-1 hash of the new password are sent to `api.pwnedpasswords.com` (k-anonymity). Network failures fail open and are logged.

== File change detection ==

* Scheduled scans (twice daily, daily or weekly) of WordPress core, plugins, themes, must-use plugins, `wp-config.php` and drop-ins, plus executable files anywhere else in the site folder and in `wp-content`.
* A local baseline of SHA-256 hashes. Optionally, core files can also be compared with the official WordPress.org checksums.
* Every change stays in a review list until an administrator accepts it, or until the file is restored. A scan never accepts a change on its own. Filter by type, location or executable files, accept selected or all listed files, or export the list as CSV.
* Executable files (`.php`, `.phtml`, `.phar`, `.htaccess`...) are listed first, including names like `photo.php.jpg`. The first scan records files already on disk and sends no alert, except an unexpected executable in uploads. How `index.php` and `.htaccess` in uploads are recognised, and what happens if the baseline table is emptied, is in the FAQ.
* Email alerts give the total count per type and list up to 50 files per type, executable files first; the dashboard always has the full list. Choose no email, the site administration email, or a list of addresses. An empty list is not replaced with the administration email. File alerts are sent only while scheduled scanning is on. Two-factor and lockout emails use the same recipients. The plugin ships with no recipient address of its own.
* Updates and deletions done through WordPress are hashed again and accepted. An update from somewhere other than WordPress.org is logged and emailed. Trusted update servers are listed on the File changes settings; hosts that serve files uploaded by anyone cannot be listed.
* Before a WP-CLI deployment, `wp oli-security expect plugin <slug>` (or `theme`) records that install for 15 minutes (1 hour at most). It is accepted once, with no email, and only from WP-CLI.
* Approved plugins and themes are directory names you choose. A new install of a listed slug is accepted with no email only when it is downloaded from wordpress.org. A package from anywhere else still waits for review. Adding or removing a slug asks for the current password.
* New plugins, themes, must-use plugins and drop-ins are reported as "New package" and emailed at once. They stay in the review list until accepted. Installs by a two-factor verified administrator can be accepted automatically (off by default; the alert is still sent). Reinstalling an already installed package, or installing or updating Oli Security itself, does not send that alert.
* A scan that could not read everything is marked as incomplete instead of clean.
* Cache, upgrade and backup folders are excluded by default. Exclusions never hide executable files, `.htaccess` or `.user.ini`. Log files are ignored. Scans run in small batches through WP-Cron.

== Activity log ==

* Logins, failed logins, logouts, lockouts, two-factor events, user creation/deletion/role changes, plugin and theme installs, updates, activations and deletions, core updates, plugin settings changes and scan results.
* Filter by event, severity, user, IP address and date; search; CSV export.
* Configurable retention (90 days by default).

== Hardening ==

The two anti-enumeration options (REST API user list, `?author=N`) are on by default; the others are off. Each option explains what it may break.

* XML-RPC: leave enabled, disable pingbacks and `system.multicall` only, or disable completely.
* Hide the REST API user list from visitors who are not logged in (stays in effect even if that route is added to the REST allowlist).
* Optional REST “logged-in only” mode (off by default) with a route allowlist for public forms and guest checkout prefixes.
* Block `?author=N` username discovery and remove users from the XML sitemap.
* Disable the plugin and theme file editor.
* Hide the WordPress version.

== Security headers ==

Every header is off by default and only sent on front-end responses of this install (including sub-paths).

* HSTS with a choice of max-age (300 or 31536000); `includeSubDomains` and `preload` are separate opt-ins with warnings.
* `X-Content-Type-Options: nosniff`.
* `X-Frame-Options` (SAMEORIGIN or DENY) and matching `frame-ancestors` when CSP Report-Only is on.
* Referrer-Policy and Permissions-Policy.
* Content-Security-Policy in Report-Only mode, with a directive allowlist and an optional report endpoint stored in the activity log. Reports over 8 KB or with another content type are dropped, an identical report is stored once every 5 minutes, and at most 5 reports per minute per IP address (IPv6 /64) and 20 per minute for the site are accepted; everything else gets an empty 204 and writes nothing. The limits can be changed with the `olisec_csp_report_limits` filter. The plugin does not send a blocking Content-Security-Policy.
* An administrator can analyse the homepage on demand from the Security headers screen. The request runs only after that click, follows redirects only when they stay on this site, and keeps the headers (not the page) for 15 minutes. The estimate uses the public 160-point scale. "Enable in Oli Security" turns on one missing header with its safe default and analyses the homepage again. Nothing is written to the server configuration.

== External services ==

The plugin can connect to the external services below.

= Cloudflare Turnstile or Google reCAPTCHA (optional bot protection) =

Used only once an administrator saves keys and turns on a form (see the FAQ). Without keys, no outside service is used.

* Browser: a page with a protected form loads `https://challenges.cloudflare.com/turnstile/v0/api.js` or `https://www.google.com/recaptcha/api.js`; the provider receives the visitor's IP address and browser data (reCAPTCHA: also cookies).
* Server: on submission (or "Test the keys"), the site posts the answer token, secret key and visitor IP to `https://challenges.cloudflare.com/turnstile/v0/siteverify` or `https://www.google.com/recaptcha/api/siteverify`. No form content.
* Why: to refuse bot submissions. No answer in 3 seconds: the form is accepted and logged.
* Cloudflare: [terms](https://www.cloudflare.com/website-terms/), [privacy](https://www.cloudflare.com/privacypolicy/), [Turnstile addendum](https://www.cloudflare.com/turnstile-privacy-policy/). Google: [terms](https://policies.google.com/terms), [privacy](https://policies.google.com/privacy).

= Have I Been Pwned (Pwned Passwords) =

When the compromised-password check is on, and a user sets or changes a password (profile, password reset, registration), the site asks the Pwned Passwords range API of Have I Been Pwned whether that password appears in known data breaches.

* What is sent: only the first 5 characters of the SHA-1 hash of the password (k-anonymity). The password itself and the rest of the hash never leave the site. The request also sends the `Add-Padding: true` header, so the response is padded and its size does not reveal the prefix, and a User-Agent with the plugin version.
* When: only when a password is set or changed, and only while the check is enabled in the settings.
* Why: to refuse passwords that are already known to be compromised. If the service cannot be reached, the password change is allowed and a warning is logged.
* Service provided by Have I Been Pwned: [terms of use](https://haveibeenpwned.com/TermsOfUse), [privacy policy](https://haveibeenpwned.com/Privacy).

= WordPress.org core checksums =

When the optional core checksum comparison is on, the file scanner downloads the official checksums of the installed WordPress version and locale from `api.wordpress.org` (through the WordPress core function `get_core_checksums()`), and caches them for a day. No data about the site is sent besides the WordPress version and locale.

When a new plugin or theme installed from wordpress.org is on the administrator's approved list, the scanner also sends a HEAD request to its wordpress.org download URL to make sure every redirect stays on HTTPS wordpress.org before it treats the package as trusted. Only the package URL is requested.

* Service provided by WordPress.org: [privacy policy](https://wordpress.org/about/privacy/).

The "Open the homepage on securityheaders.com" link on the Security headers screen is a normal link: it opens in the browser of the administrator who clicks it and sends the homepage address to securityheaders.com. The plugin itself does not contact securityheaders.com or Snyk.

== Media metadata ==

Off by default. Never blocks an upload; failures are logged. Upload-time stripping does not keep a durable backup. The batch tool backs up existing library files first.

* Strip EXIF, IPTC, XMP and GPS from images on upload (lossless JPEG segment strip, or Imagick with ICC and orientation kept). GD re-encode is never used.
* Clear `docx` / `xlsx` / `pptx` `docProps/core.xml` and `app.xml` properties.
* Atomic writes. Batch backups are stored in a protected plugin folder under uploads (`wp_upload_dir()/oli-security/`), with direct web access denied by `.htaccess` and `web.config`. Random filenames; retention and restore (`wp oli-security restore-metadata`). Backups made by an older version outside uploads stay restorable. Purge/uninstall only touch sentinel-marked folders and matching filenames.
* MIME exclusions plus the `olisec_strip_metadata_mimes` filter.
* Resumable admin batch tool (main file, `-scaled` original and all sizes) and `wp oli-security strip-metadata [--dry-run]`. Only verified changes are counted.
* PDF metadata stripping is deferred (not offered in this version).

== User audit ==

* Lists administrators and editors with two-factor status, enforcement/grace, and last login.
* CSV export from the settings screen.

== For developers and agencies ==

* Every setting can be forced with a constant in `wp-config.php` (`OLISEC_` followed by the setting key in upper case) or with the `olisec_setting_{key}` filter. Forced settings are shown as locked. Two-factor can be turned off only on the settings screen (current password or a two-factor code) or with `OLISEC_DISABLE_2FA`, and that change is logged and emailed to the alert recipients. The other changes that ask for the same confirmation are listed in the FAQ.
* WP-CLI commands cover status, two-factor, the login URL, bans, the allowlist, proxies, lockouts, scans, the baseline, the encryption key and metadata stripping (`wp help oli-security`). The `allowlist` and `proxy` commands are registered only as those subcommands, so loading the plugin does not stop `wp help`, `wp plugin list` or `wp plugin deactivate`.
* Actions and filters for every important decision (see the FAQ).

== Credits ==

The two-factor login flow and providers are adapted from the [Two-Factor](https://github.com/WordPress/two-factor) feature plugin (GPL-2.0-or-later), copyright its contributors. If another known two-factor plugin is active (including that one), this plugin's two-factor module keeps running and administrators see an error until one of them is deactivated.

The QR code encoder is a reduced PHP port of the [QR Code generator library](https://www.nayuki.io/page/qr-code-generator-library) by Project Nayuki (MIT License, GPL-compatible). Password strength uses a bundled copy of [zxcvbn-php](https://github.com/bjeavons/zxcvbn-php) (MIT). The full notices and local patch list are in `CREDITS.txt` and `includes/lib/zxcvbn-php/README.md`.

== Installation ==

1. Upload the `oli-security` folder to `/wp-content/plugins/`, or install it from the Plugins screen.
2. Activate the plugin.
3. Go to **Settings > Oli Security** to review the options. Login limiting, anti-enumeration, file change detection and the activity log are on by default; the other hardening options are off.
4. Each user enables two-factor from **Users > Profile**. To make it mandatory, pick roles under **Settings > Oli Security > Two-factor**.

== Frequently Asked Questions ==

= I lost my phone. How do I log in? =

Use one of your backup codes (or email codes, if you enabled them on your profile). An administrator can reset your two-factor settings from your user profile, or with `wp oli-security 2fa reset <user>`. As a last resort, add `define( 'OLISEC_DISABLE_2FA', true );` to `wp-config.php`, log in, fix your settings, then remove the line.

= I locked myself out. =

For a temporary lockout: wait for it to expire, run `wp oli-security lockouts clear`, or add your IP address to the allowlist with `define( 'OLISEC_LOCKOUT_ALLOWLIST', '203.0.113.10' );` in `wp-config.php`.

For a forgotten custom login URL: add `define( 'OLISEC_DISABLE_HIDE_LOGIN', true );` to `wp-config.php`, then sign in at `wp-login.php` as usual and remove the line. Or run `wp oli-security login-url disable`.

For a permanent or automatic ban that includes your IP: run `wp oli-security bans remove <ip-or-cidr>` from another network or over SSH. Automatic bans expire after the configured duration (or never, when duration is 0).

= What happens when the grace period to set up two-factor ends? =

Users in a role that requires two-factor authentication get a grace period (7 days by default) that starts with their first authenticated request. The dashboard warns them, more insistently in the last two days. After the deadline, they stay logged in only on their profile screen, and setting up two-factor needs one of their backup codes or a code sent to their account email address (administrators are notified). An administrator can also reset the user's two-factor settings from their profile or with `wp oli-security 2fa reset <user>`, which starts a new grace period.

= How are two-factor secrets protected? =

Authenticator secrets are encrypted with libsodium (XSalsa20-Poly1305, `sodium_crypto_secretbox`). The key is derived with HKDF-SHA256 from the `OLISEC_ENCRYPTION_KEY` constant when it is defined, otherwise from the `SECURE_AUTH_KEY` and `SECURE_AUTH_SALT` values of `wp-config.php`. Each encrypted value records a fingerprint of the key that produced it (never the key itself). Backup codes are stored as password hashes, email codes as keyed hashes, and remember-device cookies are signed.

= What happens if I change the encryption key or rotate my salts? =

Strongly recommended: define a long random `OLISEC_ENCRYPTION_KEY` in `wp-config.php`. Oli Security never edits, copies or stages `wp-config.php`. On the Overview screen, an administrator who can `manage_options` can ask for a ready-made `define()` line: the request is a form, asks for the current password (or a two-factor code), and the line is shown once on a page that is not cached and is not stored anywhere. The administrator adds the line to `wp-config.php` by hand, then clicks "Re-encrypt the codes now" on the same screen. Developers can use `wp oli-security key generate`, then `wp oli-security crypto rekey`. Site Health names those commands as well. You can add the key at any time: the salts are still available, so existing secrets can also be re-encrypted at the next use or during daily maintenance.

If the key material disappears (salts rotated without `OLISEC_ENCRYPTION_KEY`, or the constant changed), the plugin cannot decrypt the affected secrets. It does not fail silently: an admin notice, a Site Health test and `wp oli-security crypto status` list the affected accounts. Put the previous key in `OLISEC_PREVIOUS_ENCRYPTION_KEYS` (a string or an array; for old salts, the previous `SECURE_AUTH_KEY` immediately followed by the previous `SECURE_AUTH_SALT`) and run `wp oli-security crypto rekey`. Without the previous key, affected users log in with a backup code and set up their app again, or an administrator resets their two-factor settings.

= Does the plugin contact external servers? =

Only when you explicitly enable an optional check. There is no telemetry.

* Official core checksums (off by default): the scanner downloads the checksums of your WordPress version from `api.wordpress.org` (cached for a day). No data about your site is sent besides the version and locale.
* Have I Been Pwned (off by default): when a password is set or changed, the site sends only the first 5 characters of a SHA-1 hash of that password to `api.pwnedpasswords.com` (k-anonymity). The password itself, the rest of the hash, and any account data stay on the site. If the service is unreachable, the change is allowed and a warning is logged.

= My site is behind a proxy or CDN. Which IP is used? =

By default, `REMOTE_ADDR`, which cannot be spoofed. If every request reaches WordPress through a proxy, choose the header your proxy sets under **Login security > Client IP source** and list the proxy addresses under **Trusted proxies**. Headers are ignored for requests that do not come from a trusted proxy.

Until this is configured, the plugin warns you (admin notice on the Dashboard and Plugins screens, Site Health) when `REMOTE_ADDR` is a private, loopback or carrier-grade NAT address and it matches no trusted proxy, or when the client IP source is a header and the trusted-proxy list is empty. A public `REMOTE_ADDR` with the default source never shows that notice. IP lockouts are paused for a private or local address and for an address you listed as a trusted proxy. Proxy headers sent by anyone else never pause lockouts. Username lockouts always apply.

= Which requests still show the custom login address? =

Password-reset, registration and logout links use the private address. Post-password forms stay on `wp-login.php?action=postpass` (POST only, exact action). On a single site, `wp-signup.php` and `wp-register.php` are refused before they can redirect. `wp-activate.php` does not load plugins (`WP_INSTALLING`), so it may first redirect to `wp-login.php?action=register`, which then returns 404 and does not reveal the slug. The Meta widget “Log in” link and `comment_registration` still call `wp_login_url()` and therefore show the slug.

= How wide can an allowlist or trusted-proxy range be? =

A public allowlist prefix may be /24 or narrower for IPv4 and /48 or narrower for IPv6. 0.0.0.0/0, ::/0, private ranges and whole networks are refused. Trusted proxies may be /12 or narrower for IPv4 and /32 or narrower for IPv6. `wp oli-security allowlist add` and `wp oli-security proxy add` accept `--force`. Each forced add or remove is written to the activity log with the person, the time, the source (WP-CLI or the dashboard) and the range, and the entry is part of the Site Health acknowledgement. Adding or widening either list asks for confirmation.

= When does changing an account need a second factor? =

Adding or removing a method, or generating backup codes, asks for a current code unless you logged in with your second factor in the last 5 minutes. Changing the email address or password on the profile screen also asks for the current password and, for two-factor users, a second factor. Through the REST API these changes need a second factor entered in the last 5 minutes and are refused for application passwords. When an email address changes, by any means, the new address gets no code until it is confirmed with another second factor: codes keep going to the last confirmed address (or are off if an authenticator app is set up), and that address is told.

= Which saves ask for the current password? =

The confirmation field appears only when a save turns two-factor off, removes a role from mandatory two-factor, lengthens the grace period, turns off login limiting or automatic bans, turns off the custom login URL, turns XML-RPC back on, or switches the client IP source from `REMOTE_ADDR` to a proxy header.

= What does the first file scan ignore in uploads? =

An empty `index.php`, or one that PHP’s tokenizer accepts as only a full `<?php` tag (any case), comments and whitespace (4 KB at most), is not reported. Short tags (`<?`, `<?=`) are not. A `.htaccess` that only denies access is not reported either. The check reads the file and does not trust the folder name. `Deny from all`, `Order deny,allow`, `Order allow,deny`, `Require all denied`, `Options -Indexes`, comments, and `<Files>`, `<FilesMatch>` or `<IfModule>` blocks that contain only those rules are allowed. Any other directive, inline HTML, a closing PHP tag, or PHP that can run, is still reported. The option `olisec_baseline_initialized` records that the first baseline was created and is not removed when the table is emptied. An upgrade or the start of a scan sets it when the table already has rows, and that step sends no email. If the table is empty afterwards, the next scan rebuilds it and emails the alert recipients. Those upload files stay open until an administrator accepts them. A recipient line that is not an email address is refused and named in a settings notice.

= Will updates trigger file change alerts? =

No. After an update or deletion performed through WordPress (dashboard, WP-CLI or automatic updates), the files of that package are hashed again and accepted. New installs are different: they are reported once, with an email alert, and wait for an administrator to accept them (accepting the package accepts the files it brought). Files of the package that had already been modified before the update stay reported if the update did not replace them. Changes made outside WordPress (FTP, SSH, deployment tools) are reported; after a deployment, review and accept them on the File changes tab (or with `wp oli-security baseline accept --all`), or reset the baseline.

= Which hooks are available? =

Filters: `olisec_settings`, `olisec_setting_{key}`, `olisec_manage_capability`, `olisec_client_ip`, `olisec_hide_login_reserved_slugs`, `olisec_hide_login_public_login_url`, `olisec_antibot_environment_type`, `olisec_plugins_dir`, `olisec_2fa_providers`, `olisec_2fa_enforced_for_user`, `olisec_2fa_user_uses_2fa`, `olisec_2fa_api_login_allowed`, `olisec_2fa_rate_limit`, `olisec_totp_window`, `olisec_totp_issuer`, `olisec_email_code_message`, `olisec_2fa_trusted_login`, `olisec_2fa_session_verified`, `olisec_user_lockout_bypass`, `olisec_lockout_now`, `olisec_encryption_keys`, `olisec_scan_roots`, `olisec_scan_excludes`, `olisec_scan_ignored_file_extensions`, `olisec_scan_executable_extensions`, `olisec_scan_core_paths`, `olisec_scan_time_budget`, `olisec_scan_max_file_size`, `olisec_scan_max_dir_entries`, `olisec_scan_alert_email`, `olisec_migration_preset`, `olisec_trusted_update_hosts`, `olisec_log_entry`, `olisec_security_headers`, `olisec_security_headers_apply`, `olisec_strip_metadata_mimes`, `olisec_user_audit_roles`.

Actions: `olisec_2fa_authenticated`, `olisec_2fa_failed`, `olisec_2fa_reset`, `olisec_lockout`, `olisec_lockouts_released`, `olisec_encryption_key_changed`, `olisec_scan_complete`, `olisec_scan_rebaselined`, `olisec_logged`.

= Does it work on multisite? =

The plugin can be activated per site. Network-wide management is planned for a later version.

= What data does the plugin store? =

IP addresses and usernames of failed logins (deleted after one day), lockouts (deleted a week after they expire), the activity log (deleted after the retention period), the file baseline and the file changes waiting for review (paths, hashes, sizes and dates), last-login timestamps for the user audit, metadata batch backups (files and attachment meta), and CSP reports when that endpoint is enabled. Uninstalling the plugin deletes all of it, including the plugin's user meta and attachment meta.

= How does the bot protection work? =

Turnstile is the default provider; reCAPTCHA v2 (checkbox) and v3 (score) are options. Without keys, the chosen forms get a hidden field, a minimum delay and a single-use token signed by the site (valid two hours), which also works on cached pages. Scripts load only on pages that show a protected form. Express payment buttons (Apple Pay, Google Pay, PayPal) get no widget and are never refused for lack of a token: the server confirms a genuine checkout request and an available payment gateway, and a wallet flag in that request is then enough. A strict mode that asks for the signed token is available with the filter `olisec_antibot_express_strict`. If the provider cannot be reached, the form is accepted and an Activity log entry is written (filter `olisec_antibot_fail_open`).

= Does the checkout bot protection stop card testing? =

No. By default, express payment buttons (Stripe Express Checkout with Apple Pay or Google Pay, WooPayments, PayPal Payments) skip the bot protection check of the WooCommerce checkout (`wc_checkout`): a wallet flag sent inside a genuine checkout request is enough to skip it, and a bot that can build such a request can imitate that flag. The optional strict mode (`olisec_antibot_express_strict`) only asks for the signed token of the basic protection, which is issued on the checkout page and, in basic mode, by a public route of the plugin. The bot protection of the WooCommerce checkout is therefore not a protection against card testing (automated attempts with stolen card numbers). Against card testing, rely on the payment gateway's own protections, such as Stripe Radar, and on rate limiting at the gateway.

= Where are the bot protection keys stored? =

Encrypted in the database (libsodium), or in constants in `wp-config.php`, which take priority: `OLISEC_TURNSTILE_SITE_KEY` / `OLISEC_TURNSTILE_SECRET_KEY`, `OLISEC_RECAPTCHA_SITE_KEY` / `OLISEC_RECAPTCHA_SECRET_KEY` (v2), `OLISEC_RECAPTCHA_V3_SITE_KEY` / `OLISEC_RECAPTCHA_V3_SECRET_KEY`. The plugin never writes to `wp-config.php` and never shows a secret key. "Test the keys" checks the secret key, then the widget and the server check; an eight-step guide is on the same screen.

= Why is a Cloudflare test key refused on my staging site? =

The plugin decides whether a Cloudflare test secret key (`1x…`, `2x…`, `3x…`) is refused from the site's environment type, `wp_get_environment_type()`. Without the `WP_ENVIRONMENT_TYPE` constant (or the `WP_ENVIRONMENT_TYPE` environment variable), WordPress treats the site as `production`, so a staging site that does not declare its environment counts as production and the test key is refused. To use test keys on a staging site, define its environment in `wp-config.php`, for example `define( 'WP_ENVIRONMENT_TYPE', 'staging' );`, or use the `olisec_antibot_environment_type` filter to change the environment type seen by the plugin only.

= A form is already protected by other code. =

Skip it with the `olisec_antibot_skip_form` filter to avoid a double check. Contact Form 7 and Oli Contact Form are skipped automatically when their own captcha is on.

== Changelog ==

= 0.3.17 =
* WordPress.org review of December 20, 2026: the compatibility with the hosting dashboard's passwordless "Open WP Admin" sign-in is removed completely (code, setting, admin screen and documentation). Every sign-in now goes through the private login address when it is on, and through the second step for accounts with two-factor authentication.
* WordPress.org review of December 20, 2026: the Basic login read from `PHP_AUTH_USER` is checked to be a string and sanitized with `sanitize_text_field()` as soon as it is read. The account lookup then passes only a `sanitize_user()` value to `get_user_by( 'login' )` and only a `sanitize_email()` value checked with `is_email()` to `get_user_by( 'email' )`.
* No database change: the DB version stays at 10.

= 0.3.16 =
* WordPress.org review of December 14, 2026: the Basic login read from the request is sanitized (`sanitize_user()`, `sanitize_email()`) and checked to be a string before the account lookup; the executed script name read from `SCRIPT_FILENAME` is sanitized with `sanitize_file_name()`; password fields are checked to be strings before the password policy reads them (passwords are still never sanitized, which would change them).
* No database change: the DB version stays at 10.

= 0.3.15 =
* CSP report endpoint: a report that is larger than 8 KB, sent with a content type other than `application/csp-report`, `application/json` or `application/reports+json`, or sent by an IP address (IPv6: its /64) that is over its limit now gets an empty 204 right away, before the theme and the REST routing load, and nothing is written to the database. Defaults: at most 5 accepted reports per minute per IP address and 20 per minute for the whole site (it was 10 per IP per hour and 30 per minute). The counters are updated atomically, so a burst of simultaneous reports cannot exceed a limit.
* CSP report endpoint: an identical report (same directive, blocked URI and document, ignoring query strings and fragments) is stored once per 5-minute window. A body with none of the expected fields is no longer stored as an empty report.
* New filter `olisec_csp_report_limits` to change the maximum body size, the per-IP and site-wide per-minute caps, the deduplication window (0 turns it off) and the accepted content types. Values are clamped to safe bounds.
* No database change: the DB version stays at 10, the login address is untouched.

= 0.3.14 =
* Bot protection: a saved secret key is cleared when the site key of its provider is empty on save (it was kept, and could come back to life with a new site key). A key saved without a site key shows a warning on the Bot protection screen. A Cloudflare test secret key (`1x…`, `2x…`, `3x…`) is refused when the site's environment type is `production`, with a clear message.
* Bot protection: documented that express payment buttons (Stripe Express Checkout with Apple Pay or Google Pay, WooPayments, PayPal Payments) skip the `wc_checkout` check, so the bot protection does not protect against card testing. Use the payment gateway's own protections (for example Stripe Radar) and its rate limiting.

= 0.3.13 =
* New optional bot protection (Settings > Oli Security > Bot protection): Cloudflare Turnstile by default, Google reCAPTCHA v2 or v3, or a basic protection without keys, with one switch per form. All forms are off by default.
* French (fr_CA, fr_FR) translations completed, including the bot protection screen ("Anti-robot").
* Hide login: with TranslatePress, the account address shown to logged-out visitors in WooCommerce's script data follows the current language and its translated slug.
* WordPress.org review: Oli Security no longer writes, copies or stages `wp-config.php`, and never puts a copy of it, or any PHP code, in the uploads folder. To add the dedicated encryption key, the Overview screen shows a `define()` line once to a re-authenticated administrator, who adds it to `wp-config.php` by hand, then re-encrypts the two-factor codes with one button.
* File and folder locations are resolved at runtime (core directory from WordPress's own code, plugins directory from `plugin_dir_path()`, uploads from `wp_upload_dir()`), not from internal constants.
* Office documents are cleaned in a private temporary file (`wp_tempnam()`, outside uploads and the site folder) that is deleted right away. No working copy is left next to the upload.
* Includes 0.3.12: the private login address stays out of WooCommerce's public script data.
* Uninstall also removes the remembered administrator IP addresses option.
* Lockout fix: a REST request with a Basic `Authorization` header and an unknown login (a staging password, a scanner) no longer counts as a failed login. Application password failures count toward the IP lockout only (wrong password for an existing account), once per request, and never toward a username lockout, so fake Basic headers cannot lock an administrator out from other addresses. A bad XML-RPC login is counted once instead of twice. A Basic login that is not an account (for example a staging password) is treated as an anonymous request, so public REST routes such as the consent log and CSP reports are no longer refused with 401. Application password sign-in depends on the IP lockout only, not on a username lockout. Unknown Basic logins are not rate limited (as on WordPress without the plugin).

= 0.3.12 =
* The private login address no longer appears in the page source of WooCommerce pages. WooCommerce Blocks printed it as `wpLoginUrl` in `wcSettings` for logged-out visitors on the cart, checkout and any page that loads its settings script. They now get the account page address (or the home page). Signed-in users, wp-admin and the private address itself are unchanged, and the address is not changed.

= 0.3.11 =
* WordPress.org review: the temporary copy of `wp-config.php` made while the encryption key is created and the staged copy of the new contents are stored in a protected folder under uploads and deleted at the end of the request, on success or failure. No temporary copy is written beside `wp-config.php`. The key-setup lock file is in the same folder.
* Batch metadata backups are stored in that protected folder under uploads (`wp_upload_dir()/oli-security/`). Backups made earlier outside uploads stay restorable.
* The settings option declares its sanitize callback in `register_setting()`.
* Admin notices appear only on the plugin's settings screen and can be dismissed.
* The readme documents the Have I Been Pwned and WordPress.org checksum services.
* The bundled translation files are no longer in the wordpress.org package; translations come from translate.wordpress.org.
* Input from the encryption-key and approved-package forms is sanitized; the Description in this readme is kept within the WordPress.org section limit.

= 0.3.10 =
* WP-CLI commands work again on sites with the private login address or two-factor on. Since WP-CLI 3.0, commands such as `wp plugin list` run in an emulated admin context; they printed the 404 page instead of their result. Web requests are unchanged.


= 0.3.9 =

= 0.3.8 =
* The dashboard no longer shows a notice when file and lockout alerts use the site administration email. Alerts still go to that address when that mode is selected. The File changes screen still lets you choose no email, the administration email, or a recipient list.

= 0.3.7 =
* The missing encryption key is never an admin notice. The Overview screen keeps the information as one collapsed line with the button that creates the key, and Site Health still reports it.
* The code of the old key notice is removed. Two-factor keeps working with no dedicated key: secrets use a key derived from the WordPress salts and are re-encrypted when a key is added.

= 0.3.6 =

* The checksum comparison announced for 0.3.6 is not in this release.
= 0.3.5 =
* `wp oli-security expect <plugin|theme> <slug>...` records a one-use installation before a deployment (15 minutes by default, 1 hour at most). A matching WP-CLI install is added to the baseline and is not emailed. An install from the dashboard, a different slug, an expired expectation, or a second install still alerts. Recording the expectation afterwards does not accept the install. Updating a package that is already installed is unchanged.
* File changes has an Approved plugins and themes list. A listed slug is accepted with no email only when the package comes from wordpress.org. The Author header is never read. Adding or removing a slug asks for the current password. Each new package has Accept, and Always trust.
* The new-package email links to File changes ("Review and accept"). The link has no token and does not accept the installation. The setting "Accept installs by two-factor verified administrators" is named in that email and on the screen. It stays off by default, and the alert is still sent when it is on.
* The activity log uses the singular when one executable file in uploads was left open after the baseline was recreated.
* The description above is shorter. The feature detail is in its own sections.
* The missing encryption key is no longer a notice on every admin screen. The Overview screen can write `OLISEC_ENCRYPTION_KEY` into `wp-config.php` and re-encrypt stored two-factor secrets. The key is never shown or logged. If the file cannot be written, the screen shows `wp oli-security key generate` and `wp oli-security crypto rekey` instead.
* A real HTTP REST request from an account that still has to set up two-factor is refused. An internal request, such as a WooCommerce webhook payload, is not.
* Two-factor authentication is required only for roles that are checked. A WooCommerce REST key that WooCommerce has validated is not asked for two-factor on `/wc/` routes. The key's permissions still apply. A grace period for a role that is not checked is removed without an email.
* While the private address is on, the login form is served after WordPress has finished loading, so password reset keeps working. A lost-password address that does not use `wp-login.php` is left unchanged.
* The activity log and its CSV export show the slug with the middle hidden, including older entries.
* The two-factor on/off email uses the alert recipients setting, even when scheduled scanning is off. It is never sent to the site administration email unless that mode is chosen.
* Planned for 0.3.6: approved packages will also be compared with the official wordpress.org checksums.

= 0.3.4 =
* Sites that already had a file baseline before 0.3.3 did not store `olisec_baseline_initialized`. Upgrading, or the next scan, now stores that option when the baseline table is not empty, and sends no email for that step. If the table is emptied afterwards, the next scan still emails that the baseline was recreated, and executable files in uploads stay open until an administrator accepts them.
* The recreated-baseline email asks you to review the files, and links to the File changes screen, only when it lists an executable file in uploads.

= 0.3.3 =
* The first file scan records files already on disk and sends no alert, except an executable file in uploads that is not an empty or comment-only `index.php` or a `.htaccess` that only denies access. The activity log records “Baseline created”. The option `olisec_baseline_initialized` is kept when the baseline table is emptied. A later empty table rebuilds the baseline and emails the alert recipients that it was recreated. Those upload files stay open findings until an administrator accepts them.
* An empty `index.php`, or one that PHP’s tokenizer accepts as only a full `<?php` tag (any case), comments and whitespace, is not reported. Short tags (`<?`, `<?=`) are not. A comment ended by a carriage return is handled the same way as one ended by a line feed. A `.htaccess` that only denies access is not reported either. The check reads the file (4 KB at most) and does not trust the folder name. PHP that can run, inline HTML, a closing tag, or any other Apache directive (`AddHandler`, `php_value`, …), is still reported.
* An alert-recipient line that is not an email address is rejected and shown in a settings notice. It is not rewritten into a different address.
* Lockout notifications use the same recipients as file alerts (`scan_alert_mode` and `scan_recipients` in `olisec_settings`). A new install with no migration preset keeps the site administration email, and the dashboard shows a notice while that choice is active. The `olisec_migration_preset` filter can store `scan_alert_mode=custom` and `scan_recipients` on activation or upgrade. An empty custom list is not replaced with the administration email. The plugin contains no recipient address.

= 0.3.2 =
* A trusted-proxy or allowlist entry added with force is part of the signature used by Site Health "Mark as seen". Acknowledging the current set hides that line. Adding another forced entry brings the Site Health line and the admin notice back. When the outstanding set is only forced entries, the Site Health label says those ranges changed since the last review. Each forced add and remove is written to the activity log with the person, the time, the source (WP-CLI or the dashboard) and the CIDR.
* The custom login screen no longer logs "Undefined variable $user_login" from wp-login.php. The globals that file expects are initialized in global scope before it is included.

= 0.3.1 =
* Re-authentication is required only when a save turns two-factor off, removes a role from mandatory two-factor, lengthens the grace period, turns off login limiting or automatic bans, turns off the custom login URL, turns XML-RPC back on, switches the client IP source from REMOTE_ADDR to a proxy header, adds or widens an allowlist or trusted-proxy entry, turns application passwords on, raises the number of attempts before a lockout, shortens a lockout or a ban, turns the file scan off, or stops the weakening or package-replaced email. Shortening the grace period does not ask for it. Removing an allowlist or proxy entry does not either. A ban duration of 0 never expires, so choosing 0 does not ask for confirmation. The confirmation stays hidden until one of those controls changes. A current password or a two-factor code is enough. The change is logged as "weakening" with a truncated IP and emailed to the chosen alert recipients even when scheduled scanning is off. Choosing no email does not send a message, and the event stays in the log. The message is never sent to the administration email unless that choice is explicit. WP-CLI, cron and trusted writes are unchanged.
* The Passwords tab shows the effective minimum strength. A role with no saved score keeps the Medium floor. An explicit saved score of 0 is kept.
* While Administrator is required to use two-factor, any other role that can manage options, users or plugins, or that has unfiltered HTML, is required too. A role that cannot be loaded is included, and so is a user who holds one of those capabilities directly.
* Saving Login security while permalinks are Plain, or while the custom-login fields are disabled, no longer turns the custom login URL off.
* The dashboard and Site Health never display an encryption key. Generate one with `wp oli-security key generate`, then re-encrypt stored two-factor secrets with `wp oli-security crypto rekey`. The missing-key warning can be dismissed per user.
* The proxy notice appears only when REMOTE_ADDR is private, loopback or carrier-grade NAT and matches no trusted proxy, or when the client IP source is a header and the trusted-proxy list is empty. A public REMOTE_ADDR with the default source never shows it. Older learned ranges no longer pause lockouts; `wp oli-security proxy forget` clears the detection data stored by older versions.
* The custom-login 404 uses the active theme's 404.php when it exists, otherwise the theme header and footer, otherwise a small HTML page. It does not reveal the private slug or send a redirect, and the REST Link header is sent once.
* File-change emails are sent only while scheduled scanning is on. Recipients are an explicit choice: no email, the site administration email, or a validated list. An empty list is no longer replaced with the administration email. Weakening emails use that same choice even when scanning is off, and any other mode sends nothing.
* "New package installed" is sent only for a package that was not already on the site. Replacing an existing plugin or theme, including Oli Security, from an upload or any host other than wordpress.org is logged and emailed as "Package replaced". An update from wordpress.org stays silent. Site Health shows the latest replacement.
* Security headers can be analysed from the homepage, on demand. The estimate uses the public 160-point scale and is kept for 15 minutes. Report-Only does not score. A 403 from the host firewall is reported as a normal block and is not requested again. Enabling a header from that screen uses the safe default only, then analyses the homepage again. The plugin does not send a blocking Content-Security-Policy and does not edit server files.
* `wp oli-security allowlist` and `wp oli-security proxy` are registered only as `add`, `remove` and, for proxies, `forget`. Loading the plugin no longer stops every other WP-CLI command.
* Site Health can mark a replaced package as seen. That does not ask for confirmation and does not change the package.
* Ranges saved before the prefix limits are kept. A trusted proxy wider than /12 or /32 stays active and is marked for review. An allowlist entry wider than /24 or /48, or a private or whole network, is kept and is no longer applied until an administrator confirms it or WP-CLI is run with `--force`. That acceptance stays active on later saves of the Login tab. Only Remove, or the matching WP-CLI remove command, drops it. Site Health can mark the current set as seen, and that set includes entries added with force. A later entry, including a new forced one, brings the line and the admin notice back. The admin notice for a range that still needs a decision stays until that range is confirmed or removed. Each forced add and remove is written to the activity log with the person, the time, the source and the CIDR. The upgrade writes a log entry even when no wide range is found.
* An update whose package URL matches the one WordPress offered is logged and does not send email, whichever host serves it. A manual zip that replaces an existing package, an update that does not match that URL, and a replacement of Oli Security outside that channel each send one "Package replaced" email.

= 0.3.0 =
* Custom login URL (off by default) with reserved-slug protection, confirmation, permanent rescue via `OLISEC_DISABLE_HIDE_LOGIN` and `wp oli-security login-url`. Anonymous `/wp-admin/customize.php` and other admin scripts 404 without leaking the slug. Theme 404 templates are only included after `after_setup_theme`, with a safe fallback if the theme fatals.
* When the host already sets REMOTE_ADDR to the visitor (real_ip) while still forwarding CF-Connecting-IP / X-Forwarded-For, that address is not learned as a shared proxy range, so IP lockouts and auto-ban keep applying.
* Password policy by role (on by default), zxcvbn-php server scores (including without mbstring via polyfills), and optional Have I Been Pwned check (off by default, fail-open, Loi 25 description on the settings screen).
* Permanent IP / CIDR bans with self-ban guard, optional expiry, WP-CLI `--days` (rejects invalid values), and optional automatic ban after repeated IP lockouts (off by default; administrator client IPs remembered and skipped).
* WP-CLI `2fa enable-email` to enrol email codes for existing users without interactive setup (migration; keeps email-change suspensions), plus `2fa status` with masked emails.
* REST “logged-in only” mode with a safe default allowlist; `/wp/v2/users` stays closed to anonymous visitors even when listed.
* New Passwords settings tab; overview cards and activity-log events for the new features.

= 0.2.0 =
* Security headers module (HSTS, XCTO, X-Frame-Options / frame-ancestors, Referrer-Policy, Permissions-Policy, CSP Report-Only with allowlist and rate-limited report logging). All off by default.
* XML-RPC modes: full disable, or pingbacks / `system.multicall` only.
* Stronger login limiting gates on `wp-login.php` and `xmlrpc.php` for locked IP addresses; XML-RPC failures recorded as their own attempt type.
* Media metadata stripping on upload (images, Office docs; no durable backup on upload) with atomic writes that never delete the original before a successful replace; batch tool backups in a protected folder under uploads, MIME exclusions, resumable admin batch, `wp oli-security strip-metadata [--dry-run]` and `restore-metadata`. PDF stripping deferred.
* User audit screen for administrators and editors (2FA status, grace, last login) with CSV export.
* French Canadian (`fr_CA`) translation catalog; French (`fr_FR`) updated.

= 0.1.0 =
* Initial release: two-factor authentication (authenticator apps, backup codes, email codes, remembered devices, role enforcement), login limiting, file change detection with a review list (drop-ins, executable files in uploads, update-aware baseline), activity log with CSV export, hardening toggles, WP-CLI commands.

== Upgrade Notice ==

= 0.3.1 =
A role that is not in the password list keeps the Medium floor. While Administrator must use two-factor authentication, every role with an administrator capability must use it too, including Editor, because that role has unfiltered HTML.

= 0.3.0 =
Adds a custom login URL (off), password policy (on), permanent bans, and optional REST logged-in-only mode. Review the Passwords and Login security tabs after updating. Know the rescue commands before enabling a custom login URL.

= 0.2.0 =
Adds security headers, XML-RPC limited mode, media metadata stripping, and a privileged-user audit. Review the new Headers, Media metadata and User audit tabs after updating.

= 0.1.0 =
Initial release.
