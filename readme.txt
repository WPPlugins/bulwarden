=== Bulwarden ===
Contributors: bulwarden
Tags: maintenance, security, backup, malware, monitoring
Requires at least: 6.0
Tested up to: 7.2
Requires PHP: 7.4
Stable tag: 1.69.0
License: GPLv2 or later
License URI: https://www.gnu.org/licenses/gpl-2.0.html

Site agent for health monitoring, malware scanning, encrypted backups and remote updates, driven by a Bulwarden hub you connect it to.

== Description ==

Bulwarden is the **site agent** for a Bulwarden hub, a separate application
that agencies use to look after many WordPress sites. The hub calls this
plugin's signed REST API to read the site's state and to ask for work.
**Until you pair it with a hub, this plugin sends nothing anywhere.**

= What it reports =

* Site health: WordPress, PHP and plugin versions, pending updates, disk use
  and WordPress' own Site Health tests.
* Every plugin and theme, must-use plugins included, so the hub can match them
  against known vulnerabilities.
* Security settings, unfinished updates, and whether the site's email is
  delivered. No part of any message is stored.

= What it finds =

* Malware: core and WordPress.org files checked against their published
  checksums, every file read for the patterns backdoors use, and the database
  checked for injected scripts and hidden administrators. The patterns come
  from your provider, so a new detection arrives in hours.
* Plugins that hide themselves, risky server configuration, and leftover
  backup or installer files the web server would hand to anyone.

= What it does =

* Core, plugin and theme updates, behind a maintenance page.
* Backups encrypted on this server under a passphrase that never leaves it.
  Only the encrypted file is uploaded.
* Restores that rebuild each table beside the live one and swap it in only
  once it is complete.
* One-click security settings, Google Fonts served from the site, page
  tracing, cron for quiet sites, a support card with a *Request help* button,
  and an activity log kept on the site itself.

= Pairing =

The plugin creates an API key and secret when activated. Copy the **connect
string** from the **Bulwarden** admin menu and paste it into the hub's
"Connect a site" form.

No hub account yet? Until the site is paired, the plugin offers **Start a
free trial**, an ordinary link to https://hub.bulwarden.net/pricing/. Opening
it sends nothing from this site.

= Security =

Every hub request is signed with HMAC-SHA256 over the method, route,
timestamp, a single-use nonce and the body, and refused outside a 5-minute
window, so a captured request cannot be replayed. The secret never travels on
the wire.

== Privacy ==

Bulwarden is a client agent: on its own it sends data nowhere. Pairing this
site with a hub (yours, or your maintenance provider's) is an explicit,
opt-in action — you choose when to copy the connect string from the Bulwarden
screen in the WordPress admin menu and hand it to that hub. Nothing is
transmitted before that.

Once paired, data only moves in these cases:

* **Health, inventory, and security checks.** The paired hub reads these from
  this site's signed REST API when it polls or when a check is requested —
  WordPress/plugin/theme versions and update status, a full plugin & theme
  inventory, disk usage, and the configuration-level security posture score.
* **Backups**, only when triggered (the Settings screen's "Back up now"
  button, or a request from the paired hub): the full site is archived and
  encrypted on this server with a passphrase that is never transmitted
  anywhere, then the ciphertext is uploaded to the hub. Only someone who has
  the passphrase can decrypt a backup — the hub operator cannot read its
  contents.
* **Malware scan results**, only when a scan is triggered (admin- or
  hub-initiated): findings (type, severity, file path, line, and a short
  excerpt) are sent to the hub that requested the scan.
* **Finishing an interrupted update**, when the paired hub asks. Nothing is
  sent in that exchange; the site runs WordPress' own database upgrade, or
  deletes an expired `.maintenance` lock file, and reports the outcome.
* **Server-configuration files**, when the paired hub asks: the contents of
  this site's `.htaccess`, `php.ini` and `.user.ini` files, so the hub can show
  what is in them and when they last changed. These are configuration, not
  content — no post, page, media file or user data is read.
* **Email counters**, as part of the health snapshot: how many messages this
  site attempted and how many failed over the last seven days, the error text
  the mail server returned, and which transport is sending. **No part of any
  message is recorded** — not the recipient, not the subject, not the body.
* **Site activity**, as the hub asks for it (unless you switch it off on the
  Bulwarden screen): sign-ins, account, role, password and email-address
  changes (the fact, never the password or the address), plugin, theme and
  WordPress changes, content published, trashed, restored or deleted (its
  title), changes to eight key settings with their old and new values, and
  file editor saves (the file path). Each entry carries the account's login
  name and, for actions taken in a browser, a shortened IP address (the last
  part removed). Failed sign-ins are only counted, never recorded one by one.
  Entries are kept on this site for 90 days and are not part of backups.
* **Form checks**, as the hub asks for them: a list of the site's forms
  (Contact Form 7, Gravity Forms, WPForms, Fluent Forms, Ninja Forms and
  WooCommerce's checkout) with each form's title, whether it takes payments,
  when it was last used and how many entries arrived in the last 7 and 30
  days, and whether the site's mail plugin looks fully set up (whether a
  server, port and password or key are filled in — never the values
  themselves). Nothing anybody submitted is read or sent. Unless you switch
  it off on the Bulwarden screen, the hub can also have the site send one
  short check email to the hub's own address, and submit a test entry named
  "Bulwarden form check" to a form your provider has switched on: every email
  the form sends during the test goes to the hub's check address instead of
  its usual recipients, and the test entry is deleted straight afterwards.
  Forms that take payments, and forms that have never been used, are never
  tested. Each check email and test is recorded in the activity log.
* **A traced page**, only when the hub asks for one: the HTML of a single
  public page of this site, exactly as an anonymous visitor would receive it,
  plus the file paths and line numbers that produced it. No file contents are
  read and no logged-in view is ever rendered.

Independently of any hub pairing, this plugin verifies WordPress core and
wordpress.org-hosted plugin files by comparing local file hashes against the
public checksum APIs at `api.wordpress.org` and `downloads.wordpress.org`.
Those requests carry only what identifies the release to look up — the
WordPress version and locale, and each plugin's slug and version. No file
contents, hashes, URLs or user data are sent: the reference checksums come
back and the comparison happens here, on this server.

Bulwarden does not call home on activation, does not collect analytics, and
stores data on no server this site hasn't been explicitly connected to. The
hub itself is a separate service outside this plugin's control; consult your
provider for how it handles the data described above.

== External services ==

This plugin connects to the services below. Nothing here runs on activation.

= Your Bulwarden hub =

Bulwarden is the site-side agent for a **hub** — the management application an
agency or site owner runs to watch and maintain a fleet of WordPress sites. The
hub is a separate product and is not part of this plugin.

The default hosted hub is operated by Bulwarden at https://bulwarden.net/ —
terms of use: https://bulwarden.net/terms/ , privacy policy:
https://bulwarden.net/privacy/ . A hub can also be self-hosted, or run by the
maintenance provider you buy from, in which case this plugin talks to that
provider's server instead and their terms and privacy policy apply.

**No connection to any hub exists until you make one.** You pair a site by
copying the connect string from the Bulwarden screen in the WordPress admin
menu and pasting it into the hub; before that the plugin contacts no hub at
all, and it never discovers or chooses one on its own. Once paired, data moves only in these cases:

* **When the hub asks for status.** It reads this site's signed REST API and
  receives WordPress/plugin/theme versions and update status, the full plugin
  and theme inventory, disk usage, the results of WordPress' own Site Health
  tests, and the configuration-level security posture score.
* **When a backup runs** (you press "Back up now", or the hub requests one).
  The site is archived and encrypted here, with a passphrase that is never
  transmitted, and only the ciphertext is uploaded. The hub operator cannot
  read a backup's contents without that passphrase.
* **When a malware scan runs** (started by you or by the hub). The findings —
  type, severity, file path, line number and a short excerpt — are sent to the
  hub that asked for the scan.
* **When the hub reads the site activity log** (unless it is switched off):
  sign-ins, account and role changes, plugin, theme, WordPress and content
  changes, eight key settings and file editor saves, each with the account's
  login name and a shortened IP address. No password is ever recorded.
* **When the hub runs a form check**: form titles, entry counts and dates,
  whether forms take payments, and whether the mail plugin's settings are
  filled in (yes/no only). A check email or a test submission (unless you
  switch them off) is addressed only to the hub's own domain.
* **When the hub pushes your provider's support details** — their name, logo,
  support address and accent colour — on connect and whenever they change
  them. Nothing is sent from the site in that exchange.

Every one of those requests is authenticated with this site's own API key and
an HMAC-SHA256 signature; the shared secret never travels over the wire.

= api.wordpress.org and downloads.wordpress.org =

The malware scan verifies WordPress core and wordpress.org-hosted plugins
against their published checksums, using WordPress.org's own public APIs at
`https://api.wordpress.org/core/checksums/1.0/` and
`https://downloads.wordpress.org/plugin-checksums/`. This happens whenever a
scan runs, whether or not the site is paired with a hub.

These requests identify only the release being looked up: the WordPress version
and locale, and each installed plugin's slug and version. No file contents,
hashes, site URL or user data are sent — the reference checksums are returned
and compared locally.

These are WordPress.org services, covered by the WordPress.org privacy policy:
https://wordpress.org/about/privacy/

== Installation ==

Bulwarden is one half of a pair: this plugin runs on the site, and a **hub**
runs somewhere else and manages it. Installing the plugin on its own does
nothing until you pair it with a hub.

1. Install and activate the plugin as you would any other &mdash; upload it under
   Plugins &rarr; Add New &rarr; Upload Plugin, or install it from the directory.
2. Go to **Bulwarden** in the WordPress admin menu. The plugin generated an
   API key and secret for this site on activation; the screen shows a single
   **connect string** that carries the site name, URL and both credentials.
3. Copy that string and paste it into your hub's "Connect a site" form. That is
   the whole pairing step &mdash; there is nothing to type on this side, and no
   hub address to configure here.
4. If you want encrypted backups, set a **backup passphrase** on the same
   screen. It never leaves this server, and it is required to restore. Keep it
   somewhere you will still have it after the disaster you are backing up
   against &mdash; nobody, including your hub operator, can recover a backup
   without it.

= Do I need a hub? =

Yes, for anything beyond installing it. The hub is separate software: use the
hosted one, run your own, or use the one your maintenance provider runs. Until
the site is paired, this plugin contacts nothing and does nothing.

= Upgrading =

Updates install like any other plugin. Your credentials, passphrase and settings
survive an update; nothing needs re-pairing.

== Frequently Asked Questions ==

= Does this plugin send my site's data anywhere on its own? =

No. Before you pair it with a hub it contacts nothing at all, and it never
discovers or chooses a hub by itself. After pairing, data moves only for the
things listed under Privacy below &mdash; health checks, backups, malware scan
findings &mdash; and only to the hub you paired with.

= Can the hub operator read my backups? =

No, provided you set a passphrase. The archive is encrypted **on this server**
with a key derived from your passphrase, and only the ciphertext is uploaded.
The passphrase is never transmitted, so a hub holds bytes it cannot decrypt.
The same property is why nobody can recover a lost passphrase for you.

= What happens if I deactivate or delete the plugin? =

The site stops answering its hub, which the hub will notice and report as the
agent going unreachable. Deleting the plugin removes its settings, its audit-log
table and its working directories (see `uninstall.php`); backups already stored
on a hub are unaffected.

= Is the plugin available in German or Spanish? =

Yes. Everything the plugin puts on screen &mdash; the settings page, the support
card on the dashboard, every status message and every scan finding &mdash; is
translated, and WordPress picks it up from your site's own language setting with
nothing to configure. Both German locales are covered: *Deutsch* and *Deutsch
(Sie)*. The Spanish is neutral, so it reads correctly in Spain and Latin America,
and is installed for *Español* (Spain, Mexico, Argentina, Colombia, Chile, Peru
and Venezuela). The wording is formal throughout (*Sie*, *usted*), because these
screens are read by the owner of the site rather than by the agency that
maintains it.

= Does it work on multisite? =

The plugin runs per site. A network-wide database upgrade is reported but not
performed &mdash; core's own network upgrade screen walks every site in the
network, and that is where it belongs.

Network activation is not supported: it sets the plugin up for the main site
only, and every other site in the network would have no credentials to be
paired with. Activate it on each site you want managed, from that site's own
Plugins screen, and pair each one with the hub separately.

= Why does the malware scan flag a file I know is fine? =

The file-integrity check compares every core and WordPress.org-hosted file
against the checksums WordPress.org published for that exact release. A caching
or optimisation plugin that rewrites a stylesheet produces the same mismatch a
backdoor does, which is why "this file no longer matches what was published" is
reported as a fact rather than a verdict, and why non-executable files are
warnings rather than critical findings. Your hub can show you the actual diff.

= What does it do to my site's performance? =

Nothing on page loads: there is no front-end code path. Backups and malware
scans are real work and run in the background across WordPress cron ticks, to a
time budget, so they do not block visitors. Health checks are answered on demand
when the hub asks.

= Which PHP and WordPress versions are supported? =

PHP 7.4 or newer and WordPress 6.0 or newer. Backups additionally need the
`sodium` extension (encryption) and either `zlib` or the `zip` extension
(archiving); the Settings screen tells you if either is missing.

== Screenshots ==

1. The Bulwarden screen at a glance: whether the site is connected, whether
   backups are encrypted, when the last backup and scan ran, and how current
   the scanner's signature list is.
2. Connecting the site: the connect string you paste into your hub, and the
   API credentials behind it.
3. Backups: a run in progress showing the phase it has reached, its log and a
   cancel button, above the encryption passphrase and the folders left out of
   the archive.
4. The malware scan: what the last one found, grouped by kind, and how much of
   the site could be checked against the files WordPress.org published.
5. The activity log: an append-only record of credential changes, backups,
   restores, scans and repairs, including the ones the hub triggered.
6. The dashboard support card &mdash; who maintains this site, how to reach
   them, and the *Request help* button that files a ticket with them directly.

== Upgrade Notice ==

= 1.23.0 =
The malware scan gains eighteen checks written against real backdoors, and eight
existing checks stop reporting honest code. If your provider's hub had refused an
update as infected, it will go through after this.

= 1.22.2 =
Nothing on your site changes. This release exists to correct what the plugin's
own listing says about it, which had fallen behind several releases.

= 1.22.1 =
Fixes backups of sites larger than 4 GB, which failed while verifying the
finished archive. If you have such a site, run a backup after updating.

= 1.22.0 =
A restore that cannot finish no longer leaves your site half-restored, and a
restore that ran into trouble now says so instead of reporting success. Nothing
you had set up changes; no action needed.

= 1.21.0 =
The activity log now records the updates your provider installs on this site,
and three other things it was missing. Nothing else changes; no action needed.

= 1.20.0 =
A plugin that appears on your site without WordPress.org publishing it now
starts a malware scan by itself, within seconds, instead of waiting for the next
scheduled one. Nothing is blocked or deleted; no action needed.

= 1.19.0 =
Adds German, server-configuration checks, email delivery monitoring and a
cancel button for a stuck scan, and stops a slow update on shared hosting being
killed part-way. Nothing you had set up changes; no action needed.

= 1.18.0 =
The malware scan now recognises backdoors that arrive dressed as an ordinary
plugin, not just obfuscated webshells. Nothing you had set up changes; no action
needed.

= 1.17.1 =
Fixes false "a WordPress core file is missing" and "no longer matches the
official release" findings on the readme and licence files a non-English
WordPress installs under a translated name.

= 1.16.0 =
The support card on your dashboard can now show your provider's telephone
number, if they have set one in their hub. Nothing you had set up changes; no
action needed.

= 1.15.0 =
The malware scan now finds a plugin that has hidden itself from the plugin list,
and lists must-use plugins too. Nothing you had set up changes; no action needed.

= 1.14.0 =
Adds a "Request help" button to the dashboard support card, and lets your hub
find and clear the files old backups, restores and migrations left behind.
Nothing you had set up changes; no action needed.

= 1.13.7 =
Identical to 1.13.5 and 1.13.6 in behaviour. Nothing on your site changes.

= 1.13.6 =
Identical to 1.13.5 in behaviour. It exists so the plugin directory's listing
and its screenshots describe the same version; nothing on your site changes.

= 1.13.5 =
Corrections to the Bulwarden screen rebuilt in 1.13.4. Nothing changes in how
the plugin works; no action needed.

= 1.13.4 =
The Bulwarden screen has been rebuilt around what you actually came to it for.
Nothing you had set up changes; no action needed.

= 1.13.3 =
Bulwarden moves out of the Settings submenu into its own entry in the WordPress
admin menu. Nothing else changes; no action needed.

= 1.13.2 =
Fixes a false "a WordPress core file no longer matches the official release"
finding on `wp-includes/version.php` &mdash; raised on any site whose display
language differs from the WordPress package it was installed from.

= 1.13.1 =
Fixes a false "a plugin file no longer matches the version published on
WordPress.org" finding on plugins WordPress.org publishes more than one copy of.

= 1.13.0 =
Your hub can now see and finish an update that changed this site's files but
never completed &mdash; a pending database upgrade or a leftover maintenance
lock. Restores can also put back only the database, leaving files untouched.

= 1.11.0 =
Must be installed alongside the matching hub update: the two sign requests to
each other and the signing form changed on both sides at once.

= 1.9.0 =
Stored data moved to a new prefix and there is no automatic migration &mdash;
re-pair the site with your hub after updating, and re-enter the backup
passphrase. Existing backups still need the old passphrase to decrypt.

== Changelog ==

= 1.69.0 =
* New: your provider can download a copy of any installed theme from the site, as it already could for plugins — useful for a theme bought elsewhere or customised on the site. The copy is made on request only and is never stored on the site afterwards.

= 1.68.0 =
* Tested with WordPress 7.2 and PHP 8.6.
* Fixed: a restore no longer writes a PHP deprecation notice to the site's debug log for every setting it adjusts on PHP 8.5 and later.
* Fixed: when your provider started several malware scans while the site's scheduled tasks were not running, the scans could keep restarting each other and never finish. The older ones now step aside and the newest one completes, and a scan left over from a provider the site is no longer connected to stops by itself.
* Fixed: a scan your provider cancelled while the site was in the middle of its scheduled tasks could start up again by itself.

= 1.67.0 =
* Changed: the check for files strangers can download (such as configuration files or a debug log) is now made by your site itself, and only for files that actually exist. Your provider's server no longer requests those addresses from outside, which some hosts' security tools mistook for an attack and answered by blocking your provider altogether. Only facts about each answer leave the site, never a file's contents.

= 1.66.0 =
* Fixed: a backup your provider started shortly after another one was cancelled could be accepted and then never run, so updates waiting for it as their safety backup were refused hours later. The site now re-reads WordPress' list of scheduled tasks before changing it, queues such a backup again itself on the next scheduled run, and tells your provider straight away if WordPress would not queue it at all.
* Fixed: cancelling a backup now stops a part of it that is already running within a second or so, instead of only at its next step, and that part can no longer mark the cancelled backup as running again.

= 1.65.0 =
* New: the mail check now recognises WPO365 | Microsoft 365 Graph Mailer (and the same mailer inside WPO365 | Login). Your provider sees whether it is set up to send through Microsoft 365, without any of its settings leaving the site.
* Changed: a test message through a contact form is not sent while WPO365 is set to send every message as BCC to a default recipient, because that person would receive it.

= 1.64.0 =
* New: three more security settings your provider can switch on and off again from their dashboard. *Pingbacks* stops the site accepting pingbacks and trackbacks, which are mostly spam and can be used to make many sites request one address at once. *Script combining* stops the dashboard loading its scripts through load-scripts.php, so the server may then refuse that file to visitors. *Author scans* makes addresses like ?author=1 show "not found" to signed-out visitors instead of revealing a username, and leaves the list of users out of WordPress' sitemap.
* Changed: switching XML-RPC off now also stops xmlrpc.php answering pingbacks and the other remaining requests, not only the ones that need a sign-in.
* New: the security checks now also report whether pingbacks are accepted, whether the dashboard combines its scripts, whether ?author= addresses reveal usernames, and whether the site's key files and folders can be written by every account on the server (only reported, never changed). The security-key check now also covers the four salts.

= 1.63.0 =
* Changed: the site activity log no longer stores the username of customers, members and subscribers, because it is often their email address. Their sign-ins, new accounts and changes are recorded with the account number and role only. Administrators, editors, authors and contributors are still named, and so is any account that is given or loses such a role. Names the log had already stored for other accounts are removed when you update.

= 1.62.0 =
* Changed: the check email from your provider may now also go to an address on their dashboard's main domain (for example mail.example.com for a dashboard at hub.example.com), not only on the dashboard's own address. It still never goes anywhere outside your provider's own domain.

= Earlier versions =
The changelog for 1.61.0 and earlier is in changelog.txt, shipped with the plugin.
