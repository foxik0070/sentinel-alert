# Change history

## 2027.01.002


### Fixes

- Device presence keeps the state of a device that did not change for 30 days and starts with the devices online
  at the upgrade; its times are readable in every browser. The offline shell keeps all files of the page again.
- Blocks made by a response playbook appear in the live log and reach Sentinel.
- A geoblock takes the most active addresses first and says when only part of them fits the limit.
- Deleting one row of active sessions in the database viewer no longer deletes all sessions of that user.
- A device with several addresses no longer reports an IP change at every scan.
- The watchlist refuses what is not an address, network or address prefix; a virtual switch takes 1 to 128 ports.
- The text of a service is searched in up to 256 kB of the page, not only 8 kB.
- The attack spike alert also works on a quiet instance; an unexpected PiHole answer no longer stops its monitoring.
- Proxy statistics for 24 hours are no longer cut at the last 5000 connections.
- The browser keeps only the application shell offline, never feeds, metrics or reports.
- A wave of attacks no longer loses records when the database is busy: the honeypot waits up to 30 s for it and no longer syncs the disk after every record.
- A User-Agent, a sign-in or a text of an attacker can no longer add entries to the record of a trap and so pretend commands or the use of planted credentials in the traps view and the exports.

### Security

- Watchlist, geoblock, fail2ban unban and deleting a device require an administrator.
- Service checks and webhooks never call link-local and cloud metadata addresses, also not after a redirect.
- Downloaded threat lists and reputation answers have a size limit; fail2ban jail names from a host are checked before use.
- An unconfirmed 2FA setup expires after 10 minutes.
- Active sign-ins are listed in the settings and each can be ended.
- A push when an administrator signs in from an address not seen before, and after 10 failed sign-ins in 10 minutes.
- Secret files that others can read are reported at the start.
- Changes of services, devices, switches and topology are written to the audit log.
- MQTT can use TLS with a checked certificate (`[mqtt] tls`, `ca_bundle`).

### Improvements

- An answer of a reputation service is used again for a day; a used up quota is shown and the service left alone for an hour.
- Threat lists are kept on disk, so a restart without network does not start with none; the search in them is much faster.
- Events waiting for Sentinel and SIEM survive a restart.
- A nightly backup missed because the machine was off is made 5 minutes after the start.
- `/metrics` reports blocks, the state of the trap and the age of the newest backup.
- `selfcheck_cli.py --check` says before a restart what is wrong with configuration, keys, GeoIP, data and the port.
- Security headers of services are looked at once a day instead of at every check.
- The network scanner no longer blocks the web interface while the database is busy.
- CI checks the code with ruff (the rules of the server) and the types of the blocking modules with mypy, and builds the container image and asks it for /healthz.
- Live log messages of the network scanner, fail2ban, sessions, maintenance, backups and the proxy follow the language of the interface.
- Each tab says how old its data is, and a lost connection is plainly shown.
- Charts and the globe have a text alternative, the globe can be turned and zoomed by keyboard.
- On a phone the detail of an address fills the screen.

### New

- Maintenance windows of a service, one-off or weekly: failures are not reported then.
- Each service can have its own check interval and number of failures before the alert.
- A service can depend on another one: when that one is down, only it is reported.
- Quiet hours for notifications: only critical messages are sent, the rest as one summary afterwards (`[alerts] quiet_hours`).
- Each notification channel can be limited to kinds of messages (`[alerts] ntfy_only`, `email_only` …: critical, service, attack, network, system).
- A dry run of response playbooks over the last 24 hours, before they are switched on.
- Settings (playbooks, watchlist, services, devices) can be exported and imported as one file without secrets.
- The detail of an address blocks for a chosen time, can add it to the never-blocked ones and report it to AbuseIPDB (on confirmation, counts, ports and times only).
- History of the presence of a device for 30 days.
- The attacks in the database viewer can be narrowed by time, address, country, port and protocol.
- Response playbooks have a form: conditions and actions are ticked, countries chosen from those seen; the JSON stays under Advanced.
- The settings show what still needs setting up after the installation, with a way to the field.

## 2027.01.001

### Fixes

- With the trap running as its own service, 2000 source addresses in an hour (or 32 of one IPv6 /64) stopped the
  recording of every further new address. Those are now still recorded (at most 300 events a minute, 2 of each) and
  are not blocked automatically; reaching the hourly limit is reported as a warning.
- The decoy game and the web maze of the HTTP honeypot judged a request by its first part only; a request sent in
  several parts is now read whole (up to 4 kB, 2 seconds).

- The DNS check of a chosen server reported "up" when the server did not answer (the error of `dig` was taken for an
  answer). A `ping` or `dig` that runs out of time is now stopped.
- Events of the proxy monitor are handed to the live view safely between threads.
- All SSH calls for fail2ban store a new host key in the data directory, as the reading of sessions does; keys already
  pinned in `~/.ssh/known_hosts` are still checked.
- One broken response playbook rule switched off the rules after it; now only the broken one is skipped.
- Saving response playbooks checks the rules (known keys and types, actions `block`, `notify`, `tag`, at most 100) and
  says which rule is wrong.

### New

- Traps in detail (user menu): totals and trends for each trap, a flow from country through trap and furthest step to
  the outcome, the values tried most often, and for every source the timeline of what it did and when it was blocked;
  filters by period and trap, CSV export. It only reads the records. What attackers typed is shown to administrators only.
  Sentinel Commander shows the same view.
- A service can be edited (target, type, text) and keeps its history.
- The checks of a service can be paused and resumed with a button.

### Documentation

- The reference lists further configuration keys and API addresses and the settings of the trap features.

## 2026.12.098

### New

- Trap evaluation (user menu, and `/api/phone/trap-eval` for the application): SSH sessions sorted into script
  families, likely human, likely AI agent and unknown by the shape of their commands (a guess, the rules are shown on
  the page); the two groups of the notice experiment with the first session of every address, Fisher's test and the
  `echo ai-agent` count; the numbers of the decoy game. Reading only, kept for 5 minutes.
- `[honeypot] notice_since` = start of the notice measurement; without it the time a changed notice text was first seen.
- A web maze on the HTTP honeypot, off by default (`[honeypot] web_maze = true`): an invented company with a website,
  staff tools, a partner API with a guest token, source hosting, a build server, object storage, a vault, a staff
  directory and a mail archive. Every page leaks a way to two others, without end; nothing is stored per page, nothing
  is executed, nothing of a request is copied into an answer. A credential used from another address links the two.
- One record per source instead of one per request: how deep it got, how many requests, which services and linked
  addresses (address detail, live log).
- A block waiting because of `web_maze_hold` is kept in the database and survives a restart.
- `[honeypot] web_maze_hold` = minutes a source in the maze is left alone before its automatic block is sent
  (default 0: blocked as before).
- `[honeypot] lure = true` (default off): the addresses that find the decoy game now see it where attackers look (a
  line on stderr after reconnaissance commands, the motd) and get plausible answers to `cd`, `echo` and `uname`; the
  game has five vaults, a story, notes and clues, and the web maze's mails carry the same notes.
- `[honeypot] fake_gpu = true` (default off): the SSH trap answers like a machine with two idle graphics cards
  (`nvidia-smi`, `lspci`, `/proc/driver/nvidia`, matching CPU and memory) and a training directory. Text only.
- With the maze on, `/`, `/robots.txt`, `/staff` and `/api` answer with the company's pages; every other address answers
  as before. With it off nothing changes.

### Fixes

- With asyncssh 2.25 or newer the SSH trap again cuts off a client that does not read its answers; they waited in a
  queue of asyncssh which the limit did not count.
- A second change of the watchlist right after the first one is used too.

## 2026.12.097

### Fixes

- One IPv6 /64 can take at most 32 of the 2000 source addresses an hour of the honeypot's service, so it cannot stop the
  recording of others.
- Service checks: an expected status outside 2xx (401, 503, a redirect) counts as up; with certificate verification off
  the certificate is still read and its expiry watched.
- A visitor who only sends the word "demo" is no longer left out of the honeypot's details.
- The database backup is readable by the service only (0600).
- A negative `limit` no longer returns a whole table.
- A blocklist that answers with no entries keeps the previous list; networks wider than /8 (IPv4) or /16 (IPv6) are ignored.
- SIEM: documents refused inside a `_bulk` answer are logged, those refused with 429 are sent again.
- Router commands for one address run one after another, so a short block cannot slip into a normal one.

## 2026.12.096

### New

- Two more read-only views for Sentinel (`/api/phone/places`, `/api/phone/services`), for the wall display: places of the
  attacks of the last 24 hours (country code, position rounded to a degree, count) and the watched services (name, state,
  since when down, uptime). Neither holds an address; a service never named shows its type and number.

### Fixes

- RSS dates are in RFC 822, the CEF export escapes `=`, `|` and `\`, and the Prometheus rule for Pi-hole no longer fires
  without a Pi-hole.
- The anomaly and prediction figures count quiet windows and days as zero (the prediction leaves out the unfinished
  day); the trend chart uses local days.
- A refused MQTT connection is reported. A batch the SIEM did not take is sent again. MISP values with a mask or a port
  are matched.
- The offline shell holds the files the page asks for, so they are not downloaded twice after an update.
- The container image has `arp-scan`.

### Improvements

- Keyboard focus is visible, and Tab stays inside an open dialog.
- A filter of services whose certificate is invalid or ends within 30 days.

## 2026.12.094

### Upgrade notes (read before upgrading)

- E-mail alerts: the certificate of the mail server is now checked. With an own CA set `[alerts] smtp_ca`.
- The audit log cannot be deleted from or written to in the database viewer any more.
- DNS and ping checks refuse a name starting with `-`, `+` or `@`.
- `POST /api/sentinel/reset` now drops what is saved in `data/sentinel.json`, so the configuration applies again.
- `.dockerignore` leaves `conf/` and `data/` out of the image: both must come as volumes.
- `setup.sh` offers no default password any more and stores the local account's password as a scrypt hash.
- With alerting on, a service that fails three times in a row now sends a push (and one when it is back), and so does a
  certificate with under 14 days left; switch it off per service. A newly open port of a known device pushes and becomes a
  finding in Sentinel.
- The audit log is now kept for 365 days (`[db] audit_retention_days`, 0 = for ever); records of unblocks stay.

### Improvements

- Without `[auth] secret` the generated key is kept in `data/auth-secret`: a restart signs nobody out.
- Alert channels: a test message and the last result of each in the settings; a channel that fails is written to the log.
- "Never block" next to "Unblock", a list of these exceptions on the MikroTik tab; unblocking asks first, and block and
  unblock buttons say what happened.
- Settings have described and typed fields in both languages, the sections LDAP, database, feed, GeoIP, SIEM and MQTT, and
  say what waits for a restart. Dialogs are readable in the light theme.
- Services are checked 30 seconds after a start. A failed database maintenance or daily report, and under 500 MB free for the
  data, are findings in Sentinel. The history of a removed service is deleted.
- `setup.sh` and the Dockerfile install the locked, hashed dependencies; the installer no longer asks about the removed
  Security Center.

- An unblock the router refuses is shown as failed; one the router did not get is sent again.
- Undo in the database viewer brings back whole rows (captured payload, protocol of a ban). The export is newest first and
  says in the file name when it is cut at 50 000 rows.
- Settings say when the address or token of Sentinel come from saved data and can drop them; the `threat` section is there once.
- Mail: port 465 (TLS from the start); a mail that is not sent is written to the log.
- Webhook: `POST /api/webhook` with the token in `X-API-Token`, an optional `[auth] webhook_token`; tokens are masked in
  the access log. Callers of `/api/webhook/{token}` and `?token=` keep working.
- Less load: one reading of the router's lists for a wave of blocks, statistics counted by the database, the health check
  without a login counts nothing, hidden tabs and pages ask for nothing, `VACUUM` only when a fifth of the database is free.
- CI runs on every push, with pyflakes; browser tests of what the page sends.

### Fixes

- A manual block with "Permanent" (also one of Sentinel Aegis) ended after a week. An empty `timeout` is now permanent, a missing
  one is still a week.
- Pushes about new and lost devices respect the switches of the device.
- Saving the settings changes only the lines you changed: comments and the layout of `sentinel-alert.conf` stay, empty defaults are
  not written. A value the service could not start with (`port = abc`, `enabled = ture`) is refused.
- Switching a firewall or NAT rule asks first, is written to the audit log and reports a refusal of the router. The rule is picked
  by its comment when only it has it, and nothing is done when the list changed meanwhile.
- `[threat] intel_autoblock` blocks only with `[mikrotik] auto_block`, as documented.
- Watchlist and playbook pushes come at most once in 30 minutes for one address, with the number held back, and are sent one by
  one.
- The network scan no longer stops the web interface while DNS does not answer. Ports of a known device are probed once an hour
  (`PORT_SCAN_INTERVAL`, seconds), of a new or returned one at once.

### Security

- Passwords, tokens, keys and webhooks are no longer sent to the settings window; it says that one is set, to be replaced or
  removed.
- Logged-in users (`who`) are read only from a host whose SSH key matches the one stored on the first connection.

## 2026.12.093

### Improvements

- Backups can be encrypted for a public key (`[db] backup_public_key`, X25519 in the format of the tool `age`); the private key stays
  with you. One archive then holds the database, the settings, `sentinel-alert.conf`, TLS and SSH keys, and the settings window lists what
  is missing. `backup_cli.py --new-key` makes the pair, `--check` checks an archive and `--restore` restores it, also on an empty
  machine. When a backup cannot be encrypted, none is made and Sentinel gets the finding. Without a key everything runs as before.
- The nightly archive of settings also holds the settings of the network and devices, the map and the watchlist.
- The trap in the phone application: every service except SSH lists what was sent to it, with the counts, the first and
  the last time and who sent it: requests of HTTP with their body in short, lines of telnet, Redis, FTP and SMTP, names of a
  login, and what does not belong to the port (TLS, HTTP, marks of scanners). Whatever may be a password is replaced by `***`.
- The `minecraft` decoy keeps reading for a few seconds after it has refused a login and records what the client sends. The
  limits of a session and of connections are the same as before; nobody gets into a game.

### Security

- An upgrade never switches the service to root by itself any more. When its user cannot read or write something, the installation
  says what, the service stays without root and the agent of the host reports it to Sentinel. A drop-in that an earlier package
  wrote is removed, one of yours stays.
- Default data are copied and settings are written without following links found in the data directory.
- The installation takes only the recorded files of the dependencies, pip itself included, and builds nothing from source.
- One connection with a long `Host` header no longer stops the whole trap for seconds; the header is read without a regular
  expression. What an attacker sees of the trap is the same, byte for byte.
- Events of the trap have a limit for one address too (120 a minute). Events over a limit are counted and said in the live log with their
  addresses, and an address that comes while the common limit is used up is still recorded.
- The phone view of the trap shows a value only when its name is known to hold no password or when it is an attack. A password in
  an unknown field, instead of a name or in a command (`echo root:…|chpasswd`) is `***`, in commands of SSH too.
- Never blocked, on any path: the public address of this network (`[home] ip`, or the detected one), the gateway, the addresses of this
  machine, the DNS resolvers it uses and the well-known public ones, `trusted_proxies` and 100.64.0.0/10.
- A viewer and the API token see the last attempts of an address without the tried passwords.
- Settings: only known sections and keys are saved, without control characters, and a full disk leaves the file whole.
- A sign-out that could not be stored says so, and while the list of ended sessions cannot be read, no session is accepted.
- `/api/backup` takes `POST` only: a link on another page cannot start a backup. **Change scripts that used `GET`.**
- The trap's service reaches DNS only on this machine and in private networks, and does not see `/mnt`, `/media` and `/srv`. With a host
  name in `[honeypot] host` and a resolver on the internet, write the address instead.

## 2026.12.092

### Improvements

- The globe inside the phone application: the small window shows nothing but the globe. The card of a new attack and the
  source of the data come with the whole screen; the application names the source in its statistics too.
- The trap in the phone application: 24 hours, 7, 30 or 90 days, services by what they are for, attempts in time. Every
  service has its addresses and tried names, and all commands whole with who typed them and when. The
  passwords attackers tried are not sent to the phone.
- The decoy game in the phone application: who found it, who played, how far they got, and the course of every player. The
  single moves of an SSH session are kept from this version on (at most 500 of a session, as long as the attacks).

### Changes

- The default place of the globe, used until the location is found or set, is the middle of Europe.

## 2026.12.091

### Improvements

- The globe inside the phone application: the small window above the list shows only the globe and the source of its data.
  The buttons and the legend come with the whole screen, and the globe fits the screen again after every change of its size.

## 2026.12.090

### Changes

- The globe can be shown inside the phone application of Sentinel: the same globe, only for reading. Sentinel opens it with
  a ticket that works once; the session lasts 30 minutes and cannot read or change anything else in Alert.
- Sentinel can read numbers for the phone application (summary, attackers, countries, networks, trends, honeypot, devices).

### Improvements

- Services: the list no longer blocks the server and is computed again only after a new check.
- Services: long names and addresses fit in the tiles, the table and the detail, also on a phone.
- Package: an upgrade restarts the honeypot only once.

### Fixes

- A service with `"enabled": false` is shown as paused. It is not checked, counted or announced.
- The last report of a service that reports by itself survives a restart of Alert, which no longer causes a false alarm.
- A state of a service that changed while Alert was off is announced after the start.
- An interrupted write no longer damages the list of services.

### Security

- A used sign-in ticket from Sentinel stays used after a restart of Alert. Used tickets are kept in the database; when that
  cannot be written, the sign-in is refused.
- A sign-in ticket issued before Sentinel ended the sessions of the account (removed, disabled, new role) is refused.
- Refused sign-ins no longer hold back the request of Sentinel that ends sessions.
- When Alert was off while an account was removed or changed, the repeated request of Sentinel (from 2026.12.196) ends the sessions
  from before the change; a later sign-in stays.

## 2026.12.089

### Changes

- Services: what does not work comes first, with the reason and since when; a healthy service takes one line, the rest is
  in its detail and in the table. The counts in the toolbar filter the list.
- The tabs are ordered Threat map, Home network, Services, Proxy, Pi-hole; the number keys follow.

### Improvements

- New state "unstable": the service works now, but failed at least twice in the last 24 hours.
- Better readability: larger small text, higher contrast, the same severity colours everywhere, always with an icon or a word.
- When the honeypot stops, it first delivers the events that are still waiting (at most a few seconds).

### Fixes

- A service without any successful check on record no longer pretends to know when its outage started.
- A restart during the start of the honeypot no longer leaves "Failed with result 'signal'" in the journal.
- Light theme: readable accents in work mode and buttons of a failing service in the table.

## 2026.12.088

### Improvements

- The free DB-IP database of cities, where it is used as `GeoLite2-City.mmdb`, is refreshed by itself once a month too
  (about 60 MB). Files from MaxMind are never touched. `[geoip] city_refresh = false` turns it off.
- The attribution *IP Geolocation by DB-IP* is shown under the globe when a DB-IP database is in use.
- The globe in its own window shows only the globe.

### Fixes

- Threat map on a wide screen: the bottom of the map with the legend and the attack card, and the footer, were cut off by
  the height of the summary row.

## 2026.12.087

### Improvements

- The free DB-IP database of providers (`dbip-asn.mmdb`), where it is in use, is refreshed by itself once a month, without
  a restart. The new file is checked first; when anything fails, the old one stays. `[geoip] asn_refresh = false` turns
  it off.
- Settings, Status tab: the attribution *IP Geolocation by DB-IP* when a DB-IP database is in use.

## 2026.12.086

### Fixes

- Blocks that Sentinel Commander holds and Alert's list for the router lost are added back, without a notification. An
  address unblocked by a person in Alert stays unblocked. Only when the router fetches its list itself (`push = false`).

## 2026.12.085

### Security

- Two-factor sign-in switched on in Settings now covers administrators who sign in with an LDAP password. Where it is
  already on, nothing changes until `totp_ldap = true` is set, and Settings says what the code protects.
- A session started from Sentinel Commander belongs to a named account, lasts 8 hours for an administrator and can be
  ended by Sentinel Commander. Administrators signed in from there before the update sign in once more.
- The settings export and overview no longer contain passwords, tokens and signing keys.
- An open live channel ends with its login.
- The SSH trap ignores variables sent by the client and disconnects one that does not read its answers.
- A visitor of a foreign web page that sends requests to the trap is blocked for a short time only.

### Changes

- Hits for the automatic block add up within 24 hours, no longer without a time limit.
- The SSH trap records connections without a login too, as it does without session capture.

### Improvements

- Sentinel Commander can read what Alert knows about an address (attacks, country, provider, reputation) for its address
  audit.
- The free DB-IP database of providers is used when the GeoLite2 one is missing.

### Fixes

- One browser that stopped reading no longer holds back automatic blocking and notifications.
- A block refused by the router is reported as refused, also for several addresses at once.
- While the router does not answer, blocks wait in the queue and the interface stays responsive.
- Automatic rules never block private addresses or addresses on the ignore list.
- A router that fetches its list gets up to 12 500 addresses (was 5 000); a longer list is reported.
- An address banned again by fail2ban is recorded again.
- Pruning old backups touches only files created by Alert.
- The installer writes the viewer account, API token, proxy header and rate limit into the section where they are read.
  Values that an older installer put into `[ldap]` are reported at start; move them to `[auth]` by hand.
- Metrics are published over MQTT again; the attack counts of the map no longer grow with every refresh.
- Night maintenance of the database no longer pauses the service.

## 2026.12.084

### Improvements

- The list of blocked addresses can include the end of each block and the recorded attacks behind it, for the
  blacklist window of Sentinel Commander.

## 2026.12.083

### Security

- More kinds of connection a web page can cause in a visitor's browser, the proxy monitor's included, lead to a short
  block only; addresses seen only that way are left out of the block list feed and the IOC export.
- Text typed by an attacker can no longer cut a session short in the IOC export.
- The package changes access rights of a key named in the configuration only when it is a plain file inside
  `/etc/sentinel`; with an unreadable key elsewhere the service keeps running as root and says why.
- The installer downloads the GeoIP databases into a private temporary directory.

### Fixes

- Without a GeoIP database the same fail2ban ban is no longer reported again on every poll.
- `setup.sh` writes the proxy settings and the public IP so that they take effect, and the service user can read the
  SSH key. An existing configuration is not rewritten: rename its `[sniproxy]` section to `[proxy]`.

## 2026.12.082

- **Security: a two-factor code is accepted once** (sign-in and switching 2FA off; after a restart of the service the last
  code is not remembered). To switch 2FA off right after signing in, wait for the next code.
- `README.md` describes the sample firewall rules.
- `requirements.txt` names `requests` (used by `HTTP_HTTPS.py`; the locks already held it).

## 2026.12.081

- **Security, behaviour change:** a web page that makes its visitor's browser connect to the honeypot can get the
  visitor blocked for a short time only. Sessions a browser can be made to send — HTTP with a browser User-Agent (or with
  cut off headers), TLS, WebRTC (TURN) and connections without any data, on every port — are marked `browser-like`. They
  count towards automatic, threat-intel and playbook blocks as before, but when an address sent nothing else, the block
  lasts `[mikrotik] short_block_seconds` (default 3600, 60 to 86400) and its comment starts with `short-`. One other
  session from the address, also later, means the normal time. A short block never replaces or shortens another block,
  and every other block replaces it. Addresses with browser-like sessions only are not in the block list feed or in the
  IOC export.
- Proxy monitor: after a restart, events already recorded are not counted or blocked again (an address unblocked by hand
  stays unblocked), and the last lines of every configured log are read, not of the last one only.
- **Security:** the proxy diagnostics (`/api/sniproxy/debug`) need an administrator; an IPv6 address with a zone is not
  accepted as public and the address menu shows it as text.
- The service worker installs again (it listed a file that does not exist).
- **Security, behaviour change:** an LDAP account gets in only with an assigned role. Until now every account of the
  directory with the right password was a viewer; now an account in neither `[ldap] admins` nor `[ldap] viewers` sees
  only a page asking it to contact the superadmin for a role (`[ldap] role_request_contact`: e-mail or URL).
  **Before the upgrade** add everybody who should keep read access to `viewers` (comma separated login names), or set
  `[ldap] default_role = viewer` for the old behaviour, then restart. Local `[auth]` accounts and single sign-on work
  as before. Viewers have to sign in once again after the upgrade, and a role removed from the configuration now ends
  running sessions of that account after the restart.
- HTTP/HTTPS extractor reads Wazuh 5 findings (`wazuh-findings-v5-*`); Wazuh 4 indices are gone after the upgrade.

## 2026.12.080

- Events are no longer lost when Sentinel refuses them (429, its limit per machine) or does not answer: they wait in
  memory (500 at most, the oldest are dropped first and counted in the log), are sent up to 25 in one request and are
  tried again with growing delays, or after `Retry-After`. A restart of Alert loses what waits.
- **Security:** the database viewer shows every value as text. A user name typed into the login form was inserted into
  an administrator's page as HTML.
- **Security:** parallel login requests can no longer pass the limit (5 failures a minute per address). New limits: 20
  failures a minute per account name and 60 in total; a login directly from this machine is held only by the address
  limit.
- **Security:** the SSH trap opens at most 10 sessions per connection, holds at most 32 KiB of input per session and
  stops serving a client that does not read the answers.
- **Security:** request bodies are limited to 1 MiB without a login and 16 MiB with one (413).
- The audit log counts repeated failures of one address (login, single sign-on, block list) in one row per hour
  (`root (×12)`; only the first name is kept), holds at most 5000 such rows and drops them after `[db] retention_days`.
- Package: the installation script changes ownership safely.
- **Requires Python 3.11 or newer** (3.9 and 3.10 dropped). RHEL 8/9 use the `python3.11` or `python3.12` package;
  Ubuntu 22.04 is no longer supported. An upgrade rebuilds an environment made with an older Python.

## 2026.12.079

- New: `[honeypot] enabled = false` switches the honeypot off: no port is opened, its service ends without restarting
  and its silence is not reported (an alarm already raised is closed). Default `true`, nothing changes.
- New: `[home] lookup = false` skips asking api.ipify.org / ifconfig.co for the public address at start. With `[home] ip`
  set they are no longer asked at all (their answer was not used).
- Documentation: example reverse proxy on a second port of Sentinel's host name, with single sign-on.

## 2026.12.078

- New: `[mikrotik] push = false` switches the SSH push off (default `true`, nothing changes). With `[feed] router = true`
  blocks are then only recorded in Alert, expire, respect the whitelist and unblocking and show in the web UI, and the
  router fetches them. No `host` or SSH key is needed. Only public IPv4 addresses can be blocked this way.
- New: a router that used to fetch its list and has not asked for 10 minutes is reported (push notification, live log,
  a finding in Sentinel), and again once it has been asking for 10 minutes.
- Fetching by the router is still **not tested on a router**.

## 2026.12.077

- **Blocks come back after a router reboot.** RouterOS drops entries with a timeout; Alert now keeps its own record,
  notices the restart by the uptime and sends the still valid blocks again with the remaining time. An entry removed
  by hand on the router stays removed.
- New, off by default and **not tested on a router**: `[feed] router = true` lets a RouterOS 7 script fetch all blocks
  from `/feed/router` with its own kind of key; the script is in the documentation. The push over SSH is unchanged.
- Demo attacks made by an administrator are no longer in the blocklist feed.
- Fixed: the offsite backup copy (rsync) used a fixed key next to the code instead of `[scanner] ssh_key`, and a
  failed copy was reported as done. A failure now shows in the live log and in the backup finding in Sentinel.
- The setup script and the README no longer suggest the router's `admin` account.

## 2026.12.076

- Fixed: a false "blocking on the router fails" alarm when the configured SSH key is missing but ssh logs in with a
  default key. The missing key is now reported only when the login fails too.
- Documentation: behind a proxy that rewrites `Host`, the live websocket needs `X-Forwarded-Host` or
  `[server] allowed_origins` in every browser (Chrome sends no `Sec-Fetch-Site` for websockets).
- Hardening: the packaged web service runs with `ProtectSystem=strict`. It writes only its data and configuration
  directories and the honeypot event socket. A `[db] backup_dir` elsewhere is opened by a drop-in the package writes on
  install and upgrade; after changing it, reinstall the package or add `ReadWritePaths=` with `systemctl edit`.
- A backup directory the service cannot write is reported at the start and after the nightly backup (live log, finding
  in Sentinel) with what to add; a read-only data directory stops the start with the same explanation.

## 2026.12.075

- **Alert reports by itself that blocking on the router does not work** (push notification, live log, a finding in
  Sentinel, and again when it recovers): the SSH key is missing or unreadable, the router refuses the login or does
  not answer, or it refuses the block commands. Watched while automatic blocking is on; reported after 10 minutes.
- **Fixed: 2FA and the API token could not be saved** on a package install (the config file is read-only for the
  service user). They are now stored in `ui-settings.conf` in the data directory (mode 600), which takes precedence
  over `[auth] totp_secret` / `api_token` of the config file. Lost authenticator: delete the `totp_secret` line there
  (and in the config file, if set) and restart. The general configuration editor is not covered by this.
- **Requests from other origins are refused**: the live websocket and every state-changing request with a login must
  come from a page of this site (sibling subdomains included in "other"). Clients that are not browsers are not
  affected. A reverse proxy should pass `Host` or `X-Forwarded-Host`; if it cannot, list the address in the new
  `[server] allowed_origins`.

## 2026.12.074

- **Alert reports by itself that its honeypot does not work** (push notification, live log, a finding in Sentinel,
  and again when it recovers):
  - the honeypot's service cannot deliver events for 5 minutes (split honeypot, package install);
  - the web service's event socket is checked every minute and reopened when it is not working;
  - nothing recorded for unusually long: only on instances with at least 7 days of steady traffic (20 events a day or
    more). The limit is 3 times the usual longest pause, at least 2 hours; quiet and LAN-only instances are not watched.

## 2026.12.073

- **Fixed: events of the honeypot were lost** - the web service's event socket was closed by the memory cleanup
  (uvloop closes a server nobody refers to). The honeypot kept the sessions in memory but could not deliver them.

## 2026.12.072

- SSH trap: command capture also starts with asyncssh 2.25 (one listen address is passed as text).
- **The honeypot can no longer open connections** (neither to the network nor to services on the same machine): an
  nftables rule for its user, loaded when its service starts. Connections to it and its socket to the web service work
  as before; DNS stays open. Without the `nft` command the honeypot starts without the rule and the journal says so.
- **Tighter sandbox for the web service**: only the system calls of a normal service, only the network families it uses,
  no namespaces, devices, kernel log or other users' processes. SSH, rsync, ping and arp-scan keep their rights.

## 2026.12.071

- **The honeypot runs as its own service** (`sentinel-alert-honeypot`, package install) under an unprivileged user with no
  SSH key or client, token, database or full configuration. The web service, which holds the SSH connections, only takes
  events from it and checks them. The upgrade does it by itself: ports, settings, history, the SSH trap's host key and
  experiment marks stay. Way back: `[honeypot] split = false` and reinstall the package.
- New decoy `minecraft` (port 25565, only when listed in `extra_services`): server list ping and login, the player name
  is recorded.
- `[server] trusted_proxies`: a reverse proxy on another machine can be trusted for the client address and HTTPS.

## 2026.12.070

- Login limit and audit log: the address is the one the proxy appended, not the client's own `X-Forwarded-For`.
- The audit log is readable by administrators only; the debug endpoint no longer returns a part of the Sentinel token.
- Demo attacks block nothing and are not exported to SIEM.
- Disabling 2FA needs the current code; a new secret cannot replace an enabled one.
- CSV export neutralises spreadsheet formulas; the PDF report uses a private temporary file.

## 2026.12.069

- **LDAPS checks the server certificate** (it did not). A private or self-signed certificate needs `[ldap] ca_cert = /path`
  (or add it to the system store); `verify_tls = false` switches the check off. Certificates issued for an IP address work.

## 2026.12.068

- `[mikrotik] ssh_key`: the router can have a key of its own. Without it the key from `[scanner] ssh_key` is used as before.

## 2026.12.067

- Events from the incoming webhook are counted apart for `min_hits`.
- An automatic block is remembered for an hour, so an address attacking again later is blocked again. An address
  unblocked by hand stays unblocked until Alert restarts. A block the router already has is not announced again.
- Fail2ban unban works only for monitored hosts.

## 2026-12-23 — Stricter handling of inbound events and decoy tokens (2026.12.066)

- **Security:** events received by the inbound webhook no longer run the playbook action `block` (`notify` and `tag`
  run as before).
- **Decoy tokens:** with `[honeypot] decoy_secret` set, unsigned tokens are no longer recognised. While some agents
  have no secret yet, `decoy_accept_unsigned = true` keeps accepting them. Without a secret nothing changes.
- **Fix:** a honeypot connection is closed even when handling it fails.

## 2026-12-23 — Stricter validation of addresses sent to the router (2026.12.065)

- **Security:** addresses passed to the router are now accepted only as plain IPv4/IPv6 addresses (no zone ID) and
  are always written in their canonical form; block durations and fail2ban jail names are matched in full. Update
  recommended.

## 2026-12-23 — Decoy token signed with an optional shared secret (2026.12.064)

- **Security:** the decoy token's host name was masked only with a fixed, public XOR constant, not a secret —
  anyone could forge a token for any host, as many as they liked, and exhaust the hourly report quota for real
  reads. An optional shared secret (`checks.decoy.secret` in the agent, `honeypot.decoy_secret` here) switches
  the token to an HMAC-tagged form Alert actually verifies before counting it against the quota; without a
  configured secret, behaviour is unchanged. The quota itself stays global and shared (10/hour) — not part of
  this fix.

## 2026-12-22 — Install script hardened, decoy reports (2026.12.063)

- **Security, package:** the install script, which runs as root, no longer follows links or touches paths the service user can redirect. Before, somebody in control of Alert could have gained root at the next upgrade.
- **Decoy reports:** at most 10 token reports an hour, retried when Sentinel does not accept them; an invented token is not a new player; a locked game opens again after an hour; hits on `/recover` carry the real port.

## 2026-12-21 — Decoy game for attackers (2026.12.062)

- **Decoy game, on by default:** part of the SSH trap sessions (`[honeypot] maze_share`, 50) find a recovery program: a maze that hands out pieces of a made up key and whose third level never ends. The same game answers on the HTTP honeypot at `/recover`. Nothing is executed. `maze = false` switches it off.
- **Reports to Sentinel:** when an attacker plays (at most once in 6 hours), and when the token of an agent's decoy file is used (names the host). Internal addresses are answered for the token but never recorded as attacks or blocked.

## 2026-12-21 — Alert no longer runs as root (2026.12.061)

- **Package:** the service runs as the system user `sentinel-alert` with two capabilities only (`CAP_NET_BIND_SERVICE` for honeypot ports below 1024, `CAP_NET_RAW` for `arp-scan`). An upgrade hands over the data, the backups and the SSH key, and makes the configuration and TLS key readable. If the user cannot be created or cannot read something it needs, the service stays on root and the upgrade says why.
- **Note:** a configuration management tool that writes `sentinel-alert.conf` as `root:root 0640` would lock the service out; keep the group `sentinel-alert`.

## 2026-12-21 — The notice reaches automated clients (2026.12.060)

- **SSH trap notice:** it is now also sent as the SSH authentication banner, before the login. Until now it appeared only in an interactive shell and in `cat /etc/motd`, so clients that send a single command (scanners, agents) were counted as `notice=yes` without ever getting it. Compare the two groups only from this version on.

## 2026-12-21 — No leftovers next to verified backups (2026.12.059)

- **Backup check:** the verification opens the copy read-only and immutable, so it no longer leaves `-shm` and `-wal` files next to the database backup (the retention only removed `.db` and `.tar.gz`, so they piled up).

## 2026-12-19 — Backups are checked after they are made (2026.12.058)

- **Backup check:** after the nightly backup (04:00) both copies are opened the way a restore would open them: the database with SQLite's integrity check, the settings archive as a readable archive with only the expected files and valid JSON. A copy that cannot be used becomes the finding *Alert data backup* in Sentinel (own plugin name `sentinel_alert_backup`) with the reason, and an entry in the audit log; the next good backup closes it. Nothing is checked until the first backup after the start.
- **Docs:** the README names the free DB-IP Lite databases as a replacement for the MaxMind files, with the attribution their licence requires.

## 2026-12-19 — Blocks survive a router outage, country and ASN rules (2026.12.057)

- **Data sources in the settings:** the Status tab lists the threat-intel feeds (entries, time of the last download, error with the number of entries kept) and the GeoLite2 files with their age. Texts from outside are escaped.
- **Age of the GeoLite2 databases:** `/api/status` shows the state (ok / old / missing) and age in days of both files, and the heartbeat reports a finding to Sentinel when the City database is missing or either one is older than 60 days (the ASN database is optional and only reported when present and old). The databases are still placed in `data/` by hand.
- **Threat-intel sources:** `/api/threatintel/status` now has `sources_detail`: per source the entry count, the time of its last good download and the last error. A feed that fails keeps its last good entries instead of dropping them from the list until the next successful download. No UI yet.
- **Country and ASN rules:** `[mikrotik] geo_block_countries` / `geo_block_asns` block an attacker from a listed country (two-letter code) or ASN on the first hit instead of after the usual threshold (4 weeks, comment `sentinel-geo`); `geo_allow_countries` / `geo_allow_asns` win over them and `auto_block_ignore` still wins over everything. Only single addresses are blocked, never ranges; an address with an unknown location never matches. Needs the GeoLite2 databases.
- **Queue of blocks:** a block whose SSH call to the MikroTik failed (router down, network cut) is no longer lost until the address attacks again. It waits in a queue (up to 500, kept in `data/block_queue.json` across restarts), is sent when the router answers again and is dropped after a day. A block the router answered with an error is not queued, a manual unblock removes the queued block, and the count is in the router status (`pending_blocks`).

## 2026-12-19 — Resource limits of the service (2026.12.056)

- **Systemd unit (package):** `Nice=5`, `CPUWeight=50`, `IOWeight=50`, `MemoryHigh=30%`, `MemoryMax=50%`, `TasksMax=1024`, `CPUQuota=150%`: the service gives way to the machine when it is busy and a runaway process is stopped. The honeypot and scanner limits are unchanged.

## 2026-12-18 — Blocklist feed for recipients (2026.12.055)

- **Blocklist feed** (`[feed] enabled = true`, off by default): the addresses the honeypot caught as `/feed/blocklist.txt|csv|json` and `/feed/fail2ban.txt`, one key per recipient (only its hash is stored, revocable, `Authorization: Bearer` or `?token=`). Metadata only, never the captured payload; private and whitelisted addresses are never exported; TTL 30 days, minimum hits or services, filters `min_hits`, `service`, `since`; ETag/304, rate limit per key, cache. Every download and failed attempt is audited.
- **Settings → System → Blocklist — recipients:** create, list and revoke keys (the key is shown once). API `GET/POST /api/feed/tokens`, `DELETE /api/feed/tokens/<id>` (administrator).

## 2026-12-18 — Optional notice in the SSH trap (2026.12.054)

- **Notice for part of the SSH trap sessions:** `[honeypot] notice = <text>` (plain text, up to 300 characters) is shown after the login banner and in `cat /etc/motd`; `notice_share` (default 50) is the percent of sessions that see it, the rest is the control group. Every recorded session carries `notice=yes` or `notice=no`, so it can be compared whether the attacker behaved differently. Off unless `notice` is set; needs `ssh_capture`. It is an experiment, not a protection: blocking stays the defence.

## 2026-12-18 — Backup of the settings files, more fake services (2026.12.053)

- **IOC download button:** *⬇ IOC (CSV)* next to *Backup DB* in the settings window downloads the honeypot indicators of the last 30 days.
- **More fake services:** `[honeypot] extra_services` accepts `vnc` (5900), `mysql` (3306, a real protocol-10 greeting; the login name of the client is recorded) and `redis` (6379). They are recorded like the others, with labels in the legend and history; on the globe they use the grey "other" colour (the eight-hue palette stays).
- The nightly backup (04:00) now also writes `alerts-data-<time>.tar.gz` with the settings made in the interface (`settings.json`, `playbooks.json`, `services.json`, `svc_settings.json`, `fsc_hosts.json`, `fsc_notified.json`; mode 600, the last 7 kept). Before, only the database was saved and a lost data directory meant losing playbooks and service lists. The SSH host key is not included. The optional rsync copy sends both files.

## 2026-12-18 — SSH command capture, escalating blocks, IOC export (2026.12.052)

- **SSH honeypot with command capture:** `[honeypot] ssh_capture = true` replaces the banner on the SSH port with a real SSH handshake and an emulated shell. Every login is accepted and recorded with the typed commands; nothing is ever executed (answers come from a fixed table), sessions and connections are limited. Needs the new `asyncssh` dependency; without it the port keeps the banner mode.
- **Escalating blocks:** `[mikrotik] escalation = 1d,1w,4w` — an address that returns after its automatic block expired is blocked longer each time (forgotten after a year). Empty keeps one week.
- **IOC export:** `GET /api/ioc?days=&format=json|csv` — attacking addresses, JA3 fingerprints, captured commands (with SHA-256) and URLs; private and whitelisted addresses are left out.

## 2026-12-18 — Single sign-on from Sentinel (2026.12.051)

- `/sso?ticket=…` accepts a signed one-time ticket from Sentinel and starts a session (admin or viewer, as Sentinel says). Configure `[sso] enabled` and `secret` (32+ characters, the same as in Sentinel). The ticket is checked locally (HMAC-SHA256, 60 s life, audience, accepted once); refusals are counted per address and limited to 10 a minute. Off by default.

## 2026-12-17 — Themes shared with Sentinel, code split (2026.12.050)

- The interface uses the Sentinel themes (auto, dark, light, midnight, terminal, sepia, contrast, custom accent); the globe stays dark.
- `app.py` split into routers and modules (no change in behaviour).

## 2026-12-17 — The Security Center moved to Sentinel (2026.12.049)

- The Security Center tab, the SSH scan of the hosts file, the `/api/fsc/*` endpoints, the scheduled security scan and the Home Assistant alerts for it are removed, together with the `[security_center]` settings. The same picture (operating system and its end of support, firewall, fail2ban, SSH, vulnerabilities) is the Security Center of Sentinel now, fed by the agents. Machines without an agent are not scanned any more.

## 2026-12-17 — Bridge keeps the token Sentinel issues (2026.12.048)

- Fix: about half of the events to Sentinel failed with HTTP 401 when the bridge was configured with the shared registration token. Sentinel answers that token with a token of its own and every request made with the shared one issues a new token, so the bridge now keeps the issued token and uses it from then on.

## 2026-12-17 — Dependencies installed with a hash check (2026.12.047)

- The package carries a lock file per Python version (`requirements-py39.lock` … `py313.lock`) that pins every dependency to an exact version and lists the sha256 of every file published for it. The installation uses `pip --require-hashes`, so exactly those files are installed: a package swapped on PyPI after the release, or a damaged download, is refused. If the check fails the installation stops with a message instead of silently installing without it; `SENTINEL_ALLOW_UNLOCKED=1` turns the check off on purpose. A Python version without a lock behaves as before.
- Each release now carries an SBOM (CycloneDX) and is checked against the advisory database before it is published.

## 2026-12-16 — Securing the installation (2026.12.046)

- The web interface can run over HTTPS (`[server] ssl_cert`, `ssl_key`; `sentinel-alert-tls` makes a certificate and prints the lines). Both set = HTTPS, otherwise plain HTTP as before.
- `[server] host` and the new `[honeypot] host` accept an address or the name of a network interface (`eth1`); the honeypot may listen on several. With no config file at all the web interface listens on `127.0.0.1`; an existing config without `host` keeps `0.0.0.0`. Sample firewall rules are in `/usr/share/sentinel-alert/firewall/` (nothing activates them).
- The network map no longer fails when the device list answers 401 (logged out).

## 2026-12-16 — Strict Content-Security-Policy (2026.12.045)

- The page no longer contains any inline event handler: controls name their action with `data-click` / `data-change` / `data-enter`, and one dispatcher (`00-actions.js`) calls it. Only the names on an allow-list are callable, so markup that gets into the page from outside can neither run script nor call an arbitrary function.
- The policy has no `unsafe-inline` for script, and images, fonts and requests may go only to this site (plus the WebSocket of the same host); `object-src 'none'`, `base-uri 'none'`, `form-action 'self'`. Before, any script that slipped in could also send data to any website. Inline styles stay allowed (style cannot run code).
- Also: `Permissions-Policy` denies geolocation, camera, microphone, payment and USB.

## 2026-12-16 — Security audit, part 2: flooding, injected markup, token (2026.12.044)

- **Honeypot under load.** A flood of slow connections used to use up the process's file descriptors (the honeypot, the web interface and the ssh calls that block attackers share them): the web interface then refused connections and blocking stopped working exactly while under attack. At most 200 sessions run at once and 10 per address; connections over the limit are closed at once (the first ones from an address are still recorded) and counted in one log line a minute. The packaged unit also raises the descriptor limit to 65536.
- **Text from outside is no longer shown as HTML.** The name of an organisation (ISP) is registered by whoever owns the address, and hostnames on the LAN, log sources and answers of GreyNoise / Shodan are not trustworthy either; they appeared unescaped in the globe tooltip, the topology map, the log panel, the country window and the address details. A page with markup in every field was checked in a browser before and after.
- The API token can be read only by an admin (any LDAP user who is not an admin is a viewer, and the token outlives the account).
- The generated API schema and its pages (`/openapi.json`, `/docs`, `/redoc`) are no longer public.
- The login cookie is `Secure` over HTTPS (directly, or behind a proxy on this machine that says so); passwords are compared in constant time.

## 2026-12-16 — Security audit: certificate verification, sandbox, address link (2026.12.043)

- **Certificate verification.** The PiHole client and the SIEM export no longer skip checking the server certificate (the PiHole password and the events went to whoever sat in the path). Verification is on by default; per service `verify_tls = false` turns it off for a self-signed certificate, `ca_bundle` points at a private CA or the certificate itself. **Upgrade note:** a Pi-hole with its default certificate (issued for `pi.hole`, not for an address) needs `verify_tls = false` under `[pihole]` or its tab stops working.
- **Sandboxed service.** The packaged unit sets NoNewPrivileges, ProtectSystem=full, ProtectHome=read-only, PrivateTmp and kernel/cgroup/clock protection; writable are only `/etc/sentinel` and `/var/lib/sentinel-alert`. The honeypot parses data from the internet, so it no longer runs with a writable system.
- The ssh connection-sharing sockets go to the unit's private runtime directory (`SENTINEL_SSH_CONTROL_DIR`, set by the unit), so sharing keeps working with a read-only home. `arp-scan` is called directly when running as root (`sudo` cannot work under NoNewPrivileges).
- A link `#ip/<address>` (from Sentinel's "In Alert" button) opens the IP intel window and, for a known attacker, the place on the globe.

## 2026-12-15 — Link to Sentinel from the address menu (2026.12.042)

- The address menu has a **Findings in Sentinel** item: it opens Sentinel with the incident list filtered by that address. It shows only when Sentinel's web address is known: `[sentinel] public_url` (the address the browser uses), otherwise the origin of `url`, but not when that is this machine (a loopback address would open the browser's own computer).
- Needs Sentinel 2026.12.115 or newer on the other side; an older one opens its normal window.

## 2026-12-15 — Dashboard mode for a wall display (2026.12.041)

- The user menu has a **Dashboard** item (the older `?kiosk` address and the palette command still work). The dashboard goes full screen when started by a click, hides the controls (tab bar, globe tools, menus, bell), makes the summary numbers much bigger and rotates the tabs on a timer.
- A thin bar at the top counts down to the next view and a label in the corner names the current one. Esc exits; on a screen without a keyboard a small **Exit dashboard** button appears for a few seconds after any movement or touch.

## 2026-12-15 — Theme: dark, light or automatic (2026.12.040)

- The settings have a three-way theme choice instead of the light-mode switch: Dark, Light and Auto. Auto follows the system setting and switches by itself when the system does (for example at sunset), without a reload.
- The globe and everything drawn on it (the legend, the place card, the controls, the counters) stay dark in every theme, because the textures are night imagery; with the light theme the labels on the globe were dark on dark.
- The new parts (guide, event center, address menu, mobile bar, service tiles) were checked in the light theme.

## 2026-12-15 — Phone navigation, tablet layout, new guide (2026.12.039)

- On a phone the tabs are in a bottom bar with icons and labels; the ones that do not fit (Proxy, PiHole) are under More, the bar follows the tabs the signed-in user can see and the language, and it keeps clear of the home indicator.
- On a tablet or a narrow window the map is taller (up to 70 % of the height) and the legend no longer covers the tool column; the system log and the attack history have a fixed height instead of stretching the page to over a thousand pixels.
- The first-start window is a four-step guide: how to read the globe (arrow thickness and speed), the one address menu, the status dots and the bell, and quick controls (keys on a computer, the bottom bar on a phone). It can be opened again from the user menu.

## 2026-12-15 — One address menu everywhere, event center (2026.12.038)

- Every address has the same menu wherever it appears (top attackers, attack history, the place panel, lists): IP intel, block or unblock on the router, watch, show on the globe with its place panel, copy, export. Open it with the ⋯ button, the right mouse button, or a long press on a phone. Blocking and unblocking ask for confirmation and say which address they act on.
- The bell in the header keeps everything that briefly appears in the corner (threats, warnings, information), grouped when it repeats, with an unread dot that turns red when a threat is waiting. Each type can be switched off as a pop-up and is still kept in the list.

## 2026-12-15 — Proxy and PiHole in the same look as Services (2026.12.037)

- The counters of the Proxy monitor and PiHole tabs are the same cards as in Services, and every PiHole instance is a tile with its state, queries, blocked share and clients, so the three tabs read the same way and look the same on a phone.

## 2026-12-15 — Services as tiles, automatic network map, known devices (2026.12.036)

- Services are shown as tiles by default (the table stays one click away, the choice is remembered): state, availability for 24 h and 30 days, response time, the history strip and when the service last failed. The ones that are not working come first, and the counters above act as a filter.
- The network map builds itself from the scan: every scanned device becomes a node, hung under its configured parent or under the gateway, laid out as a tree with the router in the middle and fitted to the view; devices without a link go in a grid below. ALL DEVICES switches it off to return to the hand-picked map; AUTO rebuilds and tidies it. Only the nodes you placed yourself are saved.
- A new device in the LAN has a Known button next to the NEW badge. The confirmation is stored on the server, so the badge goes away on every client and stays away after the device is edited.

## 2026-12-15 — Attack panels: heat map, grouped history, richer lists (2026.12.035)

- The radar is replaced by a heat map of the last 24 hours by hour and protocol: when and with what the attacks came. A click on a protocol filters the globe and the history.
- Top attackers show country and ISP, the protocols used, when they were last seen and whether they are blocked; inline actions for address information, watching and blocking. A click opens the place panel.
- Attack history is grouped by source address (count, protocols, first and last attack, block state), each address expands to its individual attacks, and it can be searched by IP, country or ISP. The protocol filter is a list of the protocols that actually occur. An attack that came after the block is still marked as a sign that the block is not effective.
- Top countries have a 24 h trend line; a click turns the globe to the country, opens its place panel and narrows the history to it, a second click clears it.
- System logs can be filtered by level (attacks, warnings, OK, info) and searched, and the feed can be paused; rows that arrive meanwhile are shown after resuming.

## 2026-12-15 — Readability, header, summary tiles, empty states (2026.12.034)

- Readability: no text under 11 px (about 300 places in the page and scripts), the muted grey raised from contrast 3.7:1 to 6.7:1 on the dark background (5.6:1 in the light theme), less letter spacing outside headings, chart labels larger.
- Header: connection and Sentinel state as coloured dots with an explanation in the tooltip; on the right only language, settings and a user menu (database, report, sign out) instead of five equal buttons.
- Summary tiles have a 24 h trend line, compare today with yesterday up to the same time (the whole of yesterday against a half-finished today always looked like a drop) and the last hour with the one before. Bans count as attacks, so the tiles are not zero in work mode. A click goes where the number comes from: trends, the last hour on the globe, a filter by protocol, the busiest place, the network, PiHole.
- The scrolling ticker under the header is gone.
- Empty lists say why they are empty (not signed in, work mode without a honeypot, nothing in 24 h, scanner off) and show a loading skeleton until the first data arrive instead of zeros.

## 2026-12-15 — Globe: legend, time window, place panel (2026.12.033)

- One protocol palette for the globe, legend, charts and help, checked for colour-blind readers on the dark background. Eight protocols have their own colour, rare ones share a neutral "Other".
- The legend lists only the protocols that attacked in the chosen period, with counts. A click on a row filters the globe and the attack history (again = all). Below it, what the arrows mean: thin with one arrow = few attacks, thick with more arrows = many, fast arrows = attacking right now.
- Period 1 h / 6 h / 24 h / 7 days. Seven days come from the server already summed per place (new `/api/globe/places`, behind login); the browser does not hold a week of records.
- Click on an arc or a point opens the place panel: attacks in the period and in the last hour, addresses, how many are blocked, protocol mix, the last 24 h by hour and the addresses with information, watch and block on the router, plus blocking all that still get through.
- Places whose addresses are all blocked are drawn as a dim dotted arc without arrows, so the ones still getting through stand out. A new attack lights its arc up for a few seconds.
- Globe controls are an icon bar with a visible label on hover (rotation, view, replay, country names, surface, full screen, new tab) instead of text abbreviations.
- Performance: the pixel ratio is capped and the number of drawn places drops while the frame rate is low, then rises again.

## 2026-12-15 — Globe: arrows towards the target (2026.12.032)

- Arrows run from the attacker to the target again, with the head in front. 030 reversed the direction by mistake (also for user sessions in work mode), so it looked as if the attacks went out from home.

## 2026-12-15 — Globe: arc weight by activity (2026.12.031)

- Arc and arrow thickness follows the activity of the place (attacks in 24 h and in the last hour): quiet sources stay thin, busy ones stand out. With about a hundred source places a day all arcs used to look equally strong.

## 2026-12-15 — Globe: whole arcs with arrows (2026.12.030)

- **One arc per source place** (about a metro area) instead of one dashed arc per attack. The arc is always drawn whole; arrows run along it towards the target. The number of arrows follows the attacks in 24 h, their speed the attacks in the last hour. Hovering an arc shows the place, counts for 24 h and the last hour, the number of IP addresses and the last vector. The busiest 200 places are drawn (60 on a phone), the rest stay as points.
- **Arcs no longer break up or blink.** Every refresh created new arc objects, which restarted all animations; flows and user-session arcs are now kept between refreshes. The globe keeps all attacks from the snapshot (up to 3000) instead of the last 300.
- Lower arcs, so long-distance ones stay close to the globe; a legend row explains the arrows.

## 2026-12-14 — Repository cleanup (2026.12.029)

- The completed roadmap (`todo.md`) and the notes file (`info.md`) were removed; the work-mode data flow moved to the README.
- README: the local account works only directly from localhost and never with the password `admin` (it used to say "default admin / admin"); logout revokes the session token.

## 2026-12-14 — Security audit (2026.12.028)

- **Router commands could be injected.** The comment and timeout of a block (and the address of an unblock) were put into the RouterOS command unchecked; with the Sentinel service token, which may only block and unblock, a quote or `;` in the comment ran any router command. Now the address must be an IP, the timeout a RouterOS duration and the comment only plain characters — checked where every blocking path meets (manual, service token, bulk, countries, playbooks).
- **SSH to the router and the proxy verifies the host key** (stored on the first connection in `known_hosts` in the data directory); until now any host key was accepted.
- **Logout ends the session also for a copied cookie** (the token is remembered as revoked until it would expire). Every login token is now unique — two logins in the same second used to get the same one.
- **The reverse-proxy login header is trusted only from this machine**, not from any private address (otherwise anyone on the LAN could send it straight to the port).
- **Login limit per client behind a proxy:** behind a local reverse proxy every request came from 127.0.0.1, so the limit of 5 attempts a minute was shared by everyone and anyone could lock everyone out. The forwarded address is used (only from a loopback peer); the audit log records it too.

## 2026-12-14 — MISP feed import fixed (2026.12.027)

- Threat intel: the optional MISP feed import never worked — `threatintel.py` used `json` without importing it, so the feed always ended as "error". A test now checks the server code for undefined names (pyflakes).

## 2026-12-14 — Server messages in Czech and English (2026.12.026)

- Push notifications (attack spike, new device, device offline, watchlist hit) and the scheduled daily report follow the new `[ui] language` setting (`cs` by default, `en`).
- Live log events from the server (the same alerts and the startup self-test) carry both language variants and the browser shows the one matching its interface language. A report generated from the interface is in the interface language.
- ntfy: a title with diacritics is sent RFC 2047 encoded; until now non-ASCII characters were dropped.

## 2026-12-14 — Czech and English user interface (2026.12.025)

- The whole web interface is available in Czech and English: tabs, panels, tables, charts, dialogs, settings, the command palette, help and the first-run tour. A CS/EN button in the header switches the language without a reload; the choice is remembered in the browser, otherwise the browser language decides.
- Texts live in dictionaries under `static/js/i18n/`; a test checks that both languages have the same keys and that every key used in the code exists.
- Phone header: the report and logout buttons use symbols instead of English abbreviations, the language button shows the language code.
- The host picker in the network map escapes the IP address like the other values.

## 2026-12-12 — Code and comments in English (2026.12.024)

- Code, comments, log messages, API error texts, installer output and tests in English (including identifiers). Config keys, routes, JSON fields and DB names are unchanged.
- History in English (`HISTORY.md`) and Czech (`HISTORY.cs.md`).
- Installer: without a GeoLite2 database, location and ISP stay unknown (the old text still mentioned an online fallback that is no longer used).

## 2026-12-12 — Aegis only when configured (2026.12.023)

- Aegis is optional. The AEGIS tags, blue arcs, the legend entry and the "OF THEM AEGIS" tile are shown only when both `[mikrotik] host` and `service_token` are set (that is how Sentinel blocks on behalf of Aegis). Without them alert shows nothing about Aegis. `/api/config` carries a new `aegis_enabled` flag.

## 2026-12-12 — Blocks from Aegis are visible (2026.12.022)

- Addresses that Sentinel blocked on the router because of Aegis (comment `sentinel-aegis-*`) have their own blue colour: in the MikroTik table the address and an AEGIS tag with the reason (blacklist, severe IDS alert, from Home Assistant, manually in Sentinel), on the attack card and in the history an AEGIS tag instead of the generic "blocked", and blue arcs on the globe. The globe legend has a new entry.
- The MikroTik tab has a new "OF THEM AEGIS" tile with the number of these blocks.
- The "attacks even after the block" warning still takes precedence (red).

## 2026-12-11 — Everything behind login (2026.12.021)

- Public globe removed: `/ws/live` does not open a connection without login (code 4401) and `/api/public/config` returns 401. A logged-out user sees the login window right away, and it cannot be closed.
- Without login `/healthz` returns only `{"status": "ok"|"degraded"}` (for availability monitoring); attack and device counts, modules and the self-test only after login.
- The service heartbeat requires a token in the `X-Heartbeat-Token` header. The token is created with a new service and the admin sees it in its detail (the viewer does not). Existing heartbeat services without a token have to be created again.

## 2026-12-11 — Service token for blocking from Sentinel (2026.12.020)

- New `[mikrotik] service_token`: with it Sentinel may only block and unblock an address on the router (`/api/mikrotik/block`, `/unblock`) and read the list of blocked addresses (`/api/mikrotik/blocked`). The token is sent only in the `X-Service-Token` header, never in the URL. Only public addresses can be blocked via the token, and `auto_block_ignore` applies too. Without the setting nothing changes.
- Unblocking is written to the audit log.

## 2026-12-11 — License PolyForm Noncommercial 1.0.0 (2026.12.019)

- License changed from MIT to PolyForm Noncommercial 1.0.0.

## 2026-12-08 — Security Center notifies only on change (2026.12.018)

- Notifications to Home Assistant came on **every** scan (every 60 minutes by default), again for each vulnerable machine. Now only on a change of the machine state: newly vulnerable, a different number of critical/high CVEs, or end of OS support. The state is kept in `fsc_notified.json` in the data directory; the first scan after the update only records the baseline (no burst of messages), and an unreachable machine keeps its state.
- New switch `[security_center] notify = true/false` (default true).

## 2026-12-07 — No third parties, Home Assistant via webhook (2026.12.017)

- **No queries to ip-api.com.** Location and ISP of attackers and of logged-in users are determined only from the local GeoLite2-City and GeoLite2-ASN databases. Until now, when location or ISP was missing, the address was sent to ip-api.com. Without the databases "Unknown" is shown.
- **Security Center → Home Assistant via an automation webhook** (`[security_center] ha_url` + `ha_webhook_id`), without a token and without naming a specific notify service in the code. `ha_token` is no longer used; until `ha_webhook_id` is set, Security Center notifications are not sent and the log says so.
- **The bridge to Sentinel** marks reports as partial (`partial`), so Sentinel does not close its earlier findings just because they are missing from the next report (heartbeat, ban).

## 2026-12-06 — Text edits (2026.12.016)

- More general wording in the change history.

## 2026-12-05 — Services on an error response (2026.12.015)

- The Services tab took any `/api/services` response as a list. On 401 (without login) or a server error it stored the error object and rendering crashed with an uncaught exception. An error response is now treated as an empty list.

## 2026-12-04 — Switch for collection over SSH (2026.12.014)

- New `[collector] enabled`: with `false` alert contacts no remote host over SSH (fail2ban state, logged-in users, jail list). Until now collection could only be limited by listing hosts; without a list alert took them from `/etc/hosts`, so it connected to everything there, including hosts where its key is not allowed — and every attempt was logged on the target as a failed root login.

## 2026-12-03 — Webhook does not trigger blocking (2026.12.010)

- **Security:** the incoming webhook (`/api/webhook/{token}`) checks the read-only API token, and an event with a public IP reached the automatic block on MikroTik. Anyone with just the read token could get any address blocked. Webhook events are still displayed, but they never trigger automatic blocking (not even by threat intel).

## 2026-12-03 — Login only via LDAP, country layer on phones too (2026.12.009)

- **Login goes through LDAP.** Local accounts from the config (`[auth]` username/password and viewer) are for emergencies only: they work only on a direct connection from localhost (e.g. an SSH tunnel). A request through a reverse proxy (`X-Forwarded-For`, `X-Real-IP`, `Forwarded`) does not count as localhost. The default password `admin` is always rejected. **BEHAVIOUR CHANGE:** anyone who used to log in with a local account from outside has to use LDAP.
- The country layer on the globe (green = no attacks, red = attacking) used not to load at all at widths up to 700 px. It is now shown on phones too.

## 2026-12-03 — Legitimate traffic through the proxy is not an attack (2026.12.008)

- The proxy monitor reported every external connection as an attack, including ordinary use of our own services. Such addresses were then blocked automatically. Now an attack is only a connection the proxy dropped (nginx `default 127.0.0.1:1`, i.e. an unknown domain or an internal service from outside), or a connection without SNI. Connections handed to a real backend stay only in the proxy statistics.
- Networks from `[mikrotik] auto_block_ignore` are not an attack in the proxy either, even when the connection was dropped.

## 2026-12-03 — Public globe working again, mobile, system log (2026.12.007)

- Fix: a logged-out visitor saw nothing on the globe. The websocket connected only after `loadStatic()`, and that failed on a 401 from `/api/bans`. Without the home location `pointOfView` also got `undefined` and the globe stayed black. The websocket now always connects, the home location comes from the new `GET /api/public/config` (rounded to 0.1°, without IP) and for a logged-out user countries are counted from the attacks in the websocket.
- New `[mikrotik] auto_block_ignore`: a whitelist of comma-separated networks (CIDR). Addresses from it are never blocked: automatically, by threat intel, by a playbook, manually, in bulk or by country. The check is in `mikrotik.block_ip` and `block_ips_batch`, through which all paths go.
- Fix: bulk blocking (`/api/mikrotik/block-batch`) did not require admin; any login was enough, including the read-only token.
- Mobile: header actions (settings, DB, report, logout) are visible on phones too, tabs have short labels and all of them fit, the attack card is below the globe, the legend shows on tap, services are shown as cards and the summary is a grid. Fixed the order of media queries that made the tablet rule override the mobile one.
- Fix: with the scanner disabled the attack statistics panel was put into an implicit column and shrank the globe. The `no-scanner` class is removed; the panel always belongs in the grid.
- The version in the header is filled in by the server (it was hardcoded as 2026.11.006 in the HTML).
- System log: repeated attacks from the same source are merged into one row with a count, blocks are highlighted and blocked addresses carry a marker.
- Fix: `date('now')` is UTC, so between midnight and one in the morning "today" showed 0.
- Fix: the LIVE label in the ticker covered the first item.

## 2026-12-03 — Cluster order from the config (2026.12.006)

- The cluster order for the colours of logged-in users is a new setting `[mode] cluster_order = a,b,c` (sent in `/api/config`). Until now it was hardcoded. **Instances in work mode have to add it**, otherwise all users get the neutral "other" colour. The palette stays the same and validated; clusters beyond its length get "other".

## 2026-12-02 — Blocked addresses visible in the UI, honeypot blocks for a year (2026.12.005)

- An attacker shows that it is already on the `blocked_ips` list and since when. In the attack history it is a tag instead of the "block" button; on the globe a BLOCK row.
- When an address keeps attacking more than a minute after being blocked, "⚠ attacks even after the block" is shown. Such a state means that the rule on the router does not drop the address for that traffic.
- New `GET /api/mikrotik/blocked` (only after login).
- Addresses caught by the honeypot are blocked for `honeypot_block_days` (default 365). RouterOS accepts a timeout of at most 35w3d, so a permanent entry with the comment `sentinel-honeypot` is created and daily maintenance deletes it when the time is up. An address that already had a timed entry on the list gets a permanent one instead.
- Fix: RouterOS reports a command error on stdout with a zero exit code, so a failed block used to pass as a success. `failure: already have such entry` counts as the goal being reached.
- Fix: the entry comment (`;;; text`) was not read from the address listing.

## 2026-11-29 — Authentication on all endpoints (2026.11.007)

**Summary:** 49 of 100 routes had no authentication, among them writes that touch the firewall and the bridge to Sentinel.

### What was open

Earlier fixes closed `/api/fsc/*` and `/api/services/*`, but each time it was the paths from a specific report. A systematic pass over the source showed that there were **49** unprotected routes — and fifteen of them **change state**:

- `/api/sentinel/configure` and `/api/sentinel/reset` — reconfiguring and deleting the bridge to Sentinel; `reset` calls `bridge.configure(url=None, token=None, …)`, so anyone could disconnect the bridge. `configure` additionally sends a request to the given URL, i.e. SSRF.
- `/api/mikrotik/block`, `/unblock`, `/rule/toggle` — firewall control.
- `/api/network/settings`, `/api/topo-data`, `/api/virtual-switch` — writes to the inventory and topology.
- `/api/sniproxy/ban`, `/api/demo/attack` — bans and inserting fake captures.

The read endpoints handed out the device inventory, bans, logs, analytics and PiHole data.

### What changed

All 49 routes have a check: writing requires **admin** (`allow_token=False, require_admin=True`), reading is allowed for the viewer and the read-only token. Eight stay public and are listed explicitly — login, logout, login status, SPA, service worker, manifest, and two paths where authentication is carried by a token or session id in the URL itself.

The frontend does not change; it calls them with the same `fetch()` and session cookie as the other protected paths.

### Note on the relation to nginx

The application listens on `0.0.0.0`, so it is reachable outside nginx too. Restricting by IP in the reverse proxy would therefore be toothless — authentication has to be in the application, which is also why it was solved this way and not in the web server configuration.

### Tests

`tests/test_route_auth.py` reads the source and checks for every route that it has `_is_authed` or is on the explicit list of public ones. It separately checks that no **write** outside the list is left without authentication and that the firewall and the bridge require admin. A manual list is unreliable for a hundred routes, so a test checks it, not a person.

Tests 152 → **172**.

## 2026-11-15 — Confirmation dialogs and versioned scripts

### Why the service still could not be deleted

The previous fix did not help because **the request was never sent**. `svcDelete()` starts with `if (!confirm(…)) return;` and native `confirm()` in embedded browsers — Android WebView without `onJsConfirm`, HA Companion, Fully Kiosk — **is not shown and returns `false`**. So the action ends silently: no request, no message. That is exactly what was observed.

This affected **all 27** native dialogs in the application (10× `confirm`, 11× `prompt`, 6× `alert`), not just deleting a service. They were replaced with custom HTML dialogs (`uiConfirm`, `uiPrompt`, `uiAlert`) that work everywhere. The functions calling them are now `async`; for all of them I checked that nothing relies on their return value.

### Stale scripts from the cache

Scripts were loaded without a version and static files have no `Cache-Control`, so the browser could keep them in its heuristic cache — the device then ran code from before the fix and it looked as if the fix did not work.

The version is now inserted into the URL only when the page is sent (`?v=<version>`); files on disk stay unchanged. The service worker cache name carries the version too, so the old shell is dropped on release.

Tests 158 → **161**, among them a guard that native dialogs do not come back.

## 2026-11-15 — Logged-in users by cluster

The list was flat: 61 names one under another, the cluster only as small grey text on the right. On the work instance people log in to several clusters and there was no telling who was where.

Users are now **grouped by cluster**; each group has a header with the name, a coloured dot and a count. Rows carry a coloured stripe and the user's name has the colour of its cluster. The arcs and points on the globe got the same colour, so it is visible at first glance where people connect from and to — previously they were all the same.

The group order is fixed by the config (`[mode] cluster_order`), the rest alphabetically, so groups do not jump around between refreshes.

### About the colours

The palette is **checked by a validator** against the dark background, not picked by eye: the worst neighbouring pair has ΔE 8.4 for colour blindness and all colours have a contrast of ≥ 3:1 against the background. Colours are **not cycled** — a ninth cluster would otherwise get someone else's colour; it falls into the neutral "other".

Identity never rests on colour alone: the cluster name is always shown next to it, so it also works for colour blindness and in print.

Tests 152 → **158**.

## 2026-11-15 — Service checks behind login, the honeypot stopped shouting

### A service check could not be deleted

The `✕` button is the last column of a table with `white-space: nowrap`. On a phone the table overflows and the last column ends up **off screen** — reachable only by scrolling horizontally inside the frame, which nobody manages on a row that itself reacts to clicks.

Deleting is therefore also available in the service detail next to *Recheck*, where no scrolling is needed.

`svcDelete()` also ignored the result, so a failure was not visible. It now tells apart "requires login", "the service no longer exists" and other errors.

### `/api/services/*` had no login

The same case as `/api/fsc/*`: anyone on the network could delete and add service checks. Eight paths closed — reading for admin/viewer/token, writing admin only.

### Honeypot hits are no longer "high"

The honeypot is exposed precisely so that scanners hit it; 254 hits in one morning. As *high* in Sentinel they drowned out real problems.

An ordinary hit now goes as `hit_severity` (default **low**). A higher level is given only where the attacker **achieved** something — entered credentials, ran a command, downloaded a payload — or to a hit from our own network, which is not ordinary internet noise. Both are configurable in `[sentinel]`.

Requires Sentinel 2026.11.012 or newer, which accepts `severity` in reports; with an older one nothing breaks, the value is just ignored.

### Fixing the same thing before it went live

The first version took the presence of `payload` as a sign of interaction. But **every capture has a payload** — even a bare protocol greeting (`SSH-2.0-libssh_0.9.6`), so every single hit would have been marked unusual and the change would have been useless. Caught by a check against the live database, where the first hit after deployment came out as `medium`.

Content now decides: signs of interaction (`wget`, `chmod`, `/bin/sh`, `base64`, …), a payload longer than 200 characters, or entered credentials and commands. Banners and short HTTP greetings are ordinary noise.

Tests 126 → **152**.

## 2026-11-15 — Security Center behind login

`/api/fsc/*` were accessible without login. Yet `data` returns the **host
inventory** — OS, kernel, open issues, open ports and firewall state —
and `scan` could start a scan for anyone who could reach the port.

The reason it was like that has meanwhile gone away: the scan was started by a systemd timer via
`POST /api/fsc/scan` without login, so closing the path would have broken it. Since
`[security_center] scan_interval_minutes` (2026.11.001) the application schedules the scan
itself and the timer is no longer on the instance.

**All four** paths are closed, not just the two from the report:

| path | who may |
|---|---|
| `GET /api/fsc/data` | admin, viewer, read-only token |
| `GET /api/fsc/hosts` | admin, viewer, read-only token |
| `POST /api/fsc/scan` | admin only |
| `POST /api/fsc/hosts/toggle` | admin only |

`hosts/toggle` was not in the report, but it **changes state** — removing a host from the scan is
a quieter way to blind monitoring than starting an extra scan.

The frontend does not change; it calls them with the same `fetch()` as the other protected paths,
so the session cookie goes along.

Tests 115 → **126**.

## 2026-11-15 — Security: current state, sober severity, data outside the code

### The Security tab showed the state before updates

The scan ran only at 2:00, while the weekly OS updates run on Sunday at 4:00.
So the tab showed the state *before* the update all day — in the morning 28 security
alerts on 10 hosts, although by 4:02 everything was already installed; a manual scan
returned zero.

New `[security_center] scan_interval_minutes` (default **60**). `0` keeps the
original behaviour, i.e. a single scan at 2:00. The "next scan" value in the header follows
the same interval so it does not show 02:00 when scanning every hour.

### Severity by package name, not substring

`linux-libc-dev` counted as **critical** because its name contains
"linux" and "libc" — yet these are only kernel headers for compiling, unused
at runtime. Likewise `libcares2` because of "libc". So one update produced
a "critical CVE" on nine containers.

Severity is now determined by the name **prefix** (`classify_package()`):

| package | before | now |
|---|---|---|
| `linux-libc-dev` | crit | med |
| `libcares2` | crit | high |
| `linux-image-*`, `proxmox-kernel-*`, `openssh-*`, `libssl*`, `libc6`, `sudo`, `bash` | crit | crit |
| `apache2-bin`, `libpq5`, `python3-*` | high/med | high |

Packages are still counted, not CVEs — four Apache packages from one update are
still four entries.

### Runtime data and the SSH key outside the code directory

The paths were hardcoded as `data/` and `conf/` next to the code. Running from git that is fine, but
a package install has the code in `/opt`, which every upgrade overwrites — including
the attack database, inventories and settings. The SSH key for the host scan would also sit
next to the code.

New `[paths] data_dir` and `[scanner] ssh_key`; without them the original behaviour applies,
so running from git does not change. The package ships no data at all — the default files are
in `/usr/share/sentinel-alert/data-defaults/` and `postinst` copies them to
`/var/lib/sentinel-alert/` only when they are not there yet.

### Tests

76 → **115**. The earlier "19 failing tests in main" were not about the code:
`pytest-asyncio` from `requirements-dev.txt` was missing, and without it async tests
cannot run. After installing it the suite is green.

## 2026-07-20 — sixth wave: detection, integrations + code-review hardening

Eight new features + fixes for 9 findings from the code-review workflow (high effort).

### Detection / response
- **Response playbooks** (`playbooks.py`) — rules match(known_bad/watchlist/
  protocol/country/min_hits) → actions(block/notify/tag), `data/playbooks.json`,
  editor in the palette; evaluated on every attack/ban.
- **Honeypot session capture** — several read rounds, accumulation of the whole session (4 KB),
  extraction of credentials (HTTP Basic), User-Agent, SSH client banner.
- **JA3/TLS fingerprint** — from the ClientHello (version+ciphers+ext+curves+ecpf, GREASE
  filter, MD5); works on any port with a TLS handshake.
- **ML anomalies** — `/api/analytics/anomaly` z-score of the last 10 min vs. a 7-day baseline.

### Visualization / integrations
- **Attack network graph** — `/api/analytics/graph` + D3 force graph IP→ISP→country.
- **PDF reports** — HTML→PDF via headless Chromium.
- **MQTT / Home Assistant** (`mqtt_pub.py`) — minimal QoS0 publisher (stdlib), metrics every 60 s.
- **OpenSearch/Elastic export** (`siem_export.py`) — attack stream via the _bulk API.
- **External lookup** (`intel_ext.py`) — AbuseIPDB/VirusTotal/Shodan/GreyNoise.

### Code-review hardening
- the viewer role cannot read config/full/export/backup (secrets) — `require_admin`;
  empty viewer password rejected; trust-proxy header only from a private IP;
  API rate-limit eviction only of expired windows; globe label fixes (mobile/centroid/debounce)
  and sanitization regressions (AP lookup by type, generic domain strip). 95 tests.

---

## 2026-07-18 — fifth wave: 53 improvements (6 categories)

Extensions across the whole application, commits `116a2f4` … `4822450`. All verified with
headless Chromium (0 JS errors), 84 pytest tests and live against the running service.

### A — UI/visuals
Attack ticker (tape of live attacks), count-up animation, configurable dashboard
(hiding panels), fullscreen + PNG export of charts, proxy domain→backend flow, choice of
globe texture (NIGHT/DAY/TOPO), light scheme variants, country timeline sparkline,
animated gauge (@property).

### B — UX
Context menu on IPs (right click), palette history + pinned actions + saved
views, bulk block (BLOCK ALL + `/api/mikrotik/block-batch`), undo deletion in the DB
viewer (`/api/db/{table}/restore`), onboarding tour, HOME/WORK indicator, keyboard
table navigation, column sorting.

### C — Analytics
Hour×day heatmap, top target ports, IP correlation (coordinated attackers), /24 subnet
clustering (botnets), on-this-day, DB statistics, linear attack prediction, IP reputation
score 0-100, SIEM CEF export, ANALYTICS modal.

### D — Integrations/feeds
`intel_ext.py` (AbuseIPDB/VirusTotal/Shodan/GreyNoise lookup), SMTP e-mail, Syslog
RFC 5424, Rocket.Chat webhook, MISP feed import, RSS feed (`/feed.xml`), Alertmanager
rules (`/alertmanager-rules.yml`).

### E — Security/operations
Multi-user roles (viewer read-only), reverse-proxy auth trust (OIDC), env config
(12-factor `SENTINEL_<SECTION>_<KEY>` + `env:VAR` secret refs), general API rate limit,
rsync offsite backups, structured JSON audit log with rotation, graceful shutdown,
CVE scan scheduling.

### F — Honeypot
Extra deception services (FTP/Telnet/SMTP/RDP/SMB) with realistic banners, payload
capture, per-service handling of bind errors.

---

## 2026-07-17 / 18 — big sci-fi upgrade (version 2026.07.001)

Reworked into a modern "sci-fi command center". 18 commits (`f19e239` … `7458ade`),
split into a roadmap and four waves of ideas. All verified with headless Chromium (0 JS errors),
84 pytest tests and live against the running service and a real network.

### Architecture — refactor
- **Frontend split** from a single `static/script.js` (4442 lines) into 13 modules
  `static/js/00-ui.js` … `11-ux.js` (classic scripts loaded in order, shared
  global scope because of inline `onclick` handlers, no build step).
- **New backend modules:** `alerts.py` (alerting + watchlist), `totp.py` (2FA, stdlib),
  `threatintel.py` (blocklist import). Extended `conf.py`, `collector.py`, `mikrotik.py`.
- **Globe textures self-hosted** in `static/vendor/` (formerly unpkg.com) — offline operation + CSP.

### Roadmap (30 items — UI/UX/features/technical)
- **Theme engine** — 4 schemes (CYAN/AMBER/MATRIX/RED ALERT), 8 accent colours, light mode.
- **Sci-fi effects** — boot sequence, CRT/glitch, radar widget (sonar by the attacker's azimuth/distance),
  hex-grid, tab transitions, optional Web Audio sounds.
- **Globe** — ARCS/HEAT/POINTS modes, pulsing rings, day/night by UTC, 24h timeline replay,
  hot zones (top countries over the last hour).
- **Toasts**, gauge rings, UI state persistence (tab/filters/rotation).
- **UX** — command palette Ctrl+K with global search, keyboard shortcuts, help overlay,
  skeleton loading, relative times, tooltips, mobile bottom bar, panel drag&drop.
- **Features** — IP intelligence card, alerting engine (ntfy/Telegram), watchlist,
  7/30-day trends, scheduled HTML reports.
- **Technical** — DB maintenance (retention/VACUUM/indexes), login rate limit, audit log,
  render debouncing, session expiry indicator.

- **MikroTik auto-block** (`[mikrotik] auto_block`) — f2b ban immediately, honeypot/proxy after N hits.
- **Threat map vector filter** (F2B/SSH/HTTP/HTTPS) filters both the globe and the list.
- **PiHole** verified against a real instance (v6.4.3), error states fixed.

### WebGL fallback
- Globe init in `try/catch`; on failure a Proxy stub (globe.* → no-op), a 2D live attack feed
  in the panel, the radar (2D canvas) keeps running — the dashboard survives missing WebGL.

### 2nd wave — robustness & features
- **WS reconnect** with exponential backoff + jitter, snapshot re-sync.
- **/healthz**, GZip middleware, security headers (CSP/X-Frame/nosniff/Referrer).
- **Dashboard summary bar** (today vs. yesterday, top vector, hot zone, block %).
- **CSV/JSON export** (DB viewer + IP intel), **PWA** (manifest + service worker offline shell).
- 22 new tests (watchlist/geoip/healthz/trends/rate-limit).

### 3rd wave — operations & security
- **Prometheus /metrics**, **DB backup** (+ nightly auto-backup, retention 7),
  **config self-test** at startup (TCP reachability of hosts → /healthz), **browser notifications**.
- **Anomaly spike detection** (≥3× baseline), **kiosk mode** (`?kiosk`, wake-lock),
  **2FA/TOTP** (RFC 6238), **read-only API token** (GET only, not backup/config).

### 4th wave — threat intel & integrations
- **Threat intel import** (blocklist.de/Spamhaus/FireHOL, ☠ marker, opt-in auto-block).
- **GeoIP country blocking** (blocking attackers from selected countries on MikroTik + impact preview).
- **Fail2ban jail management** (jails across hosts over SSH, one-click unban).
- **ASN/ISP breakdown**, **webhook receiver**, **Slack/Discord alerts**,
  **Docker** (Dockerfile + compose), **Grafana dashboard** (`grafana-dashboard.json`).

---

## 2026-05-26

### Work mode — critical bugs fixed

#### Problems
- **Globe small, not rendering** — layout race condition before login
- **TOP COUNTRIES empty** — even after login, spanning the full screen width
- **USERS panel always empty** — even after `f2b-who` ran, 110 users disappeared
- **f2b-ips: "database is locked"** — syncing ban_history into SQLite failed

#### Causes and fixes

**1. Layout race condition — globe 280px instead of full width** (`static/script.js`)

`checkAuth()` runs asynchronously *before* `loadStatic()`. When `applyAuthState(false)` is called,
`_workMode` is still `false`, so the CSS class `no-auth` is added (2 columns: `1fr 280px`).
Only then does `loadStatic()` add `work-layout` (a 3-column grid-area template).
The result of both classes at once: `yellow` (globe) ends up in the 280px column, `red` (countries)
without a valid area → auto-placement across the full width.

**Fix:** `applyTabVisibility()` now explicitly removes `no-auth` before adding `work-layout`.
After the layout change it syncs the globe canvas size via `requestAnimationFrame`.

```js
// applyTabVisibility() — work mode branch
mainGrid.classList.remove('no-auth');   // ← new line
mainGrid.classList.add('work-layout');
requestAnimationFrame(() => globe.width(globeEl.clientWidth).height(globeEl.clientHeight));
```

---

**2. TOP COUNTRIES empty in work mode** (`static/script.js`)

`/api/stats/countries` counts only from the `attacks` table. In work mode the attacks are in `ban_history`
(from fail2ban), the `attacks` table has 0 rows → the countries panel is empty.

**Fix:** A new function `_computeCountriesFromHistory()` computes country statistics from `_attackHistory`
(a shared array for bans + proxy attacks). In work mode it is used instead of the API response whenever
`/api/stats/countries` is empty:

```js
function _computeCountriesFromHistory() { /* computes from _attackHistory */ }

// in loadStatic():
const effectiveCts = (_workMode && !ctys.length) ? _computeCountriesFromHistory() : ctys;
renderCountries(effectiveCts);

// in the WS snapshot handler:
if (_workMode) renderCountries(_computeCountriesFromHistory());
```

HOME mode is not affected — the `_workMode = false` condition never matches.

---

**3. USERS panel always empty — `periodic_who_collector` deleted external data** (`tasks.py`)

`periodic_who_collector` in `tasks.py` ran `DELETE FROM active_users` every 60 seconds
and replaced the data with the results of a local SSH scan (which finds nothing on that server).
Result: data written by the external `f2b-who` (WHO_ISP.py, 110 users) was deleted after 60 s.

**Fix:** In work mode with an external WHO file the internal collector exits immediately.
`active_users` is managed exclusively by the external `f2b-who` service.

```python
# tasks.py — periodic_who_collector()
if conf.MODE_TYPE.strip().lower() == 'work' and conf.MODE_WHO_FILE:
    return  # active_users managed externally by WHO_ISP.py
```

HOME mode is not affected — the `MODE_TYPE = 'home'` condition does not match.

---

**4. f2b-ips: "database is locked"** (`db_init.py`)

`f2b-ips` (F2B_IPS.py) tried to write to `ban_history` at the same moment
`sentinel-alert` held the write lock (periodic scan, broadcast). SQLite without WAL mode
could not run the accesses in parallel.

**Fix:** SQLite runs in WAL mode with a 30 s timeout. WAL allows concurrent reads
even while a write is in progress and greatly reduces lock contention.

```python
# db_init.py — init()
conn = sqlite3.connect(DB_PATH, timeout=30)
conn.execute("PRAGMA journal_mode=WAL")
```

---

**5. CSS — work-layout for tablet and mobile** (`static/style.css`)

`@media` rules for `work-layout` at widths ≤1100px and ≤640px were missing.
Added a 2-column tablet layout and a 1-column mobile layout for work mode.

---

#### HOME mode verification

| Change | HOME mode |
|-------|-----------|
| `tasks.py` guard | `MODE_TYPE = 'home'` → condition does not match, the collector runs normally |
| `db_init.py` WAL | Safe for both modes, only improves concurrency |
| `script.js` — layout | the `else` branch of `applyTabVisibility` is untouched |
| `script.js` — countries | `_workMode = false` → `effectiveCts = ctys` (original behaviour) |
| `script.js` — WS handler | `if (_workMode)` guard, home skips it |
| `style.css` | the `work-layout` class never appears in home mode |

---

#### Work mode architecture

```
f2b-who (WHO_ISP.py)    →  active_users table  →  /api/active_users  →  USERS panel + globe arcs
f2b-ips (F2B_IPS.py)    →  F2B_IPS.log         →  /api/blocklist     →  globe arcs (blocklist)
                        →  ban_history table    →  /api/bans          →  globe arcs + COUNTRIES
sentinel-alert          →  (reads, does not delete)
periodic_who_collector  →  DISABLED in work mode (it would delete external data)
```

Systemd timers: `f2b-who.timer`, `f2b-ips.timer` — run WHO_ISP.py and F2B_IPS.py
from a separate directory.

---

## 2026-05 (earlier)

### Service Monitor
- HTTP/HTTPS, TCP, Ping, DNS, Heartbeat monitoring
- SSL certificates, security headers scan
- Sparkline charts, uptime 24h/30d
- Available only in HOME mode

### Network Map
- D3.js force-directed topology
- Node types: router, switch, AP, LXC, QEMU, NAS, server, RPi, mobile, TV, printer, IoT, PC
- ISP Gateway with a cloud node
- Ethernet / WiFi / virtual links

### Security center
- SSH audit of hosts from `/etc/hosts`
- CVE, EOL, firewall, fail2ban, root SSH, LXC/VM detection

### Sentinel Bridge
- Forwarding events to the central Sentinel server
- Heartbeat every 60 s

### Honeypot
- Fake SSH (port 2222) and HTTP (port 8080/8888)
- GeoIP enrichment, live stream over WebSocket
