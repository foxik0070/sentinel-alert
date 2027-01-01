# Sentinel Alert

![Sentinel Alert](assets/banner.gif)

Shows who attacks your network and lets you do something about it. A honeypot catches attackers, a globe shows where they come from,
and the router can block them. It also watches the devices and services of a home or small network. Works alone or as a source of
findings for [Sentinel Commander](https://github.com/foxik0070/Sentinel-Commander).

- [How it works](#how-it-works) · [What it catches](#what-it-catches-and-what-it-does-then) · [Installation](#installation) ·
  [Configuration](#configuration) · [Security](#security) · [Limits](#limits)
- Every feature, setting and address of the API: [REFERENCE.md](REFERENCE.md).

## How it works

```
 internet ──► honeypot (own service, no rights) ──┐
 machines ──► fail2ban bans, logged-in users ─────┤
 network  ──► scan of devices, service checks ────┼──► Alert :5056 ──► browser: globe, tables, reports
 router, Pi-hole, reverse proxy ──────────────────┘        │
                                                           ├──► Sentinel: findings (optional)
                                                           ├──► router: blocked addresses (optional)
                                                           └──► ntfy, Telegram, e-mail, MQTT … (optional)
```

- The **honeypot** opens fake services: SSH on port 2222 and HTTP on 8080, others if you want them. Nobody has a reason to use them, so
  whoever connects is a scanner or an attacker.
- Every hit gets a country and a provider **from local databases**; no address is sent anywhere for that.
- The browser shows new attacks live. The same globe is in the phone application of Sentinel.

## What it catches and what it does then

| What | What happens |
|---|---|
| A connection to the honeypot | stored with what was sent, shown on the globe, reported to Sentinel as a low finding |
| Three hits from one address within 24 hours | **optional** (`auto_block`, home mode): the address is blocked on a MikroTik router for a year. When a web page in the browser of an innocent visitor could have caused all of it, only for an hour |
| A login to the SSH trap (`ssh_capture`) | every password works; the commands are recorded and never executed |
| An attacker who looks further | gets a maze with a made up key; its last level never ends |
| The key from a decoy file of [sentinel-agent](https://github.com/foxik0070/sentinel-agent) is used | a finding that names the machine whose file was read |
| A ban by fail2ban on one of your machines | shown and reported; **optional** block on the router at once |
| A new, lost or returning device, a service that does not answer | reported, a notification if you want one |
| The honeypot is silent for unusually long, or its events do not arrive | a finding, because a dead trap looks like a quiet night |

Private addresses, the network's own public address (`[home] ip` or the detected one), its gateway, DNS resolvers and proxies, and those in
`auto_block_ignore` are never blocked.

## Installation

Needs Python 3.11 or newer (on RHEL 8/9 `python3.11` or `python3.12`; Ubuntu 22.04 is not supported) and access to PyPI, because the
package builds its own virtual environment.

Signed packages (the last three versions) are in the package repository <https://repo.foxik-iot.cz/sentinel>.
Add it once; updates then come with the usual system upgrade.

```bash
# RHEL and derivatives
curl -fsSLO https://repo.foxik-iot.cz/sentinel-release.asc
gpg --show-keys --fingerprint sentinel-release.asc       # must match the fingerprint below
sudo install -m 644 sentinel-release.asc /etc/pki/rpm-gpg/RPM-GPG-KEY-sentinel-release
sudo curl -fsSo /etc/yum.repos.d/sentinel.repo https://repo.foxik-iot.cz/sentinel.repo
sudo dnf install sentinel-alert

# Debian and Ubuntu
curl -fsSLO https://repo.foxik-iot.cz/sentinel-release.asc
gpg --show-keys --fingerprint sentinel-release.asc       # must match the fingerprint below
sudo install -D -m 644 sentinel-release.asc /etc/apt/keyrings/sentinel-release.asc
echo "deb [signed-by=/etc/apt/keyrings/sentinel-release.asc] https://repo.foxik-iot.cz/sentinel/deb stable main" \
  | sudo tee /etc/apt/sources.list.d/sentinel.list
sudo apt update && sudo apt install sentinel-alert
```

Fingerprint of the release key:

```
A221 EB81 4566 FCCE 99B1  9EBF 240E E2E1 1D07 03AC
```

### First steps

1. Write `/etc/sentinel/sentinel-alert.conf`. People log in with LDAP:

   ```ini
   [ldap]
   enabled = true
   host = ldap.example.org
   use_ssl = true
   base_dn = dc=example,dc=org
   search_user_dn = ou=people
   bind_dn = cn=readonly,dc=example,dc=org
   bind_password = <password>
   admins = jdoe
   ```

   Without LDAP there is the local account of `[auth]`. It works only from the machine itself, for instance through
   `ssh -L 5056:127.0.0.1:5056 <machine>`, and never with the default password `admin`.
2. Start it: `sudo systemctl enable --now sentinel-alert`, then `curl -s http://127.0.0.1:5056/healthz` answers `{"status": "ok"}`.
3. Put `GeoLite2-City.mmdb` (free from MaxMind or DB-IP) into `/var/lib/sentinel-alert/`. Without it attackers have no place on the globe.
4. Forward the ports of the honeypot to it from the internet, for instance 22 to 2222 and 80 to 8080. **Never forward port 5056.** Sample firewall
   rules are in `/usr/share/sentinel-alert/firewall/`.
5. Sentinel: register Alert under *Machines → Manage Agents → Alert Nodes* and write the token into `[sentinel]`.

**Test:** from outside, such as a phone without Wi-Fi, open `http://<public address>:8080/`. The attack appears on the globe within a few seconds.
From your own network the honeypot does not answer; that is right. If blocking is on, put your address into `auto_block_ignore` first.

## Configuration

`/etc/sentinel/sentinel-alert.conf`, read at start (`sudo systemctl restart sentinel-alert`). The most important settings:

| Section | Key | Meaning |
|---|---|---|
| `[server]` | `host`, `port` | where the web interface listens (`0.0.0.0:5056`); behind a reverse proxy `127.0.0.1` |
| `[ldap]` | `admins`, `viewers` | who may do what; nobody else gets in |
| `[honeypot]` | `enabled`, `ssh_capture`, `extra_services` | the trap, the recording SSH shell, more fake services |
| | `maze`, `decoy_secret` | the maze, the secret shared with the agents that signs decoy keys |
| | `lure` | the maze shows itself where attackers look and gets a longer story (off) |
| | `fake_gpu` | the SSH trap pretends to have two idle graphics cards (off) |
| | `web_maze`, `web_maze_hold` | a decoy company on the HTTP honeypot (off); minutes before a source in it is blocked (0) |
| `[mikrotik]` | `host`, `auto_block`, `auto_block_ignore` | the router, automatic blocking (off by default), addresses never blocked |
| `[sentinel]` | `url`, `token`, `hostname` | reports to Sentinel; the address ends with `/api/v1/agent/ingest` |
| `[scanner]`, `[collector]` | `enabled` | the scan of the network, reading fail2ban over SSH |
| `[mode]` | `type` | `home`, or `work` without the network, proxy and service tabs |

A value may be `env:NAME`, and `SENTINEL_<SECTION>_<KEY>` in the environment wins over the file. [All settings](REFERENCE.md#configuration).

## Security

- **Everything is behind the login.** Without it there is only the login window and a health address that says `ok` or `degraded`.
- **The honeypot is a service of its own** under its own account. It has no keys, no tokens and no access to the database, and it does not
  get them from the configuration either. What it reports is treated as untrusted.
- The web service runs as `sentinel-alert` with two capabilities (ports below 1024 and the network scan); the file system is read-only for it
  except its data and `/etc/sentinel`.
- **It has TLS only if you give it a certificate** (`sentinel-alert-tls`, or a reverse proxy). Do not use it over plain HTTP outside your own network.
- For the router create an account with the rights `ssh`, `read` and `write` only, never `admin`, and a key of its own.

## Limits

- A block needs a rule on the router that drops the list; Alert only fills the list. Only MikroTik RouterOS and only IPv4.
- The place of an address is an estimate from a database. The country usually fits, the city often does not.
- An address is not a person: behind it may be somebody whose computer was misused.
- The database of attacks keeps passwords that attackers tried. Sometimes they are real passwords of somebody else, so treat the data accordingly.

## Tests

```bash
pip install -r requirements-dev.txt
python3 -m pytest
```

## License

[PolyForm Noncommercial 1.0.0](LICENSE). You may use, study and modify the software for any noncommercial purpose (personal use, research, education, public institutions). Commercial use, including selling it or offering it as a paid service, requires written permission from the author.

Contributions are welcome as pull requests; the author decides what is merged.

Copyright © 2026 foxik0070.
