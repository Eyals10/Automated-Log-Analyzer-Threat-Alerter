<p align="center">
  <img src="docs/hero.svg" width="100%" alt="Banner for Automated Log Analyzer and Threat Alerter: a scan of auth.log turns five failed root logins from 198.51.100.9 red, raises an ALERT, then marks the later successful root login as a CRITICAL possible compromise.">
</p>

<p align="center">
  <a href="https://github.com/Eyals10/Automated-Log-Analyzer-Threat-Alerter/actions/workflows/tests.yml"><img src="https://github.com/Eyals10/Automated-Log-Analyzer-Threat-Alerter/actions/workflows/tests.yml/badge.svg" alt="tests"></a>
</p>

A Python tool that reads Linux login logs (`/var/log/auth.log`, `/var/log/secure`) and finds **SSH brute-force attacks**.
You get a **live alert** the moment an IP crosses the limit, a **CRITICAL** alert if that IP later gets in, and **CSV / JSON reports** ready for a SIEM such as Splunk.

<table align="center">
  <tr>
    <td align="center"><img src="docs/card-medium.svg" width="250" alt="MEDIUM result card: 192.0.2.10, 8 failed root logins spread over about 7 hours."><br>🟠 <b>MEDIUM</b><br>slow attacker, 8 tries</td>
    <td align="center"><img src="docs/card-high.svg" width="250" alt="HIGH result card: 203.0.113.45, 360 failed root logins."><br>🔴 <b>HIGH</b><br>fast attack, 360 tries</td>
    <td align="center"><img src="docs/card-critical.svg" width="250" alt="CRITICAL result card: 198.51.100.9 logged in as root after 25 failed attempts."><br>🔴 <b>CRITICAL</b><br>attacker got in</td>
  </tr>
</table>

<p align="center"><sub>Real results from the bundled sample log.</sub></p>

<br>

## Contents

- [Strong points](#strong-points)
- [How it works](#how-it-works)
- [What it checks](#what-it-checks)
  - [1. Which lines count?](#1-which-lines-count)
  - [2. When is an IP flagged?](#2-when-is-an-ip-flagged)
  - [3. Where is the attacker from?](#3-where-is-the-attacker-from)
  - [4. Can the log lie to it?](#4-can-the-log-lie-to-it)
- [Security & privacy](#security--privacy)
- [Limitations](#limitations)
- [Run it yourself](#run-it-yourself)
  - [Requirements](#requirements)
  - [1. Run the tests](#1-run-the-tests)
  - [2. Try it on the sample log](#2-try-it-on-the-sample-log)
  - [3. Run it on your server](#3-run-it-on-your-server)
  - [Options](#options)
  - [Output files](#output-files)
- [Project structure](#project-structure)
- [Future work](#future-work)

<br>

## Strong points

- **No dependencies:** one file, Python standard library only. Copy it to a server and run it.
- **Live alerts:** an `ALERT` prints the moment an IP reaches the limit (5 failed logins by default), not at the end.
- **Finds break-ins:** if a flagged IP later logs in, a `CRITICAL` alert fires, because the attack may have worked.
- **Counts what others miss:** `message repeated 5 times` lines count as 5 tries. The sample's 360-try attack would look much smaller without this.
- **Hard to fool:** an attacker picks the username, so a username like `x from 8.8.8.8 port 1` cannot fake the source IP.
- **Many log types:** rotated `.gz` files, `journalctl` output, old and new timestamp formats, IPv4 and IPv6.
- **Private by default:** only flagged public IPs are looked up. Private IPs are never sent outside.
- **SIEM-ready:** CSV, JSON and JSON Lines reports. Files never overwrite each other.
- **Tested:** 26 automated tests, run on every push. They check the detector against exact expected counts.

<br>

## How it works

<p align="center">
  <img src="docs/pipeline.svg" width="100%" alt="Pipeline: log input goes through Parse, Detect, Enrich and Report, then to a SIEM. Detect prints live ALERT and CRITICAL lines. Enrich asks ipinfo.io or an offline database. On the sample log the result is 2 MEDIUM, 2 HIGH and 1 CRITICAL IP.">
</p>

The tool reads the log line by line. A **regex** (a text pattern) pulls out the time, the event and the source IP of each SSH login line.
A dictionary keeps a counter per IP. When a counter reaches the limit, the alert prints right away.
At the end, flagged IPs get a country (GeoIP) and the results are sorted by severity and saved.

| Level | When | Sample log |
|---|---|---|
| 🟢 Not flagged | fewer failed logins than the limit (5) | `10.0.4.22`: admin mistyped twice, then logged in |
| 🟠 MEDIUM | reached the limit | `192.0.2.10` (8), `2001:db8::bad:1` (12) |
| 🔴 HIGH | 10 times the limit or more (50 by default) | `203.0.113.45` (360), `198.51.100.77` (91) |
| 🔴 CRITICAL | flagged, then logged in successfully | `198.51.100.9`: root login after 25 failures |

<details>
<summary>Full terminal output on the sample log</summary>

```
$ python ssh_bruteforce_detector.py sample_logs/sample_auth.log

Scanning sample_logs/sample_auth.log for SSH brute-force activity...
[ALERT] 2026-10-11 02:13:16  203.0.113.45  5 failed logins (threshold 5)  | Country: Private/Reserved
[ALERT] 2026-10-11 05:02:27  198.51.100.77  5 failed logins (threshold 5)  | Country: Private/Reserved
[ALERT] 2026-10-11 05:06:02  192.0.2.10  5 failed logins (threshold 5)  | Country: Private/Reserved
[ALERT] 2026-10-11 14:41:15  198.51.100.9  5 failed logins (threshold 5)  | Country: Private/Reserved
[CRITICAL] 2026-10-11 14:42:49  198.51.100.9  logged in as 'root' (password) after 25 failed attempts - possible compromise!
[ALERT] 2026-10-11 18:05:43  2001:db8::bad:1  5 failed logins (threshold 5)  | Country: Private/Reserved

==============================================================================
 SSH BRUTE-FORCE SUMMARY
==============================================================================
 Lines scanned ............ 1,052
 sshd auth events ......... 451
 Failed logins ............ 501 from 7 source IPs
 Flagged IPs .............. 5  (threshold 5, window: whole log)
 Possible compromises ..... 1

 SEVERITY  SOURCE           FAILS  COUNTRY          TOP USERNAMES
 ----------------------------------------------------------------------------
 CRITICAL  198.51.100.9        25  Private/Reserved root(25)
 HIGH      203.0.113.45       360  Private/Reserved root(360)
 HIGH      198.51.100.77       91  Private/Reserved postgres(15), hadoop(12), minecraft(10)
 MEDIUM    2001:db8::bad:1     12  Private/Reserved ubuntu(12)
 MEDIUM    192.0.2.10           8  Private/Reserved root(8)

Reports written:
  reports/ssh_bruteforce_20261012-125338-482113.csv
  reports/ssh_bruteforce_20261012-125338-482113.json
```

The sample log uses IP ranges reserved for documentation (RFC 5737 / RFC 3849), so GeoIP shows them as *Private/Reserved*. On a real `auth.log` you see countries and network owners.

</details>

<br>

## What it checks

<p align="center">
  <img src="docs/tricks.svg" width="100%" alt="Six log lines and what the detector makes of them: an rsyslog repeat counts as 5 tries, a fake IP inside a username is ignored, FTP failures are not counted, a ::ffff: address joins the IPv4 counter, invalid-user probes can flag an IP, and a login after a brute force is CRITICAL.">
</p>

### 1. Which lines count?

Only lines from `sshd` (and `sshd-session` in OpenSSH 9.8+) are read. Everything else is skipped.

| Line | Example | Result |
|---|---|---|
| Failed login | `Failed password for root from 203.0.113.45 port 56131 ssh2` | +1 failed login |
| Unknown user | `Invalid user oracle from 198.51.100.77 port 40022` | +1 invalid-user probe |
| Repeated line | `message repeated 5 times: [ Failed password for root ... ]` | +5 failed logins |
| Successful login | `Accepted password for root from 198.51.100.9 port 44122 ssh2` | CRITICAL if the IP is flagged |
| Other service | `vsftpd[901]: ... Failed password for ftp from 192.0.2.99` | ignored |

### 2. When is an IP flagged?

| Rule | Example | Result |
|---|---|---|
| Failed logins reach the limit | 5 × `Failed password` from one IP | `ALERT` |
| Invalid-user probes reach the limit | 5 × `Invalid user` (servers with `PasswordAuthentication no`) | `ALERT` |
| Time window (`--window 5`) | 5 failures within 5 minutes | `ALERT`; slow typos are not flagged |
| Flagged IP logs in | `Accepted password for root` after 25 failures | `CRITICAL` |

Each IP gets one alert. Probes and password failures have separate counters, so one attempt that writes both lines is not counted twice.

### 3. Where is the attacker from?

| Source | Setup | Limits | Gives |
|---|---|---|---|
| ipinfo.io, no token (default) | nothing | about 1,000 lookups a day | country code, ASN, organisation |
| ipinfo.io Lite | free token, then `$env:IPINFO_TOKEN = "YOUR_TOKEN"` | no limit | country name and code, ASN, organisation |
| Offline database | `pip install maxminddb`, then `--geoip-db GeoLite2-Country.mmdb` | none, works with no internet | country (plus ASN with the IPinfo database) |
| Off | `--geoip off` | none | nothing |

Each IP is looked up once and cached. If the network is down or the limit is hit, the tool warns once and keeps scanning.

### 4. Can the log lie to it?

Attackers choose the usernames that end up in the log, so the input is treated as hostile.

| Trick | Example | Result |
|---|---|---|
| Fake IP in the username | `Failed password for invalid user x from 8.8.8.8 port 1 from 203.0.113.5 port 5 ssh2` | source is `203.0.113.5` (the last `from ... port`) |
| Formula in the username | `=HYPERLINK("http://evil.example","Open")&T` | written to CSV as `'=HYPERLINK(...)`, so a spreadsheet won't run it |
| Same IP, two forms | `::ffff:192.0.2.55` | counted as `192.0.2.55` |
| Year-less timestamps | `Dec 31 23:59` then `Jan 1 00:00` | year rolls over correctly |

<br>

## Security & privacy

- **Read-only:** the tool only reads log files. It does not change the system or block anyone.
- **What leaves the machine:** only flagged *public* IPs, sent over HTTPS to ipinfo.io. Private and reserved IPs are never sent. Use `--geoip off` or an offline `.mmdb` file to send nothing.
- **Keys:** the ipinfo token is read from the `IPINFO_TOKEN` environment variable. `--ipinfo-token` also works, but it stays in your shell history.
- **What is stored:** only the report files in `reports/`. This folder is in `.gitignore`, like `.env` and `.mmdb` files.
- **Who can run it:** anyone who can read the log. On Linux that is root and the `adm` group.

<br>

## Limitations

- **SSH only:** web server, FTP and mail attacks are not checked.
- **Not live:** it scans a file and stops. It does not follow the log like `tail -f`.
- **No blocking:** it reports attackers but does not block them (use fail2ban or a firewall for that).
- **Spread-out attacks:** an attacker who uses many IPs, each below the limit, is not flagged.
- **Text alerts only:** alerts go to the terminal, not to Slack or email.
- **GeoIP without a token** stops after about 1,000 lookups a day.

<br>

## Run it yourself

### Requirements

| What | Why |
|---|---|
| Python 3.12 or newer | runs the tool (CI tests 3.12 and 3.13) |
| A Linux auth log | `/var/log/auth.log` (Debian/Ubuntu), `/var/log/secure` (RHEL), or `journalctl` output |
| Internet (optional) | GeoIP lookups through ipinfo.io |

| Package | Used for |
|---|---|
| none required | standard library only |
| `maxminddb` (optional) | offline GeoIP with a `.mmdb` file |

### 1. Run the tests

```powershell
git clone https://github.com/Eyals10/Automated-Log-Analyzer-Threat-Alerter.git
cd Automated-Log-Analyzer-Threat-Alerter
python -m unittest discover -s tests -v
```

The 26 tests cover every line format, exact counts, window mode, severity, GeoIP (mocked, no network), all three report formats and the command line.

### 2. Try it on the sample log

```powershell
python ssh_bruteforce_detector.py sample_logs/sample_auth.log
```

The sample log is fake but realistic. [`sample_logs/generate_sample_log.py`](sample_logs/generate_sample_log.py) builds it and writes the exact expected count per IP to `expected_failed_logins.json`. It contains:

- a 360-try root attack with rsyslog repeat lines
- a username dictionary attack
- a slow attacker (8 tries over about 7 hours)
- an IPv6 attacker
- an attack that ends in a successful login
- an admin who mistypes the password twice
- fake "Failed password" lines from FTP and IMAP

### 3. Run it on your server

On Linux (bash):

```bash
# auth logs can be read by root and the 'adm' group
sudo python3 ssh_bruteforce_detector.py /var/log/auth.log

# a week of rotated logs, oldest first, plus a JSON Lines report
sudo python3 ssh_bruteforce_detector.py /var/log/auth.log.{4,3,2}.gz /var/log/auth.log.1 /var/log/auth.log --jsonl

# systems with no auth.log (the unit is "sshd" on RHEL/Fedora)
sudo journalctl -u ssh --no-pager | python3 ssh_bruteforce_detector.py -

# stricter: 10 failures within 5 minutes
python3 ssh_bruteforce_detector.py /var/log/auth.log -t 10 -w 5
```

For real-world test data, the `OpenSSH` folder of [Loghub](https://github.com/logpai/loghub) has logs from an internet-facing server.

### Options

| Option | Default | What it does |
|---|---|---|
| `-t`, `--threshold N` | `5` | failed logins before an IP is flagged |
| `-w`, `--window MINUTES` | off | only flag IPs that reach the limit within this many minutes |
| `-o`, `--output-dir DIR` | `reports` | where reports are written |
| `--jsonl` | off | also write a JSON Lines report |
| `--geoip {ipinfo,local,off}` | `ipinfo` | GeoIP source |
| `--geoip-db PATH` | | offline `.mmdb` file; turns on `--geoip local` |
| `--ipinfo-token TOKEN` | `$IPINFO_TOKEN` | use the ipinfo Lite API |
| `--year YYYY` | auto | year for syslog timestamps, which have none |
| `--top N` | `15` | rows in the terminal table |
| `--no-color` | | no colours (`NO_COLOR` also works) |

### Output files

Report names include the time down to the microsecond, so they never overwrite each other. A missing or unreadable log file is skipped with a warning; the reports are still written and the exit code is 2. Examples are in [`examples/`](examples/). All times are ISO 8601.

| Format | Contents |
|---|---|
| CSV | one row per flagged IP: `severity, ip, failed_attempts, invalid_user_attempts, unique_usernames, top_usernames, first_seen, last_seen, flagged_at, successful_logins_after_flag, country, country_code, asn, org` |
| JSON | a `report` block (limit, window, totals, files, time) and a `flagged_ips` list with every username and any successful logins |
| JSON Lines (`--jsonl`) | one event per line. In Splunk, watch the `reports/` folder with `sourcetype=_json`; Elastic Filebeat reads it with its `ndjson` parser |

<br>

## Project structure

```
├── ssh_bruteforce_detector.py      # the tool (one file, standard library only)
├── sample_logs/
│   ├── sample_auth.log             # realistic test log
│   ├── expected_failed_logins.json # exact expected counts for the tests
│   └── generate_sample_log.py      # rebuilds both files
├── examples/                       # sample CSV / JSON / JSONL reports
├── tests/
│   └── test_detector.py            # 26 unit tests
├── docs/                           # README pictures (built by tools/make_visuals.py)
├── tools/
│   └── make_visuals.py             # rebuilds the pictures: python tools/make_visuals.py
└── .github/workflows/tests.yml     # runs the tests on every push
```

<br>

## Future work

- Live mode that follows the log (`tail -f` style)
- Web server logs (Nginx/Apache 401/403 floods, path scanning)
- Alerts to Slack, email or a webhook
- Automatic blocking with `iptables`/`nftables`, or fail2ban
