# SSH Detection Engine

[![Tests](https://github.com/sean757/detection-engine/actions/workflows/tests.yml/badge.svg)](https://github.com/sean757/detection-engine/actions/workflows/tests.yml)

An SSH detection engine that reads server login logs and produces alerts for possible security breaches, each with a severity level from low to critical. It connects events over time to catch repeated failures, logins from new countries, and successful logins that follow a run of failed ones.

Written by hand in Python, with tests and linting run on every push.

## What it detects

| Detection | Fires when | Severity |
|---|---|---|
| Attempted admin login | A login as `admin` or `administrator` fails | Medium |
| Flagged IP address | Any login attempt, failed or successful, comes from a known bad IP | Medium |
| Root logged in | A login as `root` succeeds | High |
| Root login attempted | A login as `root` fails | Medium |
| Service account logged in | A login as `www-data`, `nobody`, `daemon` or `backup` succeeds | High |
| Common service account targeted | A login as `oracle`, `git`, `postgres` or `test` fails | Low |
| Default device account targeted | A login as `pi`, `ubuntu`, `ec2-user` or `vagrant` fails | Low |
| Common guessed name targeted | A login as `user`, `guest`, `demo` or `support` fails | Low |
| Database account targeted | A login as `mysql`, `mongodb` or `redis` fails | Low |
| Decoy account used | Anyone tries the decoy account | High |
| Former user account used | Anyone tries a closed account | High |
| Repeated failed logins | One IP fails 4 or more times within 60 seconds | High |
| Login after repeated failures | A login succeeds from an IP with 3 or more failures in the previous 60 seconds | Critical |
| Repeated failed logins on one account | One account has 4 or more failures within 60 seconds, from any number of IPs | High |
| Login after repeated failures on one account | A login succeeds on an account with 3 or more failures in the previous 60 seconds, from any number of IPs | Critical |
| Login from a new country | An account logs in successfully from a country not seen for it before, including its first login | Low |

The first eleven are YAML files in `rules/`. Every `.yml` file in that folder is loaded, so a new rule needs no change to the code. The last five remember earlier events, so they are written in Python.

## Example

An attacker fails three times in nine seconds, then gets in as `admin`:

```
uv run detection-engine tests/more_auth.log --year 2026
```

One of the alerts it prints:

```
Title: Login after repeated failures
	- Level: critical
	- User: admin
	- IP: 203.0.113.45
	- Time: 2026-12-22 02:32:05
```

The same alert with `--json`:

```json
{"title":"Login after repeated failures","level":"critical","event":{"ip":"203.0.113.45","name":"admin","login":true,"timestamp":"2026-12-22T02:32:05"},"country":null}
```

## Getting started

You need [uv](https://docs.astral.sh/uv/), which also manages Python for you.

1. Clone the repository and install the dependencies:

   ```
   git clone https://github.com/sean757/detection-engine.git
   cd detection-engine
   uv sync
   ```

2. Download the free [DB-IP Country Lite database](https://db-ip.com/db/download/ip-to-country-lite) in MMDB format, and extract it if it is compressed. Create a `data` folder in the project and save the file there as `dbip-country-lite-2026-12.mmdb`. The program looks for that exact name, so rename the file if yours is from another month. It will not start without it.

3. From the project folder, run it on a sample log:

   ```
   uv run detection-engine tests/more_auth.log --year 2026
   ```

## Options

| Option | What it does |
|---|---|
| `-y`, `--year` | The year the log was written. Defaults to the current year. |
| `-f`, `--full` | Also prints the lines that were skipped. |
| `-j`, `--json` | Prints one JSON alert per line and nothing else, for other programs to read. |

## How it works

1. **Parse.** Each line of the log is turned into an event with an IP address, account name, outcome and time. Lines that are not login attempts are skipped and counted.
2. **Match.** Every event is compared with the YAML rules. A rule lists the fields and values to look for.
3. **Correlate.** Every event also goes through three detectors that keep a memory. Two hold recent failures in a sliding 60-second window, one counting per IP and the other per account. The third holds the countries each account has logged in from, using a local database, so no IP address leaves the machine.
4. **Alert.** Every result has the same shape (title, level, event and country), whichever part produced it.

## Design decisions

**Two limits for failed logins.** Four failures in 60 seconds raise an alert whether or not the attacker gets in. The limit drops to three when a login then succeeds, because a success makes the failures before it more worrying. With only the higher limit, an attacker who guessed correctly on the fourth try would go unnoticed.

**Counting by IP and by account.** Counting by IP catches one machine trying many accounts. Counting by account catches one account being attacked from many machines. Both use the same class with a different setting. When a single IP attacks a single account, both raise an alert, and I accept the duplicate rather than risk hiding one.

**False alarms over missed attackers.** Someone who mistypes their password three times in a minute and then gets it right will raise a critical alert. I accept this, because I would rather check on a real user than miss an attacker who has found the password. For the same reason, every failure past the limit raises its own alert.

**Failed logins do not count towards known countries.** Otherwise, an attacker's failed guess would make their country look familiar, and hide the alert when they got in.

**A strict parser.** The parser only accepts lines it fully recognises, and the number of skipped lines is always reported. `Invalid user` lines are skipped on purpose, because the `Failed password` line for the same attempt would be counted twice.

**Lookup kept apart from detection.** The country detector is given a country rather than looking it up, so its tests do not need the database.

## Limitations and future work

- **Patient attackers.** One guess every two minutes never reaches the limit. A second detector with a longer window would catch this.
- **Attacks spread over many IPs and many accounts.** If every guess uses a new address and a new account, neither count reaches its limit. Counting all failures together would catch this.
- **No memory between runs.** Known countries are forgotten when the program ends, so each account's first login in a log always raises an alert.
- **No year in the logs.** These logs leave out the year, so it has to be supplied, and a log that runs from December into January will be dated wrongly.
- **Log order.** Events are assumed to be in time order, and to come from one time zone.

## Running the tests

```
uv run pytest
uv run ruff check
```

## Credits

[IP Geolocation by DB-IP](https://db-ip.com), used under the [Creative Commons Attribution 4.0 licence](https://creativecommons.org/licenses/by/4.0/).
