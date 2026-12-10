# Operating Tally

<details>
<summary>Table of contents</summary>

- [Start, stop, and restart](#start-stop-and-restart)
- [Application logs](#application-logs)
- [Uninstall](#uninstall)
- [Recover administrator access](#recover-administrator-access)
- [Operational metrics](#operational-metrics)

</details>

For first-time setup see [Installing Tally](installation.md). For directory provisioning see
[SCIM](scim.md).

## Start, stop, and restart

The simplest way, on Linux and macOS, is Tally's own command. It finds this computer's
installation, waits until Tally is ready after a start, and prints where to open it:

```bash
tally start      # start Tally and wait until it is ready
tally stop       # stops Tally and its private databases; your data is kept
tally restart
tally status     # shows the service, the connection and your sign-in
```

Tally starts again by itself the next time you log in. On Linux a user service also stops when
you log out, unless you run `loginctl enable-linger` once. For a container or manual
(`--no-service`) installation the command prints the exact command to run instead of guessing.

The commands below do the same thing with the system's own tools. After installation, Tally
runs as your user. On **Linux**:

```bash
systemctl --user start tally-server
systemctl --user stop tally-server
systemctl --user restart tally-server
systemctl --user status tally-server
```

On **macOS**:

```bash
# Stop
launchctl bootout "gui/$(id -u)/ai.godel.tally.server"
# Start again after stopping
launchctl bootstrap "gui/$(id -u)" "$HOME/Library/LaunchAgents/ai.godel.tally.server.plist"
```

To restart, `tally restart` is simplest.

These commands start and stop **Tally and its private databases together**. Tally waits
for authenticated database readiness before starting its application. If a private database
exits or fails repeated health checks, the supervisor stops the application and remaining
database; the user service manager restarts the stack. A manual stop keeps it stopped.
Container and existing database lifecycles stay separate.

Private PostgreSQL uses local port `5433` and ClickHouse uses `8124` by default.
If another service already uses either port, Tally reports the database and port
and refuses startup before starting either database. It leaves that service alone
and does not automatically select another port.

Tally also listens on loopback `127.0.0.1:8789` for the console's upgrade service (the
console reaches it through the application, so it is never exposed). Change it with
`TALLY_UPGRADE_BIND` (a loopback `host:port`) when another program or a second Tally on
the same computer uses that port; startup names this port and variable if it cannot bind.

With `--no-service`, run `bash ~/.godel-tally/app/tally.sh` and stop with Ctrl+C.
Private database logs are `~/.godel-tally/data/postgres.log` and `clickhouse.log`.
See [service management](https://godel-labs.ai/docs/tally/operations) for details.

To check occupied PostgreSQL and ClickHouse ports against a built binary without starting databases:

```bash
python3 scripts/test-supervisor-ports.py --binary /path/to/tallyd
```

## Application logs

Tally's application log levels use red for **ERROR**, yellow for **WARN**, green for **INFO**,
blue for **DEBUG**, and purple for **TRACE**. Level names remain visible without colour.
`TALLY_LOG` controls which levels are emitted.

Docker Compose and Apple container installations default to coloured, human-readable logs,
including when the container has no terminal. Follow Docker logs with:

```bash
docker compose logs -f --tail=100 tallyd
```

Set `TALLY_LOG_COLOR=never` in the deployment `.env` for plain text, or `TALLY_LOG_FORMAT=json`
for structured log collectors. JSON output never includes colour formatting. After changing
`.env`, run `docker compose up -d tallyd` to recreate the application with the new settings.
These defaults apply to an image built with this change; editing `.env` does not update an
older binary or image.

Native binaries default to `TALLY_LOG_COLOR=auto`: colours appear when stdout is a terminal,
and turn off for files, pipes, and `TERM=dumb`. `always` enables colours even without a terminal;
`never` disables them. A nonempty `NO_COLOR` disables colours in all modes, including containers
(set it in the deployment `.env` so it reaches the application).

For a native Linux user service, set these values in `~/.godel-tally/config/tally.env`
(or your installation's configuration directory):

```dotenv
TALLY_LOG_FORMAT=pretty
TALLY_LOG_COLOR=always
```

Then restart the service and follow new entries:

```bash
systemctl --user restart tally-server
journalctl --user -u tally-server -f -o cat --no-pager
```

The journal retains the application's colour codes. Use `-o cat` to display those codes;
the usual `journalctl` short view and `systemctl status` may strip them. See the
[journalctl output modes](https://www.freedesktop.org/software/systemd/man/latest/journalctl.html#-o)
for details. Existing entries keep their original formatting. On macOS, the same `always`
setting works when following `~/.godel-tally/data/server.log` with `tail -f` after restarting Tally.

## Uninstall

```bash
curl -fsSL \
  https://raw.githubusercontent.com/godellabs-ai/godel-tally/main/uninstall.sh \
  -o uninstall-tally.sh
bash uninstall-tally.sh --dry-run   # preview: changes nothing
bash uninstall-tally.sh
```

The uninstaller removes Tally's application files and user services, and stops its private database
services and owned database containers. It **keeps configuration, credentials, database data, container
volumes, downloaded database runtimes, and legacy PostgreSQL/ClickHouse packages** so you can reinstall without losing data. Existing database
servers are untouched. Set `TALLY_CONFIG_DIR` for a custom installation. New installations also include `~/.godel-tally/app/uninstall.sh`.

To also remove managed PostgreSQL and ClickHouse **and permanently delete their data**:

```bash
bash uninstall-tally.sh --remove-databases --dry-run
bash uninstall-tally.sh --remove-databases
```

This removes private database data and downloaded runtimes, owned containers, and legacy packages/volumes recorded as created by
the installer. Pre-existing packages, existing database servers, and unrecorded volumes are kept.
Older installs without ownership records retain their packages. Configuration, certificates, logs,
and backups outside the database directories remain. Back up before using this option; Linux package
removal for legacy package-based installations may use sudo. Private downloads never need sudo. See [uninstall details](https://godel-labs.ai/docs/tally/operations#remove-databases).

To leave nothing behind, run `tally scan --uninstall` first if you installed the background scan,
then the uninstaller with `--remove-databases`, then delete the folders it keeps: configuration,
certificates and logs, and the terminal's saved sign-in. This also deletes any backup kept inside
`~/.godel-tally`.

```bash
rm -rf ~/.godel-tally ~/.local/state/godel-tally
```

## Recover administrator access

The eye button on sign-in, registration, and password-reset fields shows or hides what you
have typed. Passwords start hidden; the button does not retrieve a saved account password.

A sole administrator can use **Forgot password?** on the sign-in page. With email delivery
configured, Tally sends a single-use link to the account’s email address. The link expires
after one hour. Resetting the password clears the account’s lockout and revokes its existing
sessions; accounts, connectors, and collected data remain intact.

If email was never configured, the server operator can enable it without signing in:

1. Add `EMAIL_ENABLED=true`, `EMAIL_PROVIDER`, `EMAIL_FROM`, and the chosen provider’s settings
   to the installation’s configuration. The native installer uses
   `~/.godel-tally/config/tally.env` by default; Docker Compose uses its `.env` file.
   See [.env.example](../.env.example) for SMTP and provider settings. Keep `TALLY_URL` set to
   the console address reachable by the administrator.
2. Restart the native Tally service, or recreate the Compose application service with
   `docker compose up -d tallyd`, then use **Forgot password?** with the existing account email.

Settings saved through **Settings → Email delivery** take precedence over environment
variables, including an explicit disable. If saved settings are disabled or broken and all
administrators are locked out, the server/database operator must repair that configuration
before email recovery will work. There is currently no dedicated local password-recovery
command. A database reset is not required for this recovery path. If the account email is
also forgotten, the database operator can look up the enabled administrator in
`tally_auth_users`; the reset still goes to that account’s mailbox.

## Operational metrics

`GET /api/v1/tally/metrics` returns OpenMetrics text with three gauges: process start time, uptime and build information. It requires a signed-in console session (a session cookie), so Prometheus cannot scrape it with a token today, and it reports no request, error or queue counters. Use `GET /api/v1/tally/health/ready` for liveness checks. Token-based scraping and richer metrics are not available yet.
