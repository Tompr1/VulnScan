# v0cday master in production

`docker-compose.prod.yml` runs the platform behind **one** entry point: Caddy,
on ports 80 and 443, with TLS. Nothing else is reachable from the network:

| Service | Reachable from |
|---|---|
| `web` (Caddy: UI, API, probe API) | the network, 80 → redirect, 443 |
| `backend` (API) | Caddy, and `127.0.0.1:8888` on the host (health checks, bootstrap) |
| `db`, `redis`, `neo4j` | the containers only — Redis requires a password |

The API runs with `APP_ENV=production` and **refuses to start** with a default
`SECRET_KEY` or password, `CORS_ORIGINS=*`, a non-`https://` `PUBLIC_URL`, or
`PROBE_REQUIRE_HTTPS=false`. The log says which setting to fix.

## Install

On a Linux host with Docker and the Compose plugin, as a user in the `docker`
group:

```sh
DEPLOY_STACK=prod PUBLIC_HOST=soc.example scripts/deploy.sh "$PWD"
```

The script creates `~/v0cday/.env` with random secrets on the first run (and
adds `REDIS_PASSWORD`, `PUBLIC_HOST`, `CORS_ORIGINS`, `PUBLIC_URL` to an
existing one), builds the images, starts the stack and waits for the API. The
admin password is `DEFAULT_ADMIN_PASSWORD` in that `.env`.

From the self-hosted GitHub runner: set the repository variable
`DEPLOY_STACK=prod` (Settings › Secrets and variables › Actions › Variables).

Switching an existing installation from the development stack keeps the data
(same project name and volumes); the Vite dev server and the published
database ports go away.

## Certificates

`CADDY_TLS` in `.env`:

- **your e-mail address** — Let's Encrypt certificate for a public domain
  name. Ports 80 and 443 must be reachable from the Internet.
- **`internal`** (default) — Caddy's own CA, for a lab or a bare IP. Browsers
  warn until its root is trusted, and **probes need it** (below).

Root certificate of the internal CA:

```sh
docker compose -f docker-compose.prod.yml exec -T web \
  cat /data/caddy/pki/authorities/local/root.crt > caddy-root.crt </dev/null
```

## Probes

Probes reach the platform at `https://<PUBLIC_HOST>` (the same port 443). With
the internal CA, put `caddy-root.crt` in the probe's `deploy/probe/config/` as
`ca.pem`, and enroll with:

```sh
docker compose run --rm probe enroll --platform https://<PUBLIC_HOST> \
  --token <token> --ca-bundle /etc/v0cday-probe/ca.pem
```

Once a client has an enrolled probe, its internal and API scans and its host
discoveries run there; the platform never probes a client's network for a
discovery itself (see `deploy/probe/README.md`). Settings: `DISCOVERY_BUDGET_SECONDS`
and `DISCOVERY_UNCLAIMED_AFTER_SECONDS` in `.env`.

Each deploy writes the deployed commit to `data/platform-build`: **Root › Scan
probes › Check for updates** compares every probe installed from the source
with it, and **Update** asks a probe's updater to move to it
(`deploy/probe/README.md`, *Update*).

## osquery agents

Clients' PCs, Macs and Linux machines report to the platform at
`https://<PUBLIC_HOST>/agent/<client>/v1` (port 443, the `agent-gateway`
service), never to the probes. In **Settings › osquery agents**, a client's
administrator chooses the osquery version and downloads one installer per
platform, or creates a temporary link (up to 7 days, revocable) for the
client's IT, who has no account. Every download is recorded in the activity
log. An installer is a single file, opened with a double-click:

| System | File | Silent installation |
|---|---|---|
| Windows | `.exe` (also listed in the installed apps) | `<file>.exe /S` |
| macOS | `.pkg` | `installer -pkg <file>.pkg -target /` |
| Linux | `.deb` / `.rpm`, opened by the software centre | `apt install ./<file>.deb`, `dnf install ./<file>.rpm` |

*Archives with scripts instead* gives what these files run: the official
osquery package, this client's settings and enrollment secret, and the install
script. On Linux the installation goes on for a few seconds in the background
once the package is installed (`/var/log/v0cday-osquery-install.log`).

- The official packages are downloaded from GitHub the first time an installer
  is built, into `data/osquery/packages`, and checked against the SHA-256
  pinned in the code before every use. Without access to GitHub, set
  `OSQUERY_PACKAGE_BASE_URL` to a mirror with the same layout
  (`<base>/<version>/<file>`), or put the files there yourself.
- With the internal CA, `scripts/deploy.sh` copies its root to
  `data/osquery/server-ca.pem`; installers carry it so that agents trust the
  platform. With a public certificate the file is removed and agents use the
  public authorities.
- The installers and scripts are not signed (no code-signing certificate).
  Windows warns about an unknown publisher (*More info*, then *Run anyway*);
  macOS refuses the file first (*System Settings › Privacy & Security*, then
  *Open Anyway*). osquery's own programs keep their official signatures.
- The `.exe` files are made by NSIS and the `.rpm` files by rpmbuild, both in
  the backend's image. Without them the page offers the archives.

- osquery does not update itself. The installer adds a small program
  (`osquery-update.sh` / `.ps1`), run every 5 minutes with administrator rights.
  It does nothing until an administrator turns on **Update agents
  automatically** (*Agent versions*, off by default); devices behind the
  version chosen for the client then install it on their own.
  - The platform only answers with a version and a SHA-256, never a command.
    The program checks the SHA-256, then osquery's own signature (Windows,
    macOS, `.rpm`; official `.deb` packages are not signed), refuses an older
    version than the one installed, and keeps the client's settings.
  - It has no access of its own: osquery reports its random key and its results
    with the inventory. A blocked or unapproved device gets nothing.
  - The backend copies the needed packages to `data/osquery/updates`, the only
    folder of `data/` the agent gateway sees, read-only.
  - Pilots go first: tick *Pilot* on the card of one or a few devices before
    turning automatic updates on. The others follow once a pilot has run the
    new version for a day (or with *Update every device now*). Without a
    pilot, every device updates.
  - At most 5 devices of a client (or a tenth of them) update at a time.
  - Updates stop for the client when a pilot fails, or when 3 devices do
    (fewer in a fleet of 10 or less), and its integrations are told. A device
    whose osquery stays silent after the update counts as failed; one that is
    switched off does not. *Resume updates* goes on from there.
  - *Update now* updates one device at its next visit, within about 5 minutes,
    even with automatic updates off or stopped.
  - A failed update is shown on the device's card and tried again a day later.
  - Devices installed before this existed need the current installer once. So
    do those whose program still visits every hour (installers downloaded
    before 2026-12-22): the installer sets the pace.
  - To do without it on a machine: `systemctl disable --now
    v0cday-osquery-update.timer` (Linux), `launchctl disable
    system/io.v0cday.osquery-update` (macOS), `Disable-ScheduledTask -TaskName
    "v0cday osquery update"` (Windows). Uninstalling osquery is respected.
- **Uninstalling**: open the uninstaller of *Settings › osquery agents ›
  Uninstall* on the machine (`.exe`, `.pkg`, `.deb`, `.rpm`, or the script it
  runs), or remove osquery from Windows' installed apps, or the
  `v0cday-osquery` package on Linux. It removes osquery, its settings, secret,
  data and logs and the update program, checks that nothing is left, and tells
  the platform: the device then shows as *uninstalled*.
  - It leaves alone an osquery connected to something else (exit code 3,
    unless `--force` / `-Force`), and waits for a running update to finish.
  - It works offline too; the platform is then not told. The same goes for a
    device that never sent its first inventory. Put it in the trash by hand.
  - The platform cannot uninstall from a distance: it never sends a command.
  - When osquery alone was removed, the update program tells the platform at
    its next visit. Run the uninstaller to remove the rest.
- **Trash**: a device put in the trash leaves the devices and the inventory,
  and its osquery is refused. *Restore* brings it back without installing
  anything. It is deleted for good after `OSQUERY_TRASH_DAYS` days (30, `0`:
  never), unless its osquery still calls or it was blocked.
- **Agent versions** tells which devices are behind the version chosen for the
  client; the new installer can also be run on them (identity and history are
  kept). Once a day the platform
  asks GitHub for osquery's latest stable release and announces one it does not
  offer yet: it comes with a platform update, which pins its SHA-256. Every
  client is told once about each new version, even one kept on another version:
  in the console and through its integrations (*Notifications › New osquery
  version available*). With a
  mirror in `OSQUERY_PACKAGE_BASE_URL`, GitHub is not asked.
- Live queries need agents installed with a current installer: it lets them come
  for questions and turns the sensitive tables off. Run the installer again on
  the machines that got an earlier one (the *Live queries* page counts them); the
  device keeps its identity and its history.

## Firewall

Open 443 (and 80 for Let's Encrypt and the HTTP → HTTPS redirect). Nothing
else needs to be reachable. SSH access to the host is your own policy.

## What stays to do

- Back up the `db_data` volume (and `data/`): see the MSP runbook.
- Client certificates (mTLS) for probes on top of their secret: not yet.
