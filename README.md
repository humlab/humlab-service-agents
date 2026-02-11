
# Humbackup - Humlab backup system for servers

## Quickstart
1. Install dependencies and copy files:
   `sudo ./install.sh`
2. Copy `config.json.example` to `config.json` and edit it (or edit `/opt/humbackup/config.json` if installed to the default prefix).
3. Run a backup:
   `./backup.py --config ./config.json backup`

If you omit `--config`, the script searches (in order): `/etc/humbackup/config.json`, `/opt/humbackup/config.json`, `./config.json`.

## Overview
Humbackup is a Python wrapper around Duplicity. It reads a single `config.json` with one or more backup "sections" (directories or databases), decides what is due based on your schedule, and runs full or incremental backups accordingly. It also writes status metadata and can email warnings or errors.

Current version: `3.0.0`.

## Installation
`install.sh` supports Debian/Ubuntu via `apt-get` and optionally installs database client tools. It can install a systemd service/timer for nightly backups.

1. Run `sudo ./install.sh`.
2. Configure SSH authentication to the backup destination (password or pre-shared keys).
3. Update `config.json` with your server address, auth, sections, and schedule.

Note: `backup.py` sets `TMPDIR=/data/duplicity-cache`. Ensure this path exists and is writable for the backup user.

## Configuration
The provided `config.json.example` documents the full schema. Key settings:
- `backup_server_address`, `backup_server_user` are required.
- `ssh_authentication_method` is `password` or `pre-shared keys`.
- `ssh_identity_file` is required for pre-shared keys.
- `ssh_password` is used for password auth (Duplicity reads it from `BACKEND_PASSWORD`/`FTP_PASSWORD`).
- `lock_file` prevents concurrent runs. If the directory is not writable, the script exits.
- `status_file` tracks last run timestamps and per-section state.
- `log_file` controls where the main log is written. Adjust `lock_file`, `status_file`, and `log_file` if you are not running as root.
- `duplicity_options` applies to backup and restore unless overridden by `restore_options` (string or list).
- `ssh_auto_accept_host_key`, `ssh_known_hosts_file`, and `ssh_strict_host_key_checking` customize SSH host key handling.
- `use_encryption` and `encryption_key_id` control GPG encryption.

### Sections
Each entry in `sections` defines a backup target.

Directory section fields:
`type` must be `directory`.
`path` is the filesystem path to back up.

Database section fields:
`type` must be `database`.
`db_type` must be `postgresql` or `mysql`.
`db_dump_location` is a writable directory for dumps.
`username`, `password`, `port` are database credentials.

## Usage
Run backups:
`./backup.py --config /path/to/config.json backup`

Limit to one section:
`./backup.py --config /path/to/config.json --section home backup`

Dry run:
`./backup.py --config /path/to/config.json --dry-run backup`

Force a run even if not due:
`./backup.py --config /path/to/config.json backup --force`

Restore a section:
`./backup.py --config /path/to/config.json --section etc restore --destination /tmp/restore`

Restore a point in time:
`./backup.py --config /path/to/config.json --section home restore --destination /tmp/restore --date 2024-12-01`

Show status:
`./backup.py --config /path/to/config.json status`

## Scheduling and retention
Scheduling is driven by the systemd timer installed by `install.sh`. The timer runs the backup job nightly (between 00:00 and 04:00 with randomized delay), and `backup.py` decides whether a full or incremental backup is due based on the schedule in `config.json`.

Schedule settings in `config.json`:
- `schedule.full_backup_interval` controls how often full backups are created (e.g. `3mo`).
- `schedule.incremental_interval` controls how often incrementals are created.
- `schedule.expected_run_interval` is used to warn if the runner is overdue.
- `schedule.missed_backup_grace` adds a grace period before warnings.
- `full_backups_to_keep` controls how many full chains to retain.
- `remove_older_than` prunes backups older than a duration (e.g. `1y`, `6mo`, `90d`).

Intervals accept `d`, `w`, or `mo` suffixes (and plain numbers are days). Use `none`, `disabled`, or `off` to disable an interval. You can override intervals per section with `full_backup_interval`, `incremental_interval`, or `missed_backup_grace`.

## Reporting
Configure email in `config.json` under `email`. Humbackup can send on success, warning, and error conditions.

## Encryption
Enable encryption by setting `use_encryption: true` and providing `encryption_key_id`. Generate a key with `gpg --gen-key` and keep an external copy of the private key.

## Troubleshooting
If you see `not a valid RSA private key file`, convert the key with `ssh-keygen -p -m PEM -f ~/.ssh/id_rsa`.
  
