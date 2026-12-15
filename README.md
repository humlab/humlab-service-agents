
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

Current version: `4.4.1`.

## Installation
`install.sh` supports Debian/Ubuntu via `apt-get` and optionally installs database client tools. It can install a systemd service/timer for nightly backups.

1. Run `sudo ./install.sh`.
2. Configure SSH authentication to the backup destination (password or pre-shared keys).
3. Update `config.json` with your server address, auth, sections, and schedule.

Note: `backup.py` sets `TMPDIR=/data/duplicity-cache` and uses the same path as duplicity's `--archive-dir` for backups and restores. Ensure this path exists and is writable for the backup user.

## Upgrading an existing installation
Run `sudo ./install.sh` and point it at the existing install directory. It detects what is already there and migrates it; there is no separate upgrade procedure.

What it does:
1. **Reads the installed version** from the existing `backup.py` before anything is overwritten.
2. **Refuses to continue if a backup is running.** Swapping the script out from under a live run would leave a half-updated system and a status file describing work that never finished. Wait for it to finish and run the installer again.
3. **Migrates `config.json` in place**, keeping every value you have set and filling in only what is missing. The original is saved alongside it as `config.json.bak-<timestamp>`. A 1.x `config-full.json` is adopted as `config.json` automatically.
4. **Cleans up what older versions left behind**: obsolete lock files, 1.x's separate `restore.py` (now `backup.py restore`), and stray run logs in the install directory.
5. **Updates the systemd units** without prompting when they already exist, and adds `humbackup-failure@.service`.
6. **Retires the old cron entries.** 1.x was cron-driven; leaving those alongside the systemd timer runs every backup twice. A drop-in under `/etc/cron.d` or `/etc/cron.{hourly,daily,weekly,monthly}` that runs Humbackup and nothing else is disabled for you (after a `[Y/n]` prompt) by renaming it to `<name>.disabled-by-humbackup` - cron and `run-parts` both skip a filename containing a dot, and `mv` puts it back if you disagree. This only happens once the systemd timer is actually running; if you skipped systemd, cron is still your schedule and is left alone. `/etc/crontab`, root's crontab, and any drop-in that also runs unrelated jobs are only reported, since removing the Humbackup lines there is an edit, not a deletion.

The migration is additive and idempotent, so re-running the installer is safe and reports "already current".

### Migrating from 1.x
1.x configurations differ in one meaningful way: each section had a `backup_type` of `full` or `incremental`. That is replaced by `full_backup_interval` and `incremental_interval` per section, which default to `3mo` and `1d`. **Check those intervals after upgrading** - the old setting cannot be translated exactly, so the defaults are applied and you may want different ones.

To preview a migration without changing anything:

```
./upgrade-config.py --in-place --config /opt/humbackup/config.json --dry-run
```

To convert a 1.x config into a separate new file instead of migrating in place:

```
./upgrade-config.py --input config-full.json --output config.json
```

### Unattended upgrades
Every prompt can be preset in the environment, so a fleet can be upgraded without interaction:

```
PREFIX=/opt/humbackup INSTALL_PG=n INSTALL_MY=n INSTALL_SYSTEMD=Y DISABLE_CRON=Y sudo -E ./install.sh < /dev/null
```

### After upgrading
- `sudo backup.py --config <config> check` should report no errors; it validates the migrated file without running anything. Add `--online` to confirm the backup server is still reachable and writable.
- `sudo backup.py --config <config> status` should print the existing history.
- Review any line the migration marked `!`, especially if email notifications are still disabled.
- Existing backup chains on the server are untouched; the schedule and retention behaviour are unchanged.

## Configuration
The provided `config.json.example` documents the full schema. Key settings:
- `backup_server_address`, `backup_server_user` are required.
- `ssh_authentication_method` is `password` or `pre-shared keys`.
- `ssh_identity_file` is required for pre-shared keys.
- `ssh_password` is used for password auth (Duplicity reads it from `BACKEND_PASSWORD`/`FTP_PASSWORD`).
- `lock_file` prevents concurrent runs (default `/run/humbackup/humbackup.lock`). See [Run locking](#run-locking).
- `lock_stuck_after` is how long a run may hold the lock before it is treated as hung (default `1d`).
- `status_file` tracks last run timestamps and per-section state.
- `log_file` controls where the main log is written. It defaults to `/var/log/humbackup/humbackup.log`; set it to `""` to disable file logging. Adjust `lock_file`, `status_file`, and `log_file` if you are not running as root.
- `log_level` sets the threshold (`DEBUG`, `INFO`, `WARNING`, `ERROR`).
- `run_log_retention` is how many per-run log files to keep in `logs/` (default 30, `0` keeps all).
- `config_version` is written by the migrator to record the schema the file was last upgraded to. You do not need to set it.
- `duplicity_options` applies to backup and restore unless overridden by `restore_options` (string or list).
- `ssh_auto_accept_host_key`, `ssh_known_hosts_file`, and `ssh_strict_host_key_checking` customize SSH host key handling.
- `use_encryption` and `encryption_key_id` control GPG encryption.
- `restore_test` controls the test restore after every backup. See [Restore test](#restore-test).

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
All commands below run as root (the installer leaves `config.json` mode 600 and `/var/log/humbackup` root-only); prefix them with `sudo` unless you have pointed `log_file`, `lock_file` and `status_file` at paths your own user can write.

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

Check the configuration without running anything:
`./backup.py --config /path/to/config.json check`

Check the configuration and the connection to the backup server:
`./backup.py --config /path/to/config.json check --online`

Test-restore a random sample of each section's backups (the same test that follows every backup):
`./backup.py --config /path/to/config.json test-restore`

Fill in the status file from the backups on the server (see [Backup history](#backup-history)):
`./backup.py --config /path/to/config.json sync-status`

## Checking the configuration
`backup.py check` (or `validate`) reads `config.json`, reports everything wrong with it at once, and runs nothing. Worth doing after an upgrade or any hand edit, since most of what it catches would otherwise surface as a failed backup at 02:00.

It checks that the destination and SSH authentication are complete and consistent, that `ssh_identity_file` exists and is not readable by other users, that `encryption_key_id` is in the keyring when `use_encryption` is on, that every interval and retention value parses the way `backup.py` will parse it, that `log_file`, `lock_file` and `status_file` can actually be written, that email is complete and will actually send, and per section: a unique name, a valid type, a directory that exists, and for databases a supported `db_type` with its client tools installed and a `port` of the type the dump command expects.

Run it as root, or the path checks describe your own access rather than the backup job's - it says so when you do.

`--online` additionally connects to the backup server and proves the destination works:

```
sudo ./backup.py --config /path/to/config.json check --online
```

It reaches the server exactly the way duplicity does - same URL, same `ssh_config` lookup, same `known_hosts` files, same connect arguments - because a check that connects differently from the backup is worse than no check at all. It reports whether the host key is trusted, whether authentication succeeds, whether the SFTP subsystem starts, and, per section, whether the remote directory is writable, by writing a small probe file and removing it again. A section directory that does not exist yet is fine and is reported as such: duplicity creates it on the first backup. `--section` limits the probe to one section.

An unknown host key is an error rather than a prompt: duplicity asks yes/no on the terminal for one, and the systemd timer has no terminal to answer it, so an unseeded `known_hosts` means backups hang the first time they run.

Exits `1` if there are errors, `0` if there are only warnings; `--strict` makes warnings fatal too.

## Backup history
The status file is Humbackup's memory of when each section was last backed up, in full and at all; the schedule and `status` are worked out from it. Where it has no history for a section - after an upgrade from 1.x, which kept none, after the file was lost, or on a reinstalled server backing up to the same place - the history is read from the backup server instead: duplicity's own listing of the backups there (`collection-status`). The newest chain's first set is the last full backup, its last set the last backup. Duplicity stamps each set when that backup started, and lists only backups that finished.

- A backup run does this by itself for every section without history, before it decides what is due. Without it, a section backed up for years would get a needless full backup the first night after an upgrade.
- `sync-status` does it on demand, without backing anything up, so `status` (and monitoring that reads the status file) shows the real history at once. It reads every section, or the one `--section` names (`--section` goes before the command), and only ever moves a time forward, so it is safe to run at any time. It needs the run lock, so it refuses while a backup runs, and exits `1` if the server could not be read for some section.

A section whose history came from the server is marked `history_from_server` in the status file.

## Restore test
A backup that cannot be restored is worse than none, because it is trusted. So every backup run ends by restoring one small random sample of each section it backed up and comparing it with the disk.

The sample is picked from the live filesystem, not from the backup's own file list. That is the point: a file that should be in the backup but is not - on a disk mounted under `/home` after the fact (backups run with `--exclude-other-filesystems`), or unreadable by the backup - only shows up when you start from the disk. A dedicated test file could never reveal that.

Which backup is tested:
- Usually the latest one. It changes every night, so it is checked every night.
- About one run in seven tests the last backup of a randomly chosen older chain instead (the chains `full_backups_to_keep` retains). Restoring an older point in the *current* chain would prove nothing new - restoring the latest backup already reads the full backup and every incremental after it - but older chains are read by nothing else, and they are what you fall back on if the current chain is damaged or a problem went unnoticed for weeks.
- Only backups duplicity lists on the server are ever tried, never a date worked out from the schedule. A new server with a single chain simply tests the latest backup every time.
- Backup times come from duplicity itself (`collection-status`), not from Humbackup's status file. Duplicity stamps a backup when it starts, before reading any file, which is exactly the cutoff below.

How a sample is chosen:
- A random walk from the section root picks a file, choosing uniformly at each level among the subdirectories and the files that qualify.
- A file qualifies if it is a regular file on the section's own filesystem whose **ctime** is older than the backup being tested. Those must be in that backup, with exactly the content they have now. ctime rather than mtime, because mtime can be set backwards: a tarball unpacked this morning carries old mtimes without having been in last night's backup.
- If the file's directory has no subdirectories, the whole directory is restored: its files are usually in the same backup volume, so many files are checked for the price of one.
- Before downloading anything, `duplicity restore --dry-run` lists the volumes the restore would need. A sample needing more than `max_volumes_per_set` volumes from any one backup set is skipped and another one tried. Each volume is up to 1000 MB, so this is what bounds the cost. On a duplicity too old to list the volumes, only a single file of at most 100 MB is restored.

| Outcome | Result |
| --- | --- |
| Restored files match the disk | OK |
| A qualifying file is not in the backup | **Error** (a warning if `duplicity_options` has `--include`/`--exclude` rules, since the file may be excluded on purpose) |
| A backup volume fails its manifest hash check, or is missing | **Error**: the backup on the server is damaged |
| A restored file differs from the unchanged file on disk | **Error** |
| A database dump does not end with its completion line | **Error**: the dump itself was truncated |
| A file is not in the backup, but its directory or one above it has changed since (it may have been moved or renamed there afterwards) | Not a problem: another sample is tried |
| No file in an older chain has been unchanged since it was made (for example, data copied onto this machine recently) | Not a problem: the latest backup is tested instead |
| No sample within the volume limit found in 10 attempts | Warning |
| The test is still running after `timeout_minutes` | **Error**: duplicity is stopped, along with the ssh and gpg processes it started |

Errors are reported like a failed backup: the section is listed under errors rather than successes, the run exits `1`, and the notification e-mail includes the details. `status` shows each section's latest result.

Restores use the backup's metadata cache in `/data/duplicity-cache`, so a test downloads only the volumes it needs. (If that cache has lost an older chain's metadata, the first test of that chain downloads it once.) The temporary copy is written under the same directory and removed afterwards. Sampling cannot prove every volume on the server is intact; it reliably catches anything systematic - a lost key, a broken chain, a missing mount - and, run after every backup, covers more of the backup each day.

`test-restore` runs the same test on demand, including the occasional older chain, without backing anything up. `--section` limits it to one section.

```
"restore_test": {
  "enabled": true,
  "max_volumes_per_set": 2,
  "timeout_minutes": 120
}
```

- `enabled` (default `true`): set to `false` to skip the test after backups. `test-restore` still works.
- `max_volumes_per_set` (default `2`): the most volumes a sample may need from any one backup set.
- `timeout_minutes` (default `120`): how long one section's test may take, all of its duplicity calls together. A test still running then is stopped and reported as an error, so a hanging server cannot hold the run lock (and with it every later backup) indefinitely. Raise it if a slow link needs longer to download `max_volumes_per_set` volumes. Backups themselves have no timeout.

### With encryption
With `use_encryption` on, restoring needs the **private** key of `encryption_key_id`, and backups do not. A host that has only the public key backs up fine, but its restore test fails every time, and so would a real restore from that host. Either keep the private key in the backup user's GPG keyring, usable without a prompt (no passphrase, or a passphrase cached by `gpg-agent`), or set `"enabled": false` and test restores somewhere that holds the key.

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

## Logging
Log lines are written to the console (stderr), to the main `log_file`, and to a per-run file in `logs/`.

- The main log rotates automatically at 10 MB, keeping 10 previous files. No logrotate config is needed.
- Per-run files in `logs/` are pruned to the newest `run_log_retention` (default 30).
- Log files are created mode `0640`, because log lines contain command lines and remote paths.
- **Timestamps are UTC**, formatted as `2026-02-11T14:46:33Z`, matching the timestamps in the status file and the run-log file names.
- Passwords are stripped from anything logged, including output produced by `mysqldump` and other child processes.
- Severity reflects what a line says, not which stream it came from: duplicity writes ordinary progress messages to stderr, so `grep ERROR` returns real problems only.
- `--progress` is passed to duplicity only when running on a terminal, to keep progress lines out of cron and systemd logs.

Under systemd, the same output is in the journal: `journalctl -u humbackup`.

## Run locking
Only one backup run may be active at a time. The lock is an `flock()`, not a check for an existing file: the kernel releases an `flock` when the holding process dies **however** it dies, so the lock cannot go stale and silently block every later run.

The lock file lives in `/run` by default, which is a tmpfs and is therefore cleared on every boot. Its contents (pid, host, start time, command) are diagnostic information for humans; the `flock` is what actually enforces exclusion. The file is never deleted, only emptied, because unlinking a lock file races with other processes locking the same path.

A run that finds the lock already held distinguishes three cases:

| Situation | Behaviour |
| --- | --- |
| Held by a live run, schedule still on time | Logs "already in progress", exits **0**. A long full backup overlapping the next nightly run is normal, not a failure. |
| Held by a live run, but backups are now overdue or the lock is older than `lock_stuck_after` | Logs an error, **sends email**, exits **1**. |
| Previous run was killed and left the lock behind | The lock is reclaimed automatically. The run proceeds and reports a warning that the previous run did not exit cleanly. |

`SIGTERM`, `SIGINT`, and `SIGHUP` are handled so that the lock is released on shutdown and any running duplicity is stopped rather than orphaned. A bare pid left in the lock file by Humbackup 3.2 or earlier is still understood.

## Failure notifications
Every early abort - a configuration error, a missing duplicity, an unusable lock file, a run blocked by a stuck backup - sends an email rather than only writing to the log. This is deliberate: a check that exits straight out is invisible to anyone not already reading the log.

`install.sh` also installs `humbackup-failure@.service` and wires it to the backup unit with `OnFailure=`. It emails `systemctl status` and the last 50 journal lines when the unit fails, which covers the cases the process cannot report itself: an OOM kill, a timeout, or a crash before logging starts. You can test it by hand:

```
./backup.py --config /path/to/config.json notify-failure humbackup.service
```

Note that these notifications still depend on the host being up and able to send mail. Detecting "the machine is gone" needs external monitoring that alarms on the *absence* of a successful run - the `last_run` timestamp in `status_file` is the value to watch.

### Exit codes
`check` exits `1` if it found errors (`--strict` also counts warnings). `backup`, `test-restore` and `cleanup` exit `1` if any section failed, and `0` otherwise, so cron, systemd, and monitoring can detect a failed run. A run skipped because another run is legitimately still in progress exits `0`. A section that fails does not stop the other sections: the run continues, the status file is still written, and the failure is reported in the summary and the notification email.

A backup counts as failed if duplicity exits non-zero **or** reports a non-zero `Errors` count in its Backup Statistics.

## Reporting
Configure email in `config.json` under `email`. Humbackup can send on success, warning, and error conditions. The subject and body identify the host, and the body includes the tail of the failing command's output so the cause is visible without logging in to the server.

## Encryption
Enable encryption by setting `use_encryption: true` and providing `encryption_key_id`. Generate a key with `gpg --gen-key` and keep an external copy of the private key.

## Troubleshooting
If you see `not a valid RSA private key file`, convert the key with `ssh-keygen -p -m PEM -f ~/.ssh/id_rsa`.
  
