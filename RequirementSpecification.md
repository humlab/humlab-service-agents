# Humbackup Requirements

**Scope**
This document captures the functional and operational requirements for the humbackup backup wrapper.

**Core Requirements**
1. Use a single configuration file (`config.json`) for all backups.
2. Scheduling must be configurable in `config.json` for full and incremental backups.
3. Retention must be configurable in `config.json`, including full chain count and age-based pruning.
4. The system must be robust with logging, email reports, and overdue checks.

**CLI and Usability**
1. The main script must provide a helpful CLI with `--help` and example commands.
2. The main script must include a `restore` command to centralize restore operations.
3. The CLI must support showing last backup status for troubleshooting.

**Scheduling Behavior**
1. The script should be safe to run frequently (e.g. daily); it must skip backup work not yet due.
2. Full backup cadence must be configurable to allow cycles such as one full backup every three months.

**Reporting and Monitoring**
1. Email reporting must be configurable and support error and warning notifications.
2. The script must detect missed schedules and report overdue sections.

**Compatibility**
1. Existing cron usage should continue to function with a single config path.
2. Configuration should support either SSH password or pre-shared keys for remote authentication.
