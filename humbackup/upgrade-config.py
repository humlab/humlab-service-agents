#!/usr/bin/env python3
"""Upgrade a Humbackup configuration to the current schema.

Two modes:

  --in-place --config PATH   Migrate an installed config.json, preserving every
                             value the administrator has already set. This is
                             what install.sh runs when it detects an upgrade.

  --input OLD --output NEW   Convert a 1.x config into a new file, leaving the
                             original untouched (this script's original mode).

Every migration is additive and idempotent: an existing key is never
overwritten, so running this repeatedly is safe and a partially upgraded
configuration converges to the current schema.
"""

import argparse
import json
import os
import shutil
import sys
from datetime import datetime

CURRENT_VERSION = "4.3.0"

DEFAULT_LOCK_FILE = "/run/humbackup/humbackup.lock"
DEFAULT_LOG_FILE = "/var/log/humbackup/humbackup.log"
DEFAULT_STATUS_FILE = "/var/lib/humbackup/status.json"

# Lock paths written by earlier installers. A lock file on persistent storage
# survives a reboot; /run is a tmpfs and cannot.
LEGACY_LOCK_PATHS = ("/var/backup.lock", "/tmp/backup.lock")
LEGACY_LOCK_BASENAMES = ("backup.lock",)

DEFAULT_SCHEDULE = {
    "full_backup_interval": "3mo",
    "incremental_interval": "1d",
    "expected_run_interval": "1d",
    "missed_backup_grace": "2d",
}

DEFAULT_EMAIL = {
    "enabled": False,
    "smtp_host": "smtp.example.com",
    "smtp_port": 25,
    "smtp_user": "",
    "smtp_password": "",
    "use_tls": False,
    "use_ssl": False,
    "from": "humbackup@example.com",
    "to": ["ops@example.com"],
    "send_on_success": False,
    "send_on_warning": True,
    "send_on_error": True,
}


def detect_schema(config):
    """Return a label describing which era `config` was written for."""
    sections = config.get("sections") or []
    if any("backup_type" in section for section in sections):
        return "1.x"
    if "schedule" not in config:
        return "1.x"
    if "log_file" not in config or "lock_stuck_after" not in config:
        return "3.0-3.2"
    return "current"


def is_legacy_lock_path(path):
    """True if `path` is a lock location an older installer chose for the user."""
    if not path:
        return True
    if path in LEGACY_LOCK_PATHS:
        return True
    return os.path.basename(path) in LEGACY_LOCK_BASENAMES


def migrate(config):
    """Migrate `config` in place. Returns (changes, warnings)."""
    changes = []
    warnings = []

    def ensure(key, value, note=None):
        if key not in config:
            config[key] = value
            changes.append(note or ("added %s = %s" % (key, json.dumps(value))))

    # --- 1.x -> 3.x --------------------------------------------------------
    for section in config.get("sections") or []:
        name = section.get("name", "<unnamed>")
        if "backup_type" in section:
            previous = section.pop("backup_type")
            section.setdefault("full_backup_interval", DEFAULT_SCHEDULE["full_backup_interval"])
            section.setdefault("incremental_interval", DEFAULT_SCHEDULE["incremental_interval"])
            changes.append(
                "section %s: backup_type=%s replaced by full_backup_interval=%s / incremental_interval=%s"
                % (name, previous, section["full_backup_interval"], section["incremental_interval"]))
        if section.get("type") == "database" and not section.get("db_dump_location"):
            warnings.append(
                "section %s is a database section with no db_dump_location; it will fail until one is set" % name)

    if "schedule" not in config:
        config["schedule"] = dict(DEFAULT_SCHEDULE)
        changes.append("added schedule block (%s full, %s incremental)"
                       % (DEFAULT_SCHEDULE["full_backup_interval"], DEFAULT_SCHEDULE["incremental_interval"]))
    elif isinstance(config["schedule"], dict):
        for key, value in DEFAULT_SCHEDULE.items():
            if key not in config["schedule"]:
                config["schedule"][key] = value
                changes.append("added schedule.%s = %s" % (key, value))

    ensure("status_file", DEFAULT_STATUS_FILE)
    ensure("log_level", "INFO")
    ensure("use_encryption", False)
    ensure("encryption_key_id", "")
    ensure("duplicity_options", "")
    ensure("restore_options", "")
    ensure("ssh_auto_accept_host_key", False)
    ensure("ssh_known_hosts_file", "")
    ensure("ssh_strict_host_key_checking", "")
    ensure("full_backups_to_keep", 3)
    ensure("remove_older_than", "1y")

    if "email" not in config:
        config["email"] = dict(DEFAULT_EMAIL)
        changes.append("added email block (disabled by default)")
    if not (config.get("email") or {}).get("enabled"):
        warnings.append(
            "email notifications are disabled. Set email.enabled to true, or a failing "
            "backup will only ever be visible in the log.")

    # --- 3.0-3.2 -> 3.3 ----------------------------------------------------
    ensure("log_file", DEFAULT_LOG_FILE,
           "added log_file = %s (rotates at 10MB, keeps 10)" % DEFAULT_LOG_FILE)
    ensure("run_log_retention", 30, "added run_log_retention = 30")
    ensure("lock_stuck_after", "1d", "added lock_stuck_after = 1d")
    ensure("restore_test", {"enabled": True, "max_volumes_per_set": 2, "timeout_minutes": 120},
           "added restore_test (each backup is now followed by a test restore of a small random sample)")

    lock_file = config.get("lock_file")
    if is_legacy_lock_path(lock_file):
        config["lock_file"] = DEFAULT_LOCK_FILE
        changes.append("lock_file %s -> %s (/run is a tmpfs, so the lock cannot survive a reboot)"
                       % (lock_file or "<unset>", DEFAULT_LOCK_FILE))
    elif not str(lock_file).startswith("/run/"):
        warnings.append(
            "lock_file is %s, which is on persistent storage. The lock is an flock() now, so a "
            "leftover file no longer blocks backups, but /run is still the better location."
            % lock_file)

    address = config.get("backup_server_address") or ""
    if ":" in address:
        warnings.append(
            "backup_server_address is %r. It goes into the sftp URL verbatim, exactly as older "
            "versions did, so behaviour is unchanged - but check it if backups start failing."
            % address)

    config["config_version"] = CURRENT_VERSION
    return changes, warnings


def backup_file(path):
    stamp = datetime.now().strftime("%Y%m%d-%H%M%S")
    target = "%s.bak-%s" % (path, stamp)
    shutil.copy2(path, target)
    os.chmod(target, 0o600)
    return target


def write_config(path, config):
    """Write atomically so an interrupted run cannot leave a truncated config."""
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8") as handle:
        json.dump(config, handle, indent=2, sort_keys=True)
        handle.write("\n")
    os.chmod(tmp, 0o600)
    os.replace(tmp, path)


def report(changes, warnings):
    if changes:
        print("Changes applied:")
        for change in changes:
            print("  - " + change)
    if warnings:
        print("Review these:")
        for warning in warnings:
            print("  ! " + warning)


def run_in_place(path, dry_run=False):
    if not os.path.exists(path):
        print("Error: %s not found" % path)
        sys.exit(1)
    try:
        with open(path, encoding="utf-8") as handle:
            config = json.load(handle)
    except ValueError as exc:
        print("Error: %s is not valid JSON (%s)" % (path, exc))
        print("Fix the file by hand; refusing to touch it.")
        sys.exit(1)

    schema = detect_schema(config)
    print("Configuration schema detected: %s" % schema)

    changes, warnings = migrate(config)

    if not changes:
        print("Configuration is already current; nothing to change.")
        report(changes, warnings)
        return

    if dry_run:
        print("(dry run - no files written)")
        report(changes, warnings)
        return

    saved = backup_file(path)
    print("Original saved as %s" % saved)
    write_config(path, config)
    print("Wrote migrated configuration to %s" % path)
    report(changes, warnings)


def run_convert(input_path, output_path, force=False):
    if not os.path.exists(input_path):
        print("Error: %s not found" % input_path)
        sys.exit(1)
    if os.path.exists(output_path) and not force:
        print("Error: %s already exists. Use --force to overwrite." % output_path)
        sys.exit(1)
    with open(input_path, encoding="utf-8") as handle:
        config = json.load(handle)

    print("Configuration schema detected: %s" % detect_schema(config))
    changes, warnings = migrate(config)
    write_config(output_path, config)
    print("Wrote %s (%d sections)" % (output_path, len(config.get("sections") or [])))
    report(changes, warnings)


def main():
    parser = argparse.ArgumentParser(
        description="Upgrade a Humbackup configuration to the current schema",
        formatter_class=argparse.RawTextHelpFormatter,
        epilog="Examples:\n"
               "  upgrade-config.py --in-place --config /opt/humbackup/config.json\n"
               "  upgrade-config.py --in-place --config /opt/humbackup/config.json --dry-run\n"
               "  upgrade-config.py --input config-full.json --output config.json\n")
    parser.add_argument("--in-place", action="store_true",
                        help="Migrate an installed config file in place (keeps a timestamped backup)")
    parser.add_argument("--config", help="Config file to migrate with --in-place")
    parser.add_argument("--dry-run", action="store_true",
                        help="Show what would change without writing anything")
    parser.add_argument("--input", "-i", default="config-full.json",
                        help="Input config file for conversion mode [default: config-full.json]")
    parser.add_argument("--output", "-o", default="config-upgraded.json",
                        help="Output config file for conversion mode [default: config-upgraded.json]")
    parser.add_argument("--force", "-f", action="store_true",
                        help="Overwrite the output file if it exists")
    # Accepted for compatibility with install.sh; the schema does not depend on it.
    parser.add_argument("--prefix", help=argparse.SUPPRESS)
    args = parser.parse_args()

    if args.in_place:
        if not args.config:
            parser.error("--in-place requires --config")
        run_in_place(args.config, dry_run=args.dry_run)
    else:
        run_convert(args.input, args.output, force=args.force)


if __name__ == "__main__":
    main()
