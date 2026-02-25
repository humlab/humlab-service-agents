#!/usr/bin/python3 -B

############################
# All backups are run as often as this script (defined by cron scheduling).
# Backup jobs are read from config.json
############################

import argparse
import calendar
import os
import shlex
import sys
from datetime import datetime, timedelta, timezone
from subprocess import run, Popen, PIPE
import threading

from util import add_file_handler, importConfig, read_state, send_email, setup_logger, write_state

VERSION = "3.1.0"
TESTMODE = False

os.environ['TMPDIR'] = "/data/duplicity-cache"


def utc_now():
	return datetime.now(timezone.utc)


def to_iso(dt):
	if not dt:
		return None
	return dt.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")


def parse_iso(value):
	if not value:
		return None
	try:
		if value.endswith("Z"):
			return datetime.fromisoformat(value.replace("Z", "+00:00"))
		return datetime.fromisoformat(value)
	except Exception:
		return None


def add_months(dt, months):
	month_index = dt.month - 1 + months
	year = dt.year + month_index // 12
	month = month_index % 12 + 1
	day = min(dt.day, calendar.monthrange(year, month)[1])
	return dt.replace(year=year, month=month, day=day)


def parse_interval(value, label):
	if value is None:
		return None
	if isinstance(value, (int, float)):
		return {"months": 0, "delta": timedelta(days=float(value))}
	if isinstance(value, str):
		s = value.strip().lower()
		if s in ("none", "disabled", "off"):
			return None
		if s.endswith("mo") or s.endswith("mos") or s.endswith("month") or s.endswith("months"):
			num = int(s.split()[0]) if " " in s else int(s.replace("months", "").replace("month", "").replace("mos", "").replace("mo", ""))
			return {"months": num, "delta": timedelta(0)}
		units = {"w": 7, "d": 1, "h": 1 / 24}
		for unit, days in units.items():
			if s.endswith(unit):
				num = float(s[:-1])
				return {"months": 0, "delta": timedelta(days=num * days)}
		try:
			num = float(s)
			return {"months": 0, "delta": timedelta(days=num)}
		except Exception:
			pass
	raise ValueError("Invalid interval for %s: %s" % (label, value))


def next_due(last_time, interval):
	if not interval:
		return None
	if interval["months"] > 0:
		return add_months(last_time, interval["months"])
	return last_time + interval["delta"]


def is_due(last_time, interval, now):
	if not interval:
		return True
	if last_time is None:
		return True
	return now >= next_due(last_time, interval)


def is_overdue(last_time, interval, grace, now):
	if not interval or last_time is None:
		return False
	due = next_due(last_time, interval)
	if grace:
		if grace["months"] > 0:
			due = add_months(due, grace["months"])
		due = due + grace["delta"]
	return now > due


def duration_for_duplicity(value):
	if value is None:
		return None
	if isinstance(value, (int, float)):
		return str(int(value)) + "D"
	if isinstance(value, str):
		s = value.strip().lower()
		if s.endswith("mo") or s.endswith("mos") or s.endswith("month") or s.endswith("months"):
			num = int(s.split()[0]) if " " in s else int(s.replace("months", "").replace("month", "").replace("mos", "").replace("mo", ""))
			return str(num) + "M"
		if s.endswith("y") or s.endswith("yr") or s.endswith("year") or s.endswith("years"):
			num = int(s.split()[0]) if " " in s else int(s.replace("years", "").replace("year", "").replace("yr", "").replace("y", ""))
			return str(num) + "Y"
		if s.endswith("w"):
			return s[:-1] + "W"
		if s.endswith("d"):
			return s[:-1] + "D"
	return None


def run_cmd(cmd, logger, env=None, shell=False):
	if isinstance(cmd, list):
		log_cmd = " ".join(cmd)
	else:
		log_cmd = cmd
	logger.info("Command: %s", log_cmd)
	if TESTMODE:
		return 0, "", ""

	process = Popen(cmd, stdout=PIPE, stderr=PIPE, text=True, env=env, shell=shell)

	stdout_lines = []
	stderr_lines = []

	def _read_stream(stream, log_fn, sink):
		for line in iter(stream.readline, ""):
			line = line.rstrip("\n")
			if line:
				log_fn(line)
			sink.append(line)
		stream.close()

	stdout_thread = threading.Thread(target=_read_stream, args=(process.stdout, logger.info, stdout_lines))
	stderr_thread = threading.Thread(target=_read_stream, args=(process.stderr, logger.warning, stderr_lines))
	stdout_thread.start()
	stderr_thread.start()

	return_code = process.wait()
	stdout_thread.join()
	stderr_thread.join()

	return return_code, "\n".join(stdout_lines), "\n".join(stderr_lines)


def build_common_options(config, for_backup):
	options = []
	if for_backup:
		options += ["--exclude-other-filesystems", "--volsize", "1000", "--archive-dir=/data/duplicity-cache"]
	else:
		options += ["--volsize", "100", "--gpg-options", "--compress-level=1"]

	use_encryption = config.get("use_encryption")
	if not use_encryption:
		options.append("--no-encryption")
	else:
		options += ["--encrypt-key", config.get("encryption_key_id")]

	ssh_auth_method = config.get("ssh_authentication_method")
	ssh_options = []
	if ssh_auth_method == "pre-shared keys":
		ssh_identity_file = config.get("ssh_identity_file")
		ssh_options.append("-oIdentityFile=" + ssh_identity_file)
	if config.get("ssh_auto_accept_host_key") is True:
		ssh_options.append("-oStrictHostKeyChecking=accept-new")
	known_hosts_file = config.get("ssh_known_hosts_file")
	if known_hosts_file:
		ssh_options.append("-oUserKnownHostsFile=" + known_hosts_file)
	strict_host_key_checking = config.get("ssh_strict_host_key_checking")
	if strict_host_key_checking:
		ssh_options.append("-oStrictHostKeyChecking=" + strict_host_key_checking)
	if ssh_options:
		options.append("--ssh-options=" + " ".join(ssh_options))

	extra_key = "duplicity_options" if for_backup else "restore_options"
	extra = config.get(extra_key)
	if extra is None and not for_backup:
		extra = config.get("duplicity_options")

	extra_list = []
	if isinstance(extra, list):
		extra_list = extra
	elif isinstance(extra, str) and extra.strip():
		extra_list = shlex.split(extra)

	has_progress = "--progress" in extra_list
	has_verbosity = "--verbosity" in extra_list
	if not has_progress:
		options.append("--progress")
	if not has_verbosity:
		options += ["--verbosity", "notice"]

	options += extra_list

	if TESTMODE:
		options.append("--dry-run")

	return options


def build_env(config):
	env = os.environ.copy()
	if config.get("ssh_authentication_method") == "password":
		password = config.get("ssh_password", "")
		env["BACKEND_PASSWORD"] = password
		env["FTP_PASSWORD"] = password
	return env


def validate_config(config, logger):
	if not config.get("backup_server_address") or not config.get("backup_server_user"):
		logger.error("Missing backup_server_address or backup_server_user in config")
		sys.exit(1)


def check_duplicity(logger):
	result = run(["duplicity", "-V"], capture_output=True, text=True)
	if result.returncode != 0 or "duplicity" not in result.stdout:
		logger.error("Duplicity isn't available, aborting!")
		sys.exit(1)

	try:
		duplicity_process = run(["pgrep", "-x", "duplicity"], capture_output=True, text=True).stdout.strip()
		if duplicity_process:
			logger.error("ABORTING: Another instance of duplicity is already running (PID: %s)", duplicity_process)
			sys.exit(1)
	except Exception:
		pass


def find_section(config, name):
	for section in config.get("sections", []):
		if section.get("name") == name:
			return section
	return None


def run_backup(args, config, logger):	
	global TESTMODE
	selected_section = args.section
	if args.dry_run:
		TESTMODE = True

	validate_config(config, logger)
	check_duplicity(logger)

	lockfile = config.get("lock_file")
	if lockfile and os.path.isfile(lockfile):
		logger.error("ABORTING: Backup locked out because lockfile exists.")
		sys.exit(1)
	if lockfile:
		lock_dir = os.path.dirname(lockfile) or "."
		if not os.access(lock_dir, os.W_OK) and os.geteuid() != 0:
			logger.error("Lockfile directory is not writable: %s", lock_dir)
			logger.error("Run as root or change lock_file to a writable path in config.json.")
			sys.exit(1)

	status_file = config.get("status_file", "/var/lib/humbackup/status.json")
	state = read_state(status_file)
	state.setdefault("sections", {})

	now = utc_now()
	previous_last_run = parse_iso(state.get("last_run"))

	schedule = config.get("schedule", {})
	full_interval = parse_interval(schedule.get("full_backup_interval", "1mo"), "full_backup_interval")
	incremental_interval = parse_interval(schedule.get("incremental_interval", "1d"), "incremental_interval")
	expected_run_interval = parse_interval(schedule.get("expected_run_interval", schedule.get("incremental_interval", "1d")), "expected_run_interval")
	missed_grace = parse_interval(schedule.get("missed_backup_grace", "0d"), "missed_backup_grace")

	full_backups_to_keep = config.get("full_backups_to_keep")
	remove_older_than = config.get("remove_older_than")
	if isinstance(full_backups_to_keep, str) and full_backups_to_keep.lower() == "none":
		full_backups_to_keep = None
	if isinstance(remove_older_than, str) and remove_older_than.lower() == "none":
		remove_older_than = None

	warnings = []
	errors = []
	successes = []
	skipped = []

	duplicity_options = build_common_options(config, for_backup=True)
	env = build_env(config)
	backup_server_address = config.get("backup_server_address")
	backup_server_user = config.get("backup_server_user")

	def backup_section(section):
		section_name = section.get("name")
		if selected_section is not None and selected_section != section_name:
			return

		logger.info("SECTION: %s", section_name)
		target = "sftp://" + backup_server_user + "@" + backup_server_address + "/" + section_name

		section_type = section.get("type")
		if section_type == "directory":
			source = section.get("path")
		elif section_type == "database":
			source = section.get("db_dump_location")
			if not source:
				raise ValueError("db_dump_location missing for section " + section_name)
			rc, _, _ = run_cmd(["mkdir", "-p", source], logger)
			if rc != 0:
				raise RuntimeError("Failed to create db dump location for " + section_name)

			db_dump_cmds = []
			db_user = section.get("username")
			db_pass = section.get("password")
			db_port = section.get("port")
			db_type = section.get("db_type")

			if db_type == "postgresql":
				db_dump_cmds.append("touch " + source + "/pg_globals_dump.sql")
				db_dump_cmds.append("chmod 0600 " + source + "/pg_globals_dump.sql")
				db_dump_cmds.append("pg_dumpall --globals-only -p " + db_port + " -U " + db_user + " > " + source + "/pg_globals_dump.sql")
				db_dump_cmds.append("psql -p " + db_port + " -U " + db_user + " -d template1 -qAt -c \"select datname from pg_database where datallowconn\" | xargs -r -I X pg_dump -U " + db_user + " -C -f " + source + "/X.sql X")
			if db_type == "mysql":
				db_dump_cmds.append("mysql -s -r -u " + db_user + " -p" + db_pass + " -e 'show databases' | while read dbname; do mysqldump --single-transaction -u " + db_user + " -p" + db_pass + " $dbname -r " + source + "/${dbname}.sql; done")

			logger.info("Dumping databases:")
			for cmd in db_dump_cmds:
				rc, _, _ = run_cmd(cmd, logger, shell=True)
				if rc != 0:
					raise RuntimeError("Database dump failed for " + section_name)
		else:
			raise ValueError("Unsupported section type " + str(section_type))

		section_state = state["sections"].setdefault(section_name, {})
		last_full = parse_iso(section_state.get("last_full"))
		last_incremental = parse_iso(section_state.get("last_incremental"))
		last_backup = parse_iso(section_state.get("last_backup"))

		section_full_interval = parse_interval(section.get("full_backup_interval"), "section.full_backup_interval") if section.get("full_backup_interval") else full_interval
		section_inc_interval = parse_interval(section.get("incremental_interval"), "section.incremental_interval") if section.get("incremental_interval") else incremental_interval
		section_grace = parse_interval(section.get("missed_backup_grace"), "section.missed_backup_grace") if section.get("missed_backup_grace") else missed_grace

		due_full = is_due(last_full, section_full_interval, now)
		due_inc = is_due(last_backup, section_inc_interval, now)

		backup_type = ""
		if args.force:
			if due_full:
				backup_type = "full"
			else:
				backup_type = ""
		else:
			if due_full:
				backup_type = "full"
			elif due_inc:
				backup_type = ""
			else:
				skipped.append(section_name)
				next_full = next_due(last_full, section_full_interval) if last_full and section_full_interval else None
				next_inc = next_due(last_backup, section_inc_interval) if last_backup and section_inc_interval else None
				if next_inc:
					logger.info("Skipping %s - not due yet (next backup: %s)", section_name, to_iso(next_inc))
				else:
					logger.info("Skipping %s - not due yet", section_name)
				return

		cmd = ["duplicity"]
		if backup_type:
			cmd.append(backup_type)
		cmd += duplicity_options + [source, target]

		logger.info("Running %s backup for section: %s", backup_type if backup_type else "incremental", section_name)
		rc, _, _ = run_cmd(cmd, logger, env=env)
		if rc != 0:
			logger.error("Backup FAILED for section: %s", section_name)
			errors.append(section_name)
			section_state["last_result"] = "error"
			return
		else:
			logger.info("Backup completed successfully for section: %s", section_name)

		section_state["last_backup"] = to_iso(now)
		section_state["last_result"] = "success"
		if backup_type == "full":
			section_state["last_full"] = to_iso(now)
		else:
			section_state["last_incremental"] = to_iso(now)

		successes.append(section_name)

		if backup_type == "full":
			if full_backups_to_keep:
				clean_cmd = ["duplicity", "remove-all-but-n-full", str(full_backups_to_keep), "--force"] + duplicity_options + [target]
				run_cmd(clean_cmd, logger, env=env)
			# Only run remove-older-than if we're keeping at least 1 full backup
			# This prevents accidentally deleting ALL backups if the only backup is old
			if remove_older_than:
				if not full_backups_to_keep or full_backups_to_keep < 1:
					logger.warning("Skipping remove-older-than for %s: full_backups_to_keep must be >= 1 to prevent deleting all backups", section_name)
				else:
					duration = duration_for_duplicity(remove_older_than)
					if duration:
						clean_cmd = ["duplicity", "remove-older-than", duration, "--force"] + duplicity_options + [target]
						run_cmd(clean_cmd, logger, env=env)

		if is_overdue(last_backup, section_inc_interval, section_grace, now):
			warnings.append(section_name + " backup overdue")
		if is_overdue(last_full, section_full_interval, section_grace, now):
			warnings.append(section_name + " full backup overdue")

	try:
		logger.info("="*60)
		logger.info("Starting backup run at %s", now.isoformat())
		if selected_section:
			logger.info("Running for section: %s", selected_section)
		else:
			logger.info("Running for all sections")
		logger.info("="*60)
		
		if lockfile:
			with open(lockfile, "w") as f:
				f.write(str(os.getpid()))

		for section in config.get("sections", []):
			backup_section(section)

		state["last_run"] = to_iso(now)
		write_state(status_file, state)

		if is_overdue(previous_last_run, expected_run_interval, missed_grace, now):
			warnings.append("Backup runner overdue")

		logger.info("="*60)
		logger.info("Backup Run Summary:")
		logger.info("  Successful: %d (%s)", len(successes), ", ".join(successes) if successes else "none")
		logger.info("  Skipped: %d (%s)", len(skipped), ", ".join(skipped) if skipped else "none")
		logger.info("  Errors: %d (%s)", len(errors), ", ".join(errors) if errors else "none")
		logger.info("  Warnings: %d (%s)", len(warnings), "; ".join(warnings) if warnings else "none")
		
		if warnings:
			logger.warning("Warnings: %s", "; ".join(warnings))
		if errors:
			logger.error("Errors in sections: %s", ", ".join(errors))

		if config.get("email"):
			should_send = False
			if errors and config.get("email", {}).get("send_on_error", True):
				should_send = True
			if warnings and config.get("email", {}).get("send_on_warning", True):
				should_send = True
			if (not errors and not warnings) and config.get("email", {}).get("send_on_success", False):
				should_send = True

			if should_send:
				subject_status = "OK"
				if errors:
					subject_status = "ERROR"
				elif warnings:
					subject_status = "WARNING"
				subject = "Humbackup " + subject_status + " - " + now.strftime("%Y-%m-%d")
				lines = []
				lines.append("Run time: " + now.isoformat())
				lines.append("Success: " + (", ".join(successes) if successes else "none"))
				lines.append("Skipped: " + (", ".join(skipped) if skipped else "none"))
				lines.append("Errors: " + (", ".join(errors) if errors else "none"))
				lines.append("Warnings: " + ("; ".join(warnings) if warnings else "none"))
				send_email(config.get("email"), subject, "\n".join(lines), logger=logger)

	finally:
		if lockfile and os.path.isfile(lockfile):
			os.remove(lockfile)

	end_time = utc_now()
	duration = (end_time - now).total_seconds()
	
	if errors:
		logger.error("Humbackup run FAILED with %d error(s) after %.1f seconds", len(errors), duration)
	elif warnings:
		logger.warning("Humbackup run completed with %d warning(s) after %.1f seconds", len(warnings), duration)
	else:
		logger.info("Humbackup run completed SUCCESSFULLY after %.1f seconds", duration)
	logger.info("="*60)


def run_restore(args, config, logger):
	check_duplicity(logger)

	if not args.section and not args.source_section:
		logger.error("Restore requires --section (or --source-section for a cross-server restore)")
		sys.exit(1)

	# --source-section overrides the remote backup path; falls back to --section
	source_section_name = args.source_section if args.source_section else args.section

	# Only look up the section in the local config when not doing a cross-server
	# restore, because the other server's sections may not exist here.
	if not args.source_section:
		section = find_section(config, args.section)
		if not section:
			logger.error("Section not found: %s", args.section)
			sys.exit(1)

	backup_server_address = config.get("backup_server_address")
	backup_server_user = args.source_user if args.source_user else config.get("backup_server_user")

	if not backup_server_address:
		logger.error("Missing backup_server_address in config")
		sys.exit(1)
	if not backup_server_user:
		logger.error("Missing backup_server_user in config and --source-user not provided")
		sys.exit(1)

	destination = args.destination
	if not destination:
		logger.error("Restore destination is required")
		sys.exit(1)

	os.makedirs(destination, exist_ok=True)

	target = "sftp://" + backup_server_user + "@" + backup_server_address + "/" + source_section_name

	duplicity_options = build_common_options(config, for_backup=False)
	if args.date:
		duplicity_options += ["--time", args.date]

	cmd = ["duplicity", "restore"] + duplicity_options + [target, destination]
	logger.info("="*60)
	logger.info("Starting restore operation")
	if args.source_section or args.source_user or args.source_password:
		logger.info("Mode: cross-server restore")
		if args.source_user:
			logger.info("Source user: %s", args.source_user)
		# Never log source_password
	logger.info("Source section: %s", source_section_name)
	logger.info("Destination: %s", destination)
	if args.date:
		logger.info("Restore time: %s", args.date)
	logger.info("="*60)

	env = build_env(config)
	if args.source_password:
		env["BACKEND_PASSWORD"] = args.source_password
		env["FTP_PASSWORD"] = args.source_password

	rc, _, _ = run_cmd(cmd, logger, env=env)
	if rc != 0:
		logger.error("="*60)
		logger.error("Restore FAILED for section %s", source_section_name)
		logger.error("="*60)
		sys.exit(1)
	logger.info("="*60)
	logger.info("Restore completed SUCCESSFULLY")
	logger.info("Files restored to: %s", destination)
	logger.info("="*60)


def run_status(args, config, logger):
	status_file = config.get("status_file", "/var/lib/humbackup/status.json")
	state = read_state(status_file)
	if not state:
		print("No status found at " + status_file)
		return

	section_filter = args.section
	print("Last run: " + str(state.get("last_run")))
	sections = state.get("sections", {})
	for name, info in sections.items():
		if section_filter and name != section_filter:
			continue
		print("Section: " + name)
		print("  last_backup: " + str(info.get("last_backup")))
		print("  last_full: " + str(info.get("last_full")))
		print("  last_incremental: " + str(info.get("last_incremental")))
		print("  last_result: " + str(info.get("last_result")))


def run_cleanup(args, config, logger):
	validate_config(config, logger)
	
	selected_section = args.section
	full_backups_to_keep = config.get("full_backups_to_keep")
	remove_older_than = config.get("remove_older_than")
	
	if isinstance(full_backups_to_keep, str) and full_backups_to_keep.lower() == "none":
		full_backups_to_keep = None
	if isinstance(remove_older_than, str) and remove_older_than.lower() == "none":
		remove_older_than = None
	
	if not full_backups_to_keep and not remove_older_than:
		logger.error("No cleanup settings configured. Set full_backups_to_keep or remove_older_than in config.json")
		sys.exit(1)
	
	logger.info("="*60)
	logger.info("Starting cleanup operation")
	if selected_section:
		logger.info("Target section: %s", selected_section)
	else:
		logger.info("Target: all sections")
	if full_backups_to_keep:
		logger.info("Will keep %d full backup(s)", full_backups_to_keep)
	if remove_older_than:
		logger.info("Will remove backups older than: %s", remove_older_than)
	logger.info("="*60)
	
	duplicity_options = build_common_options(config, for_backup=True)
	env = build_env(config)
	backup_server_address = config.get("backup_server_address")
	backup_server_user = config.get("backup_server_user")
	
	cleaned_count = 0
	errors = []
	
	for section in config.get("sections", []):
		section_name = section.get("name")
		if selected_section and selected_section != section_name:
			continue
		
		logger.info("Cleaning up section: %s", section_name)
		target = "sftp://" + backup_server_user + "@" + backup_server_address + "/" + section_name
		
		success = True
		
		if full_backups_to_keep:
			clean_cmd = ["duplicity", "remove-all-but-n-full", str(full_backups_to_keep), "--force"] + duplicity_options + [target]
			logger.info("Removing old full backups (keeping %d)...", full_backups_to_keep)
			rc, _, _ = run_cmd(clean_cmd, logger, env=env)
			if rc != 0:
				logger.error("Failed to remove old full backups for section: %s", section_name)
				errors.append(section_name)
				success = False
		
		# Only run remove-older-than if we're keeping at least 1 full backup
		# This prevents accidentally deleting ALL backups if the only backup is old
		if remove_older_than and success:
			if not full_backups_to_keep or full_backups_to_keep < 1:
				logger.warning("Skipping remove-older-than for %s: full_backups_to_keep must be >= 1 to prevent deleting all backups", section_name)
			else:
				duration = duration_for_duplicity(remove_older_than)
				if duration:
					clean_cmd = ["duplicity", "remove-older-than", duration, "--force"] + duplicity_options + [target]
					logger.info("Removing backups older than %s...", remove_older_than)
					rc, _, _ = run_cmd(clean_cmd, logger, env=env)
					if rc != 0:
						logger.error("Failed to remove old backups for section: %s", section_name)
						errors.append(section_name)
						success = False
		
		if success:
			logger.info("Cleanup completed successfully for section: %s", section_name)
			cleaned_count += 1
	
	logger.info("="*60)
	logger.info("Cleanup Summary:")
	logger.info("  Cleaned: %d section(s)", cleaned_count)
	logger.info("  Errors: %d (%s)", len(errors), ", ".join(errors) if errors else "none")
	
	if errors:
		logger.error("Cleanup FAILED for %d section(s)", len(errors))
		logger.info("="*60)
		sys.exit(1)
	else:
		logger.info("Cleanup completed SUCCESSFULLY")
		logger.info("="*60)


def find_default_config():
	candidates = [
		"/etc/humbackup/config.json",
		"/opt/humbackup/config.json",
		os.path.join(os.getcwd(), "config.json"),
	]
	for path in candidates:
		if os.path.isfile(path):
			return path
	return None


def parse_args():
	examples = """Examples:
  backup.py --config /home/humbackup/config.json backup
  backup.py --config /home/humbackup/config.json --section home backup
  backup.py --config /home/humbackup/config.json --dry-run backup
  backup.py --config /home/humbackup/config.json backup --force
  backup.py --config /home/humbackup/config.json --section etc restore --destination /tmp/restore
  backup.py --config /home/humbackup/config.json --section home restore --destination /tmp/restore --date 2024-12-01
  backup.py --config /home/humbackup/config.json restore --destination /tmp/restore --source-section home --source-user serverb --source-password 's3cr3t'
  backup.py --config /home/humbackup/config.json status
  backup.py --config /home/humbackup/config.json cleanup
  backup.py --config /home/humbackup/config.json --section home cleanup
"""

	parser = argparse.ArgumentParser(
		description="Humbackup - duplicity wrapper",
		formatter_class=argparse.RawTextHelpFormatter,
		epilog=examples,
	)
	parser.add_argument("--config", help="Path to config.json")
	parser.add_argument("--version", action="version", version="Humbackup " + VERSION)
	parser.add_argument("--section", help="Section name (used by backup/restore/status)")
	parser.add_argument("--dry-run", action="store_true", help="Do not execute duplicity (backup only)")

	subparsers = parser.add_subparsers(dest="command")

	backup_parser = subparsers.add_parser("backup", help="Run backups that are due")
	backup_parser.add_argument("--force", action="store_true", help="Run backup even if not due")
	backup_parser.set_defaults()

	restore_parser = subparsers.add_parser("restore", help="Restore a section")
	restore_parser.add_argument("--destination", required=True, help="Destination path for restore")
	restore_parser.add_argument("--date", help="Restore time (e.g. 2024-12-01 or '1W')")
	restore_parser.add_argument("--source-section", dest="source_section", help="Remote section name to restore from (overrides --section for the backup path; allows restoring another server's backups)")
	restore_parser.add_argument("--source-user", dest="source_user", help="SSH username for the backup source (overrides backup_server_user in config)")
	restore_parser.add_argument("--source-password", dest="source_password", help="SSH password for the backup source (overrides ssh_password in config)")

	status_parser = subparsers.add_parser("status", help="Show last backup status")
	status_parser.set_defaults()

	cleanup_parser = subparsers.add_parser("cleanup", help="Remove old backups according to retention policies")
	cleanup_parser.set_defaults()

	args = parser.parse_args()
	if args.command is None:
		parser.print_help()
		sys.exit(0)

	if not args.config:
		args.config = find_default_config()

	if not args.config:
		parser.print_help()
		print("\nMissing --config and no default config found in /etc/humbackup/config.json, /opt/humbackup/config.json, or ./config.json")
		sys.exit(1)

	return args


def main():
	args = parse_args()
	config = importConfig(args.config)
	logger = setup_logger(config.get("log_file"), config.get("log_level", "INFO"))
	install_dir = os.path.dirname(os.path.abspath(__file__))
	logs_dir = os.path.join(install_dir, "logs")
	run_log = os.path.join(logs_dir, "humbackup-" + utc_now().strftime("%Y%m%d-%H%M%S") + ".log")
	try:
		add_file_handler(logger, run_log)
	except Exception:
		logger.warning("Unable to write run log to %s", run_log)
	logger.info("Humbackup version %s starting", VERSION)
	logger.info("Using config file: %s", args.config)

	if args.command == "backup":
		run_backup(args, config, logger)
		return
	if args.command == "restore":
		run_restore(args, config, logger)
		return
	if args.command == "status":
		run_status(args, config, logger)
		return
	if args.command == "cleanup":
		run_cleanup(args, config, logger)
		return

	logger.error("Unknown command: %s", args.command)
	sys.exit(1)


if __name__ == "__main__":
	main()
