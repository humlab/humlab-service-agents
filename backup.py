#!/usr/bin/python3 -B

############################
# All backups are run as often as this script (defined by cron scheduling).
# Backup jobs are read from config.json
############################

import argparse
import calendar
import os
import re
import shlex
import signal
import socket
import sys
from collections import deque
from datetime import datetime, timedelta, timezone
from subprocess import run, Popen, PIPE
import threading

from util import (
	BackupLock,
	DEFAULT_LOCK_FILE,
	LockHeld,
	LockUnavailable,
	add_file_handler,
	importConfig,
	read_state,
	send_email,
	setup_logger,
	write_state,
)

VERSION = "4.0.1"
TESTMODE = False

os.environ['TMPDIR'] = "/data/duplicity-cache"

# Only the tail of a command's output is kept in memory. It is used for error
# reporting, not as a second copy of the log.
MAX_CAPTURED_LINES = 200

# How many per-run log files to keep in the logs/ directory.
DEFAULT_RUN_LOG_RETENTION = 30

# Command lines are logged, so strip anything secret out of them first.
_REDACT_PATTERNS = [
	(re.compile(r"(?<![\w-])(-p)(?!\s)\S+"), r"\1***"),
	(re.compile(r"(--password[= ])\S+"), r"\1***"),
	(re.compile(r"\b((?:PGPASSWORD|MYSQL_PWD|BACKEND_PASSWORD|FTP_PASSWORD)=)\S+"), r"\1***"),
	(re.compile(r"(://[^:/@\s]+:)[^@\s]+(@)"), r"\1***\2"),
]

# Duplicity reports real problems on both stdout and stderr, so classify a line
# by what it says rather than by which pipe it arrived on.
_ERROR_MARKER = re.compile(r"^\s*(ERROR|FATAL|CRITICAL)\b|^\s*Giving up\b|Traceback \(most recent call last\)", re.IGNORECASE)
_WARNING_MARKER = re.compile(r"^\s*(WARNING|WARN)\b", re.IGNORECASE)

# The "Errors" line of duplicity's Backup Statistics block. Duplicity can exit 0
# while reporting a non-zero count here.
_STATS_ERRORS = re.compile(r"^\s*Errors\s+(\d+)\s*$", re.MULTILINE)


# Literal secret values taken from the config. Pattern matching alone cannot
# catch a password echoed back by a child process, but an exact match can.
_KNOWN_SECRETS = []


def register_secrets(config, *extra):
	candidates = [config.get("ssh_password"), (config.get("email") or {}).get("smtp_password")]
	for section in config.get("sections", []) or []:
		candidates.append(section.get("password"))
	candidates.extend(extra)
	for value in candidates:
		# Very short values are skipped: they are more likely to be a blank or a
		# common word than a password, and masking them would mangle the log.
		if isinstance(value, str) and len(value) >= 4 and value not in _KNOWN_SECRETS:
			_KNOWN_SECRETS.append(value)
	# Longest first, so a secret containing another is masked as a whole.
	_KNOWN_SECRETS.sort(key=len, reverse=True)


def redact_secrets(text):
	"""Strip known secret values. Safe to apply to arbitrary child-process output."""
	if not text:
		return text
	for secret in _KNOWN_SECRETS:
		if secret in text:
			text = text.replace(secret, "***")
	return text


def redact(text):
	"""Full redaction for command lines: known secrets plus common password flags."""
	if not text:
		return text
	text = redact_secrets(text)
	for pattern, replacement in _REDACT_PATTERNS:
		text = pattern.sub(replacement, text)
	return text


def log_fn_for_line(line, logger, default_fn):
	if _ERROR_MARKER.search(line):
		return logger.error
	if _WARNING_MARKER.search(line):
		return logger.warning
	return default_fn


def parse_duplicity_errors(output):
	if not output:
		return 0
	counts = [int(value) for value in _STATS_ERRORS.findall(output)]
	if not counts:
		return 0
	return max(counts)


def last_lines(text, count=20):
	if not text:
		return ""
	lines = [line for line in text.splitlines() if line.strip()]
	return "\n".join(lines[-count:])


def stdout_is_tty():
	try:
		return sys.stdout.isatty()
	except Exception:
		return False


def prune_run_logs(logs_dir, keep, logger):
	"""Keep only the newest `keep` per-run log files. A falsy `keep` disables pruning."""
	if not keep:
		return
	try:
		entries = [os.path.join(logs_dir, name) for name in os.listdir(logs_dir)
			if name.startswith("humbackup-") and name.endswith(".log")]
	except OSError:
		return
	if len(entries) <= keep:
		return
	# Names carry a zero-padded UTC timestamp, so sorting by name sorts by age.
	entries.sort()
	for old_log in entries[:len(entries) - keep]:
		try:
			os.remove(old_log)
		except OSError as exc:
			logger.warning("Unable to remove old run log %s: %s", old_log, exc)


# The command currently running, so a signal handler can stop it instead of
# leaving an orphaned duplicity behind.
_CURRENT_CHILD = None


def utc_now():
	return datetime.now(timezone.utc)


def format_duration(seconds):
	if seconds is None:
		return "an unknown time"
	seconds = int(seconds)
	days, rest = divmod(seconds, 86400)
	hours, rest = divmod(rest, 3600)
	minutes = rest // 60
	parts = []
	if days:
		parts.append("%dd" % days)
	if hours:
		parts.append("%dh" % hours)
	if minutes or not parts:
		parts.append("%dm" % minutes)
	return " ".join(parts)


def describe_holder(holder, age_seconds):
	if not holder:
		return "no information about the holding process is available"
	parts = []
	if holder.get("pid"):
		parts.append("pid " + str(holder.get("pid")))
	if holder.get("hostname"):
		parts.append("on " + str(holder.get("hostname")))
	if holder.get("started"):
		parts.append("started " + str(holder.get("started")))
	if age_seconds is not None:
		parts.append("held for " + format_duration(age_seconds))
	if holder.get("command"):
		parts.append("command: " + redact(str(holder.get("command"))))
	return ", ".join(parts)


def notify(config, logger, status, hostname, subject_detail, body_lines, when=None):
	"""Send a notification e-mail, honouring the send_on_* settings."""
	email_config = config.get("email") if config else None
	if not email_config:
		return False
	gates = {
		"ERROR": ("send_on_error", True),
		"WARNING": ("send_on_warning", True),
		"OK": ("send_on_success", False),
	}
	key, default = gates.get(status, ("send_on_error", True))
	if not email_config.get(key, default):
		return False
	when = when or utc_now()
	subject = "Humbackup " + status + " on " + hostname + " - " + when.strftime("%Y-%m-%d")
	if subject_detail:
		subject = subject + " - " + subject_detail
	lines = ["Host: " + hostname, "Time: " + str(to_iso(when))]
	lines.extend(body_lines)
	return send_email(email_config, subject, "\n".join(lines), logger=logger)


def abort(config, logger, hostname, subject_detail, lines, exit_code=1):
	"""Log a fatal condition, send an e-mail about it, and exit.

	Every early exit goes through here. Exiting straight out of a check means the
	failure is only ever visible to somebody already reading the log, which is
	exactly how a stale lock could block backups unnoticed.
	"""
	for line in lines:
		logger.error("%s", line)
	notify(config, logger, "ERROR", hostname, subject_detail, lines)
	sys.exit(exit_code)


def install_signal_handlers(logger):
	"""Turn SIGTERM/SIGINT into SystemExit so finally blocks still run.

	Without this the interpreter dies immediately on SIGTERM and the run lock is
	never released - which is what a reboot or `systemctl stop` during a backup
	used to leave behind.
	"""
	def handler(signum, frame):
		name = signal.Signals(signum).name if hasattr(signal, "Signals") else str(signum)
		logger.error("Received %s, shutting down", name)
		process = _CURRENT_CHILD
		if process is not None and process.poll() is None:
			logger.warning("Terminating running command (pid %s) and its process group", process.pid)
			try:
				os.killpg(os.getpgid(process.pid), signal.SIGTERM)
			except OSError:
				try:
					process.terminate()
				except OSError:
					pass
		raise SystemExit(128 + signum)

	for sig in (signal.SIGTERM, signal.SIGINT, signal.SIGHUP):
		try:
			signal.signal(sig, handler)
		except (OSError, ValueError):
			pass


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
	logger.info("Command: %s", redact(log_cmd))
	if TESTMODE:
		return 0, "", ""

	global _CURRENT_CHILD
	# start_new_session puts the child in its own process group, so a signal can
	# take down duplicity together with everything it spawned (ssh, gpg, and the
	# shell pipelines used for database dumps) instead of just the direct child.
	process = Popen(cmd, stdout=PIPE, stderr=PIPE, text=True, env=env, shell=shell, start_new_session=True)
	_CURRENT_CHILD = process

	# Only the tail is retained; it feeds the failure e-mail, not the log.
	stdout_lines = deque(maxlen=MAX_CAPTURED_LINES)
	stderr_lines = deque(maxlen=MAX_CAPTURED_LINES)

	def _read_stream(stream, default_fn, sink):
		for line in iter(stream.readline, ""):
			line = line.rstrip("\n")
			if not line:
				continue
			# A child process can echo a credential; strip known secrets before the
			# line reaches the log or the failure e-mail. Only exact values are
			# matched here, so ordinary output is never mangled.
			line = redact_secrets(line)
			log_fn_for_line(line, logger, default_fn)(line)
			sink.append(line)
		stream.close()

	# Both streams default to INFO: duplicity writes ordinary progress messages
	# to stderr, so the stream says nothing about severity. Lines that really are
	# warnings or errors are promoted by log_fn_for_line.
	# Daemon threads: a grandchild that inherited the pipes can keep them open
	# after the child is gone, and a non-daemon reader would then block exit
	# until that grandchild died - holding up shutdown long after the lock was
	# released.
	stdout_thread = threading.Thread(target=_read_stream, args=(process.stdout, logger.info, stdout_lines), daemon=True)
	stderr_thread = threading.Thread(target=_read_stream, args=(process.stderr, logger.info, stderr_lines), daemon=True)
	stdout_thread.start()
	stderr_thread.start()

	try:
		return_code = process.wait()
	finally:
		_CURRENT_CHILD = None
	stdout_thread.join()
	stderr_thread.join()

	return return_code, "\n".join(stdout_lines), "\n".join(stderr_lines)


def build_common_options(config, for_backup):
	options = []
	if for_backup:
		options += ["--exclude-other-filesystems", "--volsize", "1000", "--archive-dir=/data/duplicity-cache"]
	else:
		options += ["--volsize", "100", "--gpg-options=--compress-level=1"]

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
	# --progress is built for an interactive terminal; under cron or systemd it
	# only fills the log with progress lines.
	if not has_progress and stdout_is_tty():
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


def validate_config(config, logger, hostname=None):
	if not config.get("backup_server_address") or not config.get("backup_server_user"):
		abort(config, logger, hostname or socket.gethostname(), "configuration error",
			["Missing backup_server_address or backup_server_user in config"])


def check_duplicity(logger, config=None, hostname=None):
	hostname = hostname or socket.gethostname()
	try:
		result = run(["duplicity", "-V"], capture_output=True, text=True)
	except OSError as exc:
		abort(config, logger, hostname, "duplicity unavailable",
			["Duplicity isn't available, aborting! (" + str(exc) + ")"])
	if result.returncode != 0 or "duplicity" not in result.stdout:
		abort(config, logger, hostname, "duplicity unavailable",
			["Duplicity isn't available, aborting!"])
	logger.info("Using %s", result.stdout.strip())

	try:
		duplicity_process = run(["pgrep", "-x", "duplicity"], capture_output=True, text=True).stdout.strip()
	except OSError as exc:
		logger.warning("Unable to check for a running duplicity process: %s", exc)
		duplicity_process = ""
	if duplicity_process:
		# We already hold the run lock, so this duplicity was not started by us.
		abort(config, logger, hostname, "duplicity already running",
			["ABORTING: another instance of duplicity is already running (PID: " + duplicity_process + ")",
			 "It was not started by this backup run, so it may be a manual run or a leftover process."])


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

	hostname = socket.gethostname()
	validate_config(config, logger, hostname)

	status_file = config.get("status_file", "/var/lib/humbackup/status.json")
	state = read_state(status_file, logger)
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
	# (section, detail) pairs so the notification e-mail can say *why* it failed.
	failure_details = []

	def record_failure(section_name, detail):
		if section_name not in errors:
			errors.append(section_name)
		failure_details.append((section_name, detail))

	# The lock is taken here, after the schedule is known, so that a run which
	# cannot proceed can still report that backups are overdue.
	lock_file = config.get("lock_file", DEFAULT_LOCK_FILE)
	if lock_file is None:
		lock_file = DEFAULT_LOCK_FILE
	lock = BackupLock(lock_file)
	runner_overdue = is_overdue(previous_last_run, expected_run_interval, missed_grace, now)
	try:
		leftover = lock.acquire()
	except LockHeld as held:
		detail = describe_holder(held.holder, held.age_seconds)
		stuck_after = parse_interval(config.get("lock_stuck_after", "1d"), "lock_stuck_after")
		stuck = False
		if stuck_after and held.age_seconds is not None:
			stuck = held.age_seconds > stuck_after["delta"].total_seconds()
		if runner_overdue or stuck:
			# A backup that has been running this long, or that has pushed the
			# schedule past its deadline, is a fault in its own right.
			lines = ["ABORTING: another humbackup run still holds the run lock.",
				"Lock holder: " + detail,
				"Lock file: " + str(lock_file)]
			if runner_overdue:
				lines.append("No completed backup run since " + str(to_iso(previous_last_run)) + ", which is past the expected interval.")
			if stuck:
				lines.append("The lock has been held longer than lock_stuck_after, so the running backup may be hung.")
			lines.append("Check the process above before removing anything by hand.")
			abort(config, logger, hostname, "backup still running", lines)
		# A long backup overlapping the next run is normal, not a failure.
		logger.info("Another humbackup run is still in progress, skipping this run.")
		logger.info("Lock holder: %s", detail)
		sys.exit(0)
	except LockUnavailable as exc:
		abort(config, logger, hostname, "lock unavailable",
			["Unable to use the run lock file " + str(lock_file) + ": " + str(exc),
			 "Run as root or set lock_file to a writable path in config.json."])

	if leftover:
		# flock let us in, so the previous holder is gone. Leftover content means
		# it was killed before it could release: worth telling somebody about.
		logger.warning("The previous run did not exit cleanly (%s)", describe_holder(leftover, None))
		logger.warning("Its lock was reclaimed automatically; backups were not blocked.")
		warnings.append("previous run did not exit cleanly")

	check_duplicity(logger, config, hostname)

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
			dump_env = os.environ.copy()

			if db_type == "postgresql":
				db_dump_cmds.append("touch " + source + "/pg_globals_dump.sql")
				db_dump_cmds.append("chmod 0600 " + source + "/pg_globals_dump.sql")
				db_dump_cmds.append("pg_dumpall --globals-only -p " + db_port + " -U " + db_user + " > " + source + "/pg_globals_dump.sql")
				db_dump_cmds.append("psql -p " + db_port + " -U " + db_user + " -d template1 -qAt -c \"select datname from pg_database where datallowconn\" | xargs -r -I X pg_dump -U " + db_user + " -C -f " + source + "/X.sql X")
			if db_type == "mysql":
				# Pass the password in the environment. On the command line it would be
				# visible in ps output and would be written to the log.
				if db_pass:
					dump_env["MYSQL_PWD"] = db_pass
				db_dump_cmds.append("mysql -s -r -u " + db_user + " -e 'show databases' | while read dbname; do mysqldump --single-transaction -u " + db_user + " $dbname -r " + source + "/${dbname}.sql; done")

			logger.info("Dumping databases for section: %s", section_name)
			for cmd in db_dump_cmds:
				rc, dump_out, dump_err = run_cmd(cmd, logger, env=dump_env, shell=True)
				if rc != 0:
					raise RuntimeError("Database dump failed for " + section_name + " (exit code " + str(rc) + ")\n" + last_lines(dump_err or dump_out))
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
		rc, out, err = run_cmd(cmd, logger, env=env)
		if rc != 0:
			logger.error("Backup FAILED for section: %s (duplicity exit code %d)", section_name, rc)
			record_failure(section_name, "duplicity exited with code " + str(rc) + "\n" + last_lines(err or out))
			section_state["last_result"] = "error"
			return

		# Duplicity can exit 0 while reporting failed files in its statistics, so a
		# zero exit code on its own is not proof of a good backup.
		stats_errors = parse_duplicity_errors(out)
		if stats_errors:
			logger.error("Backup for section %s reported %d error(s) in duplicity statistics", section_name, stats_errors)
			record_failure(section_name, "duplicity reported " + str(stats_errors) + " error(s) in its Backup Statistics\n" + last_lines(err or out))
			section_state["last_result"] = "error"
			return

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
		logger.info("Starting backup run at %s", to_iso(now))
		logger.info("Host: %s", hostname)
		if selected_section:
			logger.info("Running for section: %s", selected_section)
		else:
			logger.info("Running for all sections")
		logger.info("="*60)
		
		for section in config.get("sections", []):
			section_name = section.get("name") or "<unnamed>"
			try:
				backup_section(section)
			except Exception as exc:
				# A failure in one section must not cost us the remaining sections,
				# the status file, or the notification e-mail. logger.exception puts
				# the traceback in the log instead of on bare stderr.
				logger.exception("Unhandled error while backing up section %s", section_name)
				record_failure(section_name, str(exc))
				state["sections"].setdefault(section_name, {})["last_result"] = "error"

		state["last_run"] = to_iso(now)
		try:
			write_state(status_file, state)
		except Exception as exc:
			# Losing the status file breaks scheduling for every later run.
			logger.error("Unable to write status file %s: %s", status_file, exc)
			record_failure("status-file", "Unable to write status file " + str(status_file) + ": " + str(exc))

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
				subject_status = "OK"
				if errors:
					subject_status = "ERROR"
				elif warnings:
					subject_status = "WARNING"
				lines = []
				lines.append("Config: " + str(args.config))
				lines.append("Success: " + (", ".join(successes) if successes else "none"))
				lines.append("Skipped: " + (", ".join(skipped) if skipped else "none"))
				lines.append("Errors: " + (", ".join(errors) if errors else "none"))
				lines.append("Warnings: " + ("; ".join(warnings) if warnings else "none"))
				if failure_details:
					# Without this the reader only gets a section name and has to log in
					# to the server to find out what happened.
					lines.append("")
					lines.append("Failure details:")
					for failed_section, detail in failure_details:
						lines.append("")
						lines.append("--- " + failed_section + " ---")
						lines.append(redact(detail))
				notify(config, logger, subject_status, hostname, None, lines, now)

	finally:
		lock.release()

	end_time = utc_now()
	duration = (end_time - now).total_seconds()
	
	if errors:
		logger.error("Humbackup run FAILED with %d error(s) after %.1f seconds", len(errors), duration)
	elif warnings:
		logger.warning("Humbackup run completed with %d warning(s) after %.1f seconds", len(warnings), duration)
	else:
		logger.info("Humbackup run completed SUCCESSFULLY after %.1f seconds", duration)
	logger.info("="*60)

	# Exit non-zero so cron, systemd and any monitoring can see the failure.
	# Without this a completely failed run still looks successful to systemctl.
	if errors:
		sys.exit(1)


def run_restore(args, config, logger):
	check_duplicity(logger, config)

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
	state = read_state(status_file, logger)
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


def run_notify_failure(args, config, logger):
	"""Report a unit failure by e-mail. Invoked from systemd OnFailure=.

	This is the backstop for failures the backup process cannot report itself:
	an OOM kill, a timeout, a crash before logging starts.
	"""
	hostname = socket.gethostname()
	unit = args.unit or "humbackup.service"
	logger.error("Unit %s failed; sending a failure notification", unit)

	lines = ["The systemd unit " + unit + " failed on " + hostname + ".",
		"This notification comes from OnFailure=, so the backup run itself could",
		"not report the problem (killed, timed out, or crashed before it could).",
		""]

	try:
		result = run(["systemctl", "--no-pager", "--full", "status", unit], capture_output=True, text=True)
		if result.stdout.strip():
			lines.append("systemctl status:")
			lines.append(result.stdout.strip())
			lines.append("")
	except OSError as exc:
		lines.append("Unable to run systemctl: " + str(exc))

	try:
		result = run(["journalctl", "-u", unit, "-n", "50", "--no-pager"], capture_output=True, text=True)
		if result.stdout.strip():
			lines.append("Last 50 journal lines:")
			lines.append(result.stdout.strip())
	except OSError as exc:
		lines.append("Unable to run journalctl: " + str(exc))

	lines = [redact(line) for line in lines]
	if notify(config, logger, "ERROR", hostname, unit + " failed", lines):
		logger.info("Failure notification sent")
	else:
		logger.warning("Failure notification was not sent (e-mail disabled or send_on_error is off)")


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
  backup.py --config /home/humbackup/config.json notify-failure humbackup.service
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

	notify_parser = subparsers.add_parser("notify-failure", help="Send a failure notification (used by systemd OnFailure=)")
	notify_parser.add_argument("unit", nargs="?", help="Name of the unit that failed")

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
	try:
		config = importConfig(args.config)
	except Exception as exc:
		# The real logger needs the config, so bring up a default one purely to
		# record why the config could not be read. Otherwise this is a bare
		# traceback on stderr that reaches no log file at all.
		startup_logger = setup_logger(None, "INFO")
		startup_logger.error("Unable to read config file %s: %s", args.config, exc)
		if isinstance(exc, PermissionError):
			# The installer leaves config.json mode 600 and root-owned, so this
			# is what a non-root invocation of the documented commands hits.
			startup_logger.error("Humbackup runs as root; retry the same command with sudo.")
		sys.exit(1)
	register_secrets(config, getattr(args, "source_password", None))
	logger = setup_logger(config.get("log_file"), config.get("log_level", "INFO"))
	install_dir = os.path.dirname(os.path.abspath(__file__))
	logs_dir = os.path.join(install_dir, "logs")
	run_log = os.path.join(logs_dir, "humbackup-" + utc_now().strftime("%Y%m%d-%H%M%S") + ".log")
	try:
		add_file_handler(logger, run_log)
		prune_run_logs(logs_dir, config.get("run_log_retention", DEFAULT_RUN_LOG_RETENTION), logger)
	except Exception as exc:
		logger.warning("Unable to write run log to %s: %s", run_log, exc)
	install_signal_handlers(logger)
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
	if args.command == "notify-failure":
		run_notify_failure(args, config, logger)
		return

	logger.error("Unknown command: %s", args.command)
	sys.exit(1)


if __name__ == "__main__":
	main()
