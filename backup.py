#!/usr/bin/python3 -B

############################
# All backups are run as often as this script (defined by cron scheduling).
# Backup jobs are read from config.json
############################

import argparse
import calendar
import filecmp
import os
import random
import re
import shlex
import shutil
import signal
import socket
import stat
import sys
import tempfile
import time
from collections import deque
from datetime import datetime, timedelta, timezone
from subprocess import run, Popen, PIPE, TimeoutExpired
import threading
from urllib.parse import urlparse

from util import (
	BackupLock,
	DEFAULT_LOCK_FILE,
	DEFAULT_LOG_FILE,
	LockHeld,
	LockUnavailable,
	add_file_handler,
	importConfig,
	read_state,
	send_email,
	setup_logger,
	write_state,
)

VERSION = "4.4.0"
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


class CommandTimedOut(Exception):
	"""A command ran past its timeout and was killed with its process group."""


def kill_process_group(process, grace=30):
	"""Stop `process` and everything it spawned (ssh, gpg): SIGTERM first, then
	SIGKILL if it is still there after `grace` seconds."""
	for sig in (signal.SIGTERM, signal.SIGKILL):
		try:
			os.killpg(os.getpgid(process.pid), sig)
		except OSError:
			try:
				process.kill()
			except OSError:
				pass
		try:
			process.wait(timeout=grace)
			return
		except TimeoutExpired:
			continue


def run_cmd(cmd, logger, env=None, shell=False, timeout=None):
	"""Run `cmd`, logging its output. With `timeout` (seconds), a command still
	running after that long is killed and CommandTimedOut raised."""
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
		try:
			return_code = process.wait(timeout=timeout)
		except TimeoutExpired:
			kill_process_group(process)
			stdout_thread.join(5)
			stderr_thread.join(5)
			raise CommandTimedOut(redact(log_cmd))
	finally:
		_CURRENT_CHILD = None
	stdout_thread.join()
	stderr_thread.join()

	return return_code, "\n".join(stdout_lines), "\n".join(stderr_lines)


def build_common_options(config, for_backup):
	# Restores share the backup's archive dir. Without it duplicity falls back to
	# ~/.cache/duplicity and downloads the chain's manifests and signature files
	# again before restoring anything, which can be several GB for a large section.
	options = ["--archive-dir=/data/duplicity-cache"]
	if for_backup:
		options += ["--exclude-other-filesystems", "--volsize", "1000"]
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


def backup_target(user, address, section_name):
	"""The duplicity URL for one section.

	Shared so that a check probes exactly the destination a backup writes to.
	"""
	return "sftp://" + str(user) + "@" + str(address) + "/" + str(section_name)


def find_section(config, name):
	for section in config.get("sections", []):
		if section.get("name") == name:
			return section
	return None


# ---------------------------------------------------------------------------
# Restore test
#
# After a backup, one small random piece of each section is restored and
# compared with the disk. The sample is picked from the live filesystem, not
# from the backup's file list, so a file that should be in the backup but is
# not shows up as a failure - the gap a dedicated test file can never reveal.
# ---------------------------------------------------------------------------

DEFAULT_RESTORE_TEST_MAX_VOLUMES = 2
# Time one section's restore test may take, all duplicity calls together,
# before it is stopped and reported as failed. Without a limit a server that
# hangs would hold the run lock, and with it every later backup, forever.
DEFAULT_RESTORE_TEST_TIMEOUT_MINUTES = 120
# Random walks to try before giving up on finding a usable sample.
RESTORE_TEST_ATTEMPTS = 10
# Size limit for a sample when duplicity does not say which volumes a restore
# needs (older versions print no "Required volumes" list on --dry-run).
RESTORE_TEST_FALLBACK_MAX_BYTES = 100 * 1024 * 1024
# How often a run tests an older chain instead of the latest backup. The
# latest backup changes every night; old chains never change, so testing one
# about once a week is plenty, and it reads volumes no other test reaches.
RESTORE_TEST_OLDER_CHAIN_PROBABILITY = 1.0 / 7

# Duplicity exit codes (log.ErrorCode).
DUPLICITY_PATH_NOT_FOUND = 19
DUPLICITY_HASH_MISMATCH = 21

_REQUIRED_VOLUME = re.compile(r"^\s*(duplicity-\S+?)\.vol\d+\.difftar", re.MULTILINE)
# One backup set in collection-status's machine-readable log: " full 20261014T140058Z 11 noenc".
_COLLECTION_SET = re.compile(r"^\s+(?:full|inc)\s+(\d{8}T\d{6}Z)\s")
# The line a dump ends with when it finished: pg_dump and pg_dumpall write
# "-- PostgreSQL database [cluster] dump complete", mysqldump writes
# "-- Dump completed on <date>".
_DUMP_COMPLETE = re.compile(r"^--.*dump complete", re.IGNORECASE | re.MULTILINE)


def valid_positive_int(value):
	return isinstance(value, int) and not isinstance(value, bool) and value >= 1


def restore_test_settings(config):
	"""(enabled, max_volumes_per_set, timeout_minutes). On unless explicitly
	switched off."""
	settings = config.get("restore_test")
	if not isinstance(settings, dict):
		settings = {}
	max_volumes = settings.get("max_volumes_per_set", DEFAULT_RESTORE_TEST_MAX_VOLUMES)
	if not valid_positive_int(max_volumes):
		max_volumes = DEFAULT_RESTORE_TEST_MAX_VOLUMES
	timeout_minutes = settings.get("timeout_minutes", DEFAULT_RESTORE_TEST_TIMEOUT_MINUTES)
	if not valid_positive_int(timeout_minutes):
		timeout_minutes = DEFAULT_RESTORE_TEST_TIMEOUT_MINUTES
	return settings.get("enabled", True) is not False, max_volumes, timeout_minutes


def run_captured(cmd, logger, env, deadline):
	"""Run `cmd` and return (returncode, stdout, stderr), killing it with its
	process group if it is still running at `deadline` (time.monotonic())."""
	logger.debug("Command: %s", redact(" ".join(cmd)))
	global _CURRENT_CHILD
	process = Popen(cmd, stdout=PIPE, stderr=PIPE, text=True, env=env, start_new_session=True)
	_CURRENT_CHILD = process
	try:
		try:
			out, err = process.communicate(timeout=seconds_left(deadline, cmd))
		except TimeoutExpired:
			kill_process_group(process)
			raise CommandTimedOut(redact(" ".join(cmd)))
	finally:
		_CURRENT_CHILD = None
	return process.returncode, out, err


def seconds_left(deadline, cmd):
	left = deadline - time.monotonic()
	if left <= 0:
		raise CommandTimedOut(redact(" ".join(cmd)))
	return left


def has_selection_filters(config):
	"""Whether duplicity_options narrows the backup with --include/--exclude rules.

	The restore test does not reimplement duplicity's filter rules, so with
	these in place a file missing from the backup may have been left out on
	purpose.
	"""
	extra = config.get("duplicity_options")
	if isinstance(extra, list):
		tokens = [str(token) for token in extra]
	elif isinstance(extra, str):
		tokens = shlex.split(extra)
	else:
		tokens = []
	return any(token.startswith(("--exclude", "--include")) and not token.startswith("--exclude-other-filesystems")
		for token in tokens)


def section_source(section):
	if section.get("type") == "database":
		return section.get("db_dump_location")
	return section.get("path")


def pick_restore_sample(root, cutoff, rng):
	"""Walk from `root` to a random file that must be in the backup being tested.

	A file qualifies if it is a regular file on the section's own filesystem
	(backups run with --exclude-other-filesystems) and its ctime is before
	`cutoff`, the time of that backup. Such a file is in it with exactly the
	content it has now. ctime, not mtime: mtime can be set backwards, so a
	tarball unpacked this morning carries 2019 mtimes without having been in
	last night's backup.

	Each step picks uniformly among the subdirectories and qualifying files, so
	no full scan of the tree is needed. Returns (directory, qualifying files in
	it, whether it has subdirectories, chosen file), or None on a dead end.
	"""
	root_dev = os.lstat(root).st_dev
	path = root
	while True:
		dirs = []
		files = []
		try:
			with os.scandir(path) as entries:
				for entry in entries:
					try:
						st = entry.stat(follow_symlinks=False)
					except OSError:
						continue
					if st.st_dev != root_dev:
						continue
					if stat.S_ISDIR(st.st_mode):
						dirs.append(entry.path)
					elif stat.S_ISREG(st.st_mode) and st.st_ctime < cutoff:
						files.append(entry.path)
		except OSError:
			return None
		if not dirs and not files:
			return None
		index = rng.randrange(len(dirs) + len(files))
		if index >= len(dirs):
			return path, files, bool(dirs), files[index - len(dirs)]
		path = dirs[index]


def required_volumes(output):
	"""Volume count per backup set from `restore --dry-run` output, or None if
	this duplicity does not list them."""
	if "Required volumes to restore" not in output:
		return None
	per_set = {}
	for set_name in _REQUIRED_VOLUME.findall(output):
		per_set[set_name] = per_set.get(set_name, 0) + 1
	return per_set


def unchanged_since(path, cutoff):
	try:
		st = os.lstat(path)
	except OSError:
		return False
	return stat.S_ISREG(st.st_mode) and st.st_ctime < cutoff


def changed_directory(path, root, cutoff):
	"""The first directory from `path` up to (not including) `root` whose ctime
	is not before `cutoff`, or None.

	Renaming or moving a directory changes its own ctime but not the ctime of
	anything inside it. So a file can look unchanged since a backup and still
	be at a path that did not exist then. A directory changed since the backup
	means that may have happened (or merely that an entry was added).
	"""
	directory = path if os.path.isdir(path) else os.path.dirname(path)
	root = os.path.normpath(root)
	while True:
		directory = os.path.normpath(directory)
		if directory == root or not directory.startswith(root + os.sep):
			return None
		if not unchanged_dir_since(directory, cutoff):
			return directory
		directory = os.path.dirname(directory)


def unchanged_dir_since(path, cutoff):
	try:
		st = os.lstat(path)
	except OSError:
		return False
	return stat.S_ISDIR(st.st_mode) and st.st_ctime < cutoff


def dump_is_complete(path):
	try:
		with open(path, "rb") as dump:
			dump.seek(0, os.SEEK_END)
			dump.seek(max(0, dump.tell() - 4096))
			tail = dump.read().decode("utf-8", "replace")
	except OSError:
		return False
	return bool(_DUMP_COMPLETE.search(tail))


def backup_chains(target, options, workdir, logger, env, deadline):
	"""The backup chains on the server, oldest first, as lists of set times.

	A set's time is when duplicity started that backup, before it read any
	file, which is exactly the cutoff the restore test needs. Taking it from
	duplicity rather than recording it ourselves means it exists for every
	backup on the server and nothing but a real backup can change it.

	Parsed from collection-status's machine-readable log, not its printed
	output, whose dates are local time in the locale's format. An interrupted
	backup is never part of a chain - duplicity counts it separately - so every
	set listed here finished. Returns (chains, error).
	"""
	log_path = os.path.join(workdir, "collection-status.log")
	cmd = ["duplicity", "collection-status"] + options + ["--log-file=" + log_path, target]
	returncode, stdout, stderr = run_captured(cmd, logger, env, deadline)
	if returncode != 0:
		return None, ("duplicity could not list the backups on the server (exit code " + str(returncode) + ")\n"
			+ last_lines(redact_secrets(stderr or stdout)))
	try:
		with open(log_path) as handle:
			lines = handle.read().splitlines()
	except OSError as exc:
		return None, "duplicity listed the backups but wrote no machine-readable status: " + str(exc)

	chains = []
	in_status = False
	for line in lines:
		if line.startswith("INFO 3"):  # log.InfoCode.collection_status
			in_status = True
			chains = []
			continue
		if not in_status:
			continue
		if line.startswith("chain-"):  # "chain-complete" or "chain-no-sig N"
			chains.append([])
		elif line.startswith("incomplete-sets-num"):
			in_status = False
		else:
			match = _COLLECTION_SET.match(line)
			if match and chains:
				chains[-1].append(datetime.strptime(match.group(1), "%Y%m%dT%H%M%SZ").replace(tzinfo=timezone.utc))
	chains = [sorted(chain) for chain in chains if chain]
	chains.sort(key=lambda chain: chain[-1])
	return chains, None


HISTORY_TIMEOUT_MINUTES = 10


def server_history(section_name, config, logger, env):
	"""(last_full, last_backup, error) of a section's backups on the server.

	Both come from duplicity's own listing (backup_chains), so they exist for
	every backup on the server, including those made before the status file
	recorded anything (1.x kept none) or by an installation since replaced.
	The newest chain's first set is its full backup and its last set the
	newest backup. (None, None, None) when the server has no backups of it.
	"""
	target = backup_target(config.get("backup_server_user"), config.get("backup_server_address"), section_name)
	options = build_common_options(config, for_backup=False)
	workdir = tempfile.mkdtemp(prefix="humbackup-history-")
	try:
		chains, error = backup_chains(target, options, workdir, logger, env,
			time.monotonic() + HISTORY_TIMEOUT_MINUTES * 60)
	except CommandTimedOut as exc:
		return None, None, "listing the backups on the server did not finish in time: " + str(exc)
	finally:
		shutil.rmtree(workdir, ignore_errors=True)
	if error:
		return None, None, error
	if not chains:
		return None, None, None
	return chains[-1][0], chains[-1][-1], None


def adopt_server_history(section_name, section_state, config, logger, env):
	"""Move the status file's last_full, last_backup and last_incremental
	forward to what is on the server, never back. Returns (outcome, message),
	outcome being "updated", "current", "empty" (nothing on the server) or
	"error"."""
	last_full, last_backup, error = server_history(section_name, config, logger, env)
	if error:
		return "error", error
	if last_backup is None:
		return "empty", "the server has no backups of this section"
	changed = []
	newer = [("last_full", last_full), ("last_backup", last_backup)]
	if last_backup != last_full:
		newer.append(("last_incremental", last_backup))
	for key, value in newer:
		known = parse_iso(section_state.get(key))
		if known is None or known < value:
			section_state[key] = to_iso(value)
			changed.append(key + " " + to_iso(value))
	if not changed:
		return "current", "the status file already has the newest backup (" + to_iso(last_backup) + ")"
	# Every set duplicity lists in a chain finished.
	section_state.setdefault("last_result", "success")
	section_state["history_from_server"] = to_iso(utc_now())
	return "updated", "taken from the server: " + ", ".join(changed)


def restore_test_section(section, config, logger, env):
	"""Restore one random sample of `section`'s backups and compare it with the disk.

	The sample comes from the latest backup, except that now and then it comes
	from the last backup of an older chain instead. Only backups duplicity
	lists are tried, so a server too young to have an older chain simply tests
	the latest one. Returns (result, message), result being "ok", "warning" or
	"error".
	"""
	name = section.get("name")
	root = section_source(section)
	if not root or not os.path.isdir(root):
		return "error", str(root) + " does not exist, so nothing can be compared"
	target = backup_target(config.get("backup_server_user"), config.get("backup_server_address"), name)
	options = build_common_options(config, for_backup=False)
	rng = random.SystemRandom()
	_, _, timeout_minutes = restore_test_settings(config)
	deadline = time.monotonic() + timeout_minutes * 60
	workdir = tempfile.mkdtemp(prefix="humbackup-restore-test-")
	try:
		chains, error = backup_chains(target, options, workdir, logger, env, deadline)
		if error:
			return "error", error
		if not chains:
			return "error", "duplicity found no backups of this section on the server"

		latest = chains[-1][-1]
		points = [latest]
		if len(chains) > 1 and rng.random() < RESTORE_TEST_OLDER_CHAIN_PROBABILITY:
			points.insert(0, rng.choice(chains[:-1])[-1])
		for point in points:
			result = find_and_restore_sample(section, root, point, point == latest, rng, target, options, workdir, config, logger, env, deadline)
			if result is not None:
				return result
			if point != latest:
				# Nothing on disk is old enough to have been in that backup, for
				# instance on a server whose data was copied in recently. That says
				# nothing about the backup, so test the latest one instead.
				logger.info("Restore test: nothing in %s has been unchanged since the backup of %s; testing the latest backup instead",
					root, to_iso(point))
		return "warning", ("no file unchanged since the latest backup and cheap enough to restore was found in "
			+ root + " after " + str(RESTORE_TEST_ATTEMPTS) + " attempts")
	except CommandTimedOut as exc:
		return "error", ("the restore test did not finish within " + str(timeout_minutes) + " minutes (restore_test.timeout_minutes), "
			+ "so it was stopped while running: " + str(exc) + "\n"
			+ "The backup server or the connection to it may be hanging. If the server is just slow, raise the timeout.")
	finally:
		shutil.rmtree(workdir, ignore_errors=True)


def find_and_restore_sample(section, root, point, is_latest, rng, target, options, workdir, config, logger, env, deadline):
	"""Find a sample that can be checked against the backup at `point` and
	restore it. Returns (result, message), or None if no sample was found."""
	_, max_volumes, _ = restore_test_settings(config)
	cutoff = point.timestamp()
	if not is_latest:
		# Epoch seconds: the --time format every duplicity version accepts.
		options = options + ["--time", str(int(cutoff))]
	label = ("the latest backup (" if is_latest else "the older backup chain ending ") + to_iso(point) + (")" if is_latest else "")

	for _ in range(RESTORE_TEST_ATTEMPTS):
		sample = pick_restore_sample(root, cutoff, rng)
		if not sample:
			continue
		directory, files, has_subdirs, chosen = sample
		# A whole leaf directory checks many files for about the cost of one,
		# since they are usually in the same volume. The section root is never
		# a candidate: that would be a full restore.
		candidates = []
		if not has_subdirs and directory != root:
			candidates.append((directory, files))
		candidates.append((chosen, [chosen]))

		for path, expected in candidates:
			rel = os.path.relpath(path, root)
			# --dry-run lists the volumes a restore would download without
			# downloading any, so an expensive sample is rejected for free.
			dry_cmd = ["duplicity", "restore", "--dry-run"] + options + ["-r", rel, target, os.path.join(workdir, "dry-run")]
			dry_rc, dry_out, dry_err = run_captured(dry_cmd, logger, env, deadline)
			if dry_rc != 0:
				return "error", ("duplicity could not plan a restore of " + rel + " from " + label + " (exit code " + str(dry_rc) + ")\n"
					+ last_lines(redact_secrets(dry_err or dry_out)))
			volumes = required_volumes(dry_out + dry_err)
			if volumes is None:
				if path == directory or os.path.getsize(chosen) > RESTORE_TEST_FALLBACK_MAX_BYTES:
					continue
			elif volumes and max(volumes.values()) > max_volumes:
				logger.info("Restore test: %s needs %d volumes from one backup set, more than max_volumes_per_set (%d); trying another sample",
					rel, max(volumes.values()), max_volumes)
				continue
			# A fresh destination each time: duplicity will not restore over an
			# existing one, and an inconclusive restore leaves its files behind.
			dest = os.path.join(tempfile.mkdtemp(prefix="restored-", dir=workdir), "restored")
			result = restore_and_compare(section, root, path, rel, expected, cutoff, label, target, options, dest, config, logger, env, deadline)
			if result is not None:
				return result
			# Inconclusive. The file-only candidate is in the same directory, so
			# it would be too: start over with a new sample.
			break

	return None


def restore_and_compare(section, root, path, rel, expected, cutoff, label, target, options, dest, config, logger, env, deadline):
	"""Restore `rel` from the backup and compare it with the disk. Returns
	(result, message), or None if the outcome says nothing about the backup."""
	is_dir = os.path.isdir(path)
	missing_level = "warning" if has_selection_filters(config) else "error"
	missing_hint = " (duplicity_options has --include/--exclude rules, which may explain it)" if missing_level == "warning" else ""

	logger.info("Restore test: restoring %s %s from %s", "directory" if is_dir else "file", rel, label)
	restore_cmd = ["duplicity", "restore"] + options + ["-r", rel, target, dest]
	rc, out, err = run_cmd(restore_cmd, logger, env=env, timeout=seconds_left(deadline, restore_cmd))
	if rc == DUPLICITY_PATH_NOT_FOUND:
		changed = changed_directory(path, root, cutoff)
		if changed:
			# The file is unchanged, but its directory or one above it is not, so
			# it may simply have been moved or renamed there since the backup.
			logger.info("Restore test: %s is not in %s, but %s has changed since, so it may have been moved or renamed there after the backup; trying another sample",
				rel, label, os.path.relpath(changed, root))
			return None
		return missing_level, (rel + " has not changed since before " + label + " was made, but it is not in it" + missing_hint)
	if rc == DUPLICITY_HASH_MISMATCH:
		return "error", ("restoring " + rel + " from " + label + " failed: a backup volume does not match the hash in its manifest, so the backup on the server is damaged\n"
			+ last_lines(err or out))
	if rc != 0:
		return "error", "restoring " + rel + " from " + label + " failed (duplicity exit code " + str(rc) + ")\n" + last_lines(err or out)

	problems = []
	missing = []
	compared = 0
	for local in expected:
		# Checked again: the file may have been written to since the sample
		# was picked, and then the backup is not expected to match it.
		if not unchanged_since(local, cutoff):
			continue
		restored = os.path.join(dest, os.path.basename(local)) if is_dir else dest
		local_rel = os.path.relpath(local, root)
		if not os.path.lexists(restored):
			missing.append(local_rel)
			continue
		if not filecmp.cmp(local, restored, shallow=False):
			problems.append(local_rel + " was restored with different content than the file on disk")
			continue
		if section.get("type") == "database" and local.endswith(".sql") and not dump_is_complete(restored):
			problems.append(local_rel + " was backed up, but the dump itself is incomplete: it does not end with the dump's completion line")
			continue
		compared += 1

	if problems:
		return "error", "; ".join(problems)
	if missing:
		return missing_level, ("restored " + rel + " from " + label + ", but " + ", ".join(missing)
			+ (" has" if len(missing) == 1 else " have") + " not changed since before it was made and " + ("is" if len(missing) == 1 else "are")
			+ " not in it" + missing_hint)
	return "ok", "restored " + rel + " from " + label + " and " + str(compared) + " file(s) match the disk"


def run_restore_test(section, config, logger, env, state):
	"""Run and record one section's restore test. Returns (result, message)."""
	name = section.get("name")
	logger.info("RESTORE TEST: %s", name)
	try:
		result, message = restore_test_section(section, config, logger, env)
	except Exception as exc:
		logger.exception("Unhandled error in the restore test for section %s", name)
		result, message = "error", "the restore test itself failed: " + str(exc)

	if result == "ok":
		logger.info("Restore test passed for %s: %s", name, message)
	elif result == "warning":
		logger.warning("Restore test for %s: %s", name, message)
	else:
		logger.error("Restore test FAILED for %s: %s", name, message)

	section_state = state["sections"].setdefault(name, {})
	section_state["last_restore_test"] = to_iso(utc_now())
	section_state["last_restore_test_result"] = result
	section_state["last_restore_test_detail"] = message.splitlines()[0] if message else ""
	return result, message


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
	restore_test_results = []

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
		target = backup_target(backup_server_user, backup_server_address, section_name)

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
		if not section_state.get("last_backup") and not TESTMODE:
			# No history here (a 1.x upgrade, a lost status file, a reinstalled
			# server): ask the server before deciding, or a section backed up
			# for years would get a needless full backup tonight.
			outcome, message = adopt_server_history(section_name, section_state, config, logger, env)
			if outcome == "error":
				logger.warning("Could not read the backup history of %s from the server: %s", section_name, message)
			else:
				logger.info("Backup history of %s: %s", section_name, message)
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

		# Every section is backed up before any is tested: the backups matter more.
		if restore_test_settings(config)[0] and not TESTMODE:
			for section in config.get("sections", []):
				section_name = section.get("name")
				if section_name not in successes:
					continue
				result, message = run_restore_test(section, config, logger, env, state)
				restore_test_results.append(section_name + " " + result)
				if result == "error":
					# The backup ran, but it cannot be trusted: report the section
					# as failed only, not as successful and failed at once.
					successes.remove(section_name)
					record_failure(section_name, "Restore test failed: " + message)
				elif result == "warning":
					warnings.append(section_name + " restore test: " + message.splitlines()[0])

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
		logger.info("  Restore tests: %s", ", ".join(restore_test_results) if restore_test_results else "none")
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
				lines.append("Restore tests: " + (", ".join(restore_test_results) if restore_test_results else "none"))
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

	target = backup_target(backup_server_user, backup_server_address, source_section_name)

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


def run_test_restore(args, config, logger):
	"""Run the restore test on demand: the same test that follows a backup,
	usually of the latest backup and now and then of an older chain."""
	validate_config(config, logger)
	sections = config.get("sections", [])
	if args.section:
		sections = [section for section in sections if section.get("name") == args.section]
		if not sections:
			logger.error("Section not found: %s", args.section)
			sys.exit(1)

	lock_file = config.get("lock_file") or DEFAULT_LOCK_FILE
	lock = BackupLock(lock_file)
	try:
		lock.acquire()
	except LockHeld as held:
		logger.error("A backup run is in progress (%s); run the restore test when it has finished.",
			describe_holder(held.holder, held.age_seconds))
		sys.exit(1)
	except LockUnavailable as exc:
		logger.error("Unable to use the run lock file %s: %s", lock_file, exc)
		sys.exit(1)

	failed = False
	try:
		check_duplicity(logger, config)
		status_file = config.get("status_file", "/var/lib/humbackup/status.json")
		state = read_state(status_file, logger)
		state.setdefault("sections", {})
		env = build_env(config)
		for section in sections:
			result, _ = run_restore_test(section, config, logger, env, state)
			if result == "error":
				failed = True
		write_state(status_file, state)
	finally:
		lock.release()

	if failed:
		sys.exit(1)


def run_sync_status(args, config, logger):
	"""Fill in the status file from the backups on the server, without backing
	anything up: for a status file that lacks them (after an upgrade from 1.x,
	or a reinstall), so that `status` and monitoring show the real history at
	once. Times only ever move forward."""
	validate_config(config, logger)
	sections = config.get("sections", [])
	if args.section:
		sections = [section for section in sections if section.get("name") == args.section]
		if not sections:
			logger.error("Section not found: %s", args.section)
			sys.exit(1)

	lock_file = config.get("lock_file") or DEFAULT_LOCK_FILE
	lock = BackupLock(lock_file)
	try:
		lock.acquire()
	except LockHeld as held:
		logger.error("A backup run is in progress (%s); it reads the history itself where it is missing.",
			describe_holder(held.holder, held.age_seconds))
		sys.exit(1)
	except LockUnavailable as exc:
		logger.error("Unable to use the run lock file %s: %s", lock_file, exc)
		sys.exit(1)

	failed = False
	try:
		check_duplicity(logger, config)
		status_file = config.get("status_file", "/var/lib/humbackup/status.json")
		state = read_state(status_file, logger)
		state.setdefault("sections", {})
		env = build_env(config)
		for section in sections:
			name = section.get("name")
			outcome, message = adopt_server_history(name, state["sections"].setdefault(name, {}), config, logger, env)
			if outcome == "error":
				failed = True
				logger.error("%s: %s", name, message)
			else:
				logger.info("%s: %s", name, message)
		write_state(status_file, state)
	finally:
		lock.release()

	if failed:
		sys.exit(1)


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
		if info.get("last_restore_test"):
			print("  last_restore_test: " + str(info.get("last_restore_test")) + " " + str(info.get("last_restore_test_result")))
			print("    " + str(info.get("last_restore_test_detail")))


# ---------------------------------------------------------------------------
# Configuration check
# ---------------------------------------------------------------------------

SSH_AUTH_METHODS = ("password", "pre-shared keys")
# Every command each database type shells out to when it dumps.
DB_TOOLS = {
	"postgresql": ("pg_dumpall", "psql", "pg_dump"),
	"mysql": ("mysql", "mysqldump"),
}
LOG_LEVELS = ("DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL")


class ConfigReport(object):
	"""Collects findings so a check can report all of them at once.

	validate_config() aborts on the first fault, which is what a backup run
	wants and the opposite of what somebody editing config.json wants.
	"""

	def __init__(self):
		self.findings = []

	def error(self, where, message):
		self.findings.append(("ERROR", where, message))

	def warn(self, where, message):
		self.findings.append(("WARNING", where, message))

	def ok(self, where, message):
		"""A result worth printing that is not a problem; never counted."""
		self.findings.append(("OK", where, message))

	def count(self, level):
		return len([f for f in self.findings if f[0] == level])


def check_interval(report, where, value, label):
	if value is None:
		return
	try:
		parse_interval(value, label)
	except ValueError as exc:
		report.error(where, str(exc) + " (try 1d, 12h, 2w, 3mo, or \"none\")")


def check_writable(report, where, path, purpose, level="warn"):
	"""Report whether `path` can be written, walking up to the nearest parent
	that exists - the directories themselves are created on first use."""
	target = os.path.dirname(os.path.abspath(path)) or "/"
	existing = target
	while existing != "/" and not os.path.isdir(existing):
		existing = os.path.dirname(existing)
	report_fn = report.error if level == "error" else report.warn
	if not os.access(existing, os.W_OK):
		if existing == target:
			report_fn(where, existing + " is not writable, so " + purpose + " cannot be written")
		else:
			report_fn(where, target + " does not exist and " + existing + " is not writable, so it cannot be created")


def check_section(report, index, section, seen):
	where = "sections[%d]" % index
	if not isinstance(section, dict):
		report.error(where, "must be an object")
		return

	name = section.get("name")
	if not name:
		report.error(where + ".name", "missing; the name is both the remote directory and the state file key")
	else:
		where = "%s (%s)" % (where, name)
		if name in seen:
			report.error(where, "duplicate name; it would share a remote path and state entry with sections[%d]" % seen[name])
		else:
			seen[name] = index

	section_type = section.get("type")
	if section_type == "directory":
		path = section.get("path")
		if not path:
			report.error(where + ".path", "missing")
		elif not os.path.isdir(path):
			report.error(where + ".path", str(path) + " does not exist")
		elif not os.access(path, os.R_OK):
			report.warn(where + ".path", str(path) + " is not readable by this user")
	elif section_type == "database":
		db_type = section.get("db_type")
		if db_type not in DB_TOOLS:
			report.error(where + ".db_type", "is %r; must be 'postgresql' or 'mysql'" % (db_type,))
		else:
			missing = [tool for tool in DB_TOOLS[db_type] if not shutil.which(tool)]
			if missing:
				report.error(where + ".db_type", "needs " + ", ".join(missing) + ", which " +
					("is" if len(missing) == 1 else "are") + " not installed; re-run install.sh and say yes to the client tools")

		dump_location = section.get("db_dump_location")
		if not dump_location:
			report.error(where + ".db_dump_location", "missing; the dump has nowhere to go")
		else:
			check_writable(report, where + ".db_dump_location", os.path.join(dump_location, "x"), "database dumps")

		if not section.get("username"):
			report.error(where + ".username", "missing; it is passed straight to the dump command")

		# pg_dumpall/psql get the port concatenated into a shell command, so a
		# number here is a TypeError halfway through the run rather than now.
		if db_type == "postgresql" and not isinstance(section.get("port"), str):
			report.error(where + ".port", "must be a string like \"5432\", not %r" % (section.get("port"),))
	else:
		report.error(where + ".type", "is %r; must be 'directory' or 'database'" % (section_type,))

	for key in ("full_backup_interval", "incremental_interval", "missed_backup_grace"):
		check_interval(report, where + "." + key, section.get(key), "section." + key)


def check_config(config):
	report = ConfigReport()

	if not shutil.which("duplicity"):
		report.error("duplicity", "is not installed or not on PATH; no backup can run")

	for key in ("backup_server_address", "backup_server_user"):
		if not config.get(key):
			report.error(key, "missing; there is nowhere to send the backup")

	method = config.get("ssh_authentication_method")
	if method not in SSH_AUTH_METHODS:
		report.error("ssh_authentication_method", "is %r; must be 'password' or 'pre-shared keys'" % (method,))
	elif method == "password":
		if not config.get("ssh_password"):
			report.error("ssh_password", "empty, but ssh_authentication_method is 'password'")
	else:
		identity = config.get("ssh_identity_file")
		if not identity:
			report.error("ssh_identity_file", "missing, but ssh_authentication_method is 'pre-shared keys'")
		elif not os.path.isfile(identity):
			report.error("ssh_identity_file", str(identity) + " does not exist")
		elif not os.access(identity, os.R_OK):
			report.error("ssh_identity_file", str(identity) + " is not readable by this user")
		elif stat.S_IMODE(os.stat(identity).st_mode) & 0o077:
			report.warn("ssh_identity_file", "%s is mode %04o; ssh refuses a key that others can read"
				% (identity, stat.S_IMODE(os.stat(identity).st_mode)))

	if config.get("use_encryption"):
		key_id = config.get("encryption_key_id")
		if not key_id:
			report.error("encryption_key_id", "missing, but use_encryption is true")
		elif not shutil.which("gpg"):
			report.warn("encryption_key_id", "gpg is not installed, so " + str(key_id) + " could not be verified")
		elif run(["gpg", "--list-keys", str(key_id)], capture_output=True, text=True).returncode != 0:
			report.error("encryption_key_id", str(key_id) + " is not in this user's gpg keyring")
	elif config.get("encryption_key_id"):
		report.warn("use_encryption", "is false, so encryption_key_id is ignored and backups are written unencrypted")

	schedule = config.get("schedule")
	if schedule is None:
		schedule = {}
	elif not isinstance(schedule, dict):
		report.error("schedule", "must be an object")
		schedule = {}
	for key in ("full_backup_interval", "incremental_interval", "expected_run_interval", "missed_backup_grace"):
		check_interval(report, "schedule." + key, schedule.get(key), key)
	check_interval(report, "lock_stuck_after", config.get("lock_stuck_after"), "lock_stuck_after")

	keep = config.get("full_backups_to_keep")
	older = config.get("remove_older_than")
	keep_off = keep is None or (isinstance(keep, str) and keep.lower() == "none")
	older_off = older is None or (isinstance(older, str) and older.lower() == "none")
	if not keep_off:
		if not isinstance(keep, int) or isinstance(keep, bool):
			report.error("full_backups_to_keep", "must be a whole number or \"none\", not %r" % (keep,))
		elif keep < 1:
			report.error("full_backups_to_keep", "must be at least 1, or cleanup would delete every backup")
	if not older_off and duration_for_duplicity(older) is None:
		report.error("remove_older_than", "%r is not a duration duplicity understands (try 1y, 6mo, 2w, 30d)" % (older,))
	if not older_off and keep_off:
		report.warn("remove_older_than", "is set but full_backups_to_keep is not, so remove-older-than is skipped every run")
	if keep_off and older_off:
		report.warn("full_backups_to_keep", "no retention is configured, so old backups accumulate on the server forever")

	restore_test = config.get("restore_test")
	if restore_test is not None:
		if not isinstance(restore_test, dict):
			report.error("restore_test", "must be an object")
		else:
			if not isinstance(restore_test.get("enabled", True), bool):
				report.error("restore_test.enabled", "must be true or false, not %r" % (restore_test.get("enabled"),))
			elif restore_test.get("enabled") is False:
				report.warn("restore_test.enabled", "is false, so nothing checks that the backups can actually be restored")
			for key, default in (("max_volumes_per_set", DEFAULT_RESTORE_TEST_MAX_VOLUMES),
					("timeout_minutes", DEFAULT_RESTORE_TEST_TIMEOUT_MINUTES)):
				value = restore_test.get(key, default)
				if not valid_positive_int(value):
					report.error("restore_test." + key, "must be a whole number of at least 1, not %r" % (value,))
	if has_selection_filters(config):
		report.warn("duplicity_options", "has --include/--exclude rules, so the restore test reports a file missing from "
			"the backup as a warning rather than an error, since it may have been excluded on purpose")

	level = config.get("log_level", "INFO")
	if str(level).upper() not in LOG_LEVELS:
		report.warn("log_level", "is %r, which is not a level name, so INFO is used" % (level,))

	log_file = config.get("log_file")
	if log_file is None:
		log_file = DEFAULT_LOG_FILE
	if log_file:
		check_writable(report, "log_file", log_file, "the log")
	else:
		report.warn("log_file", "is empty, so logging goes to the console only")
	check_writable(report, "lock_file", config.get("lock_file") or DEFAULT_LOCK_FILE, "the run lock", level="error")
	check_writable(report, "status_file", config.get("status_file") or "/var/lib/humbackup/status.json", "the status file")

	email_config = config.get("email")
	if not email_config:
		report.warn("email", "is not configured, so nothing announces a failed backup")
	elif not email_config.get("enabled"):
		report.warn("email.enabled", "is false, so a failed backup will not reach anyone")
	else:
		for key in ("smtp_host", "from", "to"):
			if not email_config.get(key):
				report.error("email." + key, "missing; no mail can be sent without it")
		if email_config.get("use_tls") and email_config.get("use_ssl"):
			report.error("email", "use_tls and use_ssl are both true; starttls on an already-encrypted connection fails")
		gates = (("send_on_error", True), ("send_on_warning", True), ("send_on_success", False))
		if not [key for key, default in gates if email_config.get(key, default)]:
			report.warn("email", "is enabled but every send_on_* is false, so no mail is ever sent")

	sections = config.get("sections")
	if not sections:
		report.error("sections", "missing or empty; there is nothing to back up")
	elif not isinstance(sections, list):
		report.error("sections", "must be a list of section objects")
	else:
		seen = {}
		for index, section in enumerate(sections):
			check_section(report, index, section, seen)

	return report


# ---------------------------------------------------------------------------
# Online checks
#
# These mirror duplicity's paramiko backend rather than inventing a second way
# to reach the server: same URL, same ssh_config lookup, same known_hosts
# files, same connect arguments. A check that connects differently from the
# backup is worse than no check at all.
# ---------------------------------------------------------------------------

ONLINE_TIMEOUT = 15
WRITE_PROBE_PREFIX = ".humbackup-write-test-"


def remote_dir_for(target):
	"""The remote directory duplicity derives from a backup URL.

	Its paramiko backend strips exactly one leading slash, so
	sftp://user@host/home means "home" relative to the login directory, not
	/home. Getting this wrong would check the wrong directory entirely.
	"""
	return re.sub(r"^/", "", urlparse(target).path, 1) or "."


def ssh_host_config(paramiko, hostname):
	"""Apply /etc/ssh/ssh_config and ~/.ssh/config, as duplicity does."""
	resolved = {}
	for path in ("/etc/ssh/ssh_config", os.path.expanduser("~/.ssh/config")):
		if not os.path.isfile(path):
			continue
		try:
			ssh_config = paramiko.SSHConfig()
			with open(path) as handle:
				ssh_config.parse(handle)
			resolved.update(ssh_config.lookup(hostname))
		except Exception:
			continue
	return resolved


def check_remote_section(report, sftp, name, remote_dir):
	where = "sections (" + name + ")"

	# duplicity walks the path one component at a time and creates whatever is
	# missing, so find the deepest part that already exists and probe there.
	existing = "/" if remote_dir.startswith("/") else "."
	missing = None
	for component in remote_dir.split("/"):
		if not component:
			continue
		candidate = component if existing == "." else existing.rstrip("/") + "/" + component
		try:
			sftp.stat(candidate)
		except IOError:
			missing = component
			break
		existing = candidate

	try:
		resolved = sftp.normalize(existing)
	except Exception:
		resolved = existing

	probe_name = WRITE_PROBE_PREFIX + str(os.getpid())
	probe = probe_name if existing == "." else existing.rstrip("/") + "/" + probe_name
	try:
		handle = sftp.open(probe, "w")
		try:
			handle.write("humbackup write test\n")
		finally:
			handle.close()
	except Exception as exc:
		report.error(where, resolved + " is not writable: " + str(exc))
		return
	try:
		sftp.remove(probe)
	except Exception as exc:
		report.warn(where, "wrote a test file to " + resolved + " but could not remove it (" + str(exc) + "); delete " + probe_name + " by hand")
		return

	if missing:
		report.ok(where, resolved + " is writable; duplicity creates " + missing + "/ on the first backup")
	else:
		report.ok(where, resolved + " exists and is writable")


def check_online(report, config, section_names):
	try:
		import paramiko
	except ImportError:
		report.warn("--online", "python3-paramiko is not installed, so nothing could be tested; "
			"duplicity depends on it, so this usually means duplicity is missing too")
		return

	address = config.get("backup_server_address")
	user = config.get("backup_server_user")
	try:
		parsed = urlparse(backup_target(user, address, "probe"))
		host, url_port, username = parsed.hostname, parsed.port, parsed.username
	except ValueError as exc:
		report.error("backup_server_address", "%r cannot be used in an sftp URL: %s" % (address, exc))
		return
	if not host:
		report.error("backup_server_address", "%r has no host in it" % (address,))
		return

	host_config = ssh_host_config(paramiko, host)
	hostname = host_config.get("hostname", host)
	try:
		port = int(url_port or host_config.get("port", 22))
	except (TypeError, ValueError):
		port = 22
	destination = hostname + ":" + str(port)

	client = paramiko.SSHClient()
	known_hosts_files = ["/etc/ssh/ssh_known_hosts", os.path.expanduser("~/.ssh/known_hosts")]
	if config.get("ssh_known_hosts_file"):
		known_hosts_files.append(config.get("ssh_known_hosts_file"))
	for known_hosts in known_hosts_files:
		if not os.path.isfile(known_hosts):
			continue
		try:
			# load_system_host_keys, never load_host_keys: a check must not be
			# able to write to the caller's known_hosts.
			client.load_system_host_keys(known_hosts)
		except Exception as exc:
			report.error("known_hosts", "could not load " + known_hosts + ": " + str(exc))

	auto_accept = config.get("ssh_auto_accept_host_key") is True
	client.set_missing_host_key_policy(paramiko.AutoAddPolicy() if auto_accept else paramiko.RejectPolicy())

	# The same credentials a backup uses (build_common_options and the
	# FTP_PASSWORD it is given): an identity file only with pre-shared keys,
	# the password only with password logins. A leftover ssh_identity_file
	# under password logins is ignored by a backup, so it must be here too.
	method = config.get("ssh_authentication_method")
	try:
		client.connect(
			hostname=hostname,
			port=port,
			username=username,
			password=(config.get("ssh_password") or None) if method == "password" else None,
			key_filename=(config.get("ssh_identity_file") or None) if method == "pre-shared keys" else None,
			allow_agent=True,
			look_for_keys=True,
			timeout=ONLINE_TIMEOUT,
			banner_timeout=ONLINE_TIMEOUT,
			auth_timeout=ONLINE_TIMEOUT,
		)
	except paramiko.BadHostKeyException:
		report.error("known_hosts", hostname + " offered a host key that does not match the one on record")
		return
	except paramiko.AuthenticationException:
		report.error("ssh authentication", destination + " rejected " + str(username)
			+ "; check backup_server_user and the " + str(config.get("ssh_authentication_method")) + " credentials")
		return
	except paramiko.SSHException as exc:
		if "not found in known_hosts" in str(exc):
			report.error("known_hosts", hostname + " is not in known_hosts. duplicity asks yes/no on the terminal "
				"for an unknown host key, and the systemd timer has no terminal to answer it. Add it with: "
				"ssh-keyscan -p " + str(port) + " " + hostname + " >> ~/.ssh/known_hosts")
		else:
			report.error("ssh connection", destination + ": " + str(exc))
		return
	except Exception as exc:
		report.error("ssh connection", "cannot reach " + destination + ": " + str(exc))
		return

	try:
		try:
			sftp = client.open_sftp()
		except Exception as exc:
			report.error("sftp", "SSH works but the SFTP subsystem did not start: " + str(exc)
				+ "; duplicity needs sftp, not just a shell")
			return

		try:
			login_dir = sftp.normalize(".")
		except Exception:
			login_dir = "?"
		report.ok("ssh", "connected to " + destination + " as " + str(username) + ", login directory " + login_dir)
		if auto_accept:
			report.warn("ssh_auto_accept_host_key", "is true, so the host key was accepted without checking it "
				"against known_hosts; this check cannot tell a new server from an impostor")

		for name in section_names:
			check_remote_section(report, sftp, name, remote_dir_for(backup_target(user, address, name)))
		sftp.close()
	finally:
		client.close()


def run_check(args, config, logger):
	report = check_config(config)

	if args.online:
		if config.get("backup_server_address") and config.get("backup_server_user"):
			names = [section.get("name") for section in (config.get("sections") or [])
				if isinstance(section, dict) and section.get("name")]
			if args.section:
				names = [name for name in names if name == args.section]
			check_online(report, config, names)
		else:
			report.warn("--online", "skipped; there is no destination to connect to")

	print("Checking " + str(args.config))
	print("")
	for level, where, message in report.findings:
		print("%-7s  %s: %s" % (level, where, message))

	errors = report.count("ERROR")
	warnings = report.count("WARNING")
	if errors or warnings:
		print("")
		print("%d error(s), %d warning(s)" % (errors, warnings))
	else:
		print("No problems found.")
	print("")
	if not args.online:
		print("This checks the file and the local machine only. Add --online to connect to "
			+ str(config.get("backup_server_address") or "the backup server")
			+ " and test that the destination is writable.")
	if os.geteuid() != 0:
		# Backups run as root, so a path this user cannot write may well be fine.
		print("Not running as root, so the log_file/lock_file/status_file results "
			"describe this user's access, not the backup job's. Re-run with sudo.")

	if errors or (args.strict and warnings):
		sys.exit(1)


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
		target = backup_target(backup_server_user, backup_server_address, section_name)
		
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


CONFIG_SEARCH_PATHS = (
	"/etc/humbackup/config.json",
	"/opt/humbackup/config.json",
	"./config.json",
)


def find_default_config():
	for path in CONFIG_SEARCH_PATHS:
		candidate = os.path.abspath(path)
		if os.path.isfile(candidate):
			return candidate
	return None


def parse_args():
	examples = """Examples:
  backup.py backup
  backup.py --section home backup
  backup.py --dry-run backup
  backup.py backup --force
  backup.py --section etc restore --destination /tmp/restore
  backup.py --section home restore --destination /tmp/restore --date 2024-12-01
  backup.py restore --destination /tmp/restore --source-section home --source-user serverb --source-password 's3cr3t'
  backup.py status
  backup.py check
  backup.py check --online
  backup.py test-restore
  backup.py --section home test-restore
  backup.py cleanup
  backup.py --section home cleanup
  backup.py notify-failure humbackup.service

These run as root and use the first config found in:
  %s
Pass --config to work on a file somewhere else:
  backup.py --config /path/to/other.json status
""" % "\n  ".join(CONFIG_SEARCH_PATHS)

	parser = argparse.ArgumentParser(
		description="Humbackup - duplicity wrapper",
		formatter_class=argparse.RawTextHelpFormatter,
		epilog=examples,
	)
	parser.add_argument("--config", help="Path to config.json (default: the first path listed below)")
	parser.add_argument("--version", action="version", version="Humbackup " + VERSION)
	parser.add_argument("--section", help="Section name (used by backup/restore/test-restore/status/cleanup)")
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

	check_parser = subparsers.add_parser("check", aliases=["validate"], help="Check config.json for problems without running anything")
	check_parser.add_argument("--online", action="store_true", help="Also connect to the backup server and check that the destination is writable")
	check_parser.add_argument("--strict", action="store_true", help="Exit non-zero on warnings as well as errors")

	subparsers.add_parser("test-restore", help="Restore a random sample of each section's backups and compare it with the disk")

	subparsers.add_parser("sync-status", help="Fill in the status file from the backups on the server (after an upgrade or reinstall)")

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
		print("\nNo config found in " + ", ".join(CONFIG_SEARCH_PATHS) + "; pass --config to point at one.")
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
	if args.command in ("check", "validate"):
		run_check(args, config, logger)
		return
	if args.command == "cleanup":
		run_cleanup(args, config, logger)
		return
	if args.command == "sync-status":
		run_sync_status(args, config, logger)
		return
	if args.command == "test-restore":
		run_test_restore(args, config, logger)
		return
	if args.command == "notify-failure":
		run_notify_failure(args, config, logger)
		return

	logger.error("Unknown command: %s", args.command)
	sys.exit(1)


if __name__ == "__main__":
	main()
