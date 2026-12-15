import errno
import fcntl
import io
import json
import logging
import logging.handlers
import os
import smtplib
import socket
import sys
import time
from datetime import datetime, timezone
from email.mime.text import MIMEText

c_options = ["type", "path", "frequency", "db_type", "dump_format", "port"]

LOG_FORMAT = "%(asctime)s [%(levelname)s] %(message)s"
LOG_DATE_FORMAT = "%Y-%m-%dT%H:%M:%SZ"
DEFAULT_LOG_FILE = "/var/log/humbackup/humbackup.log"
LOG_MAX_BYTES = 10 * 1024 * 1024
LOG_BACKUP_COUNT = 10
LOG_FILE_MODE = 0o640
LOG_DIR_MODE = 0o750


def importConfig(fileName):
	file = io.open(fileName, 'r')
	configData = json.load(file)
	return configData


def build_formatter():
	# Timestamps are UTC everywhere (log lines, run-log file names, status file)
	# so entries can be compared without guessing at local time or DST.
	formatter = logging.Formatter(LOG_FORMAT, datefmt=LOG_DATE_FORMAT)
	formatter.converter = time.gmtime
	return formatter


class _SecureModeMixin:
	# Log lines contain command lines and remote paths, so keep the files
	# readable only by the backup user and its group.
	def _open(self):
		stream = super()._open()
		try:
			os.chmod(self.baseFilename, LOG_FILE_MODE)
		except OSError:
			pass
		return stream


class SecureFileHandler(_SecureModeMixin, logging.FileHandler):
	pass


class SecureRotatingFileHandler(_SecureModeMixin, logging.handlers.RotatingFileHandler):
	pass


def setup_logger(log_file=None, log_level="INFO"):
	logger = logging.getLogger("humbackup")

	# Clear any existing handlers to avoid duplicates
	logger.handlers.clear()
	logger.propagate = False

	level = getattr(logging, str(log_level).upper(), logging.INFO)
	if not isinstance(level, int):
		level = logging.INFO
	logger.setLevel(level)

	stream_handler = logging.StreamHandler()
	stream_handler.setFormatter(build_formatter())
	logger.addHandler(stream_handler)

	# An absent log_file uses the default location; an explicit empty string
	# turns file logging off.
	if log_file is None:
		log_file = DEFAULT_LOG_FILE

	if log_file:
		try:
			add_file_handler(logger, log_file, rotating=True)
		except Exception as e:
			logger.warning("Unable to create log file %s: %s", log_file, e)
			logger.warning("Logging will only go to console")

	return logger


def add_file_handler(logger, log_file, rotating=False):
	if not log_file:
		return
	log_file = os.path.abspath(log_file)
	for handler in logger.handlers:
		if isinstance(handler, logging.FileHandler) and handler.baseFilename == log_file:
			return
	log_dir = os.path.dirname(log_file)
	if log_dir and not os.path.isdir(log_dir):
		os.makedirs(log_dir, exist_ok=True)
		try:
			os.chmod(log_dir, LOG_DIR_MODE)
		except OSError:
			pass
	if rotating:
		file_handler = SecureRotatingFileHandler(log_file, maxBytes=LOG_MAX_BYTES, backupCount=LOG_BACKUP_COUNT)
	else:
		file_handler = SecureFileHandler(log_file)
	file_handler.setFormatter(build_formatter())
	logger.addHandler(file_handler)


def read_state(path, logger=None):
	if not path:
		return {}
	if not os.path.exists(path):
		return {}
	try:
		with io.open(path, 'r') as f:
			return json.load(f)
	except Exception as exc:
		if logger:
			logger.warning("Unable to read status file %s: %s", path, exc)
			logger.warning("Backup history is unavailable; every section will look like it has never been backed up, which forces full backups.")
		return {}


def write_state(path, data):
	if not path:
		return
	state_dir = os.path.dirname(path)
	if state_dir:
		os.makedirs(state_dir, exist_ok=True)
	with io.open(path, 'w') as f:
		json.dump(data, f, indent=2, sort_keys=True)


def send_email(email_config, subject, body, logger=None):
	if not email_config or not email_config.get("enabled", False):
		return False

	smtp_host = email_config.get("smtp_host")
	smtp_port = email_config.get("smtp_port", 25)
	smtp_user = email_config.get("smtp_user")
	smtp_password = email_config.get("smtp_password")
	use_tls = email_config.get("use_tls", False)
	use_ssl = email_config.get("use_ssl", False)
	from_addr = email_config.get("from")
	to_addrs = email_config.get("to")

	if not smtp_host or not from_addr or not to_addrs:
		if logger:
			logger.error("Email not sent: missing smtp_host/from/to configuration.")
		return False

	if isinstance(to_addrs, str):
		to_addrs = [to_addrs]

	msg = MIMEText(body)
	msg["Subject"] = subject
	msg["From"] = from_addr
	msg["To"] = ", ".join(to_addrs)

	try:
		if use_ssl:
			server = smtplib.SMTP_SSL(smtp_host, smtp_port, timeout=30)
		else:
			server = smtplib.SMTP(smtp_host, smtp_port, timeout=30)
		if use_tls:
			server.starttls()
		if smtp_user and smtp_password:
			server.login(smtp_user, smtp_password)
		server.sendmail(from_addr, to_addrs, msg.as_string())
		server.quit()
		return True
	except Exception as exc:
		if logger:
			logger.error("Email send failed: %s", exc)
		return False


# ---------------------------------------------------------------------------
# Run lock
#
# The lock is an flock(), not a "does this file exist" check. The kernel drops
# an flock when the holding process dies, however it dies - SIGKILL, OOM killer,
# panic, power loss - so the lock cannot go stale and block every later run. The
# file content is metadata for humans; it is not what enforces the lock.
#
# The file is deliberately never unlinked. Unlinking a lock file races: another
# process can be holding a lock on the old inode while a new one is created.
# A clean release truncates it instead, which makes leftover content a reliable
# signal that the previous run was killed before it could release.
# ---------------------------------------------------------------------------

DEFAULT_LOCK_FILE = "/run/humbackup/humbackup.lock"


class LockHeld(Exception):
	"""Another live humbackup process holds the lock."""

	def __init__(self, holder, age_seconds):
		super().__init__("run lock is held by another humbackup process")
		self.holder = holder
		self.age_seconds = age_seconds


class LockUnavailable(Exception):
	"""The lock file could not be created or opened at all."""


def _read_lock_record(fd):
	try:
		os.lseek(fd, 0, os.SEEK_SET)
		raw = os.read(fd, 8192).decode("utf-8", "replace").strip()
	except OSError:
		return {}
	if not raw:
		return {}
	try:
		record = json.loads(raw)
	except ValueError:
		record = None
	if isinstance(record, dict):
		return record
	# Humbackup 3.2 and earlier wrote a bare pid. That is valid JSON - it
	# parses as a number, not as an error - so it has to be handled here
	# rather than in the except branch above.
	fields = raw.split()
	return {"pid": fields[0] if fields else raw}


def _lock_age(path, holder):
	started = holder.get("started_epoch") if holder else None
	if isinstance(started, (int, float)):
		return max(0.0, time.time() - started)
	try:
		return max(0.0, time.time() - os.path.getmtime(path))
	except OSError:
		return None


class BackupLock:
	def __init__(self, path):
		self.path = path
		self._fd = None

	def acquire(self):
		"""Take the lock.

		Returns metadata left by a previous run that never released the lock, or
		an empty dict if the last run exited cleanly. Raises LockHeld if another
		live process holds it, LockUnavailable if the file cannot be used.
		"""
		if not self.path:
			return {}
		lock_dir = os.path.dirname(self.path)
		try:
			if lock_dir and not os.path.isdir(lock_dir):
				os.makedirs(lock_dir, exist_ok=True)
			fd = os.open(self.path, os.O_RDWR | os.O_CREAT, 0o644)
		except OSError as exc:
			raise LockUnavailable(str(exc))

		try:
			fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
		except OSError as exc:
			holder = _read_lock_record(fd)
			age = _lock_age(self.path, holder)
			try:
				os.close(fd)
			except OSError:
				pass
			if exc.errno in (errno.EACCES, errno.EAGAIN):
				raise LockHeld(holder, age)
			raise LockUnavailable(str(exc))

		# The lock is ours. Whatever is still in the file was written by a run
		# that was killed before it could release.
		previous = _read_lock_record(fd)
		record = {
			"pid": os.getpid(),
			"hostname": socket.gethostname(),
			"started": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
			"started_epoch": time.time(),
			"command": " ".join(sys.argv),
		}
		try:
			os.ftruncate(fd, 0)
			os.lseek(fd, 0, os.SEEK_SET)
			os.write(fd, json.dumps(record).encode("utf-8"))
			os.fsync(fd)
		except OSError:
			pass
		self._fd = fd
		return previous

	def release(self):
		"""Empty the file and drop the lock. Safe to call when not held."""
		if self._fd is None:
			return
		try:
			os.ftruncate(self._fd, 0)
			fcntl.flock(self._fd, fcntl.LOCK_UN)
		except OSError:
			pass
		try:
			os.close(self._fd)
		except OSError:
			pass
		self._fd = None
