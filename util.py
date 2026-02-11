import io
import json
import logging
import os
import smtplib
from email.mime.text import MIMEText

c_options = ["type", "path", "frequency", "db_type", "dump_format", "port"]


def importConfig(fileName):
	file = io.open(fileName, 'r')
	configData = json.load(file)
	return configData


def setup_logger(log_file=None, log_level="INFO"):
	logger = logging.getLogger("humbackup")
	
	# Clear any existing handlers to avoid duplicates
	logger.handlers.clear()
	
	level = getattr(logging, str(log_level).upper(), logging.INFO)
	logger.setLevel(level)

	formatter = logging.Formatter("%(asctime)s [%(levelname)s] %(message)s")
	stream_handler = logging.StreamHandler()
	stream_handler.setFormatter(formatter)
	logger.addHandler(stream_handler)

	if log_file:
		try:
			log_dir = os.path.dirname(log_file)
			if log_dir:
				os.makedirs(log_dir, exist_ok=True)
			file_handler = logging.FileHandler(log_file)
			file_handler.setFormatter(formatter)
			logger.addHandler(file_handler)
		except Exception as e:
			logger.warning("Unable to create log file %s: %s", log_file, e)
			logger.warning("Logging will only go to console")

	return logger


def add_file_handler(logger, log_file):
	if not log_file:
		return
	for handler in logger.handlers:
		if isinstance(handler, logging.FileHandler) and handler.baseFilename == log_file:
			return
	log_dir = os.path.dirname(log_file)
	if log_dir:
		os.makedirs(log_dir, exist_ok=True)
	file_handler = logging.FileHandler(log_file)
	file_handler.setFormatter(logging.Formatter("%(asctime)s [%(levelname)s] %(message)s"))
	logger.addHandler(file_handler)


def read_state(path):
	if not path:
		return {}
	if not os.path.exists(path):
		return {}
	try:
		with io.open(path, 'r') as f:
			return json.load(f)
	except Exception:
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
