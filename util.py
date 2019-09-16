import os.path, sys, smtplib
from email.mime.text import MIMEText
import io
import json

c_options = ["type", "path", "frequency", "db_type", "dump_format", "port"]


def importConfig(fileName):
	file = io.open(fileName, 'r')
	configData = json.load(file)
	return configData
