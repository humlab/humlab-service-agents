#!/usr/bin/python

import os.path, sys, smtplib
from email.mime.text import MIMEText
import io
from util import *
import argparse

TESTMODE = False

parser = argparse.ArgumentParser(description='Restore section of a backup.')
parser.add_argument('--section')
parser.add_argument('--destination')
parser.add_argument("--config")
parser.add_argument("--date")
args = parser.parse_args()

CONFIG_FILE = args.config
sectionToRestore = args.section
restoreDestination = args.destination
restoreDate = args.date

if CONFIG_FILE == None or sectionToRestore == None or restoreDestination == None:
	print("Usage: ./restore.py --config <config-file-path> --section <section-name> --destination <restored-files-path> [--date yyyy-mm-dd]")
	sys.exit(1)


f = os.popen("mkdir -p "+restoreDestination)
result = f.read()
if "cannot create directory" in result:
	print("Error while trying to create restore directory. Aborting.")
	sys.exit(1)

#read config
config = importConfig(CONFIG_FILE)

duplicityOptions = "--volsize 100 --gpg-options \"--compress-level=1\""

useEncryption = config.get("use_encryption")
if useEncryption:
	encryptionKeyId = config.get("encryption_key_id")

if not useEncryption:
	duplicityOptions += " --no-encryption"
else:
	duplicityOptions += " --encrypt-key "+encryptionKeyId

sshAuthMethod = config.get("ssh_authentication_method")

if sshAuthMethod == "password":
	sshPassword = config.get("ssh_password")
	duplicityOptions += " --ssh-askpass"
	os.environ["FTP_PASSWORD"] = sshPassword

if sshAuthMethod == "pre-shared keys":
	sshIdentityFile = config.get("ssh_identity_file")
	duplicityOptions += " --ssh-options=\"-oIdentityFile="+sshIdentityFile+"\""

backupServerAddress = config.get("backup_server_address")
backupServerUser = config.get("backup_server_user")

if restoreDate is not None:
	duplicityOptions += " --time "+restoreDate

def restoreSection(section):
	print("Restoring section "+section.get("name"))
	target = "sftp://"+backupServerUser+"@"+backupServerAddress+"/"+section.get("name")

	sectionType = section.get("type")
	#If this is a directory, just set the source path
	if sectionType == "directory":
		source = section.get("path")

	cmd = "duplicity restore "+duplicityOptions+" "+target+" "+restoreDestination

	print(cmd)
	if TESTMODE == False:
		f = os.popen(cmd)
		result = f.read()
		print(result)


for k,v in config.items():
		if k == "sections":
				for section in v:
					if sectionToRestore == section.get("name"):
						restoreSection(section)
						
