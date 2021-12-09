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
args = parser.parse_args()

CONFIG_FILE = args.config
sectionToRestore = args.section
restoreDestination = args.destination

if CONFIG_FILE == None:
	print("Define a config file to use with the --config argument.")
	sys.exit(1)

if sectionToRestore == None:
	print("Define a section to restore with the --section argument.")
	sys.exit(1)

if restoreDestination == None:
	print("Define a destination to restore to with the --destination argument.")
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

backupServerAddress = config.get("backup_server_address")
backupServerUser = config.get("backup_server_user")
sshIdentityFile = config.get("ssh_identity_file")
duplicityOptions += " --ssh-options=\"-oIdentityFile="+sshIdentityFile+"\""

#duplicity restore <target_url> <source_dir>

for k,v in config.items():
		if k == "sections":
				for section in v:
					if sectionToRestore == section.get("name"):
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
