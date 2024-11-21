#!/usr/bin/python3

############################
# All backups are run as often as this script (defined by cron scheduling).
# Backup jobs are read from config.json
#
############################

import os.path, sys
from subprocess import check_output
from util import *
import argparse

VERSION = "1.1.0"
TESTMODE = False

os.environ['TMPDIR'] = "/data/duplicity-cache"

parser = argparse.ArgumentParser()
parser.add_argument("--section")
parser.add_argument("--config")
args = parser.parse_args()
CONFIG_FILE = None
CONFIG_FILE = args.config
if CONFIG_FILE == None:
	print("Humbackup version "+VERSION)
	print("Usage: ./backup.py --config <config-file-path>")
	sys.exit(1)

selectedSection = args.section

duplicityOptions = "--exclude-other-filesystems --volsize 1000 --archive-dir=/data/duplicity-cache"

#read config
config = importConfig(CONFIG_FILE)

useEncryption = config.get("use_encryption")
if useEncryption:
	encryptionKeyId = config.get("encryption_key_id")
backupServerAddress = config.get("backup_server_address")
backupServerUser = config.get("backup_server_user")
sshAuthMethod = config.get("ssh_authentication_method")

fullBackupsToKeep = config.get("full_backups_to_keep")
if fullBackupsToKeep == "None":
	fullBackupsToKeep = 1

if sshAuthMethod == "password":
	sshPassword = config.get("ssh_password")
	duplicityOptions += " --ssh-askpass"
	os.environ["FTP_PASSWORD"] = sshPassword

if sshAuthMethod == "pre-shared keys":
	sshIdentityFile = config.get("ssh_identity_file")
	duplicityOptions += " --ssh-options=\"-oIdentityFile="+sshIdentityFile+"\""


if not useEncryption:
	duplicityOptions += " --no-encryption"
else:
	duplicityOptions += " --encrypt-key "+encryptionKeyId

if TESTMODE:
	print("TEST MODE ACTIVE - ONLY PRETENDING")
	duplicityOptions += " --dry-run"

duplicitySource = ""
duplicityDestination = ""

result = check_output(["duplicity", "-V"]).decode("utf-8")

if "duplicity" not in result:
	print("Duplicity isn't available, aborting!")
	sys.exit(1)

#check that this script isn't already running
lockfile = config.get("lock_file")

if os.path.isfile(lockfile):
	print("ABORTING: Backup locked out because lockfile exists.")
	sys.exit(1)

def backupSection(section):
	sectionName = section.get("name")
	if selectedSection == None or (selectedSection != None and selectedSection == sectionName):

		print("\nSECTION: "+sectionName)
		target = "sftp://"+backupServerUser+"@"+backupServerAddress+"/"+sectionName

		sectionType = section.get("type")
		#If this is a directory, just set the source path
		if sectionType == "directory":
			source = section.get("path")
		
		#If this is a database section, do SQL-dumps of all the databases in the cluster
		if sectionType == "database":
			dbDumpCmds = []
			dbDumpLocation = section.get("db_dump_location")
			source = dbDumpLocation
			#Create dumping location directories (this is safe if they already exist)
			f = os.popen("mkdir -p "+dbDumpLocation)
			result = f.read()
			if "cannot create directory" in result:
				print("Error while trying to create database dumping directories. Aborting.")
				sys.exit(1)

			dbUser = section.get("username")
			dbPass = section.get("password")
			dbPort = section.get("port")
			dbType = section.get("db_type")

			#For PostgreSQL we also want to grab the user account data and other things which exists on the global plane
			if dbType == "postgresql":
				dbDumpCmds.append("touch "+dbDumpLocation+"/pg_globals_dump.sql")
				dbDumpCmds.append("chmod -v 0600 "+dbDumpLocation+"/pg_globals_dump.sql")
				dbDumpCmds.append("pg_dumpall --globals-only -p "+dbPort+" -U "+dbUser+" > "+dbDumpLocation+"/pg_globals_dump.sql")
				dbDumpCmds.append("psql -p "+dbPort+" -U "+dbUser+" -d template1 -qAt -c \"select datname from pg_database where datallowconn\" | xargs -r -I X pg_dump -U "+dbUser+" -C -f "+dbDumpLocation+"/X.sql X")
			#For MySQL just dumping each database should be enough
			if dbType == "mysql":
				dbDumpCmds.append("mysql -s -r -u "+dbUser+" -p"+dbPass+" -e 'show databases' | while read dbname; do mysqldump --single-transaction -u "+dbUser+" -p"+dbPass+" $dbname -r "+dbDumpLocation+"/${dbname}.sql; done")

			print("Dumping databases:")
			for cmd in dbDumpCmds:
				print(cmd)
				if TESTMODE == False:
					f = os.popen(cmd)
					result = f.read()
					print(result)

		backupType = section.get("backup_type")
		cleanUpCmd = None
		if backupType == "None" or backupType == "incremental" or backupType == "inc":
			backupType = "" #Leave blank if incremental, because that will make duplicity automatically fall back to full if there's no full to build an incremental from
		if backupType == "full":
			cleanUpCmd = "duplicity remove-all-but-n-full "+str(fullBackupsToKeep)+" --force "+duplicityOptions+" "+target

		cmd = "duplicity "+backupType+" "+duplicityOptions+" "+source+" "+target
		print("Executing backup:")
		print(cmd)
		if TESTMODE == False:
			f = os.popen(cmd)
			result = f.read()
			print(result)

		if cleanUpCmd != None:
			print(cleanUpCmd)

		if TESTMODE == False and cleanUpCmd != None:
			f = os.popen(cleanUpCmd)
			result = f.read()
			print(result)


for k,v in config.items():
		if k == "sections":
				for section in v:
					#For each section/job in the config file...
					backupSection(section)
					


