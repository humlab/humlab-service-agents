# OVERVIEW
------------
These backup scripts (backup.py and restore.py) are written in Python and utilizes Duplicity which does most of the heavy lifting. Each file area or database you want to backup should be specified as a "section" in the config file. Have a look at a pre-existing config file to see how it's done. The backup script does not do any timing in itself - meaning it will run the backup as often as the script is being run, so if you would like to run a backup each day, put the script in /etc/cron.daily or do manual cron scheduling for it if you prefer that.

Restoring a backup should be as easy as: ./restory.py --config *config file containing the section you wish to restore* --section *section to restore* --destination *where to restore to*


# PREREQUISITES
------------
The scripts depend on Duplicity, Python and the Python modules subprocess and argparse.
On debian: `apt install duplicity python3-argh python3-ptyprocess`

# INSTALLATION
------------
1. Setup SSH pre-shared keys with the backup server. The path to the private key file should be specified in the config file.

2. Create one or more config files to use. Normally you would like to have one config file for doing full backups and one for doing incremental. Use an existing config file as a template.

3. Assuming the backup scripts are in /etc/humbackup, create a shell script file containing:

`
#!/bin/bash
/etc/humbackup/backup.py --config /etc/humbackup/config-inc.json 1>&2 >> /var/log/backup.log
` 

Put a similar file in /etc/cron.weekly or monthly but with the config file for full backups specified.

## Encryption
If you are going to use encrypted backups, you need to setup gpg with `gpg --gen-key` and enter this key_id in any config files you're using. Also remember to store a copy of the gpg key somewhere else than on the server being backed up. 


## Troubleshooting
`not a valid RSA private key file`
  * Convert RSA key to older format with `ssh-keygen -p -m PEM -f ~/.ssh/id_rsa`
  