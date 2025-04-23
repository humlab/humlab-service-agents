
# Humbackup - Humlab backup system for servers

## OVERVIEW
These backup scripts (backup.py and restore.py) are written in Python and utilizes Duplicity which does most of the heavy lifting. 
Each file area or database you want to backup should be specified as a "section" in the config file. 
Have a look at a pre-existing config file to see how it's done. 
The backup script does not do any timing in itself - meaning it will run the backup as often as the script is being run. 

## INSTALLATION
These instructions assume some sort of debian/ubuntu-based system and will probably work on most of those.

1. Run `install.sh` as sudo/root to install the dependencies via APT.

2. Setup authentication towards the backup destination. This can be done via SSH pre-shared keys or via config file password. (if you are a humlabber, you probably want to go search sharepoint for a file called install-humbackup-instructions.md for more detailed instructions on how to setup the storage user)

	Alternative A - SSH password method. 
		1. Specify `ssh_authentication_method` as `password` in your config file(s). 
		2. Set `backup_server_user` and `ssh_password` to whatever you specified on the backup destination.
		3. Do a normal ssh/sftp login to the backup destination with the account so that its public key becomes known locally.
	Alternative B - SSH pre-shared keys method. 
		1. Setup SSH pre-shared keys with the backup server. The path to the private key file should be specified in the config file. Setup guide: `http://www.linuxproblem.org/art_9.html`

3. Now we will create one or more config files to use. Normally you would like to have one config file for doing full backups and one for doing incremental. We will be using the existing `config-xxx.json.example` as templates. 
4. Copy `config-full.json.example` to `config-full.json` and `config-inc.json.example` to `config-inc.json`. 
5. Most options are hopefully pretty self-explanatory. Fill in `backup_server_address` and the authentication information depending on method. Set `ssh_authentication_method` to `pre-shared keys` or `password` depending on what you chose. If you are running with pre-shared keys you need to specify the `ssh_identity_file`. If you using password you, obviously, need to specify `ssh_password`.
6. Define the sections in each file. This is hopefully pretty self-explanatory. You define a section for each file area/path (or database) you wish to backup. Supported databases are postgres or mysql. In most cases you probably want to backup the same sections for both the full and incremental backups, so the only difference between the files then end up being in what `backup-type` is specified in each section.

7. Edit the files `humbackup_full_backups_cron` and `humbackup_incremental_backups_cron` to make sure they have the correct path to the humbackup directory. If you install location is `/home/humbackup` you don´t need to do anything. 
8. Move the cron files to whatever is the appropriate cron directory. Suggested: Move `humbackup_full_backups_cron` to `/etc/cron.monthly` and `humbackup_incremental_backups_cron` to `/etc/cron.daily`. For montly full backups and daily incremental backups, obviously. Note that you can also specify `full_backups_to_keep` in the config files.

## Restoring backups
Restoring a backup should be as easy as executing: `./restory.py --config *config file containing the section you wish to restore* --section *section to restore* --destination *where to restore to* --time *what date to restore*`

## Encryption
If you are a brave person and are going to use encrypted backups, you need to setup gpg with `gpg --gen-key` and enter this key_id in any config files you're using. Also remember to store a copy of the gpg key somewhere else than on the server being backed up. 

## Troubleshooting
`not a valid RSA private key file`
  * Convert RSA key to older format with `ssh-keygen -p -m PEM -f ~/.ssh/id_rsa`
  
