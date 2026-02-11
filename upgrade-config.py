#!/usr/bin/env python3
"""
Upgrade configuration from old format to new format.
Reads config-full.json and outputs config.json
"""

import json
import sys
import os


def upgrade_config(old_config_path="config-full.json", new_config_path="config-upgraded.json"):
    """
    Upgrade config from old format to new format.
    
    Args:
        old_config_path: Path to old format config file
        new_config_path: Path to write new format config file
    """
    
    # Read old config
    if not os.path.exists(old_config_path):
        print(f"Error: {old_config_path} not found")
        sys.exit(1)
    
    with open(old_config_path, 'r') as f:
        old_config = json.load(f)
    
    # Build new config structure
    new_config = {
        # Copy basic fields that exist in both formats
        "backup_server_address": old_config.get("backup_server_address", ""),
        "backup_server_user": old_config.get("backup_server_user", ""),
        "ssh_authentication_method": old_config.get("ssh_authentication_method", "password"),
        "ssh_identity_file": old_config.get("ssh_identity_file", ""),
        "ssh_password": old_config.get("ssh_password", ""),
        
        # New SSH options with sensible defaults
        "ssh_auto_accept_host_key": False,
        "ssh_known_hosts_file": "",
        "ssh_strict_host_key_checking": "",
        
        # Lock file
        "lock_file": old_config.get("lock_file", "/var/backup.lock"),
        
        # New logging options
        "status_file": "/var/lib/humbackup/status.json",
        "log_file": "/var/log/humbackup.log",
        "log_level": "INFO",
        
        # Encryption settings
        "use_encryption": old_config.get("use_encryption", False),
        "encryption_key_id": old_config.get("encryption_key_id", ""),
        
        # New duplicity options
        "duplicity_options": "",
        "restore_options": "",
        
        # Schedule settings - new in this format
        "schedule": {
            "full_backup_interval": "3mo",
            "incremental_interval": "1d",
            "expected_run_interval": "1d",
            "missed_backup_grace": "2d"
        },
        
        # Retention settings
        "full_backups_to_keep": old_config.get("full_backups_to_keep", 3),
        "remove_older_than": "1y",
        
        # Email settings - new in this format
        "email": {
            "enabled": False,
            "smtp_host": "smtp.example.com",
            "smtp_port": 587,
            "smtp_user": "",
            "smtp_password": "",
            "use_tls": True,
            "use_ssl": False,
            "from": "backup@example.com",
            "to": ["ops@example.com"],
            "send_on_success": False,
            "send_on_warning": True,
            "send_on_error": True
        },
        
        # Sections - need to be converted
        "sections": []
    }
    
    # Convert sections from old to new format
    old_sections = old_config.get("sections", [])
    for section in old_sections:
        new_section = {
            "name": section.get("name", ""),
            "type": section.get("type", "directory"),
        }
        
        # Add type-specific fields
        if section.get("type") == "directory":
            new_section["path"] = section.get("path", "")
        elif section.get("type") == "database":
            # Database sections from old format (if they exist)
            new_section["db_type"] = section.get("db_type", "postgresql")
            new_section["port"] = section.get("port", "5432")
            new_section["db_dump_location"] = section.get("db_dump_location", "/tmp/databases")
            new_section["dump_format"] = section.get("dump_format", "sql")
            new_section["username"] = section.get("username", "")
            new_section["password"] = section.get("password", "")
        
        # Convert backup_type to intervals
        # Old format had "backup_type": "full" or "incremental"
        # New format has intervals for both full and incremental
        backup_type = section.get("backup_type", "full")
        
        if backup_type == "full":
            # Full backups only - use longer intervals
            new_section["full_backup_interval"] = "3mo"
            new_section["incremental_interval"] = "1d"
        else:
            # Incremental backups - use standard intervals
            new_section["full_backup_interval"] = "3mo"
            new_section["incremental_interval"] = "1d"
        
        new_config["sections"].append(new_section)
    
    # Write new config
    with open(new_config_path, 'w') as f:
        json.dump(new_config, f, indent=2)
    
    print(f"Successfully upgraded {old_config_path} to {new_config_path}")
    print(f"Converted {len(new_config['sections'])} sections")
    print("\nPlease review the new config file and adjust:")
    print("  - Email settings if you want notifications")
    print("  - SSH settings (host key checking, known_hosts)")
    print("  - Backup intervals in schedule and sections")
    print("  - Log file and status file paths")
    print("  - Retention settings (remove_older_than)")


def main():
    """Main entry point."""
    import argparse
    
    parser = argparse.ArgumentParser(
        description='Upgrade backup config from old format to new format'
    )
    parser.add_argument(
        '--input', '-i',
        default='config-full.json',
        help='Input config file (old format) [default: config-full.json]'
    )
    parser.add_argument(
        '--output', '-o',
        default='config-upgraded.json',
        help='Output config file (new format) [default: config-upgraded.json]'
    )
    parser.add_argument(
        '--force', '-f',
        action='store_true',
        help='Overwrite output file if it exists'
    )
    
    args = parser.parse_args()
    
    # Check if output file exists
    if os.path.exists(args.output) and not args.force:
        print(f"Error: {args.output} already exists. Use --force to overwrite.")
        sys.exit(1)
    
    upgrade_config(args.input, args.output)


if __name__ == '__main__':
    main()
