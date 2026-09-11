#!/bin/bash
set -euo pipefail

APP_NAME="humbackup"
DEFAULT_PREFIX="/opt/humbackup"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
if [ -n "${PREFIX+x}" ]; then
  PREFIX_ENV_SET=1
else
  PREFIX_ENV_SET=0
  PREFIX="$DEFAULT_PREFIX"
fi

if [ "$(id -u)" -ne 0 ]; then
  echo "This installer must be run as root (use sudo)."
  exit 1
fi

if [ "$PREFIX_ENV_SET" -eq 0 ]; then
  read -r -p "Install location [${DEFAULT_PREFIX}]: " USER_PREFIX || USER_PREFIX=""
  if [ -n "${USER_PREFIX:-}" ]; then
    PREFIX="${USER_PREFIX}"
  fi
fi

echo "Installing ${APP_NAME} to ${PREFIX}"

# --------------------------------------------------------------------------
# Upgrade detection. This has to happen before any file is copied, because the
# version of the installed system is read out of the backup.py we are about to
# replace.
# --------------------------------------------------------------------------
INSTALLED_VERSION=""
IS_UPGRADE=0
if [ "${PREFIX}" != "${SCRIPT_DIR}" ] && [ -f "${PREFIX}/backup.py" ]; then
  IS_UPGRADE=1
  INSTALLED_VERSION="$(sed -n 's/^VERSION[[:space:]]*=[[:space:]]*"\([^"]*\)".*/\1/p' "${PREFIX}/backup.py" | head -n1)"
  if [ -z "${INSTALLED_VERSION}" ]; then
    # 1.x before the VERSION constant was introduced.
    INSTALLED_VERSION="1.x (pre-versioning)"
  fi
  echo "Detected an existing Humbackup ${INSTALLED_VERSION} in ${PREFIX}"
elif [ -f "${PREFIX}/config.json" ] || [ -f "${PREFIX}/config-full.json" ]; then
  IS_UPGRADE=1
  echo "Detected an existing Humbackup configuration in ${PREFIX}"
else
  echo "No existing installation detected in ${PREFIX}; performing a fresh install."
fi

# Never upgrade underneath a running backup: it would swap the script out from
# under a live run and leave the state file describing work that never finished.
if [ "${IS_UPGRADE}" -eq 1 ]; then
  RUNNING=""
  if pgrep -x duplicity >/dev/null 2>&1; then
    RUNNING="duplicity"
  fi
  if pgrep -f -- "${PREFIX}/backup.py" >/dev/null 2>&1; then
    RUNNING="${RUNNING} backup.py"
  fi
  if [ -n "${RUNNING}" ]; then
    echo
    echo "ERROR: a backup appears to be running right now (${RUNNING# })."
    echo "Wait for it to finish and run this installer again."
    echo "  follow it with:  journalctl -u humbackup -f"
    exit 1
  fi
fi

# A second copy in another directory means two schedules over the same data.
for OTHER_DIR in /opt/humbackup /home/humbackup /usr/local/humbackup; do
  if [ "${OTHER_DIR}" != "${PREFIX}" ] && [ -f "${OTHER_DIR}/backup.py" ]; then
    echo "NOTE: another Humbackup installation exists at ${OTHER_DIR}."
    echo "      This installer only touches ${PREFIX}. Remove the other copy to avoid"
    echo "      two schedules backing up the same data."
  fi
done

if ! command -v apt-get >/dev/null 2>&1; then
  echo "This installer currently supports apt-get (Debian/Ubuntu)."
  exit 1
fi

apt-get update -y

BASE_PACKAGES=(python3 duplicity python3-ptyprocess python3-argh)
OPTIONAL_PACKAGES=()

# Each prompt can be preset in the environment so an upgrade can run unattended
# across a fleet. Without the guard, `read` hitting EOF under `set -e` would
# abort the installer halfway through.
if [ -z "${INSTALL_PG+x}" ]; then
  read -r -p "Install PostgreSQL client tools? [y/N] " INSTALL_PG || INSTALL_PG=""
fi
case "${INSTALL_PG:-N}" in
  y|Y|yes|YES) OPTIONAL_PACKAGES+=(postgresql-client) ;;
  *) ;;
esac

if [ -z "${INSTALL_MY+x}" ]; then
  read -r -p "Install MySQL client tools? [y/N] " INSTALL_MY || INSTALL_MY=""
fi
case "${INSTALL_MY:-N}" in
  y|Y|yes|YES) OPTIONAL_PACKAGES+=(mysql-client) ;;
  *) ;;
esac

echo "Installing base packages: ${BASE_PACKAGES[*]}"
apt-get install -y "${BASE_PACKAGES[@]}"

if [ ${#OPTIONAL_PACKAGES[@]} -gt 0 ]; then
  echo "Installing optional packages: ${OPTIONAL_PACKAGES[*]}"
  apt-get install -y "${OPTIONAL_PACKAGES[@]}"
fi

if ! command -v python3 >/dev/null 2>&1; then
  echo "Error: python3 is required but not found."
  exit 1
fi

if ! command -v duplicity >/dev/null 2>&1; then
  echo "Error: duplicity is required but not found."
  exit 1
fi

mkdir -p "${PREFIX}"

echo "Copying files to ${PREFIX}"
TEMP_CONFIG=""
TEMP_LOGS_DIR=""
if [ "${PREFIX}" != "${SCRIPT_DIR}" ]; then
  if [ -f "${PREFIX}/config.json" ]; then
    TEMP_CONFIG="$(mktemp)"
    cp "${PREFIX}/config.json" "${TEMP_CONFIG}"
  fi
  if [ -d "${PREFIX}/logs" ] || ls "${PREFIX}"/*.log >/dev/null 2>&1; then
    TEMP_LOGS_DIR="$(mktemp -d)"
    if [ -d "${PREFIX}/logs" ]; then
      cp -a "${PREFIX}/logs" "${TEMP_LOGS_DIR}/"
    fi
    for LOGFILE in "${PREFIX}"/*.log; do
      if [ -f "$LOGFILE" ]; then
        cp -a "$LOGFILE" "${TEMP_LOGS_DIR}/"
      fi
    done
  fi

  cp -a "${SCRIPT_DIR}"/* "${PREFIX}/"

  if [ -n "${TEMP_CONFIG}" ] && [ -f "${TEMP_CONFIG}" ]; then
    cp "${TEMP_CONFIG}" "${PREFIX}/config.json"
    rm -f "${TEMP_CONFIG}"
  fi
  if [ -n "${TEMP_LOGS_DIR}" ] && [ -d "${TEMP_LOGS_DIR}" ]; then
    if [ -d "${TEMP_LOGS_DIR}/logs" ]; then
      rm -rf "${PREFIX}/logs"
      cp -a "${TEMP_LOGS_DIR}/logs" "${PREFIX}/"
    fi
    for LOGFILE in "${TEMP_LOGS_DIR}"/*.log; do
      if [ -f "$LOGFILE" ]; then
        cp -a "$LOGFILE" "${PREFIX}/"
      fi
    done
    rm -rf "${TEMP_LOGS_DIR}"
  fi
else
  echo "Install prefix matches script directory; skipping file copy."
fi

chmod +x "${PREFIX}/backup.py"

# Humbackup 1.x kept its configuration in config-full.json.
if [ ! -f "${PREFIX}/config.json" ] && [ -f "${PREFIX}/config-full.json" ]; then
  echo "Found a 1.x config-full.json; adopting it as config.json"
  cp "${PREFIX}/config-full.json" "${PREFIX}/config.json"
fi

if [ ! -f "${PREFIX}/config.json" ]; then
  if [ -f "${PREFIX}/config.json.example" ]; then
    cp "${PREFIX}/config.json.example" "${PREFIX}/config.json"
  fi
fi

if [ -f "${PREFIX}/config.json" ]; then
  chmod 600 "${PREFIX}/config.json"
  echo
  echo "Migrating configuration to the current schema"
  echo "-------------------------------------------------------------"
  python3 "${PREFIX}/upgrade-config.py" --in-place --config "${PREFIX}/config.json" --prefix "${PREFIX}"
  echo "-------------------------------------------------------------"
  echo
fi

# --------------------------------------------------------------------------
# Clean up what older versions left behind.
# --------------------------------------------------------------------------
if [ "${IS_UPGRADE}" -eq 1 ]; then
  echo "Tidying up artefacts from the previous version"

  CURRENT_LOCK=""
  if [ -f "${PREFIX}/config.json" ]; then
    CURRENT_LOCK="$(python3 -c 'import json,sys;print(json.load(open(sys.argv[1])).get("lock_file",""))' "${PREFIX}/config.json" 2>/dev/null || true)"
  fi
  # The lock is an flock() in /run now, so a file left at an old path is inert -
  # but leaving it lying around invites somebody to misread it as a live lock.
  for OLD_LOCK in /var/backup.lock /tmp/backup.lock "${PREFIX}/backup.lock"; do
    if [ -f "${OLD_LOCK}" ] && [ "${OLD_LOCK}" != "${CURRENT_LOCK}" ]; then
      echo "  removing obsolete lock file ${OLD_LOCK}"
      rm -f "${OLD_LOCK}"
    fi
  done

  # 1.x shipped a separate restore script; it is now "backup.py restore".
  if [ -f "${PREFIX}/restore.py" ]; then
    mv "${PREFIX}/restore.py" "${PREFIX}/restore.py.obsolete"
    echo "  restore.py is from 1.x and is superseded by 'backup.py restore'"
    echo "  renamed it to restore.py.obsolete"
  fi

  # Older versions dropped run logs straight into the install directory.
  mkdir -p "${PREFIX}/logs"
  for STRAY_LOG in "${PREFIX}"/humbackup-*.log; do
    if [ -f "${STRAY_LOG}" ]; then
      mv "${STRAY_LOG}" "${PREFIX}/logs/" 2>/dev/null || true
      echo "  moved $(basename "${STRAY_LOG}") into logs/"
    fi
  done
fi

# 1.x was driven by cron. Leaving those entries in place alongside the systemd
# timer runs every backup twice.
CRON_MATCHES=""
for CRON_FILE in /etc/crontab /etc/cron.d/* /etc/cron.hourly/* /etc/cron.daily/*; do
  [ -f "${CRON_FILE}" ] || continue
  if grep -qsE "humbackup|backup\.py" "${CRON_FILE}"; then
    CRON_MATCHES="${CRON_MATCHES} ${CRON_FILE}"
  fi
done
if crontab -l 2>/dev/null | grep -qsE "humbackup|backup\.py"; then
  CRON_MATCHES="${CRON_MATCHES} (root crontab)"
fi

LOG_DIR="/var/log/humbackup"
echo "Creating log directory ${LOG_DIR}"
mkdir -p "${LOG_DIR}"
chmod 750 "${LOG_DIR}"

EXISTING_UNITS=0
if [ -f /etc/systemd/system/humbackup.service ] || [ -f /etc/systemd/system/humbackup.timer ]; then
  EXISTING_UNITS=1
fi

if [ "${EXISTING_UNITS}" -eq 1 ]; then
  echo "Existing systemd units detected; updating them to the current version."
  INSTALL_SYSTEMD="Y"
else
  if [ -z "${INSTALL_SYSTEMD+x}" ]; then
    read -r -p "Install systemd service/timer for nightly backups? [Y/n] " INSTALL_SYSTEMD || INSTALL_SYSTEMD="Y"
  fi
fi
case "${INSTALL_SYSTEMD:-Y}" in
  n|N|no|NO)
    echo "Skipping systemd setup."
    ;;
  *)
    if ! command -v systemctl >/dev/null 2>&1; then
      echo "systemd not detected (systemctl not found). Skipping systemd setup."
    else
      SERVICE_PATH="/etc/systemd/system/humbackup.service"
      TIMER_PATH="/etc/systemd/system/humbackup.timer"
      FAILURE_PATH="/etc/systemd/system/humbackup-failure@.service"
      echo "Writing systemd units to ${SERVICE_PATH}, ${TIMER_PATH} and ${FAILURE_PATH}"
      cat > "${SERVICE_PATH}" <<EOF
[Unit]
Description=Humbackup backup job
OnFailure=humbackup-failure@%n.service

[Service]
Type=oneshot
SyslogIdentifier=humbackup
ExecStart=${PREFIX}/backup.py --config ${PREFIX}/config.json backup
EOF
      cat > "${FAILURE_PATH}" <<EOF
[Unit]
Description=Humbackup failure notification for %i

[Service]
Type=oneshot
SyslogIdentifier=humbackup-failure
ExecStart=${PREFIX}/backup.py --config ${PREFIX}/config.json notify-failure %i
EOF
      cat > "${TIMER_PATH}" <<EOF
[Unit]
Description=Run humbackup nightly between 00:00 and 04:00

[Timer]
OnCalendar=*-*-* 00:00:00
RandomizedDelaySec=4h
Persistent=true

[Install]
WantedBy=timers.target
EOF
      systemctl daemon-reload
      systemctl enable humbackup.timer
      systemctl start humbackup.timer
      echo "systemd timer enabled. Check with: systemctl status humbackup.timer"
    fi
    ;;
esac

NEW_VERSION="$(sed -n 's/^VERSION[[:space:]]*=[[:space:]]*"\([^"]*\)".*/\1/p' "${PREFIX}/backup.py" | head -n1)"
printf '%s\n' "${NEW_VERSION}" > "${PREFIX}/.humbackup-version"

echo
if [ "${IS_UPGRADE}" -eq 1 ]; then
  echo "Upgrade complete: ${INSTALLED_VERSION:-previous version} -> ${NEW_VERSION}"
  echo "  - your configuration was migrated; the original is saved next to it as config.json.bak-*"
  echo "  - re-read any line above marked '!'"
else
  echo "Installation complete (version ${NEW_VERSION})."
  echo "Please edit ${PREFIX}/config.json as root and fill out your settings before running backups."
fi

if [ -n "${CRON_MATCHES}" ]; then
  echo
  echo "WARNING: Humbackup also appears in cron:"
  for CRON_HIT in ${CRON_MATCHES}; do
    echo "           ${CRON_HIT}"
  done
  echo "         Humbackup 3.x is scheduled by the systemd timer. Leaving these in place"
  echo "         will run every backup twice. Remove them unless you schedule with cron"
  echo "         on purpose - in which case update them to the fixed wrappers shipped here."
fi

echo
echo "Check the result with:"
echo "  sudo ${PREFIX}/backup.py --config ${PREFIX}/config.json status"
echo "(Humbackup runs as root: config.json is mode 600 and ${LOG_DIR} is root-only,"
echo " so the same command without sudo cannot read either.)"
