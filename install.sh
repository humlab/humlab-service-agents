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
  read -r -p "Install location [${DEFAULT_PREFIX}]: " USER_PREFIX
  if [ -n "${USER_PREFIX:-}" ]; then
    PREFIX="${USER_PREFIX}"
  fi
fi

echo "Installing ${APP_NAME} to ${PREFIX}"

if ! command -v apt-get >/dev/null 2>&1; then
  echo "This installer currently supports apt-get (Debian/Ubuntu)."
  exit 1
fi

apt-get update -y

BASE_PACKAGES=(python3 duplicity python3-ptyprocess python3-argh)
OPTIONAL_PACKAGES=()

read -r -p "Install PostgreSQL client tools? [y/N] " INSTALL_PG
case "${INSTALL_PG:-N}" in
  y|Y|yes|YES) OPTIONAL_PACKAGES+=(postgresql-client) ;;
  *) ;;
esac

read -r -p "Install MySQL client tools? [y/N] " INSTALL_MY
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

if [ ! -f "${PREFIX}/config.json" ]; then
  if [ -f "${PREFIX}/config.json.example" ]; then
    cp "${PREFIX}/config.json.example" "${PREFIX}/config.json"
  fi
fi

if [ -f "${PREFIX}/config.json" ]; then
  chmod 600 "${PREFIX}/config.json"
  python3 - <<PY
import json
import os

config_path = "${PREFIX}/config.json"
with open(config_path, "r", encoding="utf-8") as f:
    data = json.load(f)

lock_path = os.path.join("${PREFIX}", "backup.lock")
data["lock_file"] = lock_path

with open(config_path, "w", encoding="utf-8") as f:
    json.dump(data, f, indent=2, sort_keys=True)
PY
fi

read -r -p "Install systemd service/timer for nightly backups? [Y/n] " INSTALL_SYSTEMD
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
      echo "Writing systemd units to ${SERVICE_PATH} and ${TIMER_PATH}"
      cat > "${SERVICE_PATH}" <<EOF
[Unit]
Description=Humbackup backup job

[Service]
Type=oneshot
ExecStart=${PREFIX}/backup.py --config ${PREFIX}/config.json backup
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

echo "Installation complete."
echo "Please edit ${PREFIX}/config.json and fill out your settings before running backups."
