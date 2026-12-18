#!/usr/bin/env python3
"""Service registry, container inventory and SBOM scanning for one server.

  humlab-agents services [--auto]  Find services and register them (interactive;
                                   --auto: without asking, nightly)
  humlab-agents list               Show registered services and their containers
  humlab-agents edit               Rename or unregister services, picked by number
  humlab-agents inventory          Map running containers to services for Vector
  humlab-agents sbom [SERVICE...]  Scan images with syft, upload to Dependency-Track
  humlab-agents sbom --changed     Only what changed since the last scan (inventory starts it)
  humlab-agents render TPL ENV     Fill @NAME@ placeholders in TPL from ENV
  humlab-agents gpu-check          Exit 0 if nvidia-smi works here (install.sh)
  humlab-agents gpu-exporter       Serve NVIDIA GPU metrics on 127.0.0.1 for Vector
  humlab-agents hostinfo           Print OS, pending-reboot and backup metrics for Vector
  humlab-agents backup-status      Summarise humbackup's state for hostinfo (timer, root)
  humlab-agents backup-install --source DIR
                                   Install or upgrade humbackup from DIR (install.sh)
  humlab-agents backup --source DIR
                                   Backups: status, setup wizard, turn off (menu B)

Runs as root (from install.sh or systemd), except gpu-exporter, which runs as
an unprivileged dynamic user in humlab-gpu.service, and hostinfo, which Vector
runs as humlab-vector. Talks to a rootless Podman only as
the user who owns it, and runs syft unprivileged. Standard library only.
"""

import argparse
import configparser
import fcntl
import getpass
import glob
import gzip
import hashlib
import json
import os
import pwd
import re
import shutil
import socket
import stat
import subprocess
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.request
import uuid
from collections import Counter
from dataclasses import dataclass, field
from datetime import date, datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

CONF_DIR = Path(os.environ.get("HUMLAB_AGENTS_CONF", "/etc/humlab-agents"))
REGISTRY = CONF_DIR / "services.conf"
# Services that were declined or unregistered; automatic discovery skips them.
IGNORED = CONF_DIR / "ignored.conf"
INVENTORY = Path(os.environ.get("HUMLAB_INVENTORY", "/var/lib/humlab-agents/inventory.csv"))
BIN_DIR = Path(os.environ.get("HUMLAB_AGENTS_BIN", "/usr/local/lib/humlab-agents/bin"))
SCAN_USER = "humlab-sbom"
VECTOR_UNIT = "humlab-vector.service"
# What the SBOM runs uploaded to Dependency-Track: per project, the image it was
# scanned from and whether it is active. Next to it, the last BOM of each
# project, uploaded again to deactivate it (Dependency-Track takes isActive only
# with a BOM, and an empty one would throw away the project's triage).
SBOM_STATE = Path(os.environ.get("HUMLAB_SBOM_STATE", "/var/lib/humlab-agents/sbom-state.json"))
SBOM_DIR = SBOM_STATE.parent / "sbom"
SBOM_LOCK = SBOM_STATE.parent / "sbom.lock"
SBOM_CHANGED_UNIT = "humlab-sbom-changed.service"
DT_KEY_FILE = CONF_DIR / "secrets" / "dtrack.apikey"
# A container's project is deactivated after it has not been running for this
# long, so a restart or a redeploy does not flip it off and on.
SBOM_RETIRE_AFTER = 30 * 60
# After a failed scan or upload, the same image is tried again by --changed runs
# only after this long (the daily run always tries).
SBOM_RETRY_AFTER = 3 * 3600

COMPOSE_FILES = ("compose.yaml", "compose.yml", "docker-compose.yaml", "docker-compose.yml")
DEFAULT_ROOTS = ("/srv", "/home", "/data", "/data-spinn", "/opt")
SKIP_DIRS = {".git", ".cache", ".local", ".config", "node_modules", "venv", ".venv",
             "__pycache__", "site-packages", "overlay", "overlay-containers", "volumes"}
SEARCH_DEPTH = 4

# Containers started by a systemd unit (quadlet, or podman generate systemd)
# carry this label. The unit's source file leads to the project directory.
SYSTEMD_UNIT_LABEL = "PODMAN_SYSTEMD_UNIT"
WORKING_DIR_LABEL = "com.docker.compose.project.working_dir"
PROJECT_MARKERS = (".git", ".env") + COMPOSE_FILES
SYSTEM_PATHS = ("/etc/", "/run/", "/var/run/", "/proc/", "/sys/", "/dev/", "/tmp/", "/usr/")

NAME_RE = re.compile(r"^[a-z0-9][a-z0-9._-]*$")
# Compose project names, as Compose itself restricts them.
PROJECT_RE = re.compile(r"^[a-z0-9][a-z0-9_-]*$")
CONTROL_CHARS = re.compile(r"[\x00-\x1f\x7f]")
# Most a user-controlled file is read for, and how many drop-ins of a unit.
MAX_USER_FILE = 1 << 20
MAX_DROPINS = 50

# Names Docker and Podman make up for a container started without --name
# (adjective_surname). They change whenever the container is recreated.
GENERATED_NAME = re.compile(
    r"^(admiring|adoring|affectionate|agitated|amazing|angry|awesome|beautiful|blissful|bold|"
    r"boring|brave|busy|charming|clever|compassionate|competent|condescending|confident|cool|"
    r"cranky|crazy|dazzling|determined|distracted|dreamy|eager|ecstatic|elastic|elated|elegant|"
    r"eloquent|epic|exciting|fervent|festive|flamboyant|focused|friendly|frosty|funny|gallant|"
    r"gifted|goofy|gracious|great|happy|hardcore|heuristic|hopeful|hungry|infallible|inspiring|"
    r"intelligent|interesting|jolly|jovial|keen|kind|laughing|loving|lucid|magical|modest|musing|"
    r"mystifying|naughty|nervous|nice|nifty|nostalgic|objective|optimistic|peaceful|pedantic|"
    r"pensive|practical|priceless|quirky|quizzical|recursing|relaxed|reverent|romantic|sad|"
    r"serene|sharp|silly|sleepy|stoic|strange|stupefied|suspicious|sweet|tender|thirsty|"
    r"trusting|unruffled|upbeat|vibrant|vigilant|vigorous|wizardly|wonderful|xenodochial|"
    r"youthful|zealous|zen)_[a-z]+$")
SAFE_PATH = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"


def _stderr_is_journal() -> bool:
    try:
        dev, ino = os.environ["JOURNAL_STREAM"].split(":")
        st = os.fstat(2)
        return (st.st_dev, st.st_ino) == (int(dev), int(ino))
    except (KeyError, ValueError, OSError):
        return False


# Under systemd, a <N> prefix sets the journal priority: errors and warnings
# then reach blackbox, which only receives host logs of warning and worse.
JOURNAL = _stderr_is_journal()


def log(msg: str) -> None:
    prefix = ""
    if JOURNAL:
        prefix = "<3>" if msg.startswith("ERROR") else "<4>" if msg.startswith("WARNING") else ""
    print(prefix + msg, file=sys.stderr, flush=True)


def read_user_file(path: str, limit: int = MAX_USER_FILE) -> str:
    """Text of a file that a user controls, read as root. Refuses symlinks, FIFOs,
    devices (a symlink to /dev/zero) and anything but a regular file, and reads
    at most limit bytes. Raises OSError for what it refuses."""
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise OSError(f"{path} is not a regular file")
        with os.fdopen(fd, "rb", closefd=False) as f:
            return f.read(limit).decode(errors="replace")
    finally:
        os.close(fd)


# ---------------------------------------------------------------- registry

@dataclass
class Service:
    name: str
    deployment: str            # quadlet | compose | container
    runtime: str               # podman | docker
    owner: str                 # user whose runtime holds the containers (root for docker)
    path: str                  # quadlet: the user's home, or the project directory its
                               # units come from; compose: the project directory;
                               # container: ''
    project: str = ""          # compose project name, when it differs from the directory name
    container: str = ""        # container: the container's name
    last_seen: str = ""        # date it last had running containers (YYYY-MM-DD)
    containers: list = field(default_factory=list)

    @property
    def key(self) -> str:
        """What the service is, independent of its name (for ignored.conf)."""
        if self.deployment == "container":
            return f"container {self.runtime} {self.owner} {self.container}"
        if self.deployment == "quadlet":
            return f"quadlet {self.owner} {os.path.realpath(self.path)}"
        return f"compose {self.runtime} {self.owner} {os.path.realpath(self.path)}"

    @property
    def compose_project(self) -> str:
        return self.project or compose_project_name(self.path)

    def matches(self, labels: dict, name_fallback: bool = True) -> bool:
        """True if a compose container (by its labels) belongs to this service:
        by its working directory, or (if name_fallback) by compose project name
        when it has none (older podman-compose). A working directory that no
        longer exists matches nothing: many projects share a name like "docker"."""
        wd = labels.get(WORKING_DIR_LABEL)
        if wd:
            return same_path(wd, self.path)
        return name_fallback and labels.get("com.docker.compose.project") == self.compose_project


def compose_project_name(path: str) -> str:
    # Docker Compose's default: the directory name, lowercased, [a-z0-9_-] only.
    return re.sub(r"[^a-z0-9_-]", "", os.path.basename(os.path.normpath(path)).lower())


def same_path(a: str, b: str) -> bool:
    return os.path.realpath(a) == os.path.realpath(b)


def is_under(path: str, parent: str) -> bool:
    path, parent = os.path.realpath(path), os.path.realpath(parent)
    return path == parent or path.startswith(parent.rstrip("/") + "/")


def load_registry() -> list:
    cp = configparser.ConfigParser(interpolation=None)
    cp.read(REGISTRY)
    services = []
    for name in cp.sections():
        if not NAME_RE.match(name):
            log(f"WARNING: {REGISTRY}: ignoring service with invalid name {name!r}")
            continue
        s = cp[name]
        services.append(Service(name=name, deployment=s.get("deployment", "compose"),
                                runtime=s.get("runtime", "podman"), owner=s.get("owner", "root"),
                                path=s.get("path", ""), project=s.get("project", ""),
                                container=s.get("container", ""), last_seen=s.get("last_seen", "")))
    return services


def save_registry(services: list) -> None:
    cp = configparser.ConfigParser(interpolation=None)
    for s in sorted(services, key=lambda s: s.name):
        # Names and values come from container labels, which any user with a
        # rootless Podman controls. A newline would add sections to this file.
        if not NAME_RE.match(s.name) or any(CONTROL_CHARS.search(v) for v in
                                            (s.deployment, s.runtime, s.owner, s.path, s.project, s.container)):
            log(f"WARNING: not registering service {s.name!r}: its name or settings contain unusable characters")
            continue
        cp[s.name] = {"deployment": s.deployment, "runtime": s.runtime, "owner": s.owner, "path": s.path}
        if s.project and s.project != compose_project_name(s.path):
            cp[s.name]["project"] = s.project
        if s.container:
            cp[s.name]["container"] = s.container
        if s.last_seen:
            cp[s.name]["last_seen"] = s.last_seen
    REGISTRY.parent.mkdir(parents=True, exist_ok=True)
    tmp = REGISTRY.with_suffix(".tmp")
    with open(tmp, "w") as f:
        f.write("# Services monitored on this server. Written by 'humlab-agents services';\n"
                "# safe to edit by hand. The section name is the service name used in\n"
                "# OpenSearch (service.name), Prometheus (service) and Dependency-Track.\n\n")
        cp.write(f)
    os.chmod(tmp, 0o644)
    os.replace(tmp, REGISTRY)


def load_ignored() -> dict:
    """Service key -> comment, from ignored.conf."""
    ignored = {}
    try:
        for line in IGNORED.read_text().splitlines():
            key, _, comment = line.partition("#")
            if key.strip():
                ignored[key.strip()] = comment.strip()
    except OSError:
        pass
    return ignored


def save_ignored(ignored: dict) -> None:
    lines = ["# Services that automatic discovery leaves alone: declined, or unregistered",
             "# by hand. Delete a line to have it offered again. Written by humlab-agents.", ""]
    lines += [f"{k}  # {c}" if c else k for k, c in sorted(ignored.items())
              if not CONTROL_CHARS.search(k + c)]
    IGNORED.parent.mkdir(parents=True, exist_ok=True)
    tmp = IGNORED.with_suffix(".tmp")
    tmp.write_text("\n".join(lines) + "\n")
    os.chmod(tmp, 0o644)
    os.replace(tmp, IGNORED)


def ignore(ignored: dict, s: Service, why: str) -> None:
    ignored[s.key] = f"{s.name}, {why} {date.today().isoformat()}"


# ---------------------------------------------------------------- runtimes

def run_as(owner: str, argv: list, env: dict = None, timeout: int = 120,
           user_session: bool = True) -> subprocess.CompletedProcess:
    """Run argv as owner, with the environment a rootless Podman expects.

    user_session=False is for commands that need no runtime directory
    (/run/user/<uid>), such as syft as SCAN_USER, a system user without lingering.

    Uses setuid/setgid directly rather than runuser, so frequent calls don't
    open a PAM session (and an auth.log line) each time.
    """
    pw = pwd.getpwnam(owner)
    full_env = {"PATH": SAFE_PATH, "LANG": "C.UTF-8", "HOME": pw.pw_dir,
                "USER": owner, "LOGNAME": owner}
    kwargs = {}
    if pw.pw_uid != 0 and user_session:
        runtime_dir = f"/run/user/{pw.pw_uid}"
        if not os.path.isdir(runtime_dir):
            raise RuntimeError(f"{runtime_dir} does not exist; enable lingering: loginctl enable-linger {owner}")
        full_env["XDG_RUNTIME_DIR"] = runtime_dir
    if pw.pw_uid != os.getuid():
        kwargs = {"user": pw.pw_uid, "group": pw.pw_gid,
                  "extra_groups": os.getgrouplist(owner, pw.pw_gid)}
    full_env.update(env or {})
    # No stdin and a session of its own: the command must not read what the
    # admin types at the terminal, or share its session.
    return subprocess.run(argv, env=full_env, cwd="/", capture_output=True, text=True,
                          timeout=timeout, check=True, stdin=subprocess.DEVNULL,
                          start_new_session=True, **kwargs)


def list_containers(runtime: str, owner: str) -> list:
    """Running containers as dicts: id, name, image, image_id, labels."""
    if runtime == "podman":
        out = run_as(owner, ["podman", "ps", "--format", "json"]).stdout
        return [{"id": c["Id"], "name": (c.get("Names") or [c["Id"][:12]])[0], "image": c.get("Image", ""),
                 "image_id": c.get("ImageID", ""), "labels": c.get("Labels") or {},
                 "infra": bool(c.get("IsInfra"))}
                for c in json.loads(out or "[]")]
    ids = run_as(owner, ["docker", "ps", "-q", "--no-trunc"]).stdout.split()
    if not ids:
        return []
    return [{"id": c["Id"], "name": c["Name"].lstrip("/"), "image": c["Config"].get("Image", ""),
             "image_id": c.get("Image", ""), "labels": c["Config"].get("Labels") or {}}
            for c in json.loads(run_as(owner, ["docker", "inspect", *ids]).stdout)]


def attach_containers(services: list, listed: dict = None, failed: set = None) -> None:
    """Fill each service's .containers from its runtime, or from listed
    ((runtime, owner) -> containers, see running_containers) when given.
    Each (runtime, owner) whose containers cannot be listed is added to failed.

    Compose services claim containers by their compose labels. A quadlet
    service claims the containers whose systemd unit comes from its directory
    (the most specific one wins). A quadlet service for a whole user (path is
    the user's home) also owns every other container in that user's Podman;
    otherwise a user's only quadlet service owns the containers that no unit
    started, such as containers its own services start through the Podman API.
    """
    groups = {}
    for s in services:
        s.containers = []
        groups.setdefault((s.runtime, s.owner), []).append(s)
    for (runtime, owner), group in groups.items():
        if listed is not None:
            containers = listed.get((runtime, owner), [])
        else:
            try:
                containers = list_containers(runtime, owner)
            except (RuntimeError, KeyError, subprocess.SubprocessError, OSError, ValueError) as e:
                detail = getattr(e, "stderr", "") or e
                log(f"WARNING: cannot list {runtime} containers for {owner}: {str(detail).strip()}")
                if failed is not None:
                    failed.add((runtime, owner))
                continue
        compose = [s for s in group if s.deployment == "compose"]
        quadlet = [s for s in group if s.deployment == "quadlet"]
        by_name = {s.container: s for s in group if s.deployment == "container"}
        projects = systemd_projects(owner, containers) if runtime == "podman" and quadlet else {}
        home = pwd.getpwnam(owner).pw_dir if quadlet else ""
        whole_user = next((s for s in quadlet if same_path(s.path, home)), None)
        # A service whose directory has running containers owns just those; the
        # project-name fallback is for services registered by name.
        live_dirs = {os.path.realpath(wd) for c in containers
                     if (wd := c["labels"].get(WORKING_DIR_LABEL)) and os.path.isdir(wd)}
        for c in containers:
            owner_svc = by_name.get(c["name"]) or next(
                (s for s in compose if s.matches(c["labels"], os.path.realpath(s.path) not in live_dirs)), None)
            project = projects.get(c["id"], "")
            if owner_svc is None and project:
                owner_svc = max((s for s in quadlet if is_under(project, s.path)),
                                key=lambda s: len(os.path.realpath(s.path)), default=None)
            if owner_svc is None and whole_user:
                owner_svc = whole_user
            if owner_svc is None and not project and len(quadlet) == 1:
                owner_svc = quadlet[0]
            if owner_svc:
                owner_svc.containers.append(c)


# ---------------------------------------------------------------- systemd units

def unit_sources(owner: str, units: list) -> dict:
    """unit -> the file it was generated from (a quadlet), or else its unit file."""
    if not units:
        return {}
    argv = ["systemctl", *([] if owner == "root" else ["--user"]), "show",
            "-p", "Id", "-p", "SourcePath", "-p", "FragmentPath", "--", *units]
    sources = {}
    for block in run_as(owner, argv).stdout.split("\n\n"):
        props = dict(line.split("=", 1) for line in block.splitlines() if "=" in line)
        if props.get("Id"):
            sources[props["Id"]] = props.get("SourcePath") or props.get("FragmentPath") or ""
    return sources


def in_unit_dir(path: str) -> bool:
    """True for files in the directories systemd and quadlet read units from."""
    return (path.startswith(("/etc/", "/usr/", "/run/"))
            or "/.config/containers/systemd/" in path or "/.config/systemd/user/" in path)


def host_paths(unit_file: str, owner: str) -> list:
    """Host paths a quadlet loads or mounts (EnvironmentFile=, Volume=, Mount=), drop-ins included."""
    pw = pwd.getpwnam(owner)
    paths = []
    for f in [unit_file] + sorted(glob.glob(glob.escape(unit_file) + ".d/*.conf"))[:MAX_DROPINS]:
        try:
            lines = read_user_file(f).splitlines()
        except OSError:
            continue
        for line in lines:
            key, _, value = line.strip().partition("=")
            if key == "EnvironmentFile":
                found = [value.lstrip("-")]
            elif key == "Volume":
                found = [value.split(":", 1)[0]]
            elif key == "Mount":
                found = [kv.split("=", 1)[1] for kv in value.split(",") if kv.startswith(("source=", "src="))]
            else:
                continue
            for p in found:
                p = p.strip().replace("%h", pw.pw_dir).replace("%U", str(pw.pw_uid))
                if p.startswith("/") and "%" not in p and not p.startswith(SYSTEM_PATHS):
                    paths.append(os.path.normpath(p))
    return paths


def project_root(path: str) -> str:
    """Nearest directory at or above path that holds .git, .env or a compose file."""
    d = os.path.realpath(path if os.path.isdir(path) else os.path.dirname(path))
    while d != "/":
        if any(os.path.exists(os.path.join(d, m)) for m in PROJECT_MARKERS):
            return d
        d = os.path.dirname(d)
    return ""


def unit_project(source: str, owner: str) -> str:
    """The project directory a unit comes from, or '' when it cannot be told.

    A unit file that lives in a project (usually a quadlet symlinked into
    ~/.config/containers/systemd) belongs to that project. A copied or
    generated quadlet belongs to the project most of its env files and
    mounts point into.
    """
    if not source:
        return ""
    real = os.path.realpath(source)
    if not in_unit_dir(real):
        return project_root(real) or os.path.dirname(real)
    votes = Counter(r for r in map(project_root, host_paths(real, owner)) if r)
    return votes.most_common(1)[0][0] if votes else ""


def systemd_projects(owner: str, containers: list) -> dict:
    """container id -> project directory, for containers a systemd unit started."""
    units = sorted({c["labels"].get(SYSTEMD_UNIT_LABEL) for c in containers} - {None, ""})
    try:
        sources = unit_sources(owner, units)
    except (RuntimeError, KeyError, subprocess.SubprocessError, OSError) as e:
        log(f"WARNING: cannot read systemd units for {owner}: {str(getattr(e, 'stderr', '') or e).strip()}")
        return {}
    projects = {u: unit_project(sources.get(u, ""), owner) for u in units}
    return {c["id"]: projects.get(c["labels"].get(SYSTEMD_UNIT_LABEL), "") for c in containers}


# ---------------------------------------------------------------- inventory

def cmd_inventory(args) -> int:
    services = load_registry()
    failed = set()
    attach_containers(services, failed=failed)
    write_inventory(services, reload=not args.no_reload)
    if not getattr(args, "no_trigger", False):
        trigger_sbom(services, failed)
    return 0


def trigger_sbom(services: list, failed: set) -> None:
    """Start a quick SBOM run (sbom --changed) when Dependency-Track is behind what
    runs here: an image changed, a container is new, or one stopped. Without a
    Dependency-Track key there is nothing to do."""
    if not DT_KEY_FILE.is_file():
        return
    try:
        state = load_sbom_state()
    except (OSError, ValueError) as e:
        log(f"WARNING: cannot read {SBOM_STATE}: {e}")
        return
    plan = sbom_plan(state, sbom_current(services), failed, time.time(), changed_only=True)
    if any(plan.values()):
        log("Dependency-Track is behind the running containers ("
            + ", ".join(f"{len(v)} to {k}" for k, v in plan.items() if v) + "); starting " + SBOM_CHANGED_UNIT)
        subprocess.run(["systemctl", "start", "--no-block", SBOM_CHANGED_UNIT], check=False)


def write_inventory(services: list, reload: bool) -> None:
    # owner_uid: Vector accepts a registered container's journal lines only from
    # this user's runtime (anyone can run conmon and claim a container id).
    lines = ["container_id,container_name,service,image,owner_uid"]
    for s in services:
        try:
            uid = str(pwd.getpwnam(s.owner).pw_uid)
        except KeyError:
            uid = ""
        for c in s.containers:
            lines.append(",".join(csv_field(v) for v in (c["id"], c["name"], s.name, c["image"], uid)))
    content = "\n".join([lines[0]] + sorted(lines[1:])) + "\n"
    if INVENTORY.exists() and INVENTORY.read_text() == content:
        return
    INVENTORY.parent.mkdir(parents=True, exist_ok=True)
    tmp = INVENTORY.with_suffix(".tmp")
    tmp.write_text(content)
    os.chmod(tmp, 0o644)
    os.replace(tmp, INVENTORY)
    log(f"Inventory updated: {len(lines) - 1} containers")
    if reload:
        # Vector re-reads enrichment tables on reload (SIGHUP).
        subprocess.run(["systemctl", "try-reload-or-restart", VECTOR_UNIT], check=False)


def csv_field(value: str) -> str:
    value = str(value)
    if any(ch in value for ch in ',"\n'):
        return '"' + value.replace('"', '""') + '"'
    return value


# ---------------------------------------------------------------- SBOM

class DependencyTrack:
    def __init__(self, url: str, api_key: str):
        self.url = url.rstrip("/")
        self.api_key = api_key

    def upload(self, name: str, version: str, bom: dict, tags: list, parent: tuple = None,
               active: bool = None, create: bool = True) -> None:
        """Upload a BOM, creating the project (under parent) if needed and create.
        active, when given, makes the project active or inactive: Dependency-Track
        leaves inactive projects out of its totals and its collections' sums.

        Multipart rather than Base64 in JSON, which Dependency-Track refuses above
        20 MB (a large image's BOM). Needs the API key permissions BOM_UPLOAD and
        PROJECT_CREATION_UPLOAD.
        """
        fields = {"projectName": name, "projectVersion": version, "autoCreate": "true" if create else "false"}
        if tags:
            fields["projectTags"] = ",".join(tags)
        if parent:
            fields["parentName"], fields["parentVersion"] = parent
        if active is not None:
            fields["isActive"] = "true" if active else "false"
        boundary = "humlab-" + uuid.uuid4().hex
        parts = [f'--{boundary}\r\nContent-Disposition: form-data; name="{k}"\r\n\r\n{v}\r\n'.encode()
                 for k, v in fields.items()]
        parts.append(f'--{boundary}\r\nContent-Disposition: form-data; name="bom"; filename="bom.json"\r\n'
                     f'Content-Type: application/json\r\n\r\n'.encode() + json.dumps(bom).encode() + b"\r\n")
        body = b"".join(parts) + f"--{boundary}--\r\n".encode()
        req = urllib.request.Request(f"{self.url}/api/v1/bom", data=body, method="POST",
                                     headers={"X-Api-Key": self.api_key,
                                              "Content-Type": f"multipart/form-data; boundary={boundary}",
                                              "Accept": "application/json"})
        try:
            with urllib.request.urlopen(req, timeout=300) as r:
                r.read()
        except urllib.error.HTTPError as e:
            raise RuntimeError(f"HTTP {e.code}: {e.read().decode(errors='replace')[:300]}") from None


EMPTY_BOM = {"bomFormat": "CycloneDX", "specVersion": "1.5", "version": 1, "components": []}


def split_image_ref(ref: str) -> tuple:
    """'docker.io/library/nginx:1.27' -> ('docker.io/library/nginx', '1.27')."""
    if "@" in ref:
        name, digest = ref.split("@", 1)
        return name, digest
    last = ref.rsplit("/", 1)[-1]
    if ":" in last:
        name, tag = ref.rsplit(":", 1)
        return name, tag
    return ref, "latest"


def sbom_project_name(c: dict, svc: Service) -> str:
    """The container's project name under its service in Dependency-Track: its
    own name when a systemd unit, compose file or registration keeps that name
    stable, else its image's. Containers created on demand (e.g. one per user
    session) get new names all the time and would leave a project behind each."""
    labels = c["labels"]
    if svc.deployment == "container" or labels.get(SYSTEMD_UNIT_LABEL) or labels.get("com.docker.compose.project"):
        return c["name"]
    return "image-" + split_image_ref(c["image"])[0].rsplit("/", 1)[-1]


def scan_image(svc: Service, container: dict) -> dict:
    """Save the container's image to a tar and run syft on it, both unprivileged
    where possible: a rootless Podman image is saved and scanned as its owner;
    docker and rootful Podman images are saved as root and scanned as SCAN_USER.

    The scanner never gets a directory that root writes into. Root-run saves go
    to a directory only root can write to; the finished archive is handed over
    with a chown that does not follow symlinks, and the scanner gets its own
    work directory below it.
    """
    rootless = svc.runtime == "podman" and svc.owner != "root"
    scanner = pwd.getpwnam(svc.owner if rootless else SCAN_USER)
    tmp = tempfile.mkdtemp(prefix="humlab-sbom-", dir="/var/tmp")
    try:
        archive = os.path.join(tmp, "image.tar")
        if rootless:
            # The owner saves and scans in its own directory; root only removes it.
            os.chown(tmp, scanner.pw_uid, scanner.pw_gid)
            work = tmp
        else:
            # Root-owned and not writable by the scanner, which can only traverse it.
            os.chmod(tmp, 0o711)
            work = os.path.join(tmp, "work")
            os.mkdir(work, 0o700)
            os.chown(work, scanner.pw_uid, scanner.pw_gid, follow_symlinks=False)
        run_as(svc.owner if rootless else "root",
               [svc.runtime, "image", "save", "-o", archive, container["image_id"] or container["image"]],
               env={"TMPDIR": tmp}, timeout=3600)
        if not rootless:
            if not stat.S_ISREG(os.lstat(archive).st_mode):
                raise RuntimeError(f"{archive} is not a regular file")
            os.chown(archive, scanner.pw_uid, scanner.pw_gid, follow_symlinks=False)
        name, version = split_image_ref(container["image"])
        out = run_as(scanner.pw_name,
                     [str(BIN_DIR / "syft"), "-q", f"docker-archive:{archive}", "-o", "cyclonedx-json",
                      "--source-name", name, "--source-version", version],
                     env={"SYFT_CHECK_FOR_APP_UPDATE": "false", "XDG_CACHE_HOME": work, "TMPDIR": work},
                     timeout=3600, user_session=False).stdout
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
    bom = json.loads(out)
    sanitize_licenses(bom)
    return bom


def sanitize_licenses(bom: dict) -> None:
    """Reduce each component's licenses to one expression Dependency-Track accepts;
    drop broken ones and invalid URLs."""
    url_pattern = re.compile(r"^(https?|ftp)://[^\s/$.?#].[^\s]*$")
    for component in bom.get("components", []):
        if "licenses" not in component:
            continue
        valid = None
        for lic in component["licenses"]:
            if not isinstance(lic, dict):
                continue
            if isinstance(lic.get("expression"), str):
                valid = {"expression": lic["expression"]}
                break
            obj = lic.get("license")
            if isinstance(obj, dict):
                if "id" in obj or "name" in obj:
                    valid = {"expression": obj.get("id") or obj["name"]}
                    break
                if "url" in obj and not url_pattern.match(obj["url"]):
                    obj.pop("url", None)
        if valid:
            component["licenses"] = [valid]
        else:
            component.pop("licenses", None)


def load_sbom_state() -> dict:
    """project ("<service>/<child>") -> what was last uploaded to it:
    service, runtime, owner, image (id, or name when there is no id), active,
    uploaded (time), missing_since (time it was first found not running),
    failed_image and retry_at (after a failed scan or upload)."""
    if not SBOM_STATE.exists():
        return {}
    data = json.loads(SBOM_STATE.read_text())
    projects = data.get("projects") if isinstance(data, dict) else None
    if not isinstance(projects, dict):
        raise ValueError("no 'projects' object")
    return projects


def save_sbom_state(state: dict) -> None:
    SBOM_STATE.parent.mkdir(parents=True, exist_ok=True)
    tmp = SBOM_STATE.with_name(SBOM_STATE.name + ".tmp")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as f:
        json.dump({"projects": state}, f, indent=1, sort_keys=True)
    os.replace(tmp, SBOM_STATE)


def bom_path(project: str) -> Path:
    return SBOM_DIR / (hashlib.sha256(project.encode()).hexdigest() + ".json.gz")


def save_bom(project: str, bom: dict) -> None:
    SBOM_DIR.mkdir(mode=0o700, parents=True, exist_ok=True)
    path = bom_path(project)
    tmp = path.with_name(path.name + ".tmp")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "wb") as raw, gzip.GzipFile(fileobj=raw, mode="wb") as f:
        f.write(json.dumps(bom).encode())
    os.replace(tmp, path)


def load_bom(project: str):
    try:
        with gzip.open(bom_path(project), "rb") as f:
            return json.loads(f.read())
    except (OSError, ValueError, EOFError):
        return None


def sbom_current(services: list) -> dict:
    """project -> what runs for it now: service, child, runtime, owner, image,
    and a container to scan. Containers grouped under one image project
    (image-<name>) may run different tags; the smallest image id is taken, so
    the choice does not change from run to run."""
    current = {}
    for svc in services:
        for c in svc.containers:
            child = sbom_project_name(c, svc)
            key = f"{svc.name}/{child}"
            image = c.get("image_id") or c.get("image") or ""
            if key not in current or image < current[key]["image"]:
                current[key] = {"service": svc.name, "child": child, "runtime": svc.runtime,
                                "owner": svc.owner, "image": image, "container": c, "svc": svc}
    return current


def sbom_plan(state: dict, current: dict, failed: set, now: float,
              changed_only: bool = False, services: list = None) -> dict:
    """What a run has to do, as lists of projects:
      scan     scan and upload (with changed_only: only new or changed images, or
               projects that are inactive; an image that failed is retried after
               SBOM_RETRY_AFTER)
      back     running again before it was deactivated (clears missing_since)
      missing  active but not running: note the time, deactivate later
      retire   not running for SBOM_RETIRE_AFTER: deactivate
    Projects of a runtime that could not be listed (failed) are left alone, and
    with services (a run for some services only) nothing is deactivated."""
    def due(key, cur):
        st = state.get(key)
        if not changed_only:
            return True
        if st and st.get("failed_image") == cur["image"] and now < st.get("retry_at", 0):
            return False
        return not st or not st.get("active") or st.get("image") != cur["image"]

    plan = {"scan": [], "back": [], "missing": [], "retire": []}
    for key, cur in sorted(current.items()):
        if services is not None and cur["service"] not in services:
            continue
        if due(key, cur):
            plan["scan"].append(key)
        elif state.get(key, {}).get("missing_since"):
            plan["back"].append(key)
    if services is not None:
        return plan
    for key, st in sorted(state.items()):
        if key in current or not st.get("active") or (st.get("runtime"), st.get("owner")) in failed:
            continue
        since = st.get("missing_since")
        if not since:
            plan["missing"].append(key)
        elif now - since >= SBOM_RETIRE_AFTER and not (changed_only and now < st.get("retry_at", 0)):
            plan["retire"].append(key)
    return plan


def cmd_sbom(args) -> int:
    host = os.environ.get("HOST_NAME") or os.uname().nodename.split(".")[0]
    dt_url = os.environ.get("DT_URL")
    key_file = Path(os.environ.get("DT_API_KEY_FILE", DT_KEY_FILE))
    if not dt_url or not key_file.is_file():
        log(f"ERROR: DT_URL must be set and {key_file} must exist")
        return 2
    dt = DependencyTrack(dt_url, key_file.read_text().strip())

    # One run at a time: the state file and the projects are shared. A quick
    # run gives way (inventory starts another while anything is still due); the
    # daily run waits.
    SBOM_LOCK.parent.mkdir(parents=True, exist_ok=True)
    lock = open(SBOM_LOCK, "a")
    try:
        fcntl.flock(lock, fcntl.LOCK_EX | (fcntl.LOCK_NB if args.changed else 0))
    except BlockingIOError:
        lock.close()
        log("Another SBOM run is in progress; leaving it to that one")
        return 0
    with lock:
        return sbom_run(args, dt, host)


def sbom_run(args, dt, host: str) -> int:
    try:
        state = load_sbom_state()
    except (OSError, ValueError) as e:
        log(f"WARNING: {SBOM_STATE} is unreadable ({e}); starting from scratch")
        state = {}
    services = load_registry()
    if args.service:
        services = [s for s in services if s.name in args.service]
    failed = set()
    attach_containers(services, failed=failed)
    for svc in services:
        if not args.changed and not svc.containers and (svc.runtime, svc.owner) not in failed:
            log(f"{svc.name}: no running containers")
    current = sbom_current(services)
    now = time.time()
    plan = sbom_plan(state, current, failed, now, changed_only=args.changed,
                     services=[s.name for s in services] if args.service else None)
    failures = 0

    for key in plan["back"]:
        state[key].pop("missing_since", None)
        log(f"{key}: running again")
    for key in plan["missing"]:
        state[key]["missing_since"] = now
        for k in ("failed_image", "retry_at"):
            state[key].pop(k, None)
        log(f"{key}: not running; deactivated in Dependency-Track if it stays down "
            f"{SBOM_RETIRE_AFTER // 60} minutes")
    if plan["back"] or plan["missing"]:
        save_sbom_state(state)

    # Project tree: <service> @ <host>  ->  <service>/<container> @ <host>
    # (<service>/image-<name> for containers without a stable name).
    # Blackbox turns projects tagged "service" into collections that add up
    # their active containers; a collection takes no BOM, but it exists, so go on.
    boms = {}
    parents_ok = {}
    for key in plan["scan"]:
        cur = current[key]
        svc, c = cur["svc"], cur["container"]
        if svc.name not in parents_ok:
            try:
                dt.upload(svc.name, host, EMPTY_BOM, [host, svc.name, "service"])
                parents_ok[svc.name] = True
            except (RuntimeError, OSError) as e:
                parents_ok[svc.name] = "collection project" in str(e)
                if not parents_ok[svc.name]:
                    log(f"ERROR: {svc.name}: cannot create parent project: {e}")
        entry = state.setdefault(key, {"active": False})
        entry.update(service=cur["service"], runtime=cur["runtime"], owner=cur["owner"])
        try:
            if not parents_ok[svc.name]:
                raise RuntimeError("no parent project")
            if cur["image"] not in boms:
                log(f"{svc.name}: scanning {c['image']}")
                boms[cur["image"]] = scan_image(svc, c)
            bom = boms[cur["image"]]
            dt.upload(key, host, bom, [host, svc.name], parent=(svc.name, host), active=True)
            save_bom(key, bom)
            entry.update(image=cur["image"], active=True, uploaded=now)
            for k in ("missing_since", "failed_image", "retry_at"):
                entry.pop(k, None)
            log(f"{svc.name}: uploaded SBOM for {cur['child']} ({len(bom.get('components', []))} components)")
        except subprocess.CalledProcessError as e:
            log(f"ERROR: {key}: {' '.join(e.cmd[:3])} failed: {(e.stderr or '').strip()[:300]}")
            entry.update(failed_image=cur["image"], retry_at=now + SBOM_RETRY_AFTER)
            failures += 1
        except (RuntimeError, OSError, ValueError, KeyError, subprocess.SubprocessError) as e:
            if "inactive Parent" in str(e):
                e = (f"{e}. Blackbox makes {svc.name} @ {host} active again within 10 minutes "
                     "of any of its containers being active")
            log(f"ERROR: {key}: {e}")
            entry.update(failed_image=cur["image"], retry_at=now + SBOM_RETRY_AFTER)
            failures += 1
        save_sbom_state(state)

    # Deactivate by uploading the project's last BOM again: inactive, it drops
    # out of the totals, and keeps its components and their triage for when the
    # container runs again.
    for key in plan["retire"]:
        st = state[key]
        bom = load_bom(key)
        try:
            dt.upload(key, host, bom or EMPTY_BOM, [], active=False, create=False)
            log(f"{key}: not running since {datetime.fromtimestamp(st['missing_since']):%Y-%m-%d %H:%M}; "
                "deactivated in Dependency-Track")
        except (RuntimeError, OSError) as e:
            if "HTTP 404" not in str(e):
                log(f"ERROR: {key}: cannot deactivate: {e}")
                st["retry_at"] = now + SBOM_RETRY_AFTER
                failures += 1
                save_sbom_state(state)
                continue
            log(f"{key}: no longer in Dependency-Track")
        st["active"] = False
        for k in ("missing_since", "retry_at"):
            st.pop(k, None)
        save_sbom_state(state)
    return 1 if failures else 0


# ---------------------------------------------------------------- discovery

def quadlet_users() -> list:
    """Service users: home directly under /srv with a quadlet directory."""
    return sorted((pw for pw in pwd.getpwall()
                   if re.fullmatch(r"/srv/[^/]+", pw.pw_dir)
                   and os.path.isdir(os.path.join(pw.pw_dir, ".config/containers/systemd"))),
                  key=lambda pw: pw.pw_name)


def find_compose_dirs(roots: list) -> list:
    found = []
    for root in roots:
        base_depth = root.rstrip("/").count("/")
        for dirpath, dirnames, filenames in os.walk(root, onerror=lambda e: None):
            if any(f in filenames for f in COMPOSE_FILES):
                found.append(dirpath)
            if dirpath.count("/") - base_depth >= SEARCH_DEPTH:
                dirnames[:] = []
            else:
                dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS and not d.startswith(".")]
    return sorted(set(found))


def conmon_uids() -> set:
    """Users with running Podman containers: each container has a conmon process
    running as the user whose Podman started it."""
    uids = set()
    for pid in os.listdir("/proc"):
        if not pid.isdigit():
            continue
        try:
            with open(f"/proc/{pid}/comm") as f:
                if f.read().strip() not in ("conmon", "conmonrs"):
                    continue
            uids.add(os.stat(f"/proc/{pid}").st_uid)
        except OSError:
            pass
    return uids


def container_runtimes(busy: set) -> list:
    """(runtime, owner) for Docker, rootful Podman, and the rootless Podman of every
    user with a runtime dir or running containers (busy: their uids)."""
    sources = []
    if shutil.which("docker") and os.path.exists("/var/run/docker.sock"):
        sources.append(("docker", "root"))
    if shutil.which("podman"):
        sources.append(("podman", "root"))
        uids = set(busy)
        if os.path.isdir("/run/user"):
            uids |= {int(e) for e in os.listdir("/run/user") if e.isdigit()}
        for uid in sorted(uids - {0}):
            try:
                sources.append(("podman", pwd.getpwuid(uid).pw_name))
            except KeyError:
                pass
    return sources


def running_containers(failed: set = None) -> dict:
    """(runtime, owner) -> running containers, for every runtime on the host. Warns
    about each runtime that has containers running but cannot be listed (added to
    failed); those would be missing from discovery, and from the inventory."""
    busy = conmon_uids()
    found = {}
    for runtime, owner in container_runtimes(busy):
        try:
            found[(runtime, owner)] = list_containers(runtime, owner)
        except (RuntimeError, subprocess.SubprocessError, OSError, ValueError) as e:
            if failed is not None:
                failed.add((runtime, owner))
            if runtime == "docker" or pwd.getpwnam(owner).pw_uid in busy:
                detail = getattr(e, "stderr", "") or e
                log(f"WARNING: {owner} has running {runtime} containers, but they cannot be listed: "
                    f"{str(detail).strip()}")
    return found


@dataclass
class RunningProject:
    """A compose project with running containers."""
    runtime: str
    owner: str
    name: str                  # com.docker.compose.project
    working_dir: str           # realpath of com.docker.compose.project.working_dir, or ''
    containers: list

    @property
    def labels(self) -> dict:
        return {"com.docker.compose.project": self.name, WORKING_DIR_LABEL: self.working_dir}


def running_compose_projects(listed: dict) -> list:
    projects = {}
    for (runtime, owner), containers in listed.items():
        for c in containers:
            name = c["labels"].get("com.docker.compose.project")
            wd = c["labels"].get(WORKING_DIR_LABEL, "")
            # Labels are set by whoever starts the container; a name or directory
            # with control characters can only be an attempt to corrupt the registry.
            if CONTROL_CHARS.search(f"{name or ''}{wd}"):
                log(f"WARNING: ignoring compose project of container {c['name']}: its labels contain control characters")
                continue
            if name:
                key = (runtime, owner, name, os.path.realpath(wd) if wd else "")
                projects.setdefault(key, []).append(c["name"])
    return [RunningProject(*key, sorted(names)) for key, names in sorted(projects.items())]


def declared_project_names(path: str) -> set:
    """Names a compose directory's project may run under: the directory's name, the
    compose file's top-level name:, and COMPOSE_PROJECT_NAME in .env."""
    names = {compose_project_name(path)}
    for f, pattern in [(f, r"^name:\s*['\"]?([^'\"\s#]+)") for f in COMPOSE_FILES] + \
                      [(".env", r"^COMPOSE_PROJECT_NAME=\s*['\"]?([^'\"\s#]+)")]:
        try:
            text = read_user_file(os.path.join(path, f))
        except OSError:
            continue
        names |= {m.group(1).lower() for m in re.finditer(pattern, text, re.M)
                  if "$" not in m.group(1) and PROJECT_RE.match(m.group(1).lower())}
    return names


def find_running_project(path: str, running: list, services: list):
    """(project, how it matched) for the running project that a compose directory
    holds, or (None, ''). The working-dir label decides when it leads to a
    directory; otherwise a project name the directory declares, if no
    registered service has that project yet, preferring the directory's owner.
    Only projects without a working-dir label match by name."""
    real = os.path.realpath(path)
    exact = next((p for p in running if p.working_dir == real), None)
    if exact:
        return exact, "working directory"
    names = declared_project_names(path)
    loose = [p for p in running if p.name in names and not p.working_dir
             and not any(s.deployment == "compose" and (s.runtime, s.owner) == (p.runtime, p.owner)
                         and s.matches(p.labels) for s in services)]
    dir_owner = pwd.getpwuid(os.stat(path).st_uid).pw_name
    loose.sort(key=lambda p: p.owner != dir_owner)
    return (loose[0], f"project name '{loose[0].name}'") if loose else (None, "")


def running_systemd_projects(listed: dict) -> list:
    """(owner, project directory, units) for running Podman containers that systemd
    units started, in any account. A project nested in another (a repository
    checked out inside a deployment) counts as the outer one. Units whose project
    cannot be told go to the owner's only project, or else count as the owner's home."""
    found = []
    for (runtime, owner), containers in listed.items():
        if runtime != "podman":
            continue
        containers = [c for c in containers if c["labels"].get(SYSTEMD_UNIT_LABEL)]
        projects = systemd_projects(owner, containers)
        known = {p for p in projects.values() if p}
        outer = {p: min((q for q in known if is_under(p, q)), key=len) for p in known}
        tops = set(outer.values())
        fallback = next(iter(tops)) if len(tops) == 1 else pwd.getpwnam(owner).pw_dir
        groups = {}
        for c in containers:
            project = outer.get(projects.get(c["id"], ""), fallback)
            groups.setdefault(project, set()).add(c["labels"][SYSTEMD_UNIT_LABEL].removesuffix(".service"))
        found += [(owner, project, sorted(units)) for project, units in sorted(groups.items())]
    return found


def uncovered_containers(services: list, listed: dict) -> list:
    """Running containers that no service claims, by the same matching as the
    inventory: one line per owner and compose project."""
    attach_containers(services, listed)
    claimed = {c["id"] for s in services for c in s.containers}
    groups = {}
    for (runtime, owner), containers in sorted(listed.items()):
        for c in containers:
            if c["id"] not in claimed and not c.get("infra"):
                key = (owner, runtime, c["labels"].get("com.docker.compose.project", ""),
                       c["labels"].get(WORKING_DIR_LABEL, ""))
                groups.setdefault(key, []).append(c["name"])
    lines = []
    for (owner, runtime, project, wd), names in groups.items():
        what = f"compose project {project}{f' in {wd}' if wd else ''}: " if project else ""
        lines.append(f"{owner} ({runtime}): {what}{', '.join(sorted(names))}")
    return lines


# Directory names that say how a project is deployed rather than what it is,
# and the environment names that are kept as a suffix.
GENERIC_DIRS = {"docker", "compose", "docker-compose", "podman", "container", "containers",
                "deploy", "deployment", "deployments", "infra", "ops", "src", "app"}
ENV_DIRS = {"production", "prod", "staging", "stage", "test", "testing", "dev", "development", "local"}


def suggest_name(path: str, fallback: str) -> str:
    """A service name for a project directory: its own name, or for a directory
    named after the deployment the project it belongs to, keeping environment
    names: swedeb-api/docker -> swedeb-api, swedeb-api/docker/compose/production
    -> swedeb-api-production. Stops at a home directory or a search root."""
    stops = {"/"} | set(DEFAULT_ROOTS) | {pw.pw_dir for pw in pwd.getpwall()}
    path = os.path.normpath(path)
    envs = []
    while os.path.dirname(path) not in stops:
        base = os.path.basename(path).lower()
        if base in ENV_DIRS:
            envs.insert(0, base)
        elif base not in GENERIC_DIRS:
            break
        path = os.path.dirname(path)
    parts = [os.path.basename(path).lower()] + [e for e in envs if e != os.path.basename(path).lower()]
    return clean_name("-".join(parts), fallback)


def user_exists(name: str) -> bool:
    try:
        pwd.getpwnam(name)
        return True
    except KeyError:
        return False


def ask(prompt: str, default: str = "") -> str:
    answer = input(f"{prompt} [{default}]: " if default else f"{prompt}: ").strip()
    return answer or default


def ask_yes(prompt: str, default: bool) -> bool:
    answer = input(f"{prompt} [{'Y/n' if default else 'y/N'}]: ").strip().lower()
    return default if not answer else answer.startswith("y")


def ask_name(default: str, taken: set) -> str:
    while True:
        name = ask("  Service name", default).lower()
        if not NAME_RE.match(name):
            print("  Use lowercase letters, digits, '.', '_' or '-'.")
        elif name in taken:
            print(f"  '{name}' is already registered.")
        else:
            return name


def clean_name(name: str, fallback: str) -> str:
    """name reduced to what NAME_RE accepts, or fallback (or "service") when nothing is left."""
    cleaned = re.sub(r"[^a-z0-9._-]+", "-", name.lower()).strip("-._")
    if NAME_RE.match(cleaned):
        return cleaned
    return fallback if NAME_RE.match(fallback) else "service"


def name_from_units(units: list, fallback: str) -> str:
    """A service name for containers that systemd units start but whose project
    directory cannot be told: the unit's name, or what several share
    (sead-api, sead-db -> sead)."""
    if len(units) == 1:
        return clean_name(units[0], fallback)
    common = []
    for parts in zip(*(re.split(r"[-_.]", u) for u in units)):
        if len(set(parts)) > 1:
            break
        common.append(parts[0])
    name = "-".join(common)
    return clean_name(name, fallback) if len(name) >= 3 else fallback


def unique_name(name: str, taken: set) -> str:
    n, candidate = 2, name
    while candidate in taken:
        candidate, n = f"{name}-{n}", n + 1
    return candidate


def days_since(day: str) -> int:
    try:
        return (date.today() - date.fromisoformat(day)).days
    except ValueError:
        return 0


def cmd_services(args) -> int:
    """Find services and register them. Interactive by default. With --auto (the
    nightly humlab-discover.service) it registers what it finds without asking,
    except what was declined or unregistered before, and unregisters services
    that have had no running containers for SERVICE_EXPIRE_DAYS days."""
    auto = args.auto
    if auto and os.environ.get("SERVICE_DISCOVERY", "auto") != "auto":
        print("SERVICE_DISCOVERY is not 'auto' in agents.env; nothing done")
        return 0
    services = load_registry()
    ignored = load_ignored()
    ignored_before = dict(ignored)
    registered = {s.key for s in services}
    taken = {s.name for s in services}
    asked = set()
    changes = []

    if services and not auto:
        print("Already registered:")
        for s in services:
            print(f"  {s.name:24} {s.deployment:9} {s.runtime:7} owner={s.owner:12} {s.path or s.container}")
        print()

    def offer(svc: Service, what: str, recommended: bool = True, note: str = "") -> None:
        """Registers svc: in auto mode if recommended and not ignored, else if the
        admin says yes. A no is remembered in ignored.conf."""
        if svc.key in registered or svc.key in asked:
            return
        asked.add(svc.key)
        # Names can derive from container labels, which any user controls.
        svc.name = clean_name(svc.name, "service")
        if auto:
            if not recommended or svc.key in ignored:
                return
            svc.name = unique_name(svc.name, taken)
        else:
            print(what)
            if note:
                print(f"  {note}")
            declined = svc.key in ignored
            if declined:
                print(f"  Declined or unregistered before ({ignored[svc.key]}).")
            if not ask_yes("  Monitor it?", recommended and not declined):
                if not declined:
                    ignore(ignored, svc, "declined")
                return
            svc.name = ask_name(unique_name(svc.name, taken), taken)
            ignored.pop(svc.key, None)
        svc.last_seen = date.today().isoformat()
        services.append(svc)
        registered.add(svc.key)
        taken.add(svc.name)
        changes.append(f"Registered {svc.name}: {what}")

    # Quadlet service users
    for pw in quadlet_users():
        offer(Service(pw.pw_name, "quadlet", "podman", pw.pw_name, pw.pw_dir),
              f"Quadlet service user {pw.pw_name} ({pw.pw_dir})")

    failed = set()
    listed = running_containers(failed)

    # Containers that systemd units start in other accounts (quadlets outside
    # /srv, e.g. a deployment that installs its quadlets in a user's
    # ~/.config/containers/systemd), one service per project directory.
    for owner, project, units in running_systemd_projects(listed):
        if any(s.deployment == "quadlet" and s.owner == owner and is_under(project, s.path) for s in services):
            continue
        whole_user = same_path(project, pwd.getpwnam(owner).pw_dir)
        what = f"Podman containers of {owner}" if whole_user else f"Podman project {project} (user {owner})"
        # Without a project directory, the units say more than the home directory.
        name = name_from_units(units, owner) if whole_user else suggest_name(project, owner)
        offer(Service(name, "quadlet", "podman", owner, project), f"{what}, started by systemd: {', '.join(units)}")

    # Compose projects, found on disk
    roots = [r for r in DEFAULT_ROOTS if os.path.isdir(r)]
    if not auto:
        roots = ask("Directories to search for compose files", " ".join(roots)).split()
    running = running_compose_projects(listed)
    quadlet_homes = [os.path.realpath(s.path) for s in services if s.deployment == "quadlet"]

    def compose_service(path: str, info) -> Service:
        # A project name set in the compose file says more than a directory name.
        if info.name != compose_project_name(path):
            name = info.name
        else:
            name = suggest_name(path, compose_project_name(path))
        return Service(name, "compose", info.runtime, info.owner, os.path.realpath(path),
                       info.name if info.name != compose_project_name(path) else "")

    # Only running projects are offered; a home directory can hold dozens of
    # checkouts that are never started. Those can be added by path below.
    registered_dirs = {os.path.realpath(s.path) for s in services if s.deployment == "compose"}
    idle = []
    for d in find_compose_dirs(roots):
        if os.path.realpath(d) in registered_dirs or any(os.path.realpath(d).startswith(h + "/") for h in quadlet_homes):
            continue
        info, how = find_running_project(d, running, services)
        if not info:
            idle.append(d)
            continue
        offer(compose_service(d, info), f"Compose project {d} (running under {info.runtime} as {info.owner}, matched by {how})")

    # Running compose projects whose directory the search did not find (outside
    # the search roots, or an unusual compose file name).
    for p in running:
        if not (p.working_dir and os.path.isdir(p.working_dir)):
            continue
        if any(s.deployment == "compose" and (s.runtime, s.owner) == (p.runtime, p.owner) and s.matches(p.labels)
               for s in services):
            continue
        offer(compose_service(p.working_dir, p),
              f"Compose project {p.working_dir} (running under {p.runtime} as {p.owner})")

    # Containers nothing else covers: started by hand, or from a compose
    # directory that no longer exists. One service each.
    attach_containers(services, listed)
    claimed = {c["id"] for s in services for c in s.containers}
    for (runtime, owner), containers in sorted(listed.items()):
        for c in sorted(containers, key=lambda c: c["name"]):
            labels = c["labels"]
            wd = labels.get(WORKING_DIR_LABEL)
            if c["id"] in claimed or c.get("infra") or labels.get(SYSTEMD_UNIT_LABEL) \
                    or (labels.get("com.docker.compose.project") and wd and os.path.isdir(wd)):
                continue
            how = (f"compose project {labels['com.docker.compose.project']}, directory gone"
                   if labels.get("com.docker.compose.project") else "started by hand")
            generated = bool(GENERATED_NAME.match(c["name"]))
            offer(Service(clean_name(c["name"], "container"), "container", runtime, owner, "", container=c["name"]),
                  f"Container {c['name']} ({owner}, {runtime}, {how}, image {c['image']})",
                  recommended=not generated,
                  note="Its name was made up by the runtime and changes when the container is recreated."
                  if generated else "")

    if idle and not auto:
        print(f"\n{idle} compose directories have no running containers and are not offered.")
        if ask_yes("  List them?", False):
            for d in idle:
                print(f"    {d}")

    if not auto:
        while True:
            path = input("Add another compose directory (blank to finish): ").strip()
            if not path:
                break
            if not any(os.path.isfile(os.path.join(path, f)) for f in COMPOSE_FILES):
                print(f"  No compose file in {path}")
                continue
            info, how = find_running_project(path, running, services)
            if info:
                print(f"  Running under {info.runtime} as {info.owner}, matched by {how}")
                svc = compose_service(path, info)
            else:
                runtime = ask("  Runtime (podman/docker)", "docker" if shutil.which("docker") else "podman")
                owner = "root" if runtime == "docker" else pwd.getpwuid(os.stat(path).st_uid).pw_name
                owner = ask("  Owner (the user who runs it; root for docker or rootful podman)", owner)
                while not user_exists(owner):
                    owner = ask(f"  No user '{owner}'. Owner", "root")
                project = ask("  Compose project name (the prefix of its container names)", compose_project_name(path))
                svc = Service(suggest_name(path, project), "compose", runtime, owner, os.path.realpath(path),
                              project if project != compose_project_name(path) else "")
            if svc.runtime not in ("podman", "docker"):
                print(f"  Skipped {path}: unknown runtime '{svc.runtime}'")
                continue
            asked.discard(svc.key)
            ignored.pop(svc.key, None)
            offer(svc, f"Compose project {path}")

        for s in list(services):
            if s.path and not os.path.isdir(s.path) and ask_yes(f"{s.name}: {s.path} no longer exists. Remove it?", True):
                services.remove(s)

    # Last seen, and in auto mode unregistering what has been gone for a while.
    # A runtime that could not be listed proves nothing about its services.
    attach_containers(services, listed)
    today = date.today().isoformat()
    for s in services:
        if s.containers or not s.last_seen:
            s.last_seen = today
    if auto:
        expire = int(os.environ.get("SERVICE_EXPIRE_DAYS", "60"))
        for s in list(services):
            if (s.runtime, s.owner) not in failed and days_since(s.last_seen) >= expire:
                services.remove(s)
                changes.append(f"Unregistered {s.name}: no running containers since {s.last_seen}")

    if not auto:
        uncovered = uncovered_containers(services, listed)
        if uncovered:
            print("\nRunning containers that no service covers (logged under their own names, no SBOM):")
            for line in uncovered:
                print(f"  {line}")
            print()
        for owner in sorted({s.owner for s in services if s.runtime == "podman" and s.owner != "root"}):
            if user_exists(owner):
                uid = pwd.getpwnam(owner).pw_uid
                if not os.path.exists(f"/var/lib/systemd/linger/{owner}"):
                    print(f"NOTE: {owner} has no lingering; its containers stop at logout and cannot be "
                          f"scanned while it is logged out. Fix: loginctl enable-linger {owner}")
                elif not os.path.isdir(f"/run/user/{uid}"):
                    print(f"NOTE: /run/user/{uid} for {owner} is missing")

    save_registry(services)
    if ignored != ignored_before:
        save_ignored(ignored)
    for line in changes:
        print(line)
    if auto and not changes:
        print("No changes")
    elif not auto:
        print(f"Saved {len(services)} services to {REGISTRY}")
    return 0


def cmd_remove(args) -> int:
    services = load_registry()
    unknown = sorted(set(args.service) - {s.name for s in services})
    if unknown:
        log(f"ERROR: not registered: {', '.join(unknown)}")
        return 1
    ignored = load_ignored()
    for s in services:
        if s.name in args.service:
            ignore(ignored, s, "unregistered")
    save_registry([s for s in services if s.name not in args.service])
    save_ignored(ignored)
    print(f"Removed {', '.join(args.service)}. Its containers are now logged under their own names, and "
          f"automatic discovery leaves it alone; its Dependency-Track project is kept.")
    return 0


def print_services(services: list) -> None:
    for i, s in enumerate(services, 1):
        print(f"{i:3}. {s.name:24} {s.deployment:9} {s.runtime:7} owner={s.owner:12} {s.path or s.container}")
        for c in s.containers:
            print(f"       {c['name']:36} {c['image']}")
        if not s.containers:
            print("       (no running containers)")


def cmd_list(args) -> int:
    services = load_registry()
    attach_containers(services)
    print_services(services)
    return 0


def cmd_edit(args) -> int:
    """Numbered list of the services; rename or unregister one at a time."""
    services = load_registry()
    attach_containers(services)
    while True:
        print_services(services)
        if not services:
            return 0
        try:
            choice = input("\nNumber of a service to change (blank to finish): ").strip()
        except EOFError:
            choice = ""
        if not choice:
            return 0
        if not (choice.isdigit() and 1 <= int(choice) <= len(services)):
            print(f"  Enter a number from 1 to {len(services)}.\n")
            continue
        s = services[int(choice) - 1]
        print(f"\n{s.name}: " + (f"container {s.container}" if s.container else f"{s.deployment} project in {s.path}"))
        action = input("  [N] New name  [D] Unregister  [Enter] Back: ").strip().lower()
        if action == "n":
            suggestion = clean_name(s.container, s.name) if s.container else suggest_name(s.path, s.name)
            name = ask_name(suggestion, {x.name for x in services} - {s.name})
            if name != s.name:
                print(f"  Renamed {s.name} to {name}. New logs and metrics use the new name; stored logs keep\n"
                      f"  the old one. Dependency-Track gets a project '{name}' within minutes; the\n"
                      f"  projects under '{s.name}' are made inactive after 30 minutes, '{s.name}' itself after 7 days.")
                s.name = name
                save_registry(services)
                services.sort(key=lambda x: x.name)
        elif action == "d":
            if ask_yes(f"  Unregister {s.name}?", False):
                services.remove(s)
                save_registry(services)
                ignored = load_ignored()
                ignore(ignored, s, "unregistered")
                save_ignored(ignored)
                print(f"  Unregistered {s.name}. Its containers are now logged under their own names, and\n"
                      f"  automatic discovery leaves it alone (find it again with F to undo that).")
        print()


def cmd_render(args) -> int:
    """Fill @NAME@ placeholders in a template from an env file (KEY=value lines)."""
    values = {}
    for line in Path(args.env_file).read_text().splitlines():
        if "=" in line and not line.lstrip().startswith("#"):
            key, value = line.split("=", 1)
            values[key.strip()] = value.strip()
    text = Path(args.template).read_text()
    text = re.sub(r"@([A-Z][A-Z0-9_]*)@", lambda m: values.get(m.group(1), m.group(0)), text)
    missing = sorted(set(re.findall(r"@([A-Z][A-Z0-9_]*)@", text)))
    if missing:
        log(f"ERROR: {args.template}: no value for {', '.join(missing)} in {args.env_file}")
        return 1
    sys.stdout.write(text)
    return 0

# --- GPU metrics (humlab-gpu.service) ---
#
# Vector runs with PrivateDevices=yes, so it cannot open /dev/nvidia*. This
# small exporter, in a unit of its own, runs nvidia-smi and serves the result
# in the Prometheus text format on 127.0.0.1; Vector scrapes it (vector/gpu.yaml)
# and pushes the metrics with the host metrics.
#
# install.sh enables it wherever an NVIDIA driver is installed, working or not.
# nvidia-smi is asked again at every scrape (at most every GPU_CACHE_SECS), so
# the metrics follow the driver without an update: after a driver upgrade the
# userspace library and the loaded kernel module differ until the next reboot,
# and nvidia-smi fails until then. While it fails the exporter serves
# host_gpu_up 0 and host_gpu_failure_info{reason="..."} 1.

GPU_LISTEN = ("127.0.0.1", int(os.environ.get("HUMLAB_GPU_PORT", "9739")))
GPU_QUERY = ("index,uuid,name,utilization.gpu,utilization.memory,memory.used,memory.total,"
             "temperature.gpu,power.draw")
GPU_CACHE_SECS = 10.0
MIB = 1024 * 1024
# reason label -> what nvidia-smi says
GPU_FAILURES = (
    ("driver_mismatch", "version mismatch"),
    ("no_driver", "couldn't communicate with the nvidia driver"),
    ("no_driver", "nvidia-smi has failed"),
    ("no_devices", "no devices were found"),
)


class GpuError(Exception):
    def __init__(self, reason: str, detail: str):
        super().__init__(detail)
        self.reason, self.detail = reason, detail


def nvidia_smi() -> str:
    """Path of nvidia-smi, or empty."""
    return shutil.which("nvidia-smi", path=SAFE_PATH) or ""


def nvidia_driver_installed() -> bool:
    """An NVIDIA driver is installed, whether or not it works right now."""
    return bool(nvidia_smi()) or Path("/sys/module/nvidia").exists() or Path("/proc/driver/nvidia").exists()


def gpu_sample() -> list:
    """One dict per GPU, from nvidia-smi. Raises GpuError on any failure."""
    exe = nvidia_smi()
    if not exe:
        raise GpuError("not_found", "nvidia-smi not found")
    try:
        out = subprocess.run([exe, f"--query-gpu={GPU_QUERY}", "--format=csv,noheader,nounits"],
                             capture_output=True, text=True, timeout=10, check=True,
                             env={"PATH": SAFE_PATH}).stdout
    except subprocess.TimeoutExpired:
        raise GpuError("timeout", "nvidia-smi did not answer within 10 s") from None
    except subprocess.CalledProcessError as e:
        text = " ".join(((e.stdout or "") + " " + (e.stderr or "")).split())[:300]
        reason = next((r for r, needle in GPU_FAILURES if needle in text.lower()), "failed")
        raise GpuError(reason, text or f"nvidia-smi exited with {e.returncode}") from None
    except OSError as e:
        raise GpuError("failed", str(e)) from None

    def num(v):
        try:
            return float(v)
        except ValueError:   # "[N/A]", "[Not Supported]"
            return None

    gpus = []
    for line in out.splitlines():
        f = [x.strip() for x in line.split(",")]
        if len(f) != 9 or not f[0].isdigit():
            continue
        gpus.append({
            "gpu": f[0], "uuid": f[1], "name": CONTROL_CHARS.sub("", f[2])[:100],
            "utilization": num(f[3]), "memory_utilization": num(f[4]),
            "memory_used": num(f[5]), "memory_total": num(f[6]),
            "temperature": num(f[7]), "power": num(f[8]),
        })
    if not gpus:
        raise GpuError("no_devices", " ".join(out.split())[:300] or "nvidia-smi lists no GPUs")
    return gpus


def gpu_metrics(gpus, reason: str = "") -> str:
    """Prometheus text format. gpus is None when nvidia-smi failed (reason says why)."""
    def label(v):
        return v.replace("\\", "\\\\").replace('"', '\\"').replace("\n", " ")

    lines = ["# TYPE host_gpu_up gauge", f"host_gpu_up {0 if gpus is None else 1}"]
    if gpus is None:
        lines += ["# TYPE host_gpu_failure_info gauge", f'host_gpu_failure_info{{reason="{label(reason or "failed")}"}} 1']
        return "\n".join(lines) + "\n"
    series = [
        ("host_gpu_utilization_ratio", "utilization", 0.01),
        ("host_gpu_memory_utilization_ratio", "memory_utilization", 0.01),
        ("host_gpu_memory_used_bytes", "memory_used", MIB),
        ("host_gpu_memory_total_bytes", "memory_total", MIB),
        ("host_gpu_temperature_celsius", "temperature", 1),
        ("host_gpu_power_watts", "power", 1),
    ]
    for name, key, scale in series:
        lines.append(f"# TYPE {name} gauge")
        for g in gpus:
            if g[key] is not None:
                lines.append(f'{name}{{gpu="{g["gpu"]}",name="{label(g["name"])}"}} {g[key] * scale:.12g}')
    return "\n".join(lines) + "\n"


class GpuExporter:
    def __init__(self, sample=gpu_sample, clock=time.monotonic):
        self.sample, self.clock = sample, clock
        self.lock = threading.Lock()
        self.cached_at, self.text = None, ""
        self.reason = None   # why the last sample failed, None while it works

    def render(self) -> str:
        with self.lock:
            now = self.clock()
            if self.cached_at is None or now - self.cached_at >= GPU_CACHE_SECS:
                try:
                    gpus, reason = self.sample(), None
                    if self.reason:
                        log("nvidia-smi works again")
                except GpuError as e:
                    gpus, reason = None, e.reason
                    if reason != self.reason:   # say so when it changes, not every scrape
                        log(f"nvidia-smi fails ({reason}): {e.detail}")
                self.reason = reason
                self.cached_at, self.text = now, gpu_metrics(gpus, reason or "")
            return self.text


def cmd_gpu_check(args) -> int:
    try:
        gpus = gpu_sample()
    except GpuError as e:
        print(f"no usable NVIDIA GPU ({e.reason}): {e.detail}")
        return 1
    for g in gpus:
        print(f"GPU {g['gpu']}: {g['name']}")
    return 0


def cmd_gpu_exporter(args) -> int:
    exporter = GpuExporter()

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):  # noqa: N802
            if self.path != "/metrics":
                self.send_error(404)
                return
            body = exporter.render().encode()
            self.send_response(200)
            self.send_header("Content-Type", "text/plain; version=0.0.4")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *a):
            pass

    server = ThreadingHTTPServer(GPU_LISTEN, Handler)
    log(f"Serving GPU metrics on http://{GPU_LISTEN[0]}:{GPU_LISTEN[1]}/metrics")
    exporter.render()   # logs once now if nvidia-smi does not work
    server.serve_forever()
    return 0


# --- Operating system and pending reboot -------------------------------------
#
# Vector runs `humlab-agents hostinfo` every minute (exec source in vector.yaml),
# as humlab-vector, inside its sandbox. Everything it reads is world-readable.
# It prints Vector metric events (native JSON, one per line):
#
#   host_os_info                      {id, version_id, name, kernel, arch} 1
#   host_reboot_required              1 when a reboot is pending, else 0
#   host_reboot_required_info         {reason, packages} 1 per reason:
#       packages  /run/reboot-required (Debian, Ubuntu), or on RPM systems core
#                 packages (glibc, systemd, ...) installed after boot
#       kernel    a newer kernel is installed, or the running one was removed
#   host_reboot_required_since_timestamp_seconds  when the oldest reason arose
#   host_backup_*                     humbackup's state, from BACKUP_STATUS (see
#                                     "Backups" below)

# Packages that only take effect after a reboot, as dnf's needs-restarting -r
# lists them. The kernel itself is found from the installed kernels instead.
RPM_REBOOT_PACKAGES = ("glibc", "systemd", "dbus", "dbus-broker", "dbus-daemon", "linux-firmware",
                       "microcode_ctl", "openssl-libs", "gnutls", "zlib")
LABEL_MAX = 200


def os_release(root: Path) -> dict:
    for p in ("etc/os-release", "usr/lib/os-release"):
        try:
            text = (root / p).read_text(errors="replace")
        except OSError:
            continue
        out = {}
        for line in text.splitlines():
            key, sep, value = line.partition("=")
            if sep and re.fullmatch(r"[A-Z_]+", key.strip()):
                value = value.strip()
                if len(value) >= 2 and value[0] == value[-1] and value[0] in "\"'":
                    value = value[1:-1].replace('\\"', '"').replace("\\\\", "\\")
                out[key.strip()] = value
        return out
    return {}


def version_key(v: str) -> list:
    """Natural sort: 6.8.0-51-generic after 6.8.0-9-generic."""
    return [(0, int(p), "") if p.isdigit() else (1, 0, p) for p in re.split(r"(\d+)", v) if p]


def installed_kernels(root: Path) -> dict:
    """Kernel release -> when it was installed (mtime), for kernels that have an image."""
    found = {}
    for mod_dir in ("lib/modules", "usr/lib/modules"):
        try:
            entries = list((root / mod_dir).iterdir())
        except OSError:
            continue
        for d in entries:
            for image in (root / "boot" / f"vmlinuz-{d.name}", d / "vmlinuz"):
                try:
                    found.setdefault(d.name, image.stat().st_mtime)
                    break
                except OSError:
                    pass
    return found


def boot_time(root: Path) -> float:
    try:
        for line in (root / "proc/stat").read_text().splitlines():
            if line.startswith("btime "):
                return float(line.split()[1])
    except (OSError, ValueError, IndexError):
        pass
    return 0.0


def rpm_installed_after(boot: float) -> list:
    """(name, install time) of RPM_REBOOT_PACKAGES installed after boot. Empty without rpm."""
    exe = shutil.which("rpm", path=SAFE_PATH)
    if not exe or not boot:
        return []
    try:
        out = subprocess.run([exe, "-q", "--qf", "%{NAME} %{INSTALLTIME}\n", *RPM_REBOOT_PACKAGES],
                             capture_output=True, text=True, timeout=20, env={"PATH": SAFE_PATH}).stdout
    except (OSError, subprocess.TimeoutExpired):
        return []
    newer = []
    for line in out.splitlines():   # "package zlib is not installed" lines do not match
        m = re.fullmatch(r"(\S+) (\d+)", line.strip())
        if m and int(m.group(2)) > boot:
            newer.append((m.group(1), float(m.group(2))))
    return newer


def reboot_reasons(root: Path, kernel: str, rpm_after=rpm_installed_after) -> list:
    """[(reason, packages, since)] for every reason a reboot is pending."""
    reasons = []
    flag = root / "run/reboot-required"
    try:
        since = flag.stat().st_mtime
    except OSError:
        since = None
    if since is not None:
        try:
            pkgs = (root / "run/reboot-required.pkgs").read_text(errors="replace").split()
        except OSError:
            pkgs = []
        reasons.append(("packages", list(dict.fromkeys(pkgs)), since))
    elif (root / "var/lib/rpm").is_dir() and not (root / "var/lib/dpkg").is_dir():
        newer = rpm_after(boot_time(root))
        if newer:
            reasons.append(("packages", sorted({n for n, _ in newer}), min(t for _, t in newer)))

    kernels = installed_kernels(root)
    if kernels:
        newest = max(kernels, key=version_key)
        if kernel not in kernels and not (root / "lib/modules" / kernel).is_dir() \
                and not (root / "usr/lib/modules" / kernel).is_dir():
            # The running kernel's modules are gone (removed after an upgrade).
            reasons.append(("kernel", [], kernels[newest]))
        elif version_key(newest) > version_key(kernel):
            reasons.append(("kernel", [], kernels[newest]))
    return reasons


def hostinfo_events(root: Path = Path("/"), uname=os.uname, rpm_after=rpm_installed_after,
                    now=time.time) -> list:
    def label(v: str) -> str:
        return CONTROL_CHARS.sub("", v)[:LABEL_MAX]

    def gauge(name: str, value: float, tags: dict = None) -> dict:
        m = {"name": name, "kind": "absolute", "gauge": {"value": float(value)}}
        if tags:
            m["tags"] = {k: label(v) for k, v in tags.items()}
        return {"metric": m}

    u = uname()
    osr = os_release(root)
    name = osr.get("PRETTY_NAME") or " ".join(x for x in (osr.get("NAME", ""), osr.get("VERSION", "")) if x)
    events = [gauge("host_os_info", 1, {
        "id": osr.get("ID", "unknown"), "version_id": osr.get("VERSION_ID", ""),
        "name": name or "unknown", "kernel": u.release, "arch": u.machine})]
    reasons = reboot_reasons(root, u.release, rpm_after)
    events.append(gauge("host_reboot_required", 1 if reasons else 0))
    for reason, pkgs, _ in reasons:
        events.append(gauge("host_reboot_required_info", 1, {"reason": reason, "packages": ",".join(pkgs)}))
    if reasons:
        events.append(gauge("host_reboot_required_since_timestamp_seconds", min(s for *_, s in reasons)))
    events.extend(backup_events(root / str(BACKUP_STATUS).lstrip("/"), now(), gauge))
    return events


def cmd_hostinfo(args) -> int:
    for e in hostinfo_events():
        print(json.dumps(e, separators=(",", ":")))
    return 0


# --- Backups (humbackup) -------------------------------------------------------
#
# Humbackup ships in this checkout (humbackup/, a git subtree of the humbackup
# repository). install.sh installs or upgrades it with `backup-install`; the
# setup wizard (`backup`, menu B) writes its config.json and turns on its timer.
#
# What blackbox sees takes two steps, because humbackup's config.json is
# root-only and holds passwords while hostinfo runs as humlab-vector:
#   1. `backup-status` (root, humlab-backup-status.timer) reads the config and
#      status file and writes BACKUP_STATUS: no secrets, no paths, mode 0644.
#   2. hostinfo turns BACKUP_STATUS into host_backup_* metrics (backup_events).
#
# States:
#   none            turned off on purpose (BACKUP=none in agents.env)
#   not_installed   no humbackup on this server (or no apt-get to install it)
#   not_configured  no config.json, or still the example's backup server
#   invalid         config.json does not parse, or `backup.py check` reports errors
#   configured      ready; how the backups go is in the section metrics
#   unknown         (hostinfo only) BACKUP_STATUS is missing or stale

HUMBACKUP_DEFAULT_PREFIX = "/opt/humbackup"
HUMBACKUP_PREFIXES = (HUMBACKUP_DEFAULT_PREFIX, "/home/humbackup", "/usr/local/humbackup")
UNIT_DIR = Path(os.environ.get("HUMLAB_UNIT_DIR", "/etc/systemd/system"))
HUMBACKUP_UNIT = "humbackup.service"
HUMBACKUP_TIMER = "humbackup.timer"
ENV_FILE = CONF_DIR / "agents.env"
BACKUP_STATUS = Path(os.environ.get("HUMLAB_BACKUP_STATUS", "/var/lib/humlab-agents/backup.json"))
# backup.json older than this means the collector stopped: hostinfo says unknown.
BACKUP_STALE = 3600
# A config.json still pointing here was copied from the example, never filled in.
PLACEHOLDER_SERVERS = ("", "example.com")
BACKUP_SSH_KEY = "/root/.ssh/humbackup_ed25519"
BACKUP_DUMP_DIR = "/var/backups/humbackup"
# backup.py sets TMPDIR and duplicity's --archive-dir to this path.
DUPLICITY_CACHE = "/data/duplicity-cache"
HOSTNAME_RE = re.compile(r"^[A-Za-z0-9]([A-Za-z0-9.-]*[A-Za-z0-9])?$")
ACCOUNT_RE = re.compile(r"^[A-Za-z0-9_][A-Za-z0-9_.-]*$")
DB_PORTS = {"postgresql": 5432, "mysql": 3306}
DB_CLIENT = {"postgresql": ("pg_dumpall", "postgresql-client"), "mysql": ("mysqldump", "default-mysql-client")}


def read_env(path: Path = None) -> dict:
    """KEY=value lines of agents.env."""
    values = {}
    try:
        text = (path or ENV_FILE).read_text()
    except OSError:
        return values
    for line in text.splitlines():
        if "=" in line and not line.lstrip().startswith("#"):
            key, value = line.split("=", 1)
            values[key.strip()] = value.strip()
    return values


def set_env_value(key: str, value: str, path: Path = None) -> None:
    """Set KEY=value in agents.env (added at the end if missing). No-op without the file."""
    path = path or ENV_FILE
    try:
        lines = path.read_text().splitlines()
    except OSError:
        return
    out, done = [], False
    for line in lines:
        if line.split("=", 1)[0].strip() == key and not line.lstrip().startswith("#"):
            if not done:
                out.append(f"{key}={value}")
            done = True
        else:
            out.append(line)
    if not done:
        out.append(f"{key}={value}")
    tmp = path.with_name(path.name + ".new")
    tmp.write_text("\n".join(out) + "\n")
    os.chmod(tmp, 0o644)
    os.replace(tmp, path)


def humbackup_version(prefix) -> str:
    """VERSION in prefix/backup.py; "1.x" for one without it, "" when there is none."""
    try:
        text = (Path(prefix) / "backup.py").read_text(errors="replace")
    except OSError:
        return ""
    m = re.search(r'^VERSION\s*=\s*"([^"]+)"', text, re.M)
    return m.group(1) if m else "1.x"


def humbackup_unit_paths(unit_dir: Path = None) -> tuple:
    """(prefix, config) from humbackup.service's ExecStart; "" for what it does not say."""
    try:
        text = ((unit_dir or UNIT_DIR) / HUMBACKUP_UNIT).read_text(errors="replace")
    except OSError:
        return "", ""
    m = re.search(r"^ExecStart=.*?(/\S+)/backup\.py\b(.*)$", text, re.M)
    if not m:
        return "", ""
    config = re.search(r"--config[= ](\S+)", m.group(2))
    return m.group(1), config.group(1) if config else ""


def find_humbackup(env: dict, unit_dir: Path = None, prefixes=HUMBACKUP_PREFIXES) -> tuple:
    """(prefix, config path) of the installed humbackup. prefix is "" when there is
    none; config is where it is read from, whether it exists or not."""
    unit_prefix, config = humbackup_unit_paths(unit_dir)
    prefix = ""
    for p in (unit_prefix, env.get("HUMBACKUP_PREFIX", ""), *prefixes):
        if p and (Path(p) / "backup.py").is_file():
            prefix = p
            break
    if not config and prefix:
        # backup.py without --config searches /etc/humbackup first.
        config = f"{prefix}/config.json"
        if not Path(config).is_file() and Path("/etc/humbackup/config.json").is_file():
            config = "/etc/humbackup/config.json"
    return prefix, config


def interval_seconds(value):
    """Seconds of a humbackup interval ("1d", "12h", "2w", "3mo", a number of days);
    None when it is off or unreadable. Months count as their average length."""
    if value is None or isinstance(value, bool):
        return None
    if isinstance(value, (int, float)):
        return float(value) * 86400
    s = str(value).strip().lower()
    m = re.fullmatch(r"(\d+(?:\.\d+)?)\s*(mo|mos|month|months|w|d|h)?", s)
    if not m:
        return None
    n, unit = float(m.group(1)), m.group(2) or "d"
    if unit.startswith("mo"):
        return n * 30.4375 * 86400
    return n * {"w": 7 * 86400, "d": 86400, "h": 3600}[unit]


def iso_seconds(value):
    """Epoch seconds of an ISO time as humbackup writes it (UTC, "Z"), or None."""
    if not isinstance(value, str) or not value:
        return None
    try:
        dt = datetime.fromisoformat(value.strip().replace("Z", "+00:00"))
    except ValueError:
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.timestamp()


def read_humbackup_config(path) -> tuple:
    """(state, config dict or None, detail) for a config.json."""
    try:
        text = Path(path).read_text()
    except FileNotFoundError:
        return "not_configured", None, f"{path} does not exist"
    except OSError as e:
        return "invalid", None, f"cannot read {path}: {e.strerror}"
    try:
        cfg = json.loads(text)
    except ValueError as e:
        return "invalid", None, f"{path} is not valid JSON: {e}"
    if not isinstance(cfg, dict):
        return "invalid", None, f"{path} is not a JSON object"
    if str(cfg.get("backup_server_address") or "").strip() in PLACEHOLDER_SERVERS:
        return "not_configured", cfg, f"{path} has no backup server yet"
    if not [s for s in cfg.get("sections") or [] if isinstance(s, dict)]:
        return "not_configured", cfg, f"{path} has no sections"
    return "configured", cfg, ""


def unit_props(unit: str, *props) -> dict:
    exe = shutil.which("systemctl", path=SAFE_PATH)
    if not exe:
        return {}
    try:
        out = subprocess.run([exe, "show", unit, "-p", ",".join(props)], capture_output=True,
                             text=True, timeout=20, env={"PATH": SAFE_PATH}).stdout
    except (OSError, subprocess.TimeoutExpired):
        return {}
    return dict(line.split("=", 1) for line in out.splitlines() if "=" in line)


def run_humbackup_check(prefix: str, config: str, online: bool = False, show: bool = False) -> tuple:
    """(exit code, output) of `backup.py check`. Not with -I: backup.py imports util.py
    from its own directory."""
    argv = ["/usr/bin/python3", f"{prefix}/backup.py", "--config", config, "check"] + (["--online"] if online else [])
    sys.stdout.flush()
    try:
        if show:
            return subprocess.run(argv, cwd=prefix, timeout=600).returncode, ""
        r = subprocess.run(argv, cwd=prefix, capture_output=True, text=True, timeout=300)
        return r.returncode, r.stdout + r.stderr
    except subprocess.TimeoutExpired:
        return 1, "backup.py check did not finish in time"
    except OSError as e:
        return 1, f"cannot run backup.py check: {e.strerror}"


def collect_backup_status(env: dict, now: float = None, previous: dict = None,
                          check=run_humbackup_check, props=unit_props, unit_dir: Path = None,
                          prefixes=HUMBACKUP_PREFIXES) -> dict:
    """What blackbox may know about this server's backups (see the comment above)."""
    now = time.time() if now is None else now
    out = {"collected": now, "state": "", "detail": "", "version": "", "timer": "missing",
           "service_result": "", "running": False, "last_run": None, "expected_interval": None,
           "grace": None, "check_errors": None, "check_key": "", "sections": []}
    prefix, config = find_humbackup(env, unit_dir, prefixes)
    out["version"] = humbackup_version(prefix) if prefix else ""
    timer = props(HUMBACKUP_TIMER, "LoadState", "ActiveState")
    if timer.get("LoadState") == "loaded":
        out["timer"] = "active" if timer.get("ActiveState") == "active" else "inactive"
    svc = props(HUMBACKUP_UNIT, "LoadState", "ActiveState", "Result")
    if svc.get("LoadState") == "loaded":
        # A oneshot is "activating" while it runs.
        out["running"] = svc.get("ActiveState") in ("activating", "active", "deactivating")
        out["service_result"] = svc.get("Result", "")

    if env.get("BACKUP", "auto") == "none":
        out.update(state="none", detail="turned off for this server (BACKUP=none in agents.env)")
        return out
    if not prefix:
        out.update(state="not_installed", detail="humbackup is not installed")
        return out
    state, cfg, detail = read_humbackup_config(config)
    out.update(state=state, detail=detail)
    if state != "configured":
        return out

    schedule = cfg.get("schedule") if isinstance(cfg.get("schedule"), dict) else {}
    out["expected_interval"] = interval_seconds(schedule.get("expected_run_interval",
                                                             schedule.get("incremental_interval", "1d")))
    grace = interval_seconds(schedule.get("missed_backup_grace", "0d")) or 0.0
    out["grace"] = grace
    status_file = cfg.get("status_file") or "/var/lib/humbackup/status.json"
    try:
        history = json.loads(Path(status_file).read_text())
    except (OSError, ValueError):
        history = {}
    if not isinstance(history, dict):
        history = {}
    out["last_run"] = iso_seconds(history.get("last_run"))
    states = history.get("sections") if isinstance(history.get("sections"), dict) else {}
    for sec in cfg.get("sections") or []:
        if not isinstance(sec, dict):
            continue
        name = str(sec.get("name") or "")
        st = states.get(name) if isinstance(states.get(name), dict) else {}
        full = sec.get("full_backup_interval") or schedule.get("full_backup_interval", "1mo")
        inc = sec.get("incremental_interval") or schedule.get("incremental_interval", "1d")
        out["sections"].append({
            "name": name,
            "type": str(sec.get("type") or ""),
            "last_backup": iso_seconds(st.get("last_backup")),
            "last_full": iso_seconds(st.get("last_full")),
            "last_result": str(st.get("last_result") or ""),
            "interval": interval_seconds(inc),
            "full_interval": interval_seconds(full),
            "grace": interval_seconds(sec["missed_backup_grace"]) if sec.get("missed_backup_grace") else grace,
            "restore_test": str(st.get("last_restore_test_result") or ""),
            "restore_test_time": iso_seconds(st.get("last_restore_test")),
        })

    # `backup.py check` again when the config or humbackup changed, and daily
    # (it also checks the machine: directories, client tools, the keyring).
    try:
        c = os.stat(config)
        key = f"{c.st_mtime_ns}:{c.st_size}:{out['version']}:{time.strftime('%Y-%m-%d', time.gmtime(now))}"
    except OSError:
        key = ""
    if previous and key and previous.get("check_key") == key and isinstance(previous.get("check_errors"), int):
        out["check_errors"] = previous["check_errors"]
    else:
        rc, text = check(prefix, config)
        m = re.search(r"(\d+) error\(s\)", text)
        out["check_errors"] = int(m.group(1)) if m else (1 if rc else 0)
    out["check_key"] = key
    if out["check_errors"]:
        out.update(state="invalid", detail=f"backup.py check reports {out['check_errors']} error(s)")
    return out


def previous_backup_status():
    try:
        previous = json.loads(BACKUP_STATUS.read_text())
    except (OSError, ValueError):
        return None
    return previous if isinstance(previous, dict) else None


def cmd_backup_status(args) -> int:
    status = collect_backup_status(read_env(), previous=previous_backup_status())
    BACKUP_STATUS.parent.mkdir(parents=True, exist_ok=True)
    tmp = BACKUP_STATUS.with_name(BACKUP_STATUS.name + ".new")
    tmp.write_text(json.dumps(status, indent=1) + "\n")
    os.chmod(tmp, 0o644)
    os.replace(tmp, BACKUP_STATUS)
    if getattr(args, "verbose", False):
        print_backup_summary(status)
    return 0


def backup_events(path: Path, now: float, gauge) -> list:
    """host_backup_* metrics from BACKUP_STATUS; none at all if the file is missing
    (an agent too old to report, as blackbox tells it)."""
    try:
        st = json.loads(path.read_text())
    except (OSError, ValueError):
        return []
    if not isinstance(st, dict):
        return []

    def num(v):
        return float(v) if isinstance(v, (int, float)) and not isinstance(v, bool) else None

    state = str(st.get("state") or "unknown")
    collected = num(st.get("collected"))
    if collected is None or now - collected > BACKUP_STALE:
        state = "unknown"
    events = [gauge("host_backup_info", 1, {"state": state, "version": str(st.get("version") or ""),
                                            "timer": str(st.get("timer") or "")})]
    if state == "unknown":
        return events
    result = str(st.get("service_result") or "")
    events.append(gauge("host_backup_run_failed", 0 if result in ("", "success") else 1))
    events.append(gauge("host_backup_running", 1 if st.get("running") is True else 0))
    for name, key in (("host_backup_last_run_timestamp_seconds", "last_run"),
                      ("host_backup_expected_interval_seconds", "expected_interval"),
                      ("host_backup_grace_seconds", "grace"),
                      ("host_backup_config_errors", "check_errors")):
        if num(st.get(key)) is not None:
            events.append(gauge(name, num(st[key])))
    for sec in st.get("sections") or []:
        if not isinstance(sec, dict) or not sec.get("name"):
            continue
        tags = {"section": str(sec["name"])}
        events.append(gauge("host_backup_section_info", 1, {**tags, "type": str(sec.get("type") or "")}))
        for name, key in (("host_backup_section_last_success_timestamp_seconds", "last_backup"),
                          ("host_backup_section_last_full_timestamp_seconds", "last_full"),
                          ("host_backup_section_interval_seconds", "interval"),
                          ("host_backup_section_full_interval_seconds", "full_interval"),
                          ("host_backup_section_grace_seconds", "grace"),
                          ("host_backup_section_restore_test_timestamp_seconds", "restore_test_time")):
            if num(sec.get(key)) is not None:
                events.append(gauge(name, num(sec[key]), tags))
        if sec.get("last_result"):
            events.append(gauge("host_backup_section_ok", 1 if sec["last_result"] == "success" else 0, tags))
        if sec.get("restore_test"):
            events.append(gauge("host_backup_section_restore_test_info", 1,
                                {**tags, "result": str(sec["restore_test"])}))
    return events


# --- Installing humbackup and the setup wizard ---

def install_humbackup(source: Path, env: dict, systemd=None, pg: bool = False, my: bool = False,
                      force: bool = False) -> int:
    """Install or upgrade humbackup from source with its own installer, unattended.
    Skipped when the same version is installed (unless force or systemd is given).
    The timer is set up only where units exist already or config.json is filled
    in: a new server's backups start from the wizard, never from the example."""
    want = humbackup_version(source)
    if not want:
        log(f"WARNING: no humbackup in {source}; backups not installed")
        return 1
    if not shutil.which("apt-get", path=SAFE_PATH):
        log("WARNING: humbackup's installer supports apt-get (Debian, Ubuntu) only; not installed here. "
            "Blackbox shows this server's backups as not installed; turn them off with menu B if that is intended.")
        return 0
    prefix, config = find_humbackup(env)
    prefix = prefix or HUMBACKUP_DEFAULT_PREFIX
    have = humbackup_version(prefix)
    set_env_value("HUMBACKUP_PREFIX", prefix)
    if have == want and not force and systemd is None:
        log(f"Humbackup {have} is installed in {prefix}")
        return 0
    if config and Path(config).is_file() and os.path.realpath(config) != os.path.realpath(f"{prefix}/config.json"):
        # Its installer always points the unit at PREFIX/config.json.
        log(f"WARNING: humbackup reads {config}, but its installer would switch it to {prefix}/config.json. "
            f"Not upgraded (still {have}): move the config to {prefix}/config.json and run the update again.")
        return 0
    if systemd is None:
        # 1.x kept its config in config-full.json and ran from cron; the installer
        # adopts it and retires the cron entries once the timer runs.
        systemd = (UNIT_DIR / HUMBACKUP_UNIT).exists() or Path(prefix, "config-full.json").is_file() or \
            read_humbackup_config(f"{prefix}/config.json")[0] == "configured"
    log(f"Installing humbackup {want} in {prefix}" + (f" (upgrading {have})" if have else ""))
    sys.stdout.flush()
    child_env = {"PATH": SAFE_PATH, "HOME": "/root", "LANG": "C.UTF-8", "DEBIAN_FRONTEND": "noninteractive",
                 "PREFIX": prefix, "INSTALL_PG": "y" if pg else "n", "INSTALL_MY": "y" if my else "n",
                 "INSTALL_SYSTEMD": "Y" if systemd else "n", "DISABLE_CRON": "Y"}
    try:
        rc = subprocess.run(["/bin/bash", str(source / "install.sh")], env=child_env, cwd="/",
                            stdin=subprocess.DEVNULL).returncode
    except OSError as e:
        log(f"WARNING: could not run humbackup's installer: {e.strerror}")
        return 1
    if rc:
        log(f"WARNING: humbackup's installer exited with {rc} (see above); the next update runs it again")
        return rc
    config = f"{prefix}/config.json"
    if read_humbackup_config(config)[0] == "configured":
        sync_backup_history(prefix, config)
    return 0


def sync_backup_history(prefix: str, config: str) -> int:
    """`backup.py sync-status`: fill in humbackup's status file from the backups on
    the server, where it has no history (after a 1.x upgrade or a reinstall), so
    blackbox shows the real last backups at once. Only in humbackup 4.4.0 and
    later; 0 (nothing to do) for an older one."""
    try:
        if "sync-status" not in Path(prefix, "backup.py").read_text(errors="replace"):
            return 0
    except OSError:
        return 0
    log("Reading the backup history from the backup server (backup.py sync-status)")
    sys.stdout.flush()
    try:
        rc = subprocess.run(["/usr/bin/python3", f"{prefix}/backup.py", "--config", config, "sync-status"],
                            cwd=prefix, stdin=subprocess.DEVNULL, timeout=1800).returncode
    except subprocess.TimeoutExpired:
        rc = 1
    except OSError as e:
        log(f"WARNING: could not run backup.py sync-status: {e.strerror}")
        return 1
    if rc:
        log("WARNING: the history could not be read for every section; the next backup run tries again.")
    return rc


def ask_secret(prompt: str) -> str:
    try:
        return getpass.getpass(prompt + ": ")
    except EOFError:
        return ""


def listening_ports(proc: Path = Path("/proc/net")) -> set:
    """TCP ports something listens on (any address)."""
    ports = set()
    for name in ("tcp", "tcp6"):
        try:
            lines = (proc / name).read_text().splitlines()[1:]
        except OSError:
            continue
        for line in lines:
            f = line.split()
            if len(f) > 3 and f[3] == "0A":   # LISTEN
                ports.add(int(f[1].rsplit(":", 1)[1], 16))
    return ports


def suggest_sections(services: list, isdir=os.path.isdir) -> list:
    """(name, path) to offer: /etc, /home, /srv and /root, then service directories
    outside those."""
    out = [(n, p) for n, p in (("etc", "/etc"), ("home", "/home"), ("srv", "/srv"), ("root", "/root"))
           if isdir(p)]
    for s in services:
        if s.path and isdir(s.path) and not any(is_under(s.path, p) for _, p in out):
            out.append((clean_name(s.name, "service"), s.path))
    return out


def section_name(path: str, taken: set) -> str:
    return unique_name(clean_name(os.path.basename(path.rstrip("/")) or "root", "data"), taken)


def choose_sections(old: dict) -> list:
    current = [s for s in (old or {}).get("sections") or [] if isinstance(s, dict)]
    if current:
        print("Current sections: " + ", ".join(
            f"{s.get('name')} ({s.get('path') or s.get('db_type')})" for s in current))
        if ask_yes("Keep them?", True):
            return current
    sections, taken = [], set()
    print("\nWhat to back up. Each directory is a section: a backup chain of its own on the backup server.")
    for name, path in suggest_sections(load_registry()):
        if ask_yes(f"  {path}?", True):
            name = unique_name(name, taken)
            taken.add(name)
            sections.append({"name": name, "type": "directory", "path": path})
    while True:
        path = ask("  Another directory (Enter when done)")
        if not path:
            break
        if not path.startswith("/") or not os.path.isdir(path):
            print("    Not an existing absolute directory.")
            continue
        name = section_name(path, taken)
        taken.add(name)
        sections.append({"name": name, "type": "directory", "path": os.path.normpath(path)})

    ports = listening_ports()
    for db, port in DB_PORTS.items():
        if port not in ports:
            continue
        if not ask_yes(f"Something listens on port {port} ({db}). Dump and back up its databases?", False):
            continue
        user = ask(f"  {db} user", "postgres" if db == "postgresql" else "root")
        password = ask_secret(f"  {db} password (Enter for none)")
        name = unique_name(db, taken)
        taken.add(name)
        sections.append({"name": name, "type": "database", "db_type": db, "port": str(port),
                         "db_dump_location": f"{BACKUP_DUMP_DIR}/{name}", "dump_format": "sql",
                         "username": user, "password": password})
    return sections


def trust_host_key(server: str) -> bool:
    """Put the backup server's host key in root's known_hosts after the admin
    confirms its fingerprint. Backups run from a timer: an unknown key hangs them."""
    keygen = shutil.which("ssh-keygen", path=SAFE_PATH)
    if keygen and subprocess.run([keygen, "-F", server], capture_output=True).returncode == 0:
        print(f"The host key of {server} is already trusted (known_hosts).")
        return True
    scan = shutil.which("ssh-keyscan", path=SAFE_PATH)
    if not scan or not keygen:
        print("ssh-keyscan or ssh-keygen is missing; add the host key to /root/.ssh/known_hosts by hand.")
        return False
    keys = subprocess.run([scan, "-T", "10", server], capture_output=True, text=True).stdout
    if not keys.strip():
        print(f"No host key from {server} (ssh-keyscan got no answer).")
        return False
    prints = subprocess.run([keygen, "-lf", "-"], input=keys, capture_output=True, text=True).stdout
    print(f"\n{server} presents these host keys:\n" + "".join(f"  {l}\n" for l in prints.splitlines()))
    if not ask_yes("Do they match the backup server's (compare with ssh-keygen -lf on it)?", False):
        return False
    os.makedirs("/root/.ssh", mode=0o700, exist_ok=True)
    with open("/root/.ssh/known_hosts", "a") as f:
        f.write(keys if keys.endswith("\n") else keys + "\n")
    print("Added to /root/.ssh/known_hosts.")
    return True


def write_humbackup_config(path: Path, cfg: dict) -> None:
    if path.exists():
        backup = path.with_name(f"{path.name}.bak-{time.strftime('%Y%m%d%H%M%S')}")
        shutil.copy2(path, backup)
        os.chmod(backup, 0o600)
        print(f"The previous config is saved as {backup}")
    tmp = path.with_name(path.name + ".new")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as f:
        json.dump(cfg, f, indent=2)
        f.write("\n")
    os.replace(tmp, path)


def apt_install(packages: list) -> bool:
    if not packages:
        return True
    print(f"Installing {' '.join(packages)}", flush=True)
    env = {"PATH": SAFE_PATH, "DEBIAN_FRONTEND": "noninteractive", "LANG": "C.UTF-8"}
    return subprocess.run(["apt-get", "install", "-y", *packages], env=env).returncode == 0


def setup_backup(source: Path, env: dict) -> int:
    """The wizard: destination, authentication, host key, sections; writes
    config.json, checks it against the backup server, then turns on the timer."""
    prefix, config = find_humbackup(env)
    if not prefix:
        if install_humbackup(source, env, systemd=False) or not find_humbackup(read_env())[0]:
            return 1
        prefix, config = find_humbackup(read_env())
    path = Path(config or f"{prefix}/config.json")
    state, old, _ = read_humbackup_config(path)
    old = old if state in ("configured", "invalid") and old else {}
    host = env.get("HOST_NAME") or socket.gethostname().split(".")[0]

    print("\n=== Backup setup ===")
    print("Humbackup sends each section to sftp://<account>@<backup server>/<section> every night.")
    if old:
        print(f"This replaces {path}; the current one is kept next to it.")
    while True:
        server = ask("Backup server (host name)", str(old.get("backup_server_address") or env.get("BACKUP_SERVER", "")))
        if server and HOSTNAME_RE.match(server) and server not in PLACEHOLDER_SERVERS:
            break
        print("  A host name, please.")
    while True:
        account = ask("Account on the backup server", str(old.get("backup_server_user") or host))
        if ACCOUNT_RE.match(account):
            break
        print("  Letters, digits, '.', '_' and '-' only.")

    cfg = json.loads((source / "config.json.example").read_text())
    cfg.update(old)
    cfg["backup_server_address"], cfg["backup_server_user"] = server, account
    keys = ask_yes("Log in with an SSH key (recommended; otherwise a password)?",
                   old.get("ssh_authentication_method", "pre-shared keys") != "password")
    if keys:
        key = str(old.get("ssh_identity_file") or "")
        if not key or not os.path.isfile(key):
            key = BACKUP_SSH_KEY
        if not os.path.isfile(key):
            os.makedirs(os.path.dirname(key), mode=0o700, exist_ok=True)
            subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", f"humbackup@{host}", "-f", key],
                           check=True)
        pub = Path(key + ".pub").read_text().strip() if os.path.isfile(key + ".pub") else ""
        print(f"\nAdd this public key to ~{account}/.ssh/authorized_keys on {server}:\n\n  {pub}\n")
        input("Press Enter when it is there ")
        cfg.update(ssh_authentication_method="pre-shared keys", ssh_identity_file=key, ssh_password="")
    else:
        password = ask_secret(f"Password of {account}@{server}") or str(old.get("ssh_password") or "")
        cfg.update(ssh_authentication_method="password", ssh_password=password)
    trust_host_key(server)

    cfg["sections"] = choose_sections(old)
    if not cfg["sections"]:
        print("No sections: nothing saved.")
        return 1
    # Blackbox watches the backups now; mail only if it was set up before.
    if not old:
        cfg.setdefault("email", {})["enabled"] = False

    write_humbackup_config(path, cfg)
    print(f"Saved {path} (mode 600).")
    os.makedirs(DUPLICITY_CACHE, mode=0o700, exist_ok=True)
    for sec in cfg["sections"]:
        if sec.get("type") == "database" and sec.get("db_dump_location"):
            os.makedirs(sec["db_dump_location"], mode=0o700, exist_ok=True)

    need = []
    for sec in cfg["sections"]:
        tool, package = DB_CLIENT.get(sec.get("db_type"), (None, None))
        if tool and not shutil.which(tool, path=SAFE_PATH) and package not in need:
            need.append(package)
    if subprocess.run(["/usr/bin/python3", "-c", "import paramiko"], capture_output=True).returncode:
        need.append("python3-paramiko")   # for check --online
    apt_install(need)

    print("\nChecking the configuration and the backup server (backup.py check --online):\n")
    rc, _ = run_humbackup_check(prefix, str(path), online=True, show=True)
    if rc:
        print("The check found errors. The config is saved but the nightly timer stays off:"
              " fix them, then T in this menu.")
        return 1
    # The installer writes and enables humbackup.service and .timer.
    if install_humbackup(source, read_env(), systemd=True, force=True):
        return 1
    print("Backups are on: humbackup.timer runs them nightly between 00:00 and 04:00.")
    if ask_yes("Start the first backup now (in the background; a first full backup can take hours)?", False):
        subprocess.run(["systemctl", "start", "--no-block", HUMBACKUP_UNIT])
        print("Started. Follow it with: journalctl -u humbackup -f")
    return 0


def print_backup_summary(st: dict) -> None:
    text = {
        "none": "turned off for this server",
        "not_installed": "humbackup is not installed",
        "not_configured": "installed, not set up yet",
        "invalid": "set up, but the configuration has errors",
        "configured": "on" if st.get("timer") == "active" else "set up, but the nightly timer is off",
    }.get(st.get("state"), st.get("state") or "unknown")
    print(f"Backups: {text}" + (f" (humbackup {st['version']})" if st.get("version") else ""))
    if st.get("detail"):
        print(f"  {st['detail']}")
    if st.get("state") in ("configured", "invalid"):
        print(f"  Nightly timer: {st.get('timer')}" + ("; a backup is running now" if st.get("running") else ""))
        if st.get("service_result") not in ("", "success", None):
            print(f"  The last run failed ({st['service_result']}): journalctl -u humbackup")
        for sec in st.get("sections", []):
            when = sec.get("last_backup")
            age = f"{(time.time() - when) / 86400:.1f} days ago" if when else "never"
            extra = f", restore test {sec['restore_test']}" if sec.get("restore_test") else ""
            print(f"  {sec['name']:<16} last good backup {age}, last result {sec.get('last_result') or '-'}{extra}")


def turn_backups_off(st: dict) -> bool:
    if st.get("timer") == "active":
        print("Humbackup's nightly timer is on. Turning backups off for blackbox also stops the backups.")
        if not ask_yes("Disable humbackup.timer (config.json and the backups made are kept)?", False):
            return False
        subprocess.run(["systemctl", "disable", "--now", HUMBACKUP_TIMER])
    set_env_value("BACKUP", "none")
    print("Turned off. Blackbox shows this server as not backed up, on purpose.")
    return True


def turn_backups_on(source: Path) -> None:
    set_env_value("BACKUP", "auto")
    env = read_env()
    install_humbackup(source, env)
    prefix, config = find_humbackup(env)
    if prefix and read_humbackup_config(config)[0] == "configured" and (UNIT_DIR / HUMBACKUP_TIMER).exists():
        subprocess.run(["systemctl", "enable", "--now", HUMBACKUP_TIMER])
        print("Turned on again, with the configuration that was there.")


def cmd_backup(args) -> int:
    source = Path(args.source)
    while True:
        st = collect_backup_status(read_env(), previous=previous_backup_status())
        print()
        print_backup_summary(st)
        state = st["state"]
        options = {"q": "Back"}
        if state == "none":
            options = {"o": "Turn backups on", **options}
        else:
            if state == "configured":
                options = {"s": "Status (backup.py status)", "c": "Check the config and the backup server",
                           "r": "Run a backup now (in the background)", "n": "Set up again (new destination or sections)",
                           **options}
                options = {**{k: v for k, v in options.items() if k != "q"},
                           "h": "Read the backup history from the backup server", "q": "Back"}
                if st.get("timer") != "active":
                    options = {"t": "Check, then turn on the nightly timer", **options}
            elif state == "invalid":
                options = {"c": "Check the config and the backup server", "n": "Set up again", **options}
            elif state == "not_installed":
                options = {"i": "Install humbackup", **options}
            else:
                options = {"n": "Set up backups", **options}
            options = {**{k: v for k, v in options.items() if k != "q"}, "o": "Turn backups off for this server",
                       "q": "Back"}
        print()
        for k, v in options.items():
            print(f"  [{k.upper()}] {v}")
        choice = ask("Choice").lower()
        if choice not in options or choice == "q":
            return 0
        env = read_env()
        prefix, config = find_humbackup(env)
        if choice == "o" and state == "none":
            turn_backups_on(source)
        elif choice == "o":
            turn_backups_off(st)
        elif choice == "i":
            install_humbackup(source, env)
        elif choice == "n":
            setup_backup(source, env)
        elif choice == "s":
            subprocess.run(["/usr/bin/python3", f"{prefix}/backup.py", "--config", config, "status"], cwd=prefix)
        elif choice == "c":
            run_humbackup_check(prefix, config, online=True, show=True)
        elif choice == "t":
            if run_humbackup_check(prefix, config, online=True, show=True)[0]:
                print("The check found errors; the timer stays off.")
            elif not install_humbackup(source, env, systemd=True, force=True):
                print("Backups are on: humbackup.timer runs them nightly between 00:00 and 04:00.")
        elif choice == "h":
            sync_backup_history(prefix, config)
        elif choice == "r":
            subprocess.run(["systemctl", "start", "--no-block", HUMBACKUP_UNIT])
            print("Started. Follow it with: journalctl -u humbackup -f")
        # Blackbox sees the change within a minute.
        cmd_backup_status(SimpleArgs())


class SimpleArgs:
    verbose = False


def cmd_backup_install(args) -> int:
    env = read_env()
    if env.get("BACKUP", "auto") == "none":
        log("Backups are turned off for this server (BACKUP=none); humbackup left as it is")
        return 0
    return install_humbackup(Path(args.source), env)


def main() -> int:
    parser = argparse.ArgumentParser(prog="humlab-agents", description=__doc__.split("\n\n")[0])
    sub = parser.add_subparsers(dest="cmd", required=True)
    p = sub.add_parser("services", help="find and register services")
    p.add_argument("--auto", "--yes", action="store_true",
                   help="register what is found without asking (except what was declined or unregistered), "
                        "and unregister services without running containers for SERVICE_EXPIRE_DAYS days")
    p.set_defaults(func=cmd_services)
    sub.add_parser("list", help="show registered services").set_defaults(func=cmd_list)
    sub.add_parser("edit", help="rename or unregister services, picked by number").set_defaults(func=cmd_edit)
    p = sub.add_parser("remove", help="unregister services")
    p.add_argument("service", nargs="+")
    p.set_defaults(func=cmd_remove)
    p = sub.add_parser("inventory", help="write the container-to-service table for Vector")
    p.add_argument("--no-reload", action="store_true", help="don't reload Vector afterwards")
    p.add_argument("--no-trigger", action="store_true",
                   help="don't start a quick SBOM run when Dependency-Track is behind")
    p.set_defaults(func=cmd_inventory)
    p = sub.add_parser("sbom", help="scan images and upload SBOMs")
    p.add_argument("service", nargs="*", help="only these services")
    p.add_argument("--changed", action="store_true",
                   help="only new or changed images and stopped containers (what inventory starts)")
    p.set_defaults(func=cmd_sbom)
    p = sub.add_parser("render", help="fill @NAME@ placeholders in a template from an env file")
    p.add_argument("template")
    p.add_argument("env_file")
    p.set_defaults(func=cmd_render)
    sub.add_parser("gpu-check", help="exit 0 if nvidia-smi works here").set_defaults(func=cmd_gpu_check)
    sub.add_parser("gpu-exporter", help="serve NVIDIA GPU metrics on 127.0.0.1 for Vector").set_defaults(
        func=cmd_gpu_exporter)
    sub.add_parser("hostinfo", help="print OS, pending-reboot and backup metrics for Vector").set_defaults(
        func=cmd_hostinfo)
    p = sub.add_parser("backup-status", help="summarise humbackup's state for hostinfo")
    p.add_argument("-v", "--verbose", action="store_true", help="also print the summary")
    p.set_defaults(func=cmd_backup_status)
    for name, func, text in (("backup-install", cmd_backup_install, "install or upgrade humbackup"),
                             ("backup", cmd_backup, "backups: status, setup, turn off (interactive)")):
        p = sub.add_parser(name, help=text)
        p.add_argument("--source", required=True, help="humbackup/ in the agents checkout")
        p.set_defaults(func=func)
    args = parser.parse_args()
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
