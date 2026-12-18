"""Tests for agent/humlab_agents.py. Run: python3 -m unittest discover -s tests"""

import argparse
import contextlib
import io
import json
import os
import stat
import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "agent"))
import humlab_agents as ha  # noqa: E402

DIRECTORY_LABEL = "com.docker.compose.project.working_dir"


class ReadUserFile(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.TemporaryDirectory()
        self.addCleanup(self.dir.cleanup)

    def path(self, name):
        return os.path.join(self.dir.name, name)

    def test_reads_a_regular_file(self):
        Path(self.path("a")).write_text("hello")
        self.assertEqual(ha.read_user_file(self.path("a")), "hello")

    def test_caps_the_read(self):
        Path(self.path("a")).write_text("x" * 5000)
        self.assertEqual(len(ha.read_user_file(self.path("a"), limit=100)), 100)

    def test_refuses_a_symlink_to_dev_zero(self):
        os.symlink("/dev/zero", self.path("env"))
        with self.assertRaises(OSError):
            ha.read_user_file(self.path("env"))

    def test_refuses_a_symlink_to_a_regular_file(self):
        Path(self.path("a")).write_text("x")
        os.symlink(self.path("a"), self.path("b"))
        with self.assertRaises(OSError):
            ha.read_user_file(self.path("b"))

    def test_refuses_a_fifo_without_blocking(self):
        os.mkfifo(self.path("fifo"))
        with self.assertRaises(OSError):
            ha.read_user_file(self.path("fifo"))

    def test_compose_project_name_survives_a_hostile_env_file(self):
        Path(self.path("compose.yaml")).write_text("name: shop\n")
        os.symlink("/dev/zero", self.path(".env"))
        self.assertIn("shop", ha.declared_project_names(self.dir.name))

    def test_compose_project_name_survives_a_fifo_env_file(self):
        os.mkfifo(self.path(".env"))
        ha.declared_project_names(self.dir.name)

    def test_unit_with_hostile_dropins_is_still_parsed(self):
        unit = self.path("web.container")
        Path(unit).write_text("[Container]\nEnvironmentFile=/srv/web/.env\n")
        os.mkdir(unit + ".d")
        os.mkfifo(os.path.join(unit + ".d", "10-fifo.conf"))
        os.symlink("/dev/zero", os.path.join(unit + ".d", "20-zero.conf"))
        with mock.patch.object(ha.pwd, "getpwnam", return_value=SimpleNamespace(pw_dir="/srv/web", pw_uid=1000)):
            self.assertEqual(ha.host_paths(unit, "web"), ["/srv/web/.env"])


class Registry(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.TemporaryDirectory()
        self.addCleanup(self.dir.cleanup)
        for attr, name in (("REGISTRY", "services.conf"), ("IGNORED", "ignored.conf")):
            patcher = mock.patch.object(ha, attr, Path(self.dir.name, name))
            patcher.start()
            self.addCleanup(patcher.stop)

    def container(self, name, labels):
        return {"id": "a" * 64, "name": name, "image": "img", "image_id": "i", "labels": labels}

    def discover(self, containers):
        listed = {("podman", ha.pwd.getpwuid(os.getuid()).pw_name): containers}
        with mock.patch.object(ha, "running_containers", return_value=listed), \
                mock.patch.object(ha, "quadlet_users", return_value=[]), \
                mock.patch.object(ha, "find_compose_dirs", return_value=[]), \
                mock.patch.dict(os.environ, {"SERVICE_DISCOVERY": "auto"}), \
                contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
            return ha.cmd_services(argparse.Namespace(auto=True))

    def test_label_with_newline_cannot_add_a_section(self):
        evil = self.container("evil", {"com.docker.compose.project": "x]\n[visp", DIRECTORY_LABEL: self.dir.name})
        self.assertEqual(self.discover([evil]), 0)
        names = [s.name for s in ha.load_registry()]
        self.assertNotIn("visp", names)
        self.assertNotIn("x]\n[visp", names)
        # The file must still load as a whole.
        import configparser
        configparser.ConfigParser(interpolation=None).read(ha.REGISTRY)

    def test_working_dir_with_newline_is_ignored(self):
        evil = self.container("evil", {"com.docker.compose.project": "ok", DIRECTORY_LABEL: "/srv/a\n[visp]"})
        self.assertEqual(self.discover([evil]), 0)
        self.assertNotIn("visp", [s.name for s in ha.load_registry()])

    def test_save_registry_drops_invalid_names(self):
        good = ha.Service("good", "container", "podman", "root", "", container="c")
        bad = ha.Service("a]\n[b", "container", "podman", "root", "", container="c")
        evil_value = ha.Service("fine", "compose", "podman", "root", "/srv/x\n[b]")
        with contextlib.redirect_stderr(io.StringIO()):
            ha.save_registry([good, bad, evil_value])
        self.assertEqual([s.name for s in ha.load_registry()], ["good"])

    def test_load_registry_skips_invalid_section_names(self):
        ha.REGISTRY.write_text("[Bad Name]\ndeployment = compose\n[good]\ndeployment = compose\n")
        with contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual([s.name for s in ha.load_registry()], ["good"])

    def test_clean_name_always_satisfies_name_re(self):
        for raw in ("x]\n[visp", "_x", "...", "", "ÅÄÖ", "A B", "web_1"):
            self.assertRegex(ha.clean_name(raw, "fallback"), ha.NAME_RE)
        self.assertRegex(ha.clean_name("", "_bad"), ha.NAME_RE)


class Inventory(unittest.TestCase):
    def test_rows_carry_the_owners_uid(self):
        # Vector accepts a registered container's lines only from this uid.
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        me = ha.pwd.getpwuid(os.getuid())
        svc = ha.Service("web", "compose", "podman", me.pw_name, "/srv/web")
        svc.containers = [{"id": "1" * 64, "name": "web-1", "image": "nginx", "labels": {}}]
        inventory = Path(tmp.name, "inventory.csv")
        with mock.patch.object(ha, "INVENTORY", inventory), \
                mock.patch.object(ha, "load_registry", return_value=[svc]), \
                mock.patch.object(ha, "attach_containers"), \
                contextlib.redirect_stderr(io.StringIO()):
            ha.cmd_inventory(argparse.Namespace(no_reload=True, no_trigger=True))
        self.assertEqual(inventory.read_text().splitlines(),
                         ["container_id,container_name,service,image,owner_uid",
                          f"{'1' * 64},web-1,web,nginx,{me.pw_uid}"])


class SbomLifecycle(unittest.TestCase):
    """Dependency-Track shows only what runs: changed images are scanned again,
    and the projects of stopped containers are deactivated."""

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        d = Path(tmp.name)
        for name, value in (("SBOM_STATE", d / "sbom-state.json"), ("SBOM_DIR", d / "sbom"),
                            ("SBOM_LOCK", d / "sbom.lock"), ("DT_KEY_FILE", d / "dtrack.apikey")):
            patcher = mock.patch.object(ha, name, value)
            patcher.start()
            self.addCleanup(patcher.stop)
        ha.DT_KEY_FILE.write_text("key")
        self.svc = ha.Service("web", "compose", "podman", "alice", "/srv/web")
        self.containers = [self.container("web-app-1", "sha256:aaa")]
        self.uploads = []
        self.now = 1_000_000.0

    @staticmethod
    def container(name, image_id):
        return {"id": name, "name": name, "image": f"example/{name}:1", "image_id": image_id,
                "labels": {"com.docker.compose.project": "web"}}

    def attach(self, services, listed=None, failed=None):
        for s in services:
            s.containers = list(self.containers) if s.name == "web" else []

    def upload(self, name, version, bom, tags, parent=None, active=None, create=True):
        self.uploads.append({"name": name, "bom": bom, "active": active, "create": create})
        if "/" not in name:
            raise RuntimeError("HTTP 400: BOM cannot be uploaded to a collection project.")

    def run_sbom(self, changed=False):
        dt = mock.Mock(upload=self.upload)
        with mock.patch.object(ha, "load_registry", return_value=[self.svc]), \
                mock.patch.object(ha, "attach_containers", side_effect=self.attach), \
                mock.patch.object(ha, "scan_image", side_effect=lambda svc, c: {"components": [c["image_id"]]}), \
                mock.patch.object(ha, "DependencyTrack", return_value=dt), \
                mock.patch.object(ha.time, "time", return_value=self.now), \
                mock.patch.dict(os.environ, {"DT_URL": "http://dt", "HOST_NAME": "srv1"}), \
                contextlib.redirect_stderr(io.StringIO()):
            return ha.cmd_sbom(argparse.Namespace(service=[], changed=changed))

    def children(self):
        return [u for u in self.uploads if "/" in u["name"]]

    def test_upload_makes_the_project_active(self):
        self.assertEqual(self.run_sbom(), 0)
        self.assertEqual([(u["name"], u["active"]) for u in self.children()], [("web/web-app-1", True)])

    def test_quick_run_skips_unchanged_images_and_rescans_changed_ones(self):
        self.run_sbom()
        self.uploads.clear()
        self.run_sbom(changed=True)
        self.assertEqual(self.children(), [])
        self.containers = [self.container("web-app-1", "sha256:bbb")]
        self.run_sbom(changed=True)
        self.assertEqual([u["bom"] for u in self.children()], [{"components": ["sha256:bbb"]}])

    def test_stopped_container_is_deactivated_with_its_last_bom(self):
        self.run_sbom()
        self.containers = []
        self.uploads.clear()
        self.run_sbom(changed=True)            # noted as missing
        self.assertEqual(self.children(), [])
        self.now += ha.SBOM_RETIRE_AFTER - 60
        self.run_sbom(changed=True)            # still within the grace period
        self.assertEqual(self.children(), [])
        self.now += 120
        self.run_sbom(changed=True)
        self.assertEqual(self.children(), [{"name": "web/web-app-1", "bom": {"components": ["sha256:aaa"]},
                                            "active": False, "create": False}])
        self.assertFalse(ha.load_sbom_state()["web/web-app-1"]["active"])

    def test_container_back_within_grace_period_is_not_deactivated(self):
        self.run_sbom()
        saved = self.containers
        self.containers = []
        self.run_sbom(changed=True)
        self.containers = saved
        self.run_sbom(changed=True)
        self.containers = []
        self.now += ha.SBOM_RETIRE_AFTER + 60
        self.uploads.clear()
        self.run_sbom(changed=True)            # missing anew: the clock restarts
        self.assertEqual(self.children(), [])

    def test_deactivated_project_is_reactivated_when_it_runs_again(self):
        self.run_sbom()
        saved = self.containers
        self.containers = []
        self.run_sbom(changed=True)
        self.now += ha.SBOM_RETIRE_AFTER + 60
        self.run_sbom(changed=True)
        self.containers = saved
        self.uploads.clear()
        self.run_sbom(changed=True)
        self.assertEqual([(u["name"], u["active"]) for u in self.children()], [("web/web-app-1", True)])

    def test_unlistable_runtime_deactivates_nothing(self):
        self.run_sbom()
        self.containers = []
        state = ha.load_sbom_state()
        plan = ha.sbom_plan(state, {}, {("podman", "alice")}, self.now + 10 ** 6, changed_only=True)
        self.assertEqual(plan, {"scan": [], "back": [], "missing": [], "retire": []})

    def test_run_for_some_services_deactivates_nothing(self):
        self.run_sbom()
        state = ha.load_sbom_state()
        state["web/web-app-1"]["missing_since"] = 1
        plan = ha.sbom_plan(state, {}, set(), self.now, services=["other"])
        self.assertEqual(plan["retire"], [])

    def test_failed_scan_is_not_retried_at_once_by_quick_runs(self):
        with mock.patch.object(ha, "scan_image", side_effect=RuntimeError("syft failed")):
            dt = mock.Mock(upload=self.upload)
            with mock.patch.object(ha, "load_registry", return_value=[self.svc]), \
                    mock.patch.object(ha, "attach_containers", side_effect=self.attach), \
                    mock.patch.object(ha, "DependencyTrack", return_value=dt), \
                    mock.patch.object(ha.time, "time", return_value=self.now), \
                    mock.patch.dict(os.environ, {"DT_URL": "http://dt", "HOST_NAME": "srv1"}), \
                    contextlib.redirect_stderr(io.StringIO()):
                self.assertEqual(ha.cmd_sbom(argparse.Namespace(service=[], changed=True)), 1)
        self.attach([self.svc])
        current = ha.sbom_current([self.svc])
        state = ha.load_sbom_state()
        self.assertEqual(ha.sbom_plan(state, current, set(), self.now + 60, changed_only=True)["scan"], [])
        later = self.now + ha.SBOM_RETRY_AFTER + 1
        self.assertEqual(ha.sbom_plan(state, current, set(), later, changed_only=True)["scan"], ["web/web-app-1"])

    def test_image_projects_pick_the_same_image_every_time(self):
        svc = ha.Service("lab", "quadlet", "podman", "alice", "/srv/lab")
        a = {"id": "1", "name": "x1", "image": "example/nb:1", "image_id": "sha256:bbb", "labels": {}}
        b = {"id": "2", "name": "x2", "image": "example/nb:2", "image_id": "sha256:aaa", "labels": {}}
        for order in ([a, b], [b, a]):
            svc.containers = order
            self.assertEqual(ha.sbom_current([svc])["lab/image-nb"]["image"], "sha256:aaa")

    def test_inventory_starts_a_quick_run_only_when_behind(self):
        self.attach([self.svc])
        with mock.patch.object(ha.subprocess, "run") as run, contextlib.redirect_stderr(io.StringIO()):
            ha.trigger_sbom([self.svc], set())
        self.assertEqual(run.call_args.args[0], ["systemctl", "start", "--no-block", ha.SBOM_CHANGED_UNIT])
        self.run_sbom()
        self.attach([self.svc])
        with mock.patch.object(ha.subprocess, "run") as run, \
                mock.patch.object(ha.time, "time", return_value=self.now):
            ha.trigger_sbom([self.svc], set())
        run.assert_not_called()

    def test_inventory_does_nothing_without_a_dependency_track_key(self):
        ha.DT_KEY_FILE.unlink()
        self.attach([self.svc])
        with mock.patch.object(ha.subprocess, "run") as run:
            ha.trigger_sbom([self.svc], set())
        run.assert_not_called()

    def test_upload_sends_is_active_and_no_auto_create_when_asked(self):
        dt = ha.DependencyTrack("http://dt", "key")
        with mock.patch.object(ha.urllib.request, "urlopen") as urlopen:
            dt.upload("web/web-app-1", "srv1", {}, [], active=False, create=False)
        body = urlopen.call_args.args[0].data.decode()
        self.assertIn('name="isActive"\r\n\r\nfalse', body)
        self.assertIn('name="autoCreate"\r\n\r\nfalse', body)
        self.assertNotIn("projectTags", body)


class RunAs(unittest.TestCase):
    def test_service_user_commands_get_no_terminal_and_a_new_session(self):
        with mock.patch.object(ha.subprocess, "run") as run:
            ha.run_as("root", ["true"])
        kwargs = run.call_args.kwargs
        self.assertIs(kwargs["stdin"], ha.subprocess.DEVNULL)
        self.assertTrue(kwargs["start_new_session"])


class ScanImage(unittest.TestCase):
    def fake_user(self, name):
        return SimpleNamespace(pw_name=name, pw_uid=4242, pw_gid=4242)

    def run_scan(self, rootless):
        seen = {}
        chowns = []
        svc = ha.Service("web", "compose" if not rootless else "quadlet", "podman" if rootless else "docker",
                         "web" if rootless else "root", "/srv/web")
        container = {"image": "img:1", "image_id": "sha", "name": "c", "labels": {}}

        def fake_run_as(owner, argv, env=None, **kwargs):
            if "save" in argv:
                archive = argv[argv.index("-o") + 1]
                Path(archive).write_bytes(b"tar")
                seen["tmp_mode"] = stat.S_IMODE(os.stat(os.path.dirname(archive)).st_mode)
                seen["tmp"] = os.path.dirname(archive)
                return SimpleNamespace(stdout="")
            seen["syft_env"] = env
            return SimpleNamespace(stdout='{"components": []}')

        def fake_chown(path, uid, gid, **kwargs):
            chowns.append((path, kwargs.get("follow_symlinks", True)))

        with mock.patch.object(ha.pwd, "getpwnam", side_effect=self.fake_user), \
                mock.patch.object(ha.os, "chown", side_effect=fake_chown), \
                mock.patch.object(ha, "run_as", side_effect=fake_run_as):
            ha.scan_image(svc, container)
        return seen, chowns

    def test_root_saved_archive_is_chowned_without_following_symlinks(self):
        seen, chowns = self.run_scan(rootless=False)
        archive = [c for c in chowns if c[0].endswith("image.tar")]
        self.assertEqual(len(archive), 1)
        self.assertIs(archive[0][1], False)
        # The scanner owns nothing it could plant a symlink in next to the archive.
        self.assertEqual([c[0] for c in chowns if not c[0].endswith("image.tar")],
                         [os.path.join(seen["tmp"], "work")])
        self.assertEqual(seen["tmp_mode"], 0o711)
        self.assertEqual(seen["syft_env"]["TMPDIR"], os.path.join(seen["tmp"], "work"))

    def test_rootless_scan_uses_the_owners_directory(self):
        seen, chowns = self.run_scan(rootless=True)
        self.assertEqual(len(chowns), 1)
        self.assertEqual(chowns[0][0], seen["tmp"])


class Gpu(unittest.TestCase):
    SMI = ("0, GPU-aaa, NVIDIA A100-SXM4-40GB, 37, 12, 2048, 40960, 51, 88.50\n"
           "1, GPU-bbb, NVIDIA A100-SXM4-40GB, [N/A], [N/A], 0, 40960, [N/A], [N/A]\n")

    def sample(self, out=None, error=None):
        def run(*a, **k):
            if error:
                raise error
            return SimpleNamespace(stdout=out)
        with mock.patch.object(ha, "nvidia_smi", return_value="/usr/bin/nvidia-smi"), \
                mock.patch.object(ha.subprocess, "run", side_effect=run):
            return ha.gpu_sample()

    def reason(self, **kw):
        with self.assertRaises(ha.GpuError) as cm:
            self.sample(**kw)
        return cm.exception.reason

    def test_parse_and_render(self):
        gpus = self.sample(self.SMI)
        self.assertEqual([g["gpu"] for g in gpus], ["0", "1"])
        self.assertIsNone(gpus[1]["utilization"])
        text = ha.gpu_metrics(gpus)
        self.assertIn("host_gpu_up 1", text)
        self.assertNotIn("host_gpu_failure_info", text)
        self.assertIn('host_gpu_utilization_ratio{gpu="0",name="NVIDIA A100-SXM4-40GB"} 0.37', text)
        self.assertIn('host_gpu_memory_used_bytes{gpu="0",name="NVIDIA A100-SXM4-40GB"} 2147483648', text)
        # A value nvidia-smi cannot give is left out, not sent as 0.
        self.assertNotIn('host_gpu_utilization_ratio{gpu="1"', text)

    def test_failure_reasons(self):
        mismatch = ha.subprocess.CalledProcessError(
            18, "nvidia-smi", output="Failed to initialize NVML: Driver/library version mismatch\n"
                                     "NVML library version: 595.112\n", stderr="")
        self.assertEqual(self.reason(error=mismatch), "driver_mismatch")
        no_driver = ha.subprocess.CalledProcessError(
            9, "nvidia-smi", output="", stderr="NVIDIA-SMI has failed because it couldn't communicate "
                                               "with the NVIDIA driver.")
        self.assertEqual(self.reason(error=no_driver), "no_driver")
        self.assertEqual(self.reason(error=ha.subprocess.TimeoutExpired("nvidia-smi", 10)), "timeout")
        self.assertEqual(self.reason(out="No devices were found\n"), "no_devices")
        self.assertEqual(self.reason(error=ha.subprocess.CalledProcessError(1, "x", "", "odd")), "failed")
        with mock.patch.object(ha, "nvidia_smi", return_value=""):
            with self.assertRaises(ha.GpuError) as cm:
                ha.gpu_sample()
        self.assertEqual(cm.exception.reason, "not_found")

    def test_failure_metrics(self):
        self.assertEqual(ha.gpu_metrics(None, "driver_mismatch"),
                         "# TYPE host_gpu_up gauge\nhost_gpu_up 0\n"
                         "# TYPE host_gpu_failure_info gauge\nhost_gpu_failure_info{reason=\"driver_mismatch\"} 1\n")

    def test_exporter_follows_the_driver(self):
        """Fails after a driver upgrade, recovers after the reboot, no restart needed."""
        state = {"broken": False}
        calls = []
        now = [0.0]

        def sample():
            calls.append(now[0])
            if state["broken"]:
                raise ha.GpuError("driver_mismatch", "Driver/library version mismatch")
            return self.sample(self.SMI)

        e = ha.GpuExporter(sample=sample, clock=lambda: now[0])
        err = io.StringIO()
        with contextlib.redirect_stderr(err):
            self.assertIn("host_gpu_up 1", e.render())
            now[0] = 5
            e.render()
            self.assertEqual(len(calls), 1)          # cached
            state["broken"] = True
            for t in (11, 22, 33):                     # logged once, not every scrape
                now[0] = t
                self.assertIn('reason="driver_mismatch"', e.render())
            state["broken"] = False
            now[0] = 44
            text = e.render()
        self.assertIn("host_gpu_up 1", text)
        self.assertNotIn("failure", text)
        self.assertEqual(err.getvalue().count("nvidia-smi fails"), 1)
        self.assertEqual(err.getvalue().count("works again"), 1)


class HostInfo(unittest.TestCase):
    """hostinfo against a made-up root filesystem."""

    def setUp(self):
        d = tempfile.TemporaryDirectory()
        self.addCleanup(d.cleanup)
        self.root = Path(d.name)
        self.uname = lambda: SimpleNamespace(release=self.running, machine="x86_64")
        self.running = "6.8.0-49-generic"
        self.write("proc/stat", "cpu 1 2 3\nbtime 1000\n")

    def write(self, rel, text="", mtime=None):
        p = self.root / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text)
        if mtime:
            os.utime(p, (mtime, mtime))

    def kernel(self, release, mtime=500, boot=True):
        (self.root / "lib/modules" / release).mkdir(parents=True)
        self.write(f"boot/vmlinuz-{release}" if boot else f"lib/modules/{release}/vmlinuz", mtime=mtime)

    def metrics(self, rpm_after=lambda boot: []):
        out = {}
        for e in ha.hostinfo_events(self.root, self.uname, rpm_after):
            m = e["metric"]
            out.setdefault(m["name"], []).append((m.get("tags", {}), m["gauge"]["value"]))
        return out

    def test_os_release(self):
        self.write("etc/os-release", 'NAME="Ubuntu"\nVERSION_ID="24.04"\nID=ubuntu\n'
                                     'PRETTY_NAME="Ubuntu 24.04.1 LTS"\n# comment\n')
        self.kernel(self.running)
        m = self.metrics()
        self.assertEqual(m["host_os_info"], [({"id": "ubuntu", "version_id": "24.04", "name": "Ubuntu 24.04.1 LTS",
                                               "kernel": "6.8.0-49-generic", "arch": "x86_64"}, 1.0)])
        self.assertEqual(m["host_reboot_required"], [({}, 0.0)])
        self.assertNotIn("host_reboot_required_info", m)
        self.assertNotIn("host_reboot_required_since_timestamp_seconds", m)

    def test_os_release_fallback_and_unknown(self):
        self.write("usr/lib/os-release", "NAME='Rocky Linux'\nVERSION='9.5 (Blue Onyx)'\nID=rocky\nVERSION_ID=9.5\n")
        self.assertEqual(self.metrics()["host_os_info"][0][0]["name"], "Rocky Linux 9.5 (Blue Onyx)")
        (self.root / "usr/lib/os-release").unlink()
        tags = self.metrics()["host_os_info"][0][0]
        self.assertEqual((tags["id"], tags["name"]), ("unknown", "unknown"))

    def test_debian_flag_file(self):
        self.kernel(self.running)
        self.write("run/reboot-required", "*** System restart required ***\n", mtime=2000)
        self.write("run/reboot-required.pkgs", "libc6\nlinux-base\nlibc6\n")
        m = self.metrics()
        self.assertEqual(m["host_reboot_required"], [({}, 1.0)])
        self.assertEqual(m["host_reboot_required_info"], [({"reason": "packages", "packages": "libc6,linux-base"}, 1.0)])
        self.assertEqual(m["host_reboot_required_since_timestamp_seconds"], [({}, 2000.0)])

    def test_newer_kernel_installed(self):
        self.kernel("6.8.0-9-generic", mtime=100)       # older: natural sort, not string sort
        self.kernel(self.running, mtime=200)
        self.assertEqual(self.metrics()["host_reboot_required"], [({}, 0.0)])
        self.kernel("6.8.0-51-generic", mtime=3000)
        m = self.metrics()
        self.assertEqual(m["host_reboot_required_info"], [({"reason": "kernel", "packages": ""}, 1.0)])
        self.assertEqual(m["host_reboot_required_since_timestamp_seconds"], [({}, 3000.0)])

    def test_modules_dir_without_an_image_is_not_a_kernel(self):
        self.kernel(self.running)
        (self.root / "lib/modules/6.8.0-60-generic").mkdir()    # leftover dkms directory
        self.assertEqual(self.metrics()["host_reboot_required"], [({}, 0.0)])

    def test_running_kernel_removed(self):
        self.running = "5.14.0-427.13.1.el9_4.x86_64"
        self.kernel("5.14.0-503.14.1.el9_5.x86_64", mtime=4000, boot=False)   # RHEL keeps vmlinuz there
        self.assertEqual(self.metrics()["host_reboot_required_info"][0][0]["reason"], "kernel")
        self.running = "6.0.0"                                                # newer, but not installed
        self.assertEqual(self.metrics()["host_reboot_required_info"][0][0]["reason"], "kernel")

    def test_rpm_core_packages_after_boot(self):
        self.kernel(self.running)
        (self.root / "var/lib/rpm").mkdir(parents=True)
        seen = []

        def rpm_after(boot):
            seen.append(boot)
            return [("systemd", 1500.0), ("glibc", 1200.0)]
        m = self.metrics(rpm_after)
        self.assertEqual(seen, [1000.0])
        self.assertEqual(m["host_reboot_required_info"], [({"reason": "packages", "packages": "glibc,systemd"}, 1.0)])
        self.assertEqual(m["host_reboot_required_since_timestamp_seconds"], [({}, 1200.0)])
        # Not asked on a dpkg system (rpm may be installed there too).
        (self.root / "var/lib/dpkg").mkdir(parents=True)
        seen.clear()
        self.assertEqual(self.metrics(rpm_after)["host_reboot_required"], [({}, 0.0)])
        self.assertEqual(seen, [])

    def test_rpm_query_parsing(self):
        out = "glibc 900\nsystemd 1500\npackage dbus-broker is not installed\n"
        with mock.patch.object(ha.shutil, "which", return_value="/usr/bin/rpm"), \
                mock.patch.object(ha.subprocess, "run", return_value=SimpleNamespace(stdout=out)):
            self.assertEqual(ha.rpm_installed_after(1000.0), [("systemd", 1500.0)])

    def test_labels_are_cleaned_and_capped(self):
        self.write("etc/os-release", 'PRETTY_NAME="Evil\x1b[31m ' + "x" * 500 + '"\n')
        name = self.metrics()["host_os_info"][0][0]["name"]
        self.assertNotIn("\x1b", name)
        self.assertEqual(len(name), ha.LABEL_MAX)

    def test_command_prints_one_json_event_per_line(self):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            self.assertEqual(ha.cmd_hostinfo(None), 0)
        names = [json.loads(line)["metric"]["name"] for line in out.getvalue().splitlines()]
        self.assertEqual(names[:2], ["host_os_info", "host_reboot_required"])


class Backup(unittest.TestCase):
    """humbackup state: collector (root) and the metrics hostinfo makes of it."""

    NOW = 1_800_000_000.0

    def setUp(self):
        d = tempfile.TemporaryDirectory()
        self.addCleanup(d.cleanup)
        self.dir = Path(d.name)
        self.prefix = self.dir / "opt/humbackup"
        self.units = self.dir / "units"
        self.units.mkdir()
        self.checks = []
        self.timer = {"LoadState": "loaded", "ActiveState": "active"}
        self.service = {"LoadState": "loaded", "ActiveState": "inactive", "Result": "success"}
        self.check_result = (0, "No problems found.\n")

    def install(self, version="4.3.0"):
        self.prefix.mkdir(parents=True, exist_ok=True)
        (self.prefix / "backup.py").write_text(f'#!/usr/bin/env python3\nVERSION = "{version}"\n')

    def config(self, **over):
        status = self.dir / "status.json"
        cfg = {"backup_server_address": "backup.example.org", "backup_server_user": "web-01",
               "ssh_password": "s3cret", "status_file": str(status),
               "schedule": {"full_backup_interval": "3mo", "incremental_interval": "1d",
                            "expected_run_interval": "1d", "missed_backup_grace": "2d"},
               "sections": [{"name": "etc", "type": "directory", "path": "/etc"},
                            {"name": "pg", "type": "database", "db_type": "postgresql", "password": "dbpw",
                             "incremental_interval": "12h"}]}
        cfg.update(over)
        (self.prefix / "config.json").write_text(json.dumps(cfg))
        return status

    def props(self, unit, *names):
        return self.timer if unit == "humbackup.timer" else self.service

    def check(self, prefix, config):
        self.checks.append(config)
        return self.check_result

    def collect(self, env=None, previous=None):
        return ha.collect_backup_status(env or {}, now=self.NOW, previous=previous, check=self.check,
                                        props=self.props, unit_dir=self.units, prefixes=(str(self.prefix),))

    def test_intervals(self):
        self.assertEqual(ha.interval_seconds("1d"), 86400)
        self.assertEqual(ha.interval_seconds("12h"), 43200)
        self.assertEqual(ha.interval_seconds("2w"), 14 * 86400)
        self.assertEqual(ha.interval_seconds(2), 2 * 86400)
        self.assertAlmostEqual(ha.interval_seconds("3mo") / 86400, 91.3125)
        for off in ("none", "off", "", "soon", None, True):
            self.assertIsNone(ha.interval_seconds(off))

    def test_iso_seconds(self):
        self.assertEqual(ha.iso_seconds("2027-01-15T08:00:00Z"), ha.iso_seconds("2027-01-15T08:00:00+00:00"))
        self.assertEqual(ha.iso_seconds("2027-01-15T08:00:00"), ha.iso_seconds("2027-01-15T08:00:00Z"))
        self.assertIsNone(ha.iso_seconds("yesterday"))
        self.assertIsNone(ha.iso_seconds(None))

    def test_unit_gives_prefix_and_config(self):
        (self.units / "humbackup.service").write_text(
            "[Service]\nExecStart=/usr/bin/python3 /srv/hb/backup.py --config /srv/hb/conf.json backup\n")
        self.assertEqual(ha.humbackup_unit_paths(self.units), ("/srv/hb", "/srv/hb/conf.json"))
        (self.units / "humbackup.service").write_text("[Service]\nExecStart=/opt/humbackup/backup.py backup\n")
        self.assertEqual(ha.humbackup_unit_paths(self.units), ("/opt/humbackup", ""))

    def test_not_installed_and_turned_off(self):
        self.assertEqual(self.collect()["state"], "not_installed")
        self.install()
        st = self.collect({"BACKUP": "none"})
        self.assertEqual(st["state"], "none")
        self.assertEqual(self.checks, [])

    def test_missing_or_example_config_is_not_configured(self):
        self.install()
        self.assertEqual(self.collect()["state"], "not_configured")
        self.config(backup_server_address="example.com")
        self.assertEqual(self.collect()["state"], "not_configured")
        self.config(sections=[])
        self.assertEqual(self.collect()["state"], "not_configured")
        (self.prefix / "config.json").write_text("{ nope")
        self.assertEqual(self.collect()["state"], "invalid")
        self.assertEqual(self.checks, [])

    def test_configured(self):
        self.install()
        status = self.config()
        status.write_text(json.dumps({"last_run": "2027-01-15T02:00:00Z", "sections": {
            "etc": {"last_backup": "2027-01-15T02:00:00Z", "last_full": "2026-12-01T02:00:00Z",
                    "last_result": "success", "last_restore_test": "2027-01-15T02:10:00Z",
                    "last_restore_test_result": "ok"},
            "pg": {"last_backup": "2027-01-10T02:00:00Z", "last_result": "error"}}}))
        st = self.collect()
        self.assertEqual(st["state"], "configured")
        self.assertEqual((st["version"], st["timer"], st["check_errors"]), ("4.3.0", "active", 0))
        self.assertEqual(st["expected_interval"], 86400)
        self.assertEqual(st["grace"], 2 * 86400)
        etc, pg = st["sections"]
        self.assertEqual(etc["last_backup"], ha.iso_seconds("2027-01-15T02:00:00Z"))
        self.assertEqual((etc["restore_test"], etc["interval"]), ("ok", 86400))
        self.assertEqual((pg["last_result"], pg["interval"], pg["full_interval"]), ("error", 43200, ha.interval_seconds("3mo")))
        self.assertIsNone(pg["last_full"])
        # Nothing secret, and no paths, in what any local user may read.
        text = json.dumps(st)
        for secret in ("s3cret", "dbpw", "backup.example.org", "/etc"):
            self.assertNotIn(secret, text)

    def test_check_runs_again_only_when_something_changed(self):
        self.install()
        self.config()
        first = self.collect()
        self.collect(previous=first)
        self.assertEqual(len(self.checks), 1)
        self.config(log_level="DEBUG")       # different size
        self.check_result = (1, "ERROR  sections: ...\n\n2 error(s), 0 warning(s)\n")
        st = self.collect(previous=first)
        self.assertEqual(len(self.checks), 2)
        self.assertEqual((st["state"], st["check_errors"]), ("invalid", 2))

    def test_running_and_failed_service(self):
        self.install()
        self.config()
        self.service = {"LoadState": "loaded", "ActiveState": "activating", "Result": "exit-code"}
        self.timer = {"LoadState": "not-found"}
        st = self.collect()
        self.assertEqual((st["running"], st["service_result"], st["timer"]), (True, "exit-code", "missing"))

    def events(self, status, now=None):
        path = self.dir / "backup.json"
        path.write_text(json.dumps(status))

        def gauge(name, value, tags=None):
            return (name, tags or {}, value)
        return ha.backup_events(path, self.NOW if now is None else now, gauge)

    def test_events(self):
        self.install()
        status = self.config()
        status.write_text(json.dumps({"sections": {"etc": {
            "last_backup": "2027-01-15T02:00:00Z", "last_result": "success", "last_restore_test_result": "error"}}}))
        ev = self.events(self.collect())
        self.assertIn(("host_backup_info", {"state": "configured", "version": "4.3.0", "timer": "active"}, 1), ev)
        self.assertIn(("host_backup_run_failed", {}, 0), ev)
        self.assertIn(("host_backup_section_info", {"section": "pg", "type": "database"}, 1), ev)
        self.assertIn(("host_backup_section_ok", {"section": "etc"}, 1), ev)
        self.assertIn(("host_backup_section_restore_test_info", {"section": "etc", "result": "error"}, 1), ev)
        self.assertIn(("host_backup_section_interval_seconds", {"section": "pg"}, 43200.0), ev)
        names = {e[0] for e in ev}
        self.assertNotIn("host_backup_last_run_timestamp_seconds", names)   # never ran
        # pg was never backed up: no success time, no result.
        self.assertFalse([e for e in ev if e[1].get("section") == "pg" and e[0] in (
            "host_backup_section_last_success_timestamp_seconds", "host_backup_section_ok")])

    def test_stale_or_missing_status(self):
        self.assertEqual(self.events({"state": "configured", "collected": self.NOW - 7200}),
                         [("host_backup_info", {"state": "unknown", "version": "", "timer": ""}, 1)])
        self.assertEqual(ha.backup_events(self.dir / "missing.json", self.NOW, None), [])

    def test_hostinfo_includes_backup(self):
        root = self.dir / "root"
        path = root / str(ha.BACKUP_STATUS).lstrip("/")
        path.parent.mkdir(parents=True)
        path.write_text(json.dumps({"state": "none", "collected": self.NOW}))
        (root / "proc").mkdir()
        (root / "proc/stat").write_text("btime 1000\n")
        ev = ha.hostinfo_events(root, lambda: SimpleNamespace(release="6.8.0", machine="x86_64"),
                                lambda boot: [], now=lambda: self.NOW)
        self.assertIn({"state": "none", "version": "", "timer": ""},
                      [e["metric"].get("tags") for e in ev if e["metric"]["name"] == "host_backup_info"])

    def test_history_sync_only_where_humbackup_has_it(self):
        self.install("4.3.0")
        with mock.patch.object(ha.subprocess, "run") as run:
            self.assertEqual(ha.sync_backup_history(str(self.prefix), "/x/config.json"), 0)
        run.assert_not_called()
        (self.prefix / "backup.py").write_text('VERSION = "4.4.0"\n# sync-status\n')
        with mock.patch.object(ha.subprocess, "run", return_value=SimpleNamespace(returncode=1)) as run, \
                contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(ha.sync_backup_history(str(self.prefix), "/x/config.json"), 1)
        self.assertEqual(run.call_args.args[0][-3:], ["--config", "/x/config.json", "sync-status"])

    def test_install_syncs_history_of_a_configured_server(self):
        source = self.dir / "src"
        source.mkdir()
        (source / "backup.py").write_text('VERSION = "4.4.0"\n')
        self.install("1.x")
        self.config()
        with mock.patch.object(ha, "find_humbackup", return_value=(str(self.prefix), "")), \
                mock.patch.object(ha.shutil, "which", return_value="/usr/bin/apt-get"), \
                mock.patch.object(ha, "UNIT_DIR", self.units), \
                mock.patch.object(ha, "set_env_value"), \
                mock.patch.object(ha.subprocess, "run", return_value=SimpleNamespace(returncode=0)) as run, \
                mock.patch.object(ha, "sync_backup_history", return_value=0) as sync, \
                contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(ha.install_humbackup(source, {}), 0)
            self.assertEqual(run.call_args.kwargs["env"]["INSTALL_SYSTEMD"], "Y")
            sync.assert_called_once_with(str(self.prefix), f"{self.prefix}/config.json")
            # Not set up: no timer, nothing to sync.
            (self.prefix / "config.json").unlink()
            sync.reset_mock()
            self.assertEqual(ha.install_humbackup(source, {}, force=True), 0)
            self.assertEqual(run.call_args.kwargs["env"]["INSTALL_SYSTEMD"], "n")
            sync.assert_not_called()

    def test_set_env_value(self):
        env = self.dir / "agents.env"
        env.write_text("# c\nHOST_NAME=web-01\nBACKUP=auto\n")
        ha.set_env_value("BACKUP", "none", env)
        ha.set_env_value("HUMBACKUP_PREFIX", "/opt/humbackup", env)
        self.assertEqual(ha.read_env(env), {"HOST_NAME": "web-01", "BACKUP": "none", "HUMBACKUP_PREFIX": "/opt/humbackup"})
        self.assertTrue(env.read_text().startswith("# c\n"))

    def test_suggest_sections(self):
        dirs = {"/etc", "/home", "/srv", "/data/app", "/srv/visp"}
        services = [ha.Service("visp", "quadlet", "podman", "visp", "/srv/visp"),
                    ha.Service("App Two", "compose", "docker", "root", "/data/app"),
                    ha.Service("gone", "compose", "docker", "root", "/data/gone"),
                    ha.Service("c", "container", "docker", "root", "")]
        self.assertEqual(ha.suggest_sections(services, isdir=lambda p: p in dirs),
                         [("etc", "/etc"), ("home", "/home"), ("srv", "/srv"), ("app-two", "/data/app")])

    def test_listening_ports(self):
        net = self.dir / "net"
        net.mkdir()
        head = "  sl  local_address rem_address   st\n"
        (net / "tcp").write_text(head + "   0: 0100007F:1538 00000000:0000 0A x\n   1: 0100007F:0CEA 0100007F:9999 01 x\n")
        (net / "tcp6").write_text(head + "   0: 00000000000000000000000000000000:0CEA 00000000000000000000000000000000:0000 0A x\n")
        self.assertEqual(ha.listening_ports(net), {5432, 3306})


if __name__ == "__main__":
    unittest.main()
