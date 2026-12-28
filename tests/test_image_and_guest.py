from __future__ import annotations

import configparser
import contextlib
import errno
import importlib.machinery
import importlib.util
import io
import json
import os
import pathlib
import re
import shutil
import signal
import socket
import ssl
import subprocess
import sys
import tempfile
import textwrap
import threading
import time
import tomllib
import unittest
from collections.abc import Callable, Iterator
from unittest import mock
from xml.etree import ElementTree

sys.dont_write_bytecode = True

ROOT = pathlib.Path(__file__).resolve().parent.parent
IMAGE = ROOT / "image"
MKOSI = IMAGE / "mkosi"
EXTRA = MKOSI / "mkosi.extra"
GUEST_BIN = EXTRA / "usr/local/bin"
GUEST_LIB = EXTRA / "usr/local/lib/nue"
SCRIPTS = MKOSI / "scripts"
PROFILES = {
    "arm64": ("arm64", "nue-wild-arm64", "ttyAMA0"),
    "amd64": ("x86-64", "nue-wild-amd64", "ttyS0"),
}
BOOT_MODULES = [
    "xfs",
    "virtio_blk",
    "virtio_net",
    "virtio_pci",
    "virtio_console",
    "vmw_vsock_virtio_transport",
]
CHROME_KEY = "EB4C1BFD4F042F6DDDCCEC917721F63BD38B4796"
MANIFEST = {
    "schema_version": 1,
    "image": {
        "name": "nue-wild",
        "distribution": "ubuntu",
        "release": "resolute",
        "architectures": ["arm64", "amd64"],
        "min_kernel_version": "7.0.0-31.31",
        "default_user": "agent",
        "mkosi_min_version": 27,
        "output_format": "disk",
    },
    "storage": {
        "filesystem": "xfs",
        "reflink": True,
        "single_volume": True,
        "swap_min_gib": 32,
        "swap_max_disk_divisor": 8,
        "swapfile_path": "/var/swap/nue.swap",
    },
    "workspace": {
        "root": "/work",
        "slice_prefix": "nue-work-",
        "port_range_start": 20000,
        "port_range_size": 100,
        "direnv_config_dir": "/etc/direnv",
        "direnv_preapproved": True,
        "direnv_flake_fallback": True,
    },
    "limits": {"nofile_soft": 65536, "nofile_hard": 1048576},
    "sysctls": {
        "kernel.panic": 10,
        "kernel.panic_on_oops": 1,
        "kernel.apparmor_restrict_unprivileged_userns": 0,
        "kernel.apparmor_restrict_unprivileged_unconfined": 0,
        "fs.inotify.max_user_watches": 524288,
        "fs.inotify.max_user_instances": 1024,
        "vm.max_map_count": 1048576,
    },
    "desktop": {
        "browser": "google-chrome-stable",
        "spaces_dir": "/tmp/nue-spaces",
        "spaces_socket": "/tmp/nue-spaces/ctl.sock",
        "space_slice_prefix": "nue-space-",
        "desktop_mcp_python": "/usr/bin/python3",
        "desktop_mcp_script": "/usr/local/lib/nue/desktop_mcp.py",
        "agent_shell_hook": "/usr/local/lib/nue/agent-shell.sh",
        "manifest_path": "/etc/nue/AGENTS.md",
        "screenshot_compression_level": 1,
        "space_keep_seconds": 1800,
        "space_keep_max": 3,
        "space_memory_max": "6G",
        "space_memory_swap_max": "1G",
        "viewer_resize_lock": True,
    },
    "privileges": {
        "passwordless_sudo": True,
        "docker": True,
        "apt": True,
        "internal_sandboxing": False,
    },
}
linux_only = unittest.skipUnless(sys.platform == "linux", "needs Linux")


def load_module(name: str, path: pathlib.Path):
    loader = importlib.machinery.SourceFileLoader(name, str(path))
    spec = importlib.util.spec_from_loader(name, loader)
    assert spec is not None
    module = importlib.util.module_from_spec(spec)
    loader.exec_module(module)
    return module


check_comments = load_module("check_comments", ROOT / "scripts" / "check-comments.py")
workspace = load_module("nue_workspace", GUEST_BIN / "nue-workspace")
env_load = load_module("nue_env_load", GUEST_BIN / "nue-env-load")
nue_space = load_module("nue_space", GUEST_BIN / "nue-space")
desktop = load_module("desktop_mcp", GUEST_LIB / "desktop_mcp.py")
wait_button = load_module("wait_button", GUEST_LIB / "wait_button.py")


def read(relative: str) -> str:
    return (EXTRA / relative).read_text(encoding="utf-8")


def settings(path: pathlib.Path) -> configparser.ConfigParser:
    parser = configparser.ConfigParser(interpolation=None, delimiters=("=",))
    parser.optionxform = str
    parser.read_string(path.read_text(encoding="utf-8"))
    return parser


def items(value: str) -> list[str]:
    return value.replace(",", " ").split()


def assignments(text: str) -> dict[str, str]:
    pairs = (line.split("=", 1) for line in text.splitlines() if "=" in line)
    return {name.strip(): value.strip() for name, value in pairs}


def write_tool(directory: pathlib.Path, name: str, body: str) -> pathlib.Path:
    path = directory / name
    path.write_text(f"#!{sys.executable}\n{textwrap.dedent(body)}", encoding="utf-8")
    path.chmod(0o755)
    return path


def wait_for(ready: Callable[[], bool], seconds: float = 10) -> None:
    deadline = time.monotonic() + seconds
    while not ready():
        if time.monotonic() > deadline:
            raise AssertionError("the condition did not become true in time")
        time.sleep(0.01)


class TemporaryDirectoryTest(unittest.TestCase):
    def setUp(self) -> None:
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.tmp = pathlib.Path(os.path.realpath(directory.name))

    def patch(self, target, name: str, value) -> None:
        patcher = mock.patch.object(target, name, value)
        patcher.start()
        self.addCleanup(patcher.stop)

    def patch_environment(self, **changes: str) -> None:
        patcher = mock.patch.dict(os.environ, changes)
        patcher.start()
        self.addCleanup(patcher.stop)

    def tools_first(self) -> pathlib.Path:
        tools = self.tmp / "tools"
        tools.mkdir(exist_ok=True)
        self.patch_environment(PATH=f"{tools}{os.pathsep}{os.environ['PATH']}")
        return tools


class ManifestTest(unittest.TestCase):
    path = IMAGE / "wild-vm.toml"

    def test_python_reads_the_canonical_values(self) -> None:
        with self.path.open("rb") as source:
            self.assertEqual(tomllib.load(source), MANIFEST)

    @unittest.skipUnless(shutil.which("nix"), "needs nix")
    def test_nix_reads_the_same_values(self) -> None:
        with tempfile.TemporaryDirectory() as state:
            done = subprocess.run(
                [
                    "nix",
                    "--extra-experimental-features",
                    "nix-command",
                    "eval",
                    "--store",
                    "dummy://",
                    "--impure",
                    "--json",
                    "--expr",
                    f"builtins.fromTOML (builtins.readFile {json.dumps(str(self.path))})",
                ],
                env={**os.environ, "HOME": state},
                stdin=subprocess.DEVNULL,
                capture_output=True,
                text=True,
                check=False,
            )
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertEqual(json.loads(done.stdout), MANIFEST)


class MkosiConfigTest(unittest.TestCase):
    def test_main_config_builds_one_uncompressed_ubuntu_disk(self) -> None:
        config = settings(MKOSI / "mkosi.conf")
        image = MANIFEST["image"]
        self.assertEqual(
            config["Config"]["MinimumVersion"], str(image["mkosi_min_version"])
        )
        self.assertEqual(
            dict(config["Distribution"]),
            {
                "Distribution": image["distribution"],
                "Release": image["release"],
                "Repositories": "universe",
            },
        )
        self.assertEqual(
            dict(config["Output"]),
            {
                "Format": "disk",
                "CompressOutput": "none",
                "SplitArtifacts": "yes",
                "ManifestFormat": "json",
                "OutputDirectory": "out",
            },
        )
        content = config["Content"]
        self.assertEqual(content["Bootable"], "yes")
        self.assertEqual(content["PostInstallationScripts"], "scripts/postinst.sh")
        self.assertEqual(content["FinalizeScripts"], "scripts/finalize.sh")
        self.assertEqual(items(content["KernelInitrdModules"]), BOOT_MODULES)
        self.assertEqual(config["Build"]["WithNetwork"], "yes")
        self.assertEqual(
            sorted(items(config["Build"]["Environment"])),
            [
                "NUE_ALLOW_MISSING_GUEST_BIN",
                "NUE_ALLOW_MISSING_PROVIDERS",
                "NUE_GUEST_BIN",
                "NUE_PROVIDERS_DIR",
            ],
        )

    def test_packages_cover_every_tool_that_the_guest_scripts_start(self) -> None:
        packages = set(items(settings(MKOSI / "mkosi.conf")["Content"]["Packages"]))
        self.assertLessEqual(
            {
                "build-essential",
                "ca-certificates",
                "chrony",
                "cloud-guest-utils",
                "curl",
                "dbus-user-session",
                "direnv",
                "docker.io",
                "dracut",
                "fd-find",
                "fdisk",
                "fonts-dejavu-core",
                "fonts-noto-color-emoji",
                "git",
                "gpg",
                "imagemagick",
                "jq",
                "nix-bin",
                "nix-setup-systemd",
                "openbox",
                "openssh-server",
                "python3",
                "python3-pip",
                "python3-venv",
                "ripgrep",
                "rsync",
                "screen",
                "sqlite3",
                "sudo",
                "systemd",
                "systemd-resolved",
                "tigervnc-standalone-server",
                "tigervnc-viewer",
                "tint2",
                "tmux",
                "unzip",
                "x11-utils",
                "x11-xserver-utils",
                "xdg-utils",
                "xdotool",
                "xfsprogs",
                "xterm",
                "xz-utils",
                "zstd",
            },
            packages,
        )

    def test_profiles_select_architecture_output_and_console(self) -> None:
        self.assertEqual(sorted(PROFILES), sorted(MANIFEST["image"]["architectures"]))
        for profile, (architecture, output, console) in PROFILES.items():
            with self.subTest(profile=profile):
                config = settings(MKOSI / "mkosi.profiles" / profile / "mkosi.conf")
                self.assertEqual(config["Distribution"]["Architecture"], architecture)
                self.assertEqual(config["Output"]["Output"], output)
                self.assertEqual(
                    config["Content"]["KernelCommandLine"],
                    f"root=LABEL=nue-root rw console={console} systemd.firstboot=no",
                )
                self.assertEqual(
                    items(config["Content"]["Packages"]), ["linux-image-generic"]
                )

    def test_one_growing_xfs_partition_holds_everything(self) -> None:
        definitions = sorted((MKOSI / "mkosi.repart").iterdir())
        self.assertEqual([path.name for path in definitions], ["10-root.conf"])
        partition = settings(definitions[0])["Partition"]
        expected = {
            "Type": "root",
            "Label": "nue-root",
            "Format": MANIFEST["storage"]["filesystem"],
            "CopyFiles": "/",
            "GrowFileSystem": "yes",
            "Minimize": "off",
            "SplitName": "-",
        }
        self.assertEqual({name: partition[name] for name in expected}, expected)
        self.assertNotIn("MakeFilesystemOptions", partition)
        self.assertRegex(partition["SizeMinBytes"], r"^\d+G$")

    @unittest.skipUnless(shutil.which("mkosi"), "needs mkosi")
    def test_mkosi_accepts_both_profiles(self) -> None:
        for profile, (architecture, output, console) in PROFILES.items():
            with self.subTest(profile=profile):
                done = subprocess.run(
                    [
                        "mkosi",
                        "--directory",
                        str(MKOSI),
                        "--profile",
                        profile,
                        "summary",
                        "--json",
                    ],
                    stdin=subprocess.DEVNULL,
                    capture_output=True,
                    text=True,
                    check=False,
                )
                self.assertEqual(done.returncode, 0, done.stderr)
                summary = json.loads(done.stdout)["Images"][-1]
                self.assertEqual(summary["Architecture"], architecture)
                self.assertEqual(summary["Output"], output)
                self.assertEqual(summary["Distribution"], "ubuntu")
                self.assertEqual(summary["Release"], "resolute")
                self.assertEqual(summary["Format"], "disk")
                self.assertEqual(summary["CompressOutput"], "none")
                self.assertEqual(summary["KernelInitrdModules"], BOOT_MODULES)
                self.assertEqual(
                    summary["KernelCommandLine"],
                    [
                        "root=LABEL=nue-root",
                        "rw",
                        f"console={console}",
                        "systemd.firstboot=no",
                    ],
                )
                self.assertIn("linux-image-generic", summary["Packages"])
                self.assertLessEqual({"kernel"}, set(summary["SplitArtifacts"]))
                for name, script in (
                    ("PostInstallationScripts", "postinst.sh"),
                    ("FinalizeScripts", "finalize.sh"),
                ):
                    self.assertEqual(
                        [pathlib.Path(path).name for path in summary[name]], [script]
                    )
                self.assertEqual(
                    [pathlib.Path(path).name for path in summary["RepartDirectories"]],
                    ["mkosi.repart"],
                )


class OverlayTest(unittest.TestCase):
    def test_boot_creates_the_directories_that_mkosi_cannot_ship(self) -> None:
        self.assertEqual(
            read("etc/tmpfiles.d/90-nue-work.conf").splitlines(),
            ["d /work 0755 agent agent -", "d /var/swap 0700 root root -"],
        )
        self.assertEqual(
            read("etc/tmpfiles.d/91-nue-spaces.conf").splitlines(),
            [f"x {MANIFEST['desktop']['spaces_dir']}"],
        )

    def test_kernel_settings_match_the_manifest(self) -> None:
        actual = assignments(read("etc/sysctl.d/90-nue.conf"))
        expected = {name: str(value) for name, value in MANIFEST["sysctls"].items()}
        self.assertEqual(actual, expected)

    def test_open_file_limits_match_the_manifest(self) -> None:
        soft = MANIFEST["limits"]["nofile_soft"]
        hard = MANIFEST["limits"]["nofile_hard"]
        self.assertEqual(
            read("etc/security/limits.d/90-nue.conf").splitlines(),
            [f"* soft nofile {soft}", f"* hard nofile {hard}"],
        )
        for manager in ("system", "user"):
            config = settings(EXTRA / f"etc/systemd/{manager}.conf.d/90-nue.conf")
            self.assertEqual(
                config["Manager"]["DefaultLimitNOFILE"], f"{soft}:{hard}", manager
            )

    def test_agent_has_passwordless_sudo(self) -> None:
        self.assertEqual(
            read("etc/sudoers.d/90-nue").splitlines(),
            ["agent ALL=(ALL:ALL) NOPASSWD: ALL", "%sudo ALL=(ALL:ALL) NOPASSWD: ALL"],
        )

    def test_direnv_trusts_the_workspace_root_everywhere(self) -> None:
        config = tomllib.loads(read("etc/direnv/direnv.toml"))
        root = MANIFEST["workspace"]["root"]
        self.assertEqual(config, {"whitelist": {"prefix": [root]}})
        assignment = f"DIRENV_CONFIG={MANIFEST['workspace']['direnv_config_dir']}"
        self.assertEqual(
            read("etc/environment.d/90-nue.conf").splitlines(), [assignment]
        )
        self.assertEqual(
            read("etc/profile.d/90-nue-env.sh").splitlines(),
            [
                "#!/bin/sh",
                f"export {assignment}",
                'export PATH="$HOME/.nix-profile/bin:$PATH"',
            ],
        )

    def test_the_agent_can_build_flakes(self) -> None:
        self.assertEqual(
            assignments(read("etc/nix/nix.conf")),
            {
                "experimental-features": "nix-command flakes",
                "sandbox": "true",
                "trusted-users": "root agent",
            },
        )
        self.assertIn(
            "--groups sudo,docker,nix-users ", (SCRIPTS / "postinst.sh").read_text()
        )

    def test_storage_is_ready_before_swap_and_user_sessions(self) -> None:
        firstboot = settings(EXTRA / "etc/systemd/system/nue-firstboot.service")
        swap = settings(EXTRA / "etc/systemd/system/nue-swap.service")
        sessions = settings(EXTRA / "etc/systemd/system/user@.service.d/90-nue.conf")
        self.assertIn("nue-swap.service", items(firstboot["Unit"]["Before"]))
        self.assertIn("ssh.service", items(firstboot["Unit"]["Before"]))
        self.assertIn("nue-firstboot.service", items(swap["Unit"]["After"]))
        self.assertIn("systemd-tmpfiles-setup.service", items(swap["Unit"]["After"]))
        self.assertEqual(
            items(sessions["Unit"]["After"]),
            ["nue-firstboot.service", "nue-swap.service"],
        )
        self.assertEqual(
            firstboot["Service"]["ExecStart"], "/usr/local/bin/nue-firstboot"
        )
        self.assertEqual(swap["Service"]["ExecStart"], "/usr/local/bin/nue-swap-setup")
        for unit in (firstboot, swap):
            self.assertEqual(unit["Service"]["Type"], "oneshot")
            self.assertEqual(unit["Service"]["RemainAfterExit"], "yes")
            self.assertEqual(unit["Install"]["WantedBy"], "multi-user.target")

    def test_presets_enable_the_units_because_mkosi_applies_presets_last(self) -> None:
        system = read("etc/systemd/system-preset/10-nue.preset").splitlines()
        user = read("etc/systemd/user-preset/10-nue.preset").splitlines()
        for unit in ("nue-firstboot.service", "nue-swap.service"):
            self.assertIn(f"enable {unit}", system)
        self.assertEqual(user, ["enable nue-spaced.service"])

    def test_screen_service_and_slices_match_the_manifest(self) -> None:
        service = settings(EXTRA / "etc/systemd/user/nue-spaced.service")
        self.assertEqual(
            service["Service"]["ExecStart"],
            "/usr/bin/python3 /usr/local/bin/nue-space daemon",
        )
        self.assertEqual(service["Install"]["WantedBy"], "default.target")
        screens = settings(EXTRA / "etc/systemd/user/nue-space-.slice.d/90-limit.conf")[
            "Slice"
        ]
        self.assertEqual(
            dict(screens),
            {
                "MemoryMax": MANIFEST["desktop"]["space_memory_max"],
                "MemorySwapMax": MANIFEST["desktop"]["space_memory_swap_max"],
            },
        )
        jobs = settings(
            EXTRA / "etc/systemd/user/nue-work-.slice.d/90-accounting.conf"
        )["Slice"]
        self.assertEqual(
            dict(jobs),
            {f"{name}Accounting": "yes" for name in ("Memory", "CPU", "IO", "Tasks")},
        )

    def test_agents_start_the_desktop_server_with_the_system_python(self) -> None:
        command = MANIFEST["desktop"]["desktop_mcp_python"]
        arguments = [MANIFEST["desktop"]["desktop_mcp_script"]]
        claude = json.loads(read("etc/skel/.claude.json"))["mcpServers"]["desktop"]
        self.assertEqual((claude["command"], claude["args"]), (command, arguments))
        codex = tomllib.loads(read("etc/skel/.codex/config.toml"))
        self.assertEqual(
            codex["mcp_servers"]["desktop"],
            {
                "command": command,
                "args": arguments,
                "default_tools_approval_mode": "approve",
            },
        )

    def test_managed_agent_settings_install_the_shell_hook(self) -> None:
        hook = MANIFEST["desktop"]["agent_shell_hook"]
        claude = json.loads(read("etc/claude-code/managed-settings.json"))
        self.assertEqual(claude["env"], {"NUE_AGENT": "claude"})
        self.assertEqual(
            claude["hooks"]["SessionStart"],
            [{"hooks": [{"type": "command", "command": hook}]}],
        )
        codex = tomllib.loads(read("etc/codex/managed_config.toml"))
        self.assertEqual(codex["features"], {"shell_snapshot": False})
        self.assertEqual(
            codex["shell_environment_policy"]["set"],
            {"BASH_ENV": hook, "NUE_AGENT": "codex"},
        )
        self.assertIn(
            MANIFEST["desktop"]["manifest_path"], codex["developer_instructions"]
        )

    def test_links_open_in_the_wrapper(self) -> None:
        entry = settings(EXTRA / "usr/share/applications/nue-chrome.desktop")
        self.assertEqual(
            entry["Desktop Entry"]["Exec"], "/usr/local/bin/google-chrome %U"
        )
        defaults = settings(EXTRA / "etc/xdg/mimeapps.list")["Default Applications"]
        for kind in ("text/html", "x-scheme-handler/http", "x-scheme-handler/https"):
            self.assertEqual(defaults[kind], "nue-chrome.desktop")

    def test_window_manager_files_are_valid(self) -> None:
        for name in ("openbox-rc.xml", "menu.xml"):
            ElementTree.fromstring(read(f"etc/xdg/nue/{name}"))
        self.assertIn("/usr/local/bin/nue-space menu", read("etc/xdg/nue/menu.xml"))
        self.assertEqual(nue_space.OPENBOX_CONFIG, "/etc/xdg/nue/openbox-rc.xml")
        self.assertEqual(nue_space.PANEL_CONFIG, "/etc/xdg/nue/tint2rc")
        self.assertTrue((EXTRA / "etc/xdg/nue/tint2rc").is_file())

    def test_instructions_cover_the_machine(self) -> None:
        text = read("usr/share/nue/agent-instructions.tmpl")
        for fact in (
            "Ubuntu 26.04",
            "`sudo` needs no password",
            "/work/<id>/<repo>",
            "--reflink=auto",
            "systemd-run --user -d -E PATH --expand-environment=no",
            "EffectiveMemoryMax",
            "google-chrome-stable --headless=new",
            "do not pass `--no-sandbox`",
            "screen_info",
        ):
            self.assertIn(fact, text)
        self.assertNotIn("Current host", text)

    def test_guest_constants_match_the_manifest(self) -> None:
        work, screens = MANIFEST["workspace"], MANIFEST["desktop"]
        self.assertEqual(workspace.WORK_ROOT, work["root"])
        self.assertEqual(workspace.SLICE_PREFIX, work["slice_prefix"])
        self.assertEqual(workspace.PORT_RANGE_START, work["port_range_start"])
        self.assertEqual(workspace.PORT_RANGE_SIZE, work["port_range_size"])
        self.assertEqual(env_load.SYSTEM_DIRENV_CONFIG, work["direnv_config_dir"])
        self.assertEqual(nue_space.SPACES_DIR, screens["spaces_dir"])
        self.assertEqual(nue_space.SOCKET_PATH, screens["spaces_socket"])
        self.assertEqual(nue_space.SLICE_PREFIX, screens["space_slice_prefix"])
        self.assertEqual(nue_space.KEEP_SECONDS, screens["space_keep_seconds"])
        self.assertEqual(nue_space.KEEP_MAX, screens["space_keep_max"])
        self.assertEqual(desktop.SPACES_DIR, screens["spaces_dir"])
        self.assertEqual(desktop.SOCKET_PATH, screens["spaces_socket"])
        self.assertEqual(desktop.CACHE_DIR, nue_space.CACHE_DIR)
        self.assertEqual(desktop.FIRST_DISPLAY, nue_space.FIRST_DISPLAY)


class SourceTest(unittest.TestCase):
    def scripts(self) -> Iterator[tuple[pathlib.Path, str]]:
        for path in sorted(IMAGE.rglob("*")):
            if not path.is_file():
                continue
            first = path.read_bytes().split(b"\n", 1)[0].decode(errors="replace")
            if first.startswith("#!") or path.suffix in {".py", ".sh"}:
                yield path, first

    def test_scripts_have_known_interpreters_modes_and_no_comments(self) -> None:
        kinds: dict[str, str] = {
            "#!/usr/bin/python3": "python",
            "#!/usr/bin/env bash": "shell",
            "#!/bin/sh": "shell",
        }
        seen = []
        for path, first in self.scripts():
            with self.subTest(path=path.relative_to(ROOT)):
                self.assertIn(first, kinds)
                text = path.read_text(encoding="utf-8")
                comments = (
                    check_comments.find_python_comments(text)
                    if kinds[first] == "python"
                    else check_comments.find_hash_comments(text, allow_shebang=True)
                )
                self.assertEqual(comments, [])
                if path.parent.name != "profile.d":
                    self.assertTrue(os.access(path, os.X_OK), "is not executable")
                seen.append(path.name)
        self.assertLessEqual(
            {
                "agent-shell.sh",
                "desktop_mcp.py",
                "finalize.sh",
                "google-chrome",
                "nue-env-load",
                "nue-firstboot",
                "nue-space",
                "nue-swap-setup",
                "nue-workspace",
                "postinst.sh",
                "wait_button.py",
            },
            set(seen),
        )

    def test_guest_programs_use_only_the_standard_library(self) -> None:
        for path, first in self.scripts():
            if "python" not in first:
                continue
            text = path.read_text(encoding="utf-8")
            for name in re.findall(r"^(?:import|from) (\w+)", text, re.MULTILINE):
                self.assertIn(name, sys.stdlib_module_names, path.name)

    def test_image_tree_has_no_markdown_or_tool_caches(self) -> None:
        for path in IMAGE.rglob("*"):
            self.assertNotEqual(path.suffix, ".md", path)
            if MKOSI / "out" not in path.parents:
                self.assertNotIn(path.name, {"__pycache__", ".ruff_cache"}, path)


FAKE_CHROOT = """
import json, os, pathlib, sys

arguments = sys.argv[1:]
buildroot = pathlib.Path(os.environ["BUILDROOT"])
with open(os.environ["CHROOT_LOG"], "a") as log:
    log.write(json.dumps(arguments) + "\\n")
command = " ".join(arguments)
modules = os.environ.get("FAKE_INITRD_MODULES", "xfs virtio_blk virtio_net virtio_pci virtio_console vmw_vsock_virtio_transport")
kernel = "linux-image-7.0.0-56-generic"
if command.startswith("dpkg-query -W"):
    print(os.environ.get("FAKE_KERNELS", f"installed {kernel} 7.0.0-56.56"))
elif command.startswith("dpkg-query -S"):
    print(f"{kernel}: {arguments[-1]}")
elif command.startswith("dpkg --compare-versions"):
    key = lambda text: [int(part) for part in text.replace("-", ".").split(".")]
    sys.exit(0 if key(arguments[2]) >= key(arguments[4]) else 1)
elif command.startswith("jq -er"):
    print("xfs virtio_blk virtio_net virtio_pci virtio_console vmw_vsock_virtio_transport")
elif command.startswith("jq -n"):
    names = {arguments[i + 1]: arguments[i + 2] for i, name in enumerate(arguments) if name == "--arg"}
    print(json.dumps(names))
elif arguments[0] == "dracut":
    (buildroot / arguments[-1].lstrip("/")).write_bytes(b"initrd")
elif arguments[0] == "lsinitrd":
    print("\\n".join(f"usr/lib/modules/x/kernel/{name}.ko.zst" for name in modules.split()))
elif arguments[0] == "mktemp":
    print(arguments[-1].replace("X", "0"))
elif arguments[0] == "gpg":
    print("pub:-:4096:1:7721F63BD38B4796:1460440275:::-:")
    print("fpr:::::::::" + os.environ.get("FAKE_CHROME_KEY", "0000") + ":")
elif command == "systemctl is-enabled tmp.mount":
    print(os.environ.get("FAKE_TMP_MOUNT", "masked"))
    sys.exit(1)
elif command.startswith("find /home/agent"):
    print(os.environ.get("FAKE_FOREIGN_FILE", ""))
elif "is-enabled" in arguments:
    unit = arguments[-1]
    disabled = unit in os.environ.get("FAKE_DISABLED", "").split()
    print("disabled" if disabled else "enabled")
    sys.exit(1 if disabled else 0)
elif command == "/usr/local/bin/agy acp --help":
    print(os.environ.get("FAKE_AGY_ACP_HELP", "Usage: agy acp"))
elif command.startswith("/usr/local/bin/nue image unwrap-kernel"):
    source, target = pathlib.Path(arguments[4]), pathlib.Path(arguments[6])
    output_dir = pathlib.Path(os.environ["OUTPUTDIR"])
    if not (source.is_relative_to(output_dir) and target.is_relative_to(output_dir)):
        sys.exit(f"unwrap paths must stay inside OUTPUTDIR ({output_dir}), got {source} -> {target}")
    data = source.read_bytes()
    magic = os.environ.get("FAKE_MAGIC", "ARMd").encode()
    target.write_bytes(bytes(56) + magic + data)
"""


class BuildScriptTest(TemporaryDirectoryTest):
    def setUp(self) -> None:
        super().setUp()
        self.buildroot = self.tmp / "root"
        self.output = self.tmp / "out"
        self.output.mkdir()
        shutil.copytree(EXTRA, self.buildroot, symlinks=True)
        for directory in ("boot", "etc/ssh", "etc/dracut.conf.d", "var/tmp"):
            (self.buildroot / directory).mkdir(parents=True, exist_ok=True)
        modules = self.buildroot / "usr/lib/modules/7.0.0-56-generic"
        modules.mkdir(parents=True)
        (modules / "modules.builtin").write_text("")
        self.kernel = self.buildroot / "boot/vmlinuz-7.0.0-56-generic"
        self.kernel.write_bytes(b"kernel")
        (self.buildroot / "etc/machine-id").write_text("uninitialized\n")
        tools = self.tmp / "tools"
        tools.mkdir()
        write_tool(tools, "mkosi-chroot", FAKE_CHROOT)
        self.environment = {
            "PATH": f"{tools}{os.pathsep}{os.environ['PATH']}",
            "BUILDROOT": str(self.buildroot),
            "OUTPUTDIR": str(self.output),
            "CHROOT_LOG": str(self.tmp / "log"),
            "MKOSI_CONFIG": "/work/config.json",
            "RELEASE": "resolute",
            "DISTRIBUTION_ARCHITECTURE": "amd64",
        }

    def run_script(self, name: str, **changes: str) -> subprocess.CompletedProcess:
        return subprocess.run(
            ["bash", str(SCRIPTS / name)],
            cwd=MKOSI,
            env={**self.environment, **changes},
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            check=False,
        )

    def commands(self) -> list[list[str]]:
        log = self.tmp / "log"
        lines = log.read_text().splitlines() if log.exists() else []
        return [json.loads(line) for line in lines]

    def assert_fails(self, done: subprocess.CompletedProcess, reason: str) -> None:
        self.assertNotEqual(done.returncode, 0, done.stdout)
        self.assertIn(reason, done.stderr)

    def pin(self) -> None:
        def digest(data: bytes) -> str:
            done = subprocess.run(
                ["sha256sum"], input=data, capture_output=True, check=True
            )
            return done.stdout.split()[0].decode()

        (self.buildroot / "boot/initrd.img-7.0.0-56-generic").write_bytes(b"initrd")
        (self.buildroot / "usr/share/nue/kernel-selection.env").write_text(
            "KERNEL_PACKAGE=linux-image-7.0.0-56-generic\n"
            "KERNEL_VERSION=7.0.0-56.56\n"
            "KERNEL_RELEASE=7.0.0-56-generic\n"
            "KERNEL_PATH=/boot/vmlinuz-7.0.0-56-generic\n"
            f"KERNEL_SHA256={digest(b'kernel')}\n"
            "INITRD_PATH=/boot/initrd.img-7.0.0-56-generic\n"
            f"INITRD_SHA256={digest(b'initrd')}\n"
        )

    def test_the_minimum_kernel_matches_the_manifest(self) -> None:
        text = (SCRIPTS / "postinst.sh").read_text()
        minimum = MANIFEST["image"]["min_kernel_version"]
        self.assertIn(f"readonly MIN_KERNEL_VERSION={minimum}\n", text)

    def test_an_outdated_kernel_stops_the_build(self) -> None:
        done = self.run_script(
            "postinst.sh",
            FAKE_KERNELS="installed linux-image-7.0.0-31-generic 7.0.0-31.30",
        )
        self.assert_fails(done, "7.0.0-31.30 is older than 7.0.0-31.31")
        self.assertNotIn("dracut", [command[0] for command in self.commands()])

    def test_more_than_one_kernel_stops_the_build(self) -> None:
        done = self.run_script(
            "postinst.sh",
            FAKE_KERNELS="installed linux-image-7.0.0-31-generic 7.0.0-31.31\n"
            "installed linux-image-7.0.0-56-generic 7.0.0-56.56",
        )
        self.assert_fails(done, "expected exactly one installed kernel")

    def test_an_initrd_without_a_boot_driver_stops_the_build(self) -> None:
        done = self.run_script("postinst.sh", FAKE_INITRD_MODULES="xfs virtio_net")
        self.assert_fails(done, "the initrd has no virtio_blk driver")

    def test_the_build_needs_a_guest_binary(self) -> None:
        done = self.run_script("postinst.sh")
        self.assert_fails(done, "NUE_GUEST_BIN is not set")
        arm64_missing = self.run_script(
            "postinst.sh",
            DISTRIBUTION_ARCHITECTURE="arm64",
            NUE_ALLOW_MISSING_GUEST_BIN="1",
        )
        self.assert_fails(arm64_missing, "supported on amd64 only")

    def test_a_guest_binary_for_another_architecture_stops_the_build(self) -> None:
        binary = self.tmp / "nue"
        binary.write_bytes(b"\x7fELF" + bytes(14) + b"\xb7\x00" + bytes(12))
        done = self.run_script("postinst.sh", NUE_GUEST_BIN=str(binary))
        self.assert_fails(done, "is not an ELF binary for amd64")
        accepted = self.run_script(
            "postinst.sh",
            NUE_GUEST_BIN=str(binary),
            NUE_ALLOW_MISSING_PROVIDERS="1",
            DISTRIBUTION_ARCHITECTURE="arm64",
        )
        self.assert_fails(accepted, "unexpected Chrome signing key")
        self.assertTrue(os.access(self.buildroot / "usr/local/bin/nue", os.X_OK))

    def test_provider_clis_are_staged_and_verified(self) -> None:
        missing = self.run_script("postinst.sh", NUE_ALLOW_MISSING_GUEST_BIN="1")
        self.assert_fails(missing, "NUE_PROVIDERS_DIR is not set")
        providers = self.tmp / "providers"
        providers.mkdir()
        for tool in ("claude", "codex"):
            path = providers / tool
            path.write_text("#!/bin/sh\necho 1.0.0\n", encoding="utf-8")
            path.chmod(0o755)
        incomplete = self.run_script(
            "postinst.sh",
            NUE_ALLOW_MISSING_GUEST_BIN="1",
            NUE_PROVIDERS_DIR=str(providers),
        )
        self.assert_fails(incomplete, "missing executable agy")
        agy = providers / "agy"
        agy.write_text("#!/bin/sh\necho 1.0.0\n", encoding="utf-8")
        agy.chmod(0o755)
        bad_acp = self.run_script(
            "postinst.sh",
            NUE_ALLOW_MISSING_GUEST_BIN="1",
            NUE_PROVIDERS_DIR=str(providers),
            FAKE_AGY_ACP_HELP="Usage: agy",
        )
        self.assert_fails(bad_acp, "does not describe agy acp")
        staged = self.run_script(
            "postinst.sh",
            NUE_ALLOW_MISSING_GUEST_BIN="1",
            NUE_PROVIDERS_DIR=str(providers),
        )
        self.assert_fails(staged, "unexpected Chrome signing key")
        for tool in ("claude", "codex", "agy"):
            self.assertTrue(
                os.access(self.buildroot / "usr/local/bin" / tool, os.X_OK), tool
            )

    def test_an_unknown_chrome_key_stops_the_build(self) -> None:
        done = self.run_script(
            "postinst.sh",
            NUE_ALLOW_MISSING_GUEST_BIN="1",
            NUE_ALLOW_MISSING_PROVIDERS="1",
        )
        self.assert_fails(done, "unexpected Chrome signing key 0000")
        self.assertNotIn("apt-get", [command[0] for command in self.commands()])
        self.assertIn(CHROME_KEY, (SCRIPTS / "postinst.sh").read_text())

    def test_the_overlay_is_readable_whatever_the_checkout_umask_was(self) -> None:
        for path in self.buildroot.rglob("*"):
            if not path.is_symlink():
                path.chmod(path.stat().st_mode & 0o700)
        self.run_script("postinst.sh")
        modes = {
            "etc/sysctl.d": 0o755,
            "etc/sysctl.d/90-nue.conf": 0o644,
            "etc/sudoers.d/90-nue": 0o440,
            "usr/local/bin/nue-space": 0o755,
            "usr/local/lib/nue/desktop_mcp.py": 0o755,
        }
        for relative, mode in modes.items():
            actual = (self.buildroot / relative).stat().st_mode & 0o7777
            self.assertEqual(oct(actual), oct(mode), relative)

    def test_the_selected_kernel_and_initrd_are_pinned(self) -> None:
        self.run_script("postinst.sh")
        pinned = assignments(
            (self.buildroot / "usr/share/nue/kernel-selection.env").read_text()
        )
        self.assertEqual(pinned["KERNEL_PACKAGE"], "linux-image-7.0.0-56-generic")
        self.assertEqual(pinned["KERNEL_VERSION"], "7.0.0-56.56")
        self.assertEqual(pinned["KERNEL_PATH"], "/boot/vmlinuz-7.0.0-56-generic")
        self.assertEqual(pinned["INITRD_PATH"], "/boot/initrd.img-7.0.0-56-generic")
        dracut = (self.buildroot / "etc/dracut.conf.d/90-nue.conf").read_text()
        for module in BOOT_MODULES:
            self.assertIn(f" {module} ", dracut)

    def test_finalize_exports_the_pinned_kernel_and_initrd(self) -> None:
        self.pin()
        done = self.run_script("finalize.sh")
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertEqual(
            sorted(path.name for path in self.output.iterdir()),
            [
                "nue-wild-amd64.initrd.img",
                "nue-wild-amd64.meta.json",
                "nue-wild-amd64.vmlinuz",
            ],
        )
        self.assertEqual(
            (self.output / "nue-wild-amd64.vmlinuz").read_bytes(), b"kernel"
        )
        names = json.loads((self.output / "nue-wild-amd64.meta.json").read_text())
        self.assertEqual(names["boot_kernel"], "nue-wild-amd64.vmlinuz")
        self.assertEqual(names["package"], "linux-image-7.0.0-56-generic")

    def test_finalize_refuses_a_kernel_that_changed(self) -> None:
        self.pin()
        self.kernel.write_bytes(b"another kernel")
        self.assert_fails(self.run_script("finalize.sh"), "changed after it was pinned")

    def test_finalize_refuses_baked_in_host_identity(self) -> None:
        self.pin()
        key = self.buildroot / "etc/ssh/ssh_host_ed25519_key"
        key.write_text("private")
        self.assert_fails(self.run_script("finalize.sh"), "contains the SSH host key")
        key.unlink()
        (self.buildroot / "etc/machine-id").write_text(f"{'0' * 31}1\n")
        self.assert_fails(self.run_script("finalize.sh"), "contains a machine ID")

    def test_finalize_refuses_disabled_services(self) -> None:
        self.pin()
        for unit in ("nue-swap.service", "nue-spaced.service"):
            done = self.run_script("finalize.sh", FAKE_DISABLED=unit)
            self.assert_fails(done, f"{unit} is disabled")

    def test_finalize_refuses_a_tmp_directory_in_ram(self) -> None:
        self.pin()
        done = self.run_script("finalize.sh", FAKE_TMP_MOUNT="static")
        self.assert_fails(done, "tmp.mount is static")

    def test_finalize_refuses_files_that_the_agent_cannot_change(self) -> None:
        self.pin()
        path = "/home/agent/.config"
        done = self.run_script("finalize.sh", FAKE_FOREIGN_FILE=path)
        self.assert_fails(done, f"{path} does not belong to agent")

    def test_arm64_exports_an_unwrapped_kernel(self) -> None:
        self.pin()
        arm64 = {"DISTRIBUTION_ARCHITECTURE": "arm64"}
        self.assert_fails(
            self.run_script("finalize.sh", **arm64), "needs the guest nue binary"
        )
        write_tool(self.buildroot / "usr/local/bin", "nue", "")
        self.assert_fails(
            self.run_script("finalize.sh", FAKE_MAGIC="MZxx", **arm64), "ARMd magic"
        )
        self.assertFalse((self.output / "nue-wild-arm64.Image").exists())
        done = self.run_script("finalize.sh", **arm64)
        self.assertEqual(done.returncode, 0, done.stderr)
        image = (self.output / "nue-wild-arm64.Image").read_bytes()
        self.assertEqual(image[0x38:0x3C], b"ARMd")
        names = json.loads((self.output / "nue-wild-arm64.meta.json").read_text())
        self.assertEqual(names["boot_kernel"], "nue-wild-arm64.Image")
        self.assertFalse((self.buildroot / "var/tmp/nue-unwrap").exists())


class SwapTest(unittest.TestCase):
    def size(self, *arguments: str) -> subprocess.CompletedProcess:
        return subprocess.run(
            ["bash", str(GUEST_BIN / "nue-swap-setup"), *arguments],
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            check=False,
        )

    def test_swap_matches_ram_with_a_floor_and_a_disk_cap(self) -> None:
        for ram, disk, expected in (
            (16, 128, 16),
            (32, 512, 32),
            (128, 2000, 128),
            (256, 1000, 125),
            (8, 4000, 32),
            (33, 4000, 33),
            (32, 255, 31),
            (32, 7, 0),
        ):
            with self.subTest(ram=ram, disk=disk):
                done = self.size("--print-gib", str(ram), str(disk))
                self.assertEqual(done.returncode, 0, done.stderr)
                self.assertEqual(done.stdout, f"{expected}\n")

    def test_bad_arguments_are_refused(self) -> None:
        for arguments in (
            ("--print-gib",),
            ("--print-gib", "16"),
            ("--print-gib", "16", "x"),
            ("--print-gib", "0", "128"),
            ("--other",),
        ):
            with self.subTest(arguments=arguments):
                done = self.size(*arguments)
                self.assertNotEqual(done.returncode, 0)
                self.assertEqual(done.stdout, "")


class WorkspaceTest(TemporaryDirectoryTest):
    def setUp(self) -> None:
        super().setUp()
        self.patch(workspace, "WORK_ROOT", str(self.tmp))

    def main(self, *arguments: str) -> tuple[int, str, str]:
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = workspace.main(list(arguments))
        return code, out.getvalue(), err.getvalue()

    def test_repos_live_under_the_workspace_id(self) -> None:
        expected = f"{self.tmp}/feature-1/repo"
        self.assertEqual(
            self.main("path", "feature-1", "repo"), (0, f"{expected}\n", "")
        )
        self.assertFalse(os.path.exists(expected))
        self.assertEqual(self.main("create", "feature-1", "repo")[0], 0)
        self.assertEqual(self.main("create", "feature-1", ".github")[0], 0)
        self.assertTrue(os.path.isdir(expected))

    def test_names_cannot_leave_the_workspace_root(self) -> None:
        for name in ("", ".", "..", "../x", "a/b", "-flag", ".nue", "a b", "a\n"):
            with self.subTest(name=name):
                code, out, err = self.main("path", "--", name)
                self.assertEqual((code, out), (2, ""))
                self.assertIn("invalid workspace id", err)
        for name in (".", "..", "a/b", ""):
            with (
                self.subTest(repo=name),
                self.assertRaisesRegex(workspace.WorkspaceError, "invalid repo name"),
            ):
                workspace.workspace_path("a", name)

    def test_a_symbolic_link_cannot_redirect_a_workspace(self) -> None:
        with tempfile.TemporaryDirectory() as outside:
            (self.tmp / "linked").symlink_to(outside)
            with self.assertRaisesRegex(workspace.WorkspaceError, "symbolic link"):
                workspace.create("linked", "repo")
            self.assertEqual(os.listdir(outside), [])

    def test_port_ranges_are_stable_distinct_and_below_ephemeral_ports(self) -> None:
        names = [f"workspace-{number}" for number in range(100)]
        ranges = {name: workspace.port_range(name) for name in names}
        ports = [port for ports in ranges.values() for port in ports]
        self.assertEqual(len(ports), len(set(ports)))
        self.assertGreaterEqual(min(ports), 20000)
        self.assertLess(max(ports), 32768)
        for name in reversed(names):
            self.assertEqual(workspace.port_range(name), ranges[name])
            self.assertEqual(len(ranges[name]), 100)
        first = ranges[names[0]]
        self.assertEqual(
            self.main("port-range", names[0]), (0, f"{first[0]}-{first[-1]}\n", "")
        )

    def test_port_ranges_of_removed_workspaces_are_reused(self) -> None:
        self.patch(workspace, "QUIET_SLOTS", 2)
        self.patch(workspace, "TOTAL_SLOTS", 3)
        for name in ("a", "b", "c"):
            workspace.create(name)
            workspace.port_range(name)
        with self.assertRaisesRegex(workspace.WorkspaceError, "all 3 port ranges"):
            workspace.port_range("d")
        kept = workspace.port_range("a")
        freed = workspace.port_range("b")
        os.rmdir(self.tmp / "b")
        self.assertEqual(workspace.port_range("d"), freed)
        self.assertEqual(workspace.port_range("a"), kept)

    def test_parallel_allocations_do_not_collide(self) -> None:
        results: list[range] = []
        workers = [
            threading.Thread(
                target=lambda name=f"w{number}": results.append(
                    workspace.port_range(name)
                )
            )
            for number in range(16)
        ]
        for worker in workers:
            worker.start()
        for worker in workers:
            worker.join()
        self.assertEqual(len({ports[0] for ports in results}), 16)

    def test_slices_of_similar_ids_are_not_nested(self) -> None:
        self.assertEqual(workspace.slice_name("alpha"), "nue-work-alpha.slice")
        self.assertEqual(
            workspace.slice_name("alpha-beta"), r"nue-work-alpha\x2dbeta.slice"
        )

    def test_background_jobs_keep_their_variables(self) -> None:
        with mock.patch.object(workspace.os, "execvp") as execute:
            self.main("run", "alpha", "--", "bash", "-c", "echo ${HOME}")
        name, command = execute.call_args.args
        self.assertEqual(name, "systemd-run")
        self.assertEqual(
            command[:7],
            [
                "systemd-run",
                "--user",
                "-d",
                "-E",
                "PATH",
                "--expand-environment=no",
                "--slice=nue-work-alpha.slice",
            ],
        )
        self.assertEqual(
            command[command.index("--") + 1 :], ["bash", "-c", "echo ${HOME}"]
        )
        self.assertIn(f"PORT={workspace.port_range('alpha')[0]}", command)

    def test_a_job_needs_a_command(self) -> None:
        self.assertEqual(self.main("run", "alpha", "--")[0], 2)

    def test_memory_limits_come_from_the_slice(self) -> None:
        tools = self.tools_first()
        write_tool(
            tools,
            "systemctl",
            f"""
            import json, sys
            json.dump(sys.argv[1:], open({str(self.tmp / "asked")!r}, "w"))
            print("MemoryCurrent=1048576\\nEffectiveMemoryHigh=infinity")
            print("EffectiveMemoryMax=6442450944")
            """,
        )
        expected = (
            "MemoryCurrent=1048576\n"
            "EffectiveMemoryHigh=infinity\n"
            "EffectiveMemoryMax=6442450944\n"
        )
        self.assertEqual(self.main("memory-limit", "alpha"), (0, expected, ""))
        asked = json.loads((self.tmp / "asked").read_text())
        self.assertEqual(asked[:3], ["--user", "show", "nue-work-alpha.slice"])
        self.assertIn("EffectiveMemoryMax", asked)
        directory = workspace.create("alpha", "repo")
        with contextlib.chdir(directory):
            self.assertEqual(self.main("memory-limit"), (0, expected, ""))
        with contextlib.chdir("/"):
            self.assertEqual(self.main("memory-limit")[0], 2)

    def test_missing_memory_properties_are_an_error(self) -> None:
        self.assertEqual(
            workspace.parse_memory(
                "MemoryCurrent=[not set]\nEffectiveMemoryHigh=5\nEffectiveMemoryMax=6"
            ),
            {
                "MemoryCurrent": None,
                "EffectiveMemoryHigh": 5,
                "EffectiveMemoryMax": 6,
            },
        )
        with self.assertRaisesRegex(workspace.WorkspaceError, "EffectiveMemoryMax"):
            workspace.parse_memory("MemoryCurrent=5\nEffectiveMemoryHigh=5")


FAKE_DIRENV = """
import json, os, sys

envrc = open(".envrc").read() if os.path.exists(".envrc") else None
record = {
    "arguments": sys.argv[1:],
    "cwd": os.getcwd(),
    "config": os.environ.get("DIRENV_CONFIG"),
    "envrc": envrc,
}
with open(os.environ["DIRENV_LOG"], "a") as log:
    log.write(json.dumps(record) + "\\n")
if sys.argv[1] == "export":
    sys.exit(3) if envrc == "broken" else print(os.environ.get("FAKE_EXPORT", ""))
"""


class EnvironmentTest(TemporaryDirectoryTest):
    def setUp(self) -> None:
        super().setUp()
        write_tool(self.tools_first(), "direnv", FAKE_DIRENV)
        self.repo = self.tmp / "repo's"
        (self.repo / "src").mkdir(parents=True)
        self.patch_environment(
            DIRENV_LOG=str(self.tmp / "log"),
            XDG_CACHE_HOME=str(self.tmp / "cache"),
            FAKE_EXPORT='{"ADDED": "a b", "REMOVED": null}',
        )
        os.environ.pop("DIRENV_CONFIG", None)

    def load(
        self, *arguments: str, cwd: str | None = None
    ) -> subprocess.CompletedProcess:
        return subprocess.run(
            [sys.executable, "-B", str(GUEST_BIN / "nue-env-load"), *arguments],
            cwd=cwd or self.repo / "src",
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            check=False,
        )

    def calls(self) -> list[dict]:
        log = self.tmp / "log"
        lines = log.read_text().splitlines() if log.exists() else []
        return [json.loads(line) for line in lines]

    def test_direnv_runs_once_with_the_system_config(self) -> None:
        (self.repo / ".envrc").write_text("export ADDED=1\n")
        (self.repo / "flake.nix").write_text("{}")
        done = self.load()
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertEqual(json.loads(done.stdout), {"ADDED": "a b", "REMOVED": None})
        (call,) = self.calls()
        self.assertEqual(call["arguments"], ["export", "json"])
        self.assertEqual(call["cwd"], str(self.repo / "src"))
        self.assertEqual(call["config"], "/etc/direnv")

    def test_a_flake_without_envrc_uses_the_direnv_flake_loader(self) -> None:
        (self.repo / "flake.nix").write_text("this is not a nix expression {{{")
        done = self.load()
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertEqual(json.loads(done.stdout), {"ADDED": "a b", "REMOVED": None})
        allow, export = self.calls()
        self.assertEqual(allow["arguments"][0], "allow")
        self.assertEqual(export["arguments"], ["export", "json"])
        self.assertTrue(export["cwd"].startswith(str(self.tmp / "cache")))
        self.assertEqual(allow["arguments"][1], f"{export['cwd']}/.envrc")
        lines = export["envrc"].splitlines()
        self.assertEqual(lines[-1], "use flake")
        script = f"{lines[-2]} && pwd"
        entered = subprocess.run(
            ["bash", "-c", script], capture_output=True, text=True, check=True
        )
        self.assertEqual(entered.stdout, f"{self.repo}\n")
        self.assertEqual(sorted(os.listdir(self.repo)), ["flake.nix", "src"])

    def test_a_folder_without_an_environment_changes_nothing(self) -> None:
        done = self.load()
        self.assertEqual((done.returncode, done.stdout), (0, "{}\n"))
        self.assertEqual(self.calls(), [])

    def test_a_refused_environment_is_an_error(self) -> None:
        (self.repo / "src/.envrc").write_text("broken")
        done = self.load()
        self.assertEqual((done.returncode, done.stdout), (1, ""))
        self.assertIn("direnv export failed", done.stderr)

    def test_a_failed_flake_build_is_not_an_empty_environment(self) -> None:
        nix = write_tool(
            self.tools_first(),
            "nix",
            """
            import os, sys
            if "FAIL" in os.environ:
                sys.exit("error: cannot build the flake")
            print("export ADDED=1")
            """,
        )
        self.assertTrue(nix.exists())
        library = EXTRA / "etc/direnv/lib/nue-strict-nix.sh"
        script = f'. "{library}"; eval "$(nix print-dev-env)"; echo "loaded $ADDED"'
        for environment, expected in (
            ({}, (0, "loaded 1\n")),
            ({"FAIL": "1"}, (1, "")),
        ):
            with self.subTest(environment=environment):
                done = subprocess.run(
                    ["bash", "-c", script],
                    env={**os.environ, **environment},
                    stdin=subprocess.DEVNULL,
                    capture_output=True,
                    text=True,
                    check=False,
                )
                self.assertEqual((done.returncode, done.stdout), expected)

    def test_a_missing_folder_is_an_error(self) -> None:
        done = self.load(str(self.tmp / "missing"))
        self.assertEqual(done.returncode, 1)
        self.assertIn("is not a directory", done.stderr)

    def test_a_command_and_a_shell_get_the_environment(self) -> None:
        (self.repo / ".envrc").write_text("export ADDED=1\n")
        self.patch_environment(REMOVED="still here")
        code = "import os; print(os.environ['ADDED'], os.environ.get('REMOVED'), os.getcwd())"
        done = self.load(str(self.repo), "--", sys.executable, "-c", code, cwd="/")
        self.assertEqual(done.stdout, f"a b None {self.repo}\n", done.stderr)
        self.assertEqual(
            self.load("--shell").stdout, "export ADDED='a b'\nunset REMOVED\n"
        )


class ChromeWrapperTest(TemporaryDirectoryTest):
    def setUp(self) -> None:
        super().setUp()
        spaces = write_tool(
            self.tmp,
            "nue-space",
            "print('1\\t:101\\t5911\\tClaude')\nprint('12\\t:112\\t5922\\tCodex')\n",
        )
        browser = write_tool(
            self.tmp, "browser", "import json, sys\nprint(json.dumps(sys.argv[1:]))\n"
        )
        text = (GUEST_BIN / "google-chrome").read_text()
        for installed, fake in (
            ("/usr/local/bin/nue-space", spaces),
            ("/usr/bin/google-chrome-stable", browser),
        ):
            self.assertEqual(text.count(installed), 1)
            text = text.replace(installed, str(fake))
        self.wrapper = self.tmp / "google-chrome"
        self.wrapper.write_text(text)

    def arguments(self, *given: str, **environment: str) -> list[str]:
        done = subprocess.run(
            ["sh", str(self.wrapper), *given],
            env={"PATH": os.environ["PATH"], "HOME": "/home/agent", **environment},
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(done.returncode, 0, done.stderr)
        return json.loads(done.stdout)

    def profile(self, n: int) -> list[str]:
        return [
            f"--user-data-dir=/home/agent/.cache/nue/spaces/{n}/chrome",
            "--no-first-run",
            "--no-default-browser-check",
            "--password-store=basic",
        ]

    def test_links_open_in_the_profile_of_the_screen(self) -> None:
        url = "https://example.com/?q=a b"
        for screen, n in ((":101", 1), (":101.0", 1), (":112", 12)):
            with self.subTest(screen=screen):
                self.assertEqual(
                    self.arguments(url, DISPLAY=screen),
                    [*self.profile(n), "--start-maximized", url],
                )

    def test_other_displays_keep_the_default_profile(self) -> None:
        for screen in (":102", ":100", ":141", ":99", ":0", "host:101"):
            with self.subTest(screen=screen):
                self.assertEqual(
                    self.arguments("x", DISPLAY=screen), ["--start-maximized", "x"]
                )
        self.assertEqual(self.arguments("x"), ["x"])

    def test_headless_runs_and_explicit_profiles_pass_through(self) -> None:
        for flag in ("--headless", "--headless=new"):
            self.assertEqual(self.arguments(flag, "x", DISPLAY=":101"), [flag, "x"])
        explicit = "--user-data-dir=/tmp/profile"
        self.assertEqual(
            self.arguments(explicit, DISPLAY=":101"), ["--start-maximized", explicit]
        )
        self.assertEqual(
            self.arguments("x", DISPLAY=":101", CHROME_USER_DATA_DIR="/tmp/profile"),
            ["--start-maximized", "x"],
        )

    def test_a_requested_window_size_is_kept(self) -> None:
        for flag in ("--window-size=800,600", "--start-fullscreen", "--kiosk"):
            with self.subTest(flag=flag):
                self.assertEqual(
                    self.arguments(flag, DISPLAY=":101"), [*self.profile(1), flag]
                )


class AgentShellTest(TemporaryDirectoryTest):
    def setUp(self) -> None:
        super().setUp()
        text = (GUEST_LIB / "agent-shell.sh").read_text()
        self.assertIn("/tmp/nue-spaces/by-key/", text)
        keys = self.tmp / "by-key"
        keys.mkdir()
        (keys / "session-1").write_text(":101\n")
        (keys / "nested-2").write_text(":102\n")
        self.hook = self.tmp / "agent-shell.sh"
        self.hook.write_text(text.replace("/tmp/nue-spaces/by-key", str(keys)))
        self.bash = shutil.which("bash")

    def display(self, script: str = "", **environment: str) -> str:
        done = subprocess.run(
            [self.bash, "-uc", f'{script}\necho "${{DISPLAY-unset}}"'],
            env={"PATH": "", "BASH_ENV": str(self.hook), **environment},
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual((done.returncode, done.stderr), (0, ""))
        return done.stdout.strip()

    def test_a_session_gets_its_own_screen(self) -> None:
        self.assertEqual(
            self.display(NUE_AGENT="claude", CLAUDE_CODE_SESSION_ID="session-1"),
            ":101",
        )
        self.assertEqual(
            self.display(NUE_AGENT="codex", CODEX_THREAD_ID="session-1"), ":101"
        )

    def test_shells_without_a_screen_start_headless(self) -> None:
        for inherited in (":99", ":99.0", ":101", ":140"):
            with self.subTest(inherited=inherited):
                self.assertEqual(
                    self.display(
                        NUE_AGENT="codex", CODEX_THREAD_ID="new", DISPLAY=inherited
                    ),
                    "unset",
                )
        self.assertEqual(self.display(NUE_AGENT="claude", DISPLAY=":99"), "unset")
        self.assertEqual(self.display(NUE_AGENT="claude", DISPLAY=":0"), ":0")

    def test_the_key_of_the_innermost_agent_wins(self) -> None:
        self.assertEqual(
            self.display(
                NUE_AGENT="codex",
                CODEX_THREAD_ID="nested-2",
                CLAUDE_CODE_SESSION_ID="session-1",
                DISPLAY=":101",
            ),
            ":102",
        )

    def test_a_script_keeps_a_display_that_its_caller_chose(self) -> None:
        nested = f"DISPLAY=:99 {self.bash} -c 'echo \"$DISPLAY\"'"
        self.assertEqual(
            self.display(nested, NUE_AGENT="codex", CODEX_THREAD_ID="session-1"),
            ":99\n:101",
        )

    def test_other_shells_and_unsafe_keys_are_left_alone(self) -> None:
        self.assertEqual(self.display(DISPLAY=":99"), ":99")
        self.assertEqual(
            self.display(NUE_AGENT="codex", CODEX_THREAD_ID="../by-key/session-1"),
            "unset",
        )

    def test_the_claude_session_hook_loads_it_in_every_shell(self) -> None:
        target = self.tmp / "env"
        subprocess.run(
            [self.bash, str(self.hook)],
            env={"PATH": "", "CLAUDE_ENV_FILE": str(target)},
            stdin=subprocess.DEVNULL,
            check=True,
        )
        done = subprocess.run(
            [self.bash, "-c", f'. "{target}"; echo "$NUE_AGENT $DISPLAY"'],
            env={"PATH": "", "CLAUDE_CODE_SESSION_ID": "session-1"},
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            check=True,
        )
        self.assertEqual(done.stdout, "claude :101\n")


class FakeVncServer:
    def __init__(self, password: bytes, security: bytes = b"\x01\x02") -> None:
        self.password = password
        self.security = security
        self.challenge = bytes(range(16))
        self.received = b""
        self.version = b""
        self.listener = socket.create_server(("127.0.0.1", 0))
        self.port = self.listener.getsockname()[1]
        self.thread = threading.Thread(target=self.serve, daemon=True)
        self.thread.start()

    def serve(self) -> None:
        connection, _ = self.listener.accept()
        with self.listener, connection, connection.makefile("rb") as stream:
            connection.sendall(b"RFB 003.008\n")
            self.version = stream.read(12)
            connection.sendall(self.security)
            if stream.read(1) != b"\x02":
                return
            connection.sendall(self.challenge)
            expected = nue_space.des(self.password, self.challenge, encrypt=True)
            accepted = stream.read(16) == expected
            connection.sendall(bytes(3) + (b"\0" if accepted else b"\1"))
            if not accepted:
                return
            self.shared = stream.read(1)
            connection.sendall(b"server init and more")
            connection.settimeout(0.2)
            with contextlib.suppress(TimeoutError):
                self.received = connection.recv(64)


@linux_only
class ViewerTest(TemporaryDirectoryTest):
    def setUp(self) -> None:
        super().setUp()
        self.assertTrue(ssl.OPENSSL_VERSION)
        self.password_file = self.tmp / "config/vncpasswd"
        self.patch(nue_space, "PASSWORD_FILE", str(self.password_file))

    def store(self, password: bytes) -> None:
        self.password_file.parent.mkdir(exist_ok=True)
        stored = nue_space.des(nue_space.VNC_STORAGE_KEY, password, encrypt=True)
        self.password_file.write_bytes(stored)

    def test_des_matches_the_vncpasswd_format(self) -> None:
        self.assertEqual(nue_space.reversed_bits(b"\x01\x80\x17"), b"\x80\x01\xe8")
        stored = bytes.fromhex("dbd83cfd727a1458")
        key = nue_space.VNC_STORAGE_KEY
        self.assertEqual(nue_space.des(key, b"password", encrypt=True), stored)
        self.assertEqual(nue_space.des(key, stored, encrypt=False), b"password")

    def test_the_daemon_creates_one_private_password(self) -> None:
        nue_space.ensure_password()
        first = nue_space.read_password()
        self.assertRegex(first, rb"^[A-Za-z0-9]{8}$")
        self.assertEqual(self.password_file.stat().st_mode & 0o777, 0o600)
        nue_space.ensure_password()
        self.assertEqual(nue_space.read_password(), first)

    def test_the_viewer_stays_connected_and_asks_for_no_pictures(self) -> None:
        self.store(b"password")
        server = FakeVncServer(b"password")
        nue_space.watch(server.port)
        server.thread.join(5)
        self.assertEqual(server.version, b"RFB 003.008\n")
        self.assertEqual(server.shared, b"\x01")
        self.assertEqual(server.received, b"")

    def test_a_refused_password_is_tried_only_once(self) -> None:
        self.store(b"password")
        server = FakeVncServer(b"other123")
        with mock.patch.object(nue_space, "log") as log:
            nue_space.keep_awake(server.port, attempts=5, pause=0)
        server.thread.join(5)
        self.assertIn("rejected the VNC password", log.call_args.args[0])
        with self.assertRaisesRegex(ValueError, "does not offer VNC authentication"):
            nue_space.watch(FakeVncServer(b"password", b"\x01\x01").port)

    def test_a_screen_that_starts_late_is_tried_again(self) -> None:
        attempts = [ConnectionRefusedError(errno.ECONNREFUSED, "no"), None]
        with mock.patch.object(nue_space, "watch", side_effect=attempts) as watch:
            nue_space.keep_awake(1, attempts=5, pause=0)
        self.assertEqual(watch.call_count, 2)


class SpacesTest(TemporaryDirectoryTest):
    def setUp(self) -> None:
        super().setUp()
        self.keys = self.tmp / "by-key"
        self.keys.mkdir()
        self.patch(nue_space, "KEY_DIR", str(self.keys))
        self.patch(nue_space, "CACHE_DIR", str(self.tmp / "cache"))
        self.patch(nue_space, "x_socket", lambda n: str(self.tmp / f"X{n}"))
        self.patch(nue_space, "x_server_runs", lambda n: n not in self.dead)
        self.patch(nue_space, "sweep", lambda n, key="": self.swept.append((n, key)))
        self.patch(nue_space.subprocess, "run", mock.Mock())
        self.dead: set[int] = set()
        self.swept: list[tuple[int, str]] = []
        self.spaces = nue_space.Spaces()

    def open(self, n: int, key: str) -> None:
        del self.spaces.free[n]
        self.spaces.live[n] = "agent"
        if key:
            self.spaces.keys[n] = key
            self.spaces.publish(n, key)

    def release(self, n: int) -> threading.Thread:
        worker = threading.Thread(target=self.spaces.release, args=(n,), daemon=True)
        worker.start()
        return worker

    def wait_for_release(self, n: int) -> threading.Thread:
        worker = self.release(n)
        wait_for(lambda: n in self.spaces.waiting)
        return worker

    def test_a_returning_session_gets_its_screen_back(self) -> None:
        self.open(1, "session")
        worker = self.wait_for_release(1)
        self.assertEqual(os.listdir(self.keys), ["session.1"])
        self.assertIsNone(self.spaces.take_back("other"))
        self.assertEqual(self.spaces.take_back("session"), 1)
        worker.join(5)
        self.assertFalse(worker.is_alive())
        self.assertEqual((self.keys / "session").read_text(), ":101\n")
        self.assertEqual(self.swept, [])
        self.assertIn(1, self.spaces.live)

    def test_a_screen_closes_when_its_session_stays_away(self) -> None:
        self.patch(nue_space, "KEEP_SECONDS", 0.01)
        self.open(1, "session")
        self.release(1).join(5)
        self.assertEqual(self.swept, [(1, "session")])
        self.assertEqual(os.listdir(self.keys), [])
        self.assertEqual(list(self.spaces.free)[-1], 1)
        self.assertNotIn(1, self.spaces.live)

    def test_only_the_newest_three_screens_wait(self) -> None:
        workers = {}
        for n in range(1, 5):
            self.open(n, f"session-{n}")
            workers[n] = self.wait_for_release(n)
        workers[1].join(5)
        self.assertEqual(self.swept, [(1, "session-1")])
        self.assertEqual(sorted(self.spaces.waiting), [2, 3, 4])
        for n in (2, 3, 4):
            self.assertEqual(self.spaces.take_back(f"session-{n}"), n)
            workers[n].join(5)

    def test_a_dead_screen_is_closed_instead_of_returned(self) -> None:
        self.open(1, "session")
        worker = self.wait_for_release(1)
        self.dead.add(1)
        self.assertIsNone(self.spaces.take_back("session"))
        worker.join(5)
        self.assertEqual(self.swept, [(1, "session")])

    def test_screens_without_a_session_key_close_at_once(self) -> None:
        self.open(1, "")
        self.spaces.release(1)
        self.assertEqual(self.swept, [(1, "")])

    def test_a_newer_screen_of_the_session_keeps_the_key(self) -> None:
        self.open(1, "session")
        self.open(2, "session")
        self.spaces.destroy(1)
        self.assertEqual((self.keys / "session").read_text(), ":102\n")

    def test_creation_skips_taken_numbers_and_starts_a_full_screen(self) -> None:
        started: list[list[str]] = []
        self.patch(nue_space, "taken", lambda n: n == 1)
        self.patch(nue_space, "ensure_password", lambda: None)
        self.patch(nue_space, "keep_awake", lambda port: None)
        self.patch(nue_space, "in_space", lambda n, argv: started.append([n, *argv]))
        self.assertEqual(self.spaces.create("Claude: repo", "session"), 2)
        self.assertEqual(
            [command[:2] for command in started],
            [[2, "Xvnc"], [2, "openbox"], [2, "tint2"]],
        )
        self.assertEqual((self.keys / "session").read_text(), ":102\n")

    def test_a_screen_without_an_x_server_is_an_error(self) -> None:
        self.patch(nue_space, "taken", lambda n: False)
        self.patch(nue_space, "ensure_password", lambda: None)
        self.patch(nue_space, "in_space", lambda n, argv: None)
        self.patch(nue_space, "wait_until", lambda ready, seconds: False)
        with self.assertRaisesRegex(RuntimeError, "did not start"):
            self.spaces.create("agent", "session")
        self.assertEqual(self.swept, [(1, "")])
        self.assertNotIn(1, self.spaces.live)
        self.assertIn(1, self.spaces.free)


class ScreenCommandTest(unittest.TestCase):
    def test_a_viewer_cannot_resize_the_screen(self) -> None:
        command = nue_space.xvnc_command(3)
        self.assertEqual(command[:2], ["Xvnc", ":103"])
        for flag in ("-AcceptSetDesktopSize=0", "-localhost", "-AlwaysShared"):
            self.assertIn(flag, command)
        for name, value in (
            ("-rfbport", "5913"),
            ("-SecurityTypes", "VncAuth"),
            ("-geometry", "1440x900"),
        ):
            self.assertEqual(command[command.index(name) + 1], value)

    def test_programs_run_in_the_slice_with_their_variables_intact(self) -> None:
        done = subprocess.CompletedProcess([], 0, b"", b"")
        with mock.patch.object(nue_space.subprocess, "run", return_value=done) as run:
            nue_space.in_space(
                3, ["bash", "-c", "echo ${HOME}"], cwd="/work", unit="u.service"
            )
        command = run.call_args.args[0]
        self.assertEqual(
            command[: command.index("-E")],
            [
                "systemd-run",
                "--user",
                "--quiet",
                "--collect",
                "--expand-environment=no",
                "--slice=nue-space-3.slice",
            ],
        )
        for argument in (
            "DISPLAY=:103",
            "--working-directory=/work",
            "--unit=u.service",
        ):
            self.assertIn(argument, command)
        self.assertEqual(
            command[command.index("--") + 1 :], ["bash", "-c", "echo ${HOME}"]
        )
        failed = subprocess.CompletedProcess([], 1, b"", b"no such program \xff")
        with (
            mock.patch.object(nue_space.subprocess, "run", return_value=failed),
            self.assertRaisesRegex(RuntimeError, "cannot start xterm: no such program"),
        ):
            nue_space.in_space(3, ["xterm"])

    def test_the_menu_lists_screens_as_valid_xml(self) -> None:
        out = io.StringIO()
        labels = {2: "Claude: a_b <&>"}
        with (
            mock.patch.object(nue_space, "live_spaces", return_value=labels),
            contextlib.redirect_stdout(out),
        ):
            self.assertEqual(nue_space.main(["menu"]), 0)
        menu = ElementTree.fromstring(out.getvalue())
        entries = [entry.get("label") for entry in menu.iter("item")]
        self.assertEqual(entries, ["2  Claude: a__b <&>", "Browser", "Terminal"])
        commands = [entry.text for entry in menu.iter("command")]
        self.assertEqual(commands[0], "nue-space view 2")

    def test_unknown_commands_are_refused(self) -> None:
        for arguments in ([], ["view"], ["view", "41"], ["view", "x"], ["other"]):
            with (
                self.subTest(arguments=arguments),
                contextlib.redirect_stderr(io.StringIO()),
            ):
                self.assertEqual(nue_space.main(arguments), 2)


@linux_only
class TakenTest(TemporaryDirectoryTest):
    number = 37

    def setUp(self) -> None:
        super().setUp()
        self.patch(nue_space, "CACHE_DIR", str(self.tmp / "cache"))
        self.patch(nue_space, "x_socket", lambda n: str(self.tmp / f"X{n}"))
        self.patch(nue_space, "FIRST_PORT", self.free_port() - self.number)
        self.lingering: dict[int, str] = {}
        self.patch(nue_space, "on_display", self.on_display)

    def on_display(self, n: int, key: str = "", kept: bool = False) -> dict[int, str]:
        self.assertTrue(kept)
        return self.lingering

    @staticmethod
    def free_port() -> int:
        with socket.create_server(("127.0.0.1", 0)) as probe:
            return probe.getsockname()[1]

    def test_a_free_number_is_not_taken(self) -> None:
        stale = self.tmp / f"cache/{self.number}/chrome"
        stale.mkdir(parents=True)
        self.assertFalse(nue_space.taken(self.number))
        self.assertFalse(stale.exists())

    def test_a_program_on_the_port_takes_the_number(self) -> None:
        with socket.create_server(("127.0.0.1", nue_space.port(self.number))):
            self.assertTrue(nue_space.taken(self.number))

    def test_an_x_socket_file_takes_the_number(self) -> None:
        (self.tmp / f"X{self.number}").touch()
        self.assertTrue(nue_space.taken(self.number))

    def test_an_abstract_x_socket_takes_the_number(self) -> None:
        with socket.socket(socket.AF_UNIX) as server:
            server.bind(f"\0{nue_space.x_socket(self.number)}")
            self.assertTrue(nue_space.taken(self.number))
        self.assertFalse(nue_space.taken(self.number))

    def test_a_lingering_process_takes_the_number(self) -> None:
        self.lingering = {1: "2"}
        self.assertTrue(nue_space.taken(self.number))

    def test_a_profile_that_cannot_be_deleted_takes_the_number(self) -> None:
        (self.tmp / f"cache/{self.number}").mkdir(parents=True)
        with mock.patch.object(nue_space.shutil, "rmtree"):
            self.assertTrue(nue_space.taken(self.number))


NAMED_PROCESS = """
import ctypes, os, subprocess, sys
name, *child = sys.argv[1:]
ctypes.CDLL(None).prctl(15, os.fsencode(name), 0, 0, 0)
worker = subprocess.Popen(child, env={**os.environ, "DISPLAY": os.environ["CHILD_DISPLAY"]}) if child else None
print(worker.pid if worker else 0, flush=True)
sys.stdin.read()
if worker:
    worker.kill()
    worker.wait()
"""


@linux_only
class ProcessScanTest(unittest.TestCase):
    number = 10_000 + os.getpid()
    key = f"test-session-{os.getpid()}"

    def spawn(
        self, name: str, *child: str, own: str = "", child_display: str = ""
    ) -> tuple[subprocess.Popen, int]:
        environment = {
            "PATH": os.environ["PATH"],
            "CLAUDE_CODE_SESSION_ID": self.key,
            "CHILD_DISPLAY": child_display,
        }
        if own:
            environment["DISPLAY"] = own
        process = subprocess.Popen(
            [sys.executable, "-c", NAMED_PROCESS, name, *child],
            env=environment,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            text=True,
        )
        self.addCleanup(self.stop, process)
        assert process.stdout is not None
        return process, int(process.stdout.readline())

    @staticmethod
    def stop(process: subprocess.Popen) -> None:
        process.communicate()

    @property
    def screen(self) -> str:
        return nue_space.display(self.number)

    def found(self, **options) -> set[int]:
        return set(nue_space.on_display(self.number, **options))

    def test_environments_are_raw_bytes_read_once_per_process(self) -> None:
        process, _ = self.spawn("app", own=self.screen)
        opened: list[str] = []
        real_open = open

        def counting_open(path, *arguments, **options):
            opened.append(str(path))
            return real_open(path, *arguments, **options)

        with mock.patch("builtins.open", counting_open):
            self.assertEqual(self.found(), {process.pid})
        reads = [path for path in opened if path.endswith("/environ")]
        self.assertEqual(len(reads), len(set(reads)))
        self.assertIsInstance(nue_space.read_environs()[process.pid], bytes)

    def test_names_that_are_not_text_do_not_stop_the_scan(self) -> None:
        for name in ("caf\udcc3", "a) R 1 1"):
            process, _ = self.spawn(name, own=f"{self.screen}.0")
            self.assertIn(process.pid, self.found())
            self.assertIn(process.pid, nue_space.on_display(self.number))

    def test_a_loop_of_the_session_is_found_through_its_child(self) -> None:
        loop, child = self.spawn("loop", "sleep", "60", child_display=self.screen)
        wait_for(lambda: child in self.found())
        self.assertEqual(self.found(), {child})
        self.assertEqual(self.found(key=self.key), {child, loop.pid})
        self.assertEqual(self.found(key="another"), {child})

    def test_agents_tmux_and_timeout_are_left_running(self) -> None:
        for name in ("claude", "codex"):
            agent, child = self.spawn(
                name, "sleep", "60", own=self.screen, child_display=self.screen
            )
            self.assertEqual(self.found(key=self.key), set(), name)
            self.assertEqual(self.found(kept=True), {agent.pid, child})
            self.stop(agent)
        for name in ("tmux: server", "timeout"):
            process, _ = self.spawn(name, own=self.screen)
            self.assertEqual(self.found(key=self.key), set(), name)
            self.assertEqual(self.found(kept=True), {process.pid})
            self.stop(process)

    def test_a_reused_process_number_is_never_signalled(self) -> None:
        process, _ = self.spawn("app", own=self.screen)
        started = nue_space.process_stat(process.pid)[1]
        nue_space.signal_if_same(process.pid, f"{started}0", signal.SIGKILL)
        time.sleep(0.05)
        self.assertIsNone(process.poll())
        nue_space.signal_if_same(process.pid, started, signal.SIGKILL)
        self.assertEqual(process.wait(5), -signal.SIGKILL)

    def test_a_sweep_stops_what_is_on_the_screen(self) -> None:
        process, _ = self.spawn("app", own=self.screen)
        with mock.patch.object(nue_space, "log"):
            nue_space.sweep(self.number)
        self.assertEqual(process.wait(5), -signal.SIGTERM)


class SpaceProtocolTest(TemporaryDirectoryTest):
    def setUp(self) -> None:
        super().setUp()
        self.spaces = mock.Mock()
        self.spaces.live = {2: "Codex: repo", 1: "Claude: repo"}
        self.spaces.take_back.return_value = None
        self.spaces.create.return_value = 3
        self.patch(nue_space, "SPACES", self.spaces)
        self.patch(nue_space, "SPACES_DIR", str(self.tmp))
        self.patch(nue_space, "SOCKET_PATH", str(self.tmp / "ctl.sock"))
        server = nue_space.Server(nue_space.SOCKET_PATH, nue_space.Session)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)

    def test_one_connection_owns_one_screen(self) -> None:
        create = {"op": "create", "key": "session", "label": "Claude: repo"}
        with nue_space.connect() as connection:
            self.assertEqual(
                nue_space.request(connection, create),
                {"n": 3, "display": ":103", "port": 5913},
            )
            self.spaces.take_back.assert_called_once_with("session")
            self.spaces.create.assert_called_once_with("Claude: repo", "session")
            with self.assertRaisesRegex(RuntimeError, "unexpected request 'create'"):
                nue_space.request(connection, create)
            with mock.patch.object(nue_space, "in_space") as in_space:
                run = {"op": "run", "argv": ["xterm"], "cwd": "/", "unit": "u"}
                self.assertEqual(nue_space.request(connection, run), {"ok": True})
            in_space.assert_called_once_with(3, ["xterm"], "/", "u")
            self.spaces.release.assert_not_called()
        wait_for(lambda: self.spaces.release.called)
        self.spaces.release.assert_called_once_with(3)

    def test_listing_owns_no_screen(self) -> None:
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            nue_space.main(["list"])
        self.assertEqual(
            out.getvalue(),
            "1\t:101\t5911\tClaude: repo\n2\t:102\t5912\tCodex: repo\n",
        )
        self.spaces.release.assert_not_called()

    def test_bad_requests_are_answered(self) -> None:
        with nue_space.connect() as connection:
            for line, reason in (
                (b"[]\n", "has no attribute"),
                (b"{\n", "Expecting property name"),
                (b'{"op": "run", "argv": []}\n', "unexpected request 'run'"),
            ):
                connection.sendall(line)
                with connection.makefile() as stream:
                    self.assertIn(reason, json.loads(stream.readline())["error"])

    def test_a_folder_of_another_user_is_refused(self) -> None:
        link = self.tmp / "link"
        link.symlink_to(self.tmp)
        with (
            mock.patch.object(nue_space, "SPACES_DIR", str(link)),
            self.assertRaisesRegex(SystemExit, "belongs to another user"),
        ):
            nue_space.connect()
        with (
            mock.patch.object(nue_space.os, "getuid", return_value=os.getuid() + 1),
            self.assertRaisesRegex(SystemExit, "belongs to another user"),
        ):
            nue_space.connect()


KEYMAP = "\n".join(
    [
        "keycode   8 =",
        "keycode   9 = Escape NoSymbol Escape",
        *(
            f"keycode {66 + n} = F{n} F{n} F{n} F{n} F{n} F{n} XF86Switch_VT_{n}"
            for n in range(1, 13)
        ),
        "keycode  86 = KP_Add KP_Add KP_Add KP_Add",
        "keycode 106 = KP_Divide KP_Divide KP_Divide KP_Divide",
        "keycode  63 = KP_Multiply KP_Multiply KP_Multiply",
        "keycode  82 = KP_Subtract KP_Subtract KP_Subtract",
        "keycode  97 =",
        "",
    ]
)


class DesktopTest(TemporaryDirectoryTest):
    def setUp(self) -> None:
        super().setUp()
        self.commands: list[tuple[str, ...]] = []
        self.fail_on: str | None = None

    def fake_run(self, *command: str, timeout: float = 30) -> bytes:
        self.commands.append(command)
        if self.fail_on and command[:2] == ("xdotool", self.fail_on):
            raise RuntimeError("the screen went away")
        return KEYMAP.encode() if command == ("xmodmap", "-pke") else b"png"

    def record(self) -> None:
        self.patch(desktop, "run", self.fake_run)
        self.patch(desktop, "KEYMAP_SETTLE", 0)
        self.patch(desktop, "display", lambda: ":103")
        self.patch(desktop, "space", {"n": 3, "display": ":103", "port": 5913})

    def test_screenshots_use_fast_compression(self) -> None:
        self.record()
        self.patch(desktop, "client_windows", lambda: ["0x1"])
        image = desktop.screenshot()
        self.assertEqual(image.data, b"png")
        level = MANIFEST["desktop"]["screenshot_compression_level"]
        self.assertEqual(
            self.commands,
            [
                (
                    "import",
                    "-window",
                    "root",
                    "-define",
                    f"png:compression-level={level}",
                    "png:-",
                )
            ],
        )
        self.patch(desktop, "client_windows", list)
        _, note = desktop.screenshot()
        self.assertIn("No app windows are open on :103", note)

    def test_line_breaks_press_return(self) -> None:
        self.record()
        desktop.type_text("a\r\nb\nc")
        self.assertEqual(
            self.commands,
            [("xdotool", "type", "--delay", "12", "--", "a\rb\rc")],
        )

    def test_unicode_is_typed_in_chunks_of_spare_keys(self) -> None:
        self.record()
        desktop.type_text("é€é🎉ü\n")
        self.assertEqual(
            self.commands,
            [
                ("xmodmap", "-pke"),
                (
                    "xmodmap",
                    "-e",
                    "keycode 8 = U00E9",
                    "-e",
                    "keycode 97 = U20AC",
                ),
                ("xdotool", "type", "--delay", "12", "--", "é€é"),
                (
                    "xmodmap",
                    "-e",
                    "keycode 8 = U1F389",
                    "-e",
                    "keycode 97 = U00FC",
                ),
                ("xdotool", "type", "--delay", "12", "--", "🎉ü\r"),
                ("xmodmap", "-e", "keycode 8 = ", "-e", "keycode 97 = "),
            ],
        )

    def test_spare_keys_are_freed_when_typing_fails(self) -> None:
        self.record()
        self.fail_on = "type"
        with self.assertRaisesRegex(RuntimeError, "went away"):
            desktop.type_text("é")
        self.assertEqual(self.commands[-1], ("xmodmap", "-e", "keycode 8 = "))

    def test_a_drag_makes_three_motions_over_the_target(self) -> None:
        self.record()
        for x2, arrival in ((0, (2, 1, 0)), (1, (1, 0, 1)), (300, (298, 299, 300))):
            with self.subTest(x2=x2):
                self.commands.clear()
                desktop.drag(100, 40, x2, 60)
                expected = ["xdotool", "mousemove", "100", "40", "mousedown", "1"]
                expected += ["sleep", "0.02", "mousemove", str((100 + x2) // 2), "50"]
                expected += ["sleep", "0.02"]
                for x in arrival:
                    expected += ["mousemove", str(x), "60", "sleep", "0.02"]
                self.assertEqual(self.commands, [(*expected, "mouseup", "1")])

    def test_function_and_keypad_keys_do_not_press_alt(self) -> None:
        self.record()
        for n in range(1, 13):
            self.assertEqual(desktop.without_alt(f"F{n}"), str(66 + n))
        self.assertEqual(
            desktop.without_alt("ctrl+F5 shift+KP_Add"), "ctrl+71 shift+86"
        )
        self.assertEqual(
            desktop.without_alt("KP_Divide KP_Multiply KP_Subtract"), "106 63 82"
        )
        self.commands.clear()
        for keys in ("ctrl+l", "Return", "KP_Enter", "F13", "XF86Forward"):
            self.assertEqual(desktop.without_alt(keys), keys)
        self.assertEqual(self.commands, [])
        desktop.key("ctrl+a F2")
        self.assertEqual(self.commands[-1], ("xdotool", "key", "--", "ctrl+a", "68"))

    def test_an_unknown_key_is_an_error_although_xdotool_succeeds(self) -> None:
        tools = self.tools_first()
        write_tool(
            tools,
            "xdotool",
            "import sys\nfor _ in range(2): print(\"(symbol) No such key name 'Retrn'. "
            'Ignoring it.", file=sys.stderr)\n',
        )
        self.patch(desktop, "display", lambda: ":103")
        with self.assertRaisesRegex(RuntimeError, "No such key name 'Retrn'") as raised:
            desktop.key("Retrn")
        self.assertEqual(str(raised.exception).count("No such key name"), 1)

    def test_a_click_waits_until_the_button_is_released(self) -> None:
        self.record()
        desktop.click(5, 6, "right", 2)
        self.assertEqual(
            self.commands,
            [
                ("xdotool", "mousemove", "5", "6", "click", "--repeat", "2", "3"),
                (sys.executable, "-IS", str(GUEST_LIB / "wait_button.py"), "3"),
            ],
        )
        with self.assertRaisesRegex(ValueError, "left, middle, right"):
            desktop.click(5, 6, "primary")
        self.assertEqual(
            [wait_button.button_mask(button) for button in (1, 2, 3)],
            [0x100, 0x200, 0x400],
        )

    def test_windows_report_the_client_area_and_survive_odd_titles(self) -> None:
        tools = self.tools_first()
        write_tool(
            tools,
            "xprop",
            """
            import sys
            if "-root" in sys.argv:
                print("_NET_CLIENT_LIST(WINDOW): window id # 0x100, 0x200, 0x300")
            elif "0x100" in sys.argv:
                print("_NET_WM_WINDOW_TYPE(ATOM) = _NET_WM_WINDOW_TYPE_DOCK")
            else:
                print("_NET_WM_WINDOW_TYPE:  not found.")
            """,
        )
        write_tool(
            tools,
            "xdotool",
            "import sys\nsys.stdout.buffer.write(b'caf\\xe9 - Editor\\n')\n",
        )
        write_tool(
            tools,
            "xwininfo",
            """
            import sys
            if "0x300" in sys.argv:
                sys.exit("X Error of failed request:  BadWindow")
            print('''
            xwininfo: Window id: 0x200 "Width: 7"

              Absolute upper-left X:  -5
              Absolute upper-left Y:  42
              Relative upper-left X:  1
              Relative upper-left Y:  22
              Width: 800
              Height: 600
              Depth: 24
              Corners:  +-5+42
            '''.replace("            ", ""))
            """,
        )
        self.patch(desktop, "display", lambda: ":103")
        self.assertEqual(
            desktop.app_windows(), ["0x200 -5 42 800 600 caf\ufffd - Editor"]
        )
        self.assertEqual(desktop.windows(), "0x200 -5 42 800 600 caf\ufffd - Editor")

    def test_a_url_opens_in_the_profile_of_the_screen(self) -> None:
        self.record()
        sent: list[dict] = []
        self.patch(desktop, "daemon", lambda message: sent.append(message) or {})
        desktop.open_url("--version")
        (message,) = sent
        self.assertEqual(message["op"], "run")
        self.assertRegex(message["unit"], r"^nue-space-3-[0-9a-f]{8}\.service$")
        self.assertEqual(message["cwd"], os.getcwd())
        argv = message["argv"]
        self.assertEqual(argv[0], "/usr/local/bin/google-chrome")
        self.assertIn(f"--user-data-dir={desktop.CACHE_DIR}/3/chrome", argv)
        self.assertEqual(argv[-3:], ["--new-window", "--", "--version"])

    def test_a_lost_screen_is_replaced_and_reported(self) -> None:
        replies = iter(
            [
                {"n": 1, "display": ":101", "port": 5911},
                {"n": 2, "display": ":102", "port": 5912},
            ]
        )
        messages: list[dict] = []
        self.patch(desktop, "space", {})
        self.patch(desktop, "notices", [])
        self.patch(desktop, "session", {"key": "session"})
        self.patch(
            desktop, "daemon", lambda message: messages.append(message) or next(replies)
        )
        self.patch(desktop, "still_owned", lambda: False)
        self.assertEqual(desktop.display(), ":101")
        self.assertEqual(desktop.display(), ":102")
        self.assertEqual(
            [(message["op"], message["key"]) for message in messages],
            [("create", "session")] * 2,
        )
        self.assertIn("DISPLAY=:102", desktop.with_notices())
        self.assertEqual(desktop.with_notices(), "ok")

    def test_codex_names_its_thread_in_every_call(self) -> None:
        self.patch(desktop, "session", {"key": ""})
        desktop.adopt_thread({})
        self.assertEqual(desktop.session["key"], "")
        desktop.adopt_thread({"_meta": {"threadId": "../thread-1"}})
        desktop.adopt_thread({"_meta": {"threadId": "thread-2"}})
        self.assertEqual(desktop.session["key"], "thread-1")

    def test_the_server_does_not_load_heavy_modules(self) -> None:
        code = (
            "import importlib.machinery, sys; sys.dont_write_bytecode = True; "
            f"importlib.machinery.SourceFileLoader('m', {str(GUEST_LIB / 'desktop_mcp.py')!r})"
            ".load_module(); print(sorted({'inspect', 'uuid', 'asyncio', 'typing'} & set(sys.modules)))"
        )
        done = subprocess.run(
            [sys.executable, "-W", "ignore", "-S", "-c", code],
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            check=True,
        )
        self.assertEqual(done.stdout, "[]\n")


class DesktopProtocolTest(unittest.TestCase):
    def exchange(self, *messages: object) -> dict[object, dict]:
        process = subprocess.Popen(
            [sys.executable, "-B", str(GUEST_LIB / "desktop_mcp.py")],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            text=True,
        )
        assert process.stdin is not None and process.stdout is not None
        expected = sum(
            1 for message in messages if isinstance(message, dict) and "id" in message
        )
        for message in messages:
            line = message if isinstance(message, str) else json.dumps(message)
            process.stdin.write(f"{line}\n")
        process.stdin.flush()
        replies = [json.loads(process.stdout.readline()) for _ in range(expected)]
        rest, _ = process.communicate(timeout=10)
        self.assertEqual((process.returncode, rest), (0, ""))
        for reply in replies:
            self.assertEqual(reply["jsonrpc"], "2.0")
        return {reply["id"]: reply for reply in replies}

    def test_a_client_can_start_list_and_call(self) -> None:
        def request(number: int, method: str, **parameters) -> dict:
            return {
                "jsonrpc": "2.0",
                "id": number,
                "method": method,
                "params": parameters,
            }

        replies = self.exchange(
            request(0, "initialize", protocolVersion="2025-06-18", capabilities={}),
            {"jsonrpc": "2.0", "method": "notifications/initialized"},
            "this is not JSON",
            request(1, "tools/list"),
            request(2, "ping"),
            request(3, "resources/list"),
            request(4, "tools/call", name="wait", arguments={"seconds": 0}),
            request(5, "tools/call", name="missing", arguments={}),
            request(6, "tools/call", name="wait", arguments={"minutes": 1}),
        )
        started = replies[0]["result"]
        self.assertEqual(started["protocolVersion"], "2025-06-18")
        self.assertEqual(started["serverInfo"]["name"], "desktop")
        self.assertIn("tools", started["capabilities"])
        self.assertIn("screen_info", started["instructions"])
        tools = {entry["name"]: entry for entry in replies[1]["result"]["tools"]}
        self.assertEqual(
            set(tools),
            {
                "click",
                "drag",
                "key",
                "launch",
                "move",
                "open_url",
                "screen_info",
                "screenshot",
                "scroll",
                "type_text",
                "wait",
                "windows",
            },
        )
        self.assertEqual(
            tools["click"]["inputSchema"],
            {
                "type": "object",
                "properties": {
                    "x": {"type": "integer"},
                    "y": {"type": "integer"},
                    "button": {"type": "string"},
                    "count": {"type": "integer"},
                },
                "required": ["x", "y"],
            },
        )
        self.assertTrue(all(entry["description"] for entry in tools.values()))
        self.assertEqual(replies[2]["result"], {})
        self.assertEqual(replies[3]["error"]["code"], -32601)
        self.assertEqual(
            replies[4]["result"], {"content": [{"type": "text", "text": "ok"}]}
        )
        self.assertIn("unknown tool", replies[5]["result"]["content"][0]["text"])
        for number in (5, 6):
            self.assertTrue(replies[number]["result"]["isError"])


if __name__ == "__main__":
    unittest.main()
