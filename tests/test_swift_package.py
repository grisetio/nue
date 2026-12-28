from __future__ import annotations

import pathlib
import plistlib
import re
import tomllib
import unittest

ROOT = pathlib.Path(__file__).resolve().parent.parent
PACKAGE = ROOT / "macos" / "nue-vz"
CORE = PACKAGE / "Sources" / "NueVzCore"
RUNNER = PACKAGE / "Sources" / "nue-vz"

LAUNCH_SECTIONS = {
    "LaunchDocument": {
        "schema_version",
        "guest_kind",
        "vcpus",
        "memory_mib",
        "disk_path",
        "disk_read_only",
        "serial_log_path",
        "vsock_enabled",
        "network",
        "linux",
        "macos",
    },
    "NetworkSection": {"mode", "mac_address", "socket_path"},
    "LinuxSection": {"kernel_path", "initrd_path", "cmdline"},
    "MacSection": {
        "hardware_model_path",
        "machine_identifier_path",
        "auxiliary_storage_path",
        "on_demand",
    },
}
RESPONSE_FIELDS = {
    "id",
    "ok",
    "state",
    "pid",
    "guest_kind",
    "memory_mib",
    "vcpus",
    "error",
}
CONTROL_COMMANDS = {"status", "health", "pause", "resume", "power-button", "stop"}
MACHINE_STATES = {"starting", "running", "paused", "stopping", "stopped", "error"}
NETWORK_MODES = {"none", "vz-nat", "vz-file-handle"}

CASE_RE = re.compile(r'^\s*case (\w+)(?: = "([^"]+)")?$', re.MULTILINE)
IPV4_RE = re.compile(r"(?<![\w.])\d{1,3}(?:\.\d{1,3}){3}(?![\w.])")
PRIVATE_LOCATION_RE = re.compile(r"/(?:home|Users)/\w|\.ts\.net\b|\.(?:lan|local)\b")


def package_files() -> list[pathlib.Path]:
    return sorted(
        path
        for path in PACKAGE.rglob("*")
        if path.is_file()
        and not {".build", ".swiftpm"} & set(path.relative_to(PACKAGE).parts)
    )


def swift_files(directory: pathlib.Path) -> dict[str, str]:
    return {
        path.name: path.read_text(encoding="utf-8")
        for path in sorted(directory.glob("*.swift"))
    }


def braced_body(text: str, header: str) -> str:
    start = text.index("{", text.index(header))
    depth = 0
    for index in range(start, len(text)):
        depth += {"{": 1, "}": -1}.get(text[index], 0)
        if depth == 0:
            return text[start + 1 : index]
    raise AssertionError(f"unbalanced braces after {header!r}")


def enum_values(text: str, *headers: str) -> set[str]:
    for header in headers:
        text = braced_body(text, header)
    return {value or name for name, value in CASE_RE.findall(text)}


def conditional_lines(text: str) -> list[tuple[str, tuple[str, ...]]]:
    stack: list[str] = []
    found: list[tuple[str, tuple[str, ...]]] = []
    for line in text.splitlines():
        directive, _, condition = line.strip().partition(" ")
        if directive == "#if":
            stack.append(condition)
        elif directive == "#elseif":
            stack[-1] = condition
        elif directive == "#else":
            stack[-1] = f"!({stack[-1]})"
        elif directive == "#endif":
            stack.pop()
        else:
            found.append((line, tuple(stack)))
    if stack:
        raise AssertionError(f"unterminated conditions: {stack}")
    return found


class SwiftPackageTest(unittest.TestCase):
    def test_manifest_declares_the_locked_package(self) -> None:
        manifest = (PACKAGE / "Package.swift").read_text(encoding="utf-8")
        self.assertEqual(manifest.splitlines()[0], "// swift-tools-version: 5.10")
        for declaration in (
            'platforms: [.macOS("15.0")]',
            '.target(name: "NueVzCore")',
            '.executableTarget(name: "nue-vz", dependencies: ["NueVzCore"])',
            '.testTarget(name: "NueVzCoreTests", dependencies: ["NueVzCore"])',
        ):
            self.assertIn(declaration, manifest)
        self.assertNotIn(".package(", manifest)

    def test_entitlements_grant_only_virtualization(self) -> None:
        with (PACKAGE / "nue-vz.entitlements").open("rb") as handle:
            self.assertEqual(
                plistlib.load(handle), {"com.apple.security.virtualization": True}
            )

    def test_version_matches_the_workspace(self) -> None:
        workspace = tomllib.loads((ROOT / "Cargo.toml").read_text(encoding="utf-8"))
        version = workspace["workspace"]["package"]["version"]
        self.assertIn(f'"nue-vz {version}\\n"', swift_files(CORE)["Invocation.swift"])

    def test_wire_names_match_the_locked_contract(self) -> None:
        core = swift_files(CORE)
        for section, fields in LAUNCH_SECTIONS.items():
            with self.subTest(section=section):
                self.assertEqual(
                    enum_values(
                        core["LaunchDocument.swift"],
                        f"struct {section}:",
                        "enum CodingKeys",
                    ),
                    fields,
                )
        protocol = core["ControlProtocol.swift"]
        self.assertEqual(
            enum_values(protocol, "struct ControlResponse:", "enum CodingKeys"),
            RESPONSE_FIELDS,
        )
        self.assertEqual(
            enum_values(protocol, "enum ControlCommand:"), CONTROL_COMMANDS
        )
        self.assertEqual(
            enum_values(core["MachineLifecycle.swift"], "enum MachineState:"),
            MACHINE_STATES,
        )
        self.assertEqual(
            enum_values(core["LaunchDocument.swift"], "enum Mode:"), NETWORK_MODES
        )

    def test_kernel_check_covers_magic_and_page_size(self) -> None:
        kernel = swift_files(CORE)["KernelImage.swift"]
        for constant in (
            'zbootMagic = Array("zimg".utf8)',
            'magic = Array("ARMd".utf8)',
            "magicOffset = 0x38",
            "flagsOffset = 0x18",
            "case fourKiB = 1",
            "pageSize == .fourKiB",
        ):
            self.assertIn(constant, kernel)

    def test_disk_images_are_raw_files_only(self) -> None:
        for path in package_files():
            with self.subTest(path=path.relative_to(ROOT)):
                self.assertNotIn("DiskImageKit", path.read_text(encoding="utf-8"))
        runner = "\n".join(swift_files(RUNNER).values())
        self.assertEqual(
            set(re.findall(r"\bVZ\w*StorageDeviceAttachment\b", runner)),
            {"VZDiskImageStorageDeviceAttachment"},
        )
        self.assertIn("cachingMode: .cached", runner)
        self.assertIn("synchronizationMode: .full", runner)

    def test_core_stays_free_of_the_entitled_framework(self) -> None:
        for name, text in swift_files(CORE).items():
            with self.subTest(name=name):
                self.assertEqual(
                    set(re.findall(r"^\s*import (\w+)", text, re.MULTILINE)),
                    {"Foundation"},
                )
                self.assertNotRegex(text, r"\bVZ[A-Z]\w+")

    def test_framework_code_is_platform_conditional(self) -> None:
        mac_symbols: set[str] = set()
        for name, text in swift_files(RUNNER).items():
            for line, conditions in conditional_lines(text):
                with self.subTest(name=name, line=line):
                    if re.search(r"\bVZ[A-Z]\w+|\bimport Virtualization\b", line):
                        self.assertIn("os(macOS)", conditions)
                    found = re.findall(r"\bVZMac\w+", line)
                    if found:
                        self.assertIn("arch(arm64)", conditions)
                    mac_symbols.update(found)
        self.assertLessEqual(
            {
                "VZMacOSBootLoader",
                "VZMacPlatformConfiguration",
                "VZMacHardwareModel",
                "VZMacMachineIdentifier",
                "VZMacAuxiliaryStorage",
            },
            mac_symbols,
        )

    def test_the_machine_is_owned_by_one_serial_queue(self) -> None:
        runner = swift_files(RUNNER)
        owners = [name for name, text in runner.items() if "VZVirtualMachine(" in text]
        self.assertEqual(owners, ["MachineController.swift"])
        controller = runner["MachineController.swift"]
        self.assertEqual(
            re.findall(r"DispatchQueue\([^)]*\)", controller),
            ['DispatchQueue(label: "io.griset.nue.vz")'],
        )
        self.assertEqual(
            re.findall(r"\bVZVirtualMachine\([^)]*\)", controller),
            ["VZVirtualMachine(configuration: configuration, queue: queue)"],
        )
        self.assertIn(
            "try configuration.validate()", runner["MachineConfiguration.swift"]
        )

    def test_package_names_no_private_hosts_addresses_or_homes(self) -> None:
        for path in package_files():
            text = path.read_text(encoding="utf-8")
            with self.subTest(path=path.relative_to(ROOT)):
                self.assertEqual(IPV4_RE.findall(text), [])
                self.assertIsNone(PRIVATE_LOCATION_RE.search(text))


if __name__ == "__main__":
    unittest.main()
