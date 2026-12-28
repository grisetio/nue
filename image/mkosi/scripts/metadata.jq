{
  schema_version: 1,
  name: $name,
  architecture: $architecture,
  distribution: "ubuntu",
  release: $release,
  command_line: ($config[0].KernelCommandLine | join(" ")),
  kernel: {package: $package, version: $version, release: $kernel_release},
  artifacts: {
    disk: {file: ($name + ".raw")},
    vmlinuz: {file: ($name + ".vmlinuz"), sha256: $kernel_sha256},
    initrd: {file: ($name + ".initrd.img"), sha256: $initrd_sha256},
    boot_kernel: {file: $boot_kernel, sha256: $boot_kernel_sha256}
  }
}
