#!/usr/bin/env bash
set -euo pipefail

readonly MIN_KERNEL_VERSION=7.0.0-31.31
readonly GUEST_USER=agent
readonly GUEST_HOME=/home/$GUEST_USER
readonly CHROME_KEY_URL=https://dl.google.com/linux/linux_signing_key.pub
readonly CHROME_KEY_FINGERPRINT=EB4C1BFD4F042F6DDDCCEC917721F63BD38B4796
readonly CHROME_SOURCES=/etc/apt/sources.list.d/google-chrome.sources

fail() {
  echo "postinst: $*" >&2
  exit 1
}

guest() {
  mkosi-chroot "$@"
}

as_agent() {
  guest runuser -u "$GUEST_USER" -- env "HOME=$GUEST_HOME" "$@"
}

normalize_overlay_modes() {
  local path mode
  while IFS= read -r -d '' path; do
    mode=0644
    if [[ -d mkosi.extra/$path || -x mkosi.extra/$path ]]; then
      mode=0755
    fi
    chmod "$mode" "$BUILDROOT/$path"
  done < <(find mkosi.extra -mindepth 1 -printf '%P\0')
  chmod 0440 "$BUILDROOT/etc/sudoers.d/90-nue"
  guest visudo --check --quiet
}

select_kernel() {
  local listing packages
  listing=$(guest dpkg-query -W -f="\${db:Status-Status} \${Package} \${Version}\n" 'linux-image-[0-9]*')
  packages=$(awk '$1 == "installed" { print $2, $3 }' <<<"$listing")
  [[ -n $packages && $packages != *$'\n'* ]] || fail "expected exactly one installed kernel, found: ${packages:-none}"
  read -r KERNEL_PACKAGE KERNEL_VERSION <<<"$packages"
  KERNEL_RELEASE=${KERNEL_PACKAGE#linux-image-}
  KERNEL_PATH=/boot/vmlinuz-$KERNEL_RELEASE
  INITRD_PATH=/boot/initrd.img-$KERNEL_RELEASE
  guest dpkg --compare-versions "$KERNEL_VERSION" ge "$MIN_KERNEL_VERSION" ||
    fail "$KERNEL_PACKAGE $KERNEL_VERSION is older than $MIN_KERNEL_VERSION"
  [[ $(guest dpkg-query -S "$KERNEL_PATH") == "$KERNEL_PACKAGE: $KERNEL_PATH" ]] ||
    fail "$KERNEL_PATH does not belong to $KERNEL_PACKAGE"
}

build_initrd() {
  local modules module contents builtin
  modules=$(guest jq -er '.KernelInitrdModules | join(" ")' "$MKOSI_CONFIG")
  cat >"$BUILDROOT/etc/dracut.conf.d/90-nue.conf" <<EOF
hostonly="no"
drivers+=" $modules "
filesystems+=" xfs "
EOF
  guest dracut --force --kver "$KERNEL_RELEASE" "$INITRD_PATH"
  contents=$(guest lsinitrd "$INITRD_PATH")
  builtin=$(<"$BUILDROOT/usr/lib/modules/$KERNEL_RELEASE/modules.builtin")
  for module in $modules; do
    grep -Eq "/${module//_/[-_]}\.ko" <<<"$contents"$'\n'"$builtin" || fail "the initrd has no $module driver"
  done
}

pin_kernel() {
  cat >"$BUILDROOT/usr/share/nue/kernel-selection.env" <<EOF
KERNEL_PACKAGE=$KERNEL_PACKAGE
KERNEL_VERSION=$KERNEL_VERSION
KERNEL_RELEASE=$KERNEL_RELEASE
KERNEL_PATH=$KERNEL_PATH
KERNEL_SHA256=$(sha256sum <"$BUILDROOT$KERNEL_PATH" | cut -d ' ' -f 1)
INITRD_PATH=$INITRD_PATH
INITRD_SHA256=$(sha256sum <"$BUILDROOT$INITRD_PATH" | cut -d ' ' -f 1)
EOF
  guest apt-mark hold linux-image-generic "$KERNEL_PACKAGE" "linux-modules-$KERNEL_RELEASE"
}

configure_user() {
  guest useradd --create-home --uid 1000 --user-group --groups sudo,docker,nix-users --shell /bin/bash "$GUEST_USER"
  as_agent install -D -m 0644 /etc/direnv/direnv.toml "$GUEST_HOME/.config/direnv/direnv.toml"
  guest install -d /var/lib/systemd/linger
  guest install -m 0644 /dev/null "/var/lib/systemd/linger/$GUEST_USER"
  guest ln -sfn /usr/bin/fdfind /usr/local/bin/fd
}

install_manifest() {
  guest install -D -m 0644 /usr/share/nue/agent-instructions.tmpl /etc/nue/AGENTS.md
  guest ln -sfn /etc/nue/AGENTS.md /etc/claude-code/CLAUDE.md
}

install_guest_binary() {
  local machine expected
  if [[ -z ${NUE_GUEST_BIN:-} ]]; then
    if [[ $DISTRIBUTION_ARCHITECTURE == arm64 ]]; then
      fail "arm64 requires NUE_GUEST_BIN to unwrap the kernel; NUE_ALLOW_MISSING_GUEST_BIN=1 is supported on amd64 only"
    fi
    [[ ${NUE_ALLOW_MISSING_GUEST_BIN:-} == 1 ]] || fail "NUE_GUEST_BIN is not set"
    echo "postinst: this image has no nue binary, so it cannot be promoted" >&2
    return 0
  fi
  [[ -f $NUE_GUEST_BIN ]] || fail "the build sandbox cannot see NUE_GUEST_BIN=$NUE_GUEST_BIN"
  case $DISTRIBUTION_ARCHITECTURE in
    amd64) expected=7f454c46003e ;;
    arm64) expected=7f454c4600b7 ;;
    *) fail "unsupported architecture $DISTRIBUTION_ARCHITECTURE" ;;
  esac
  machine=$(od -An -v -tx1 -N20 "$NUE_GUEST_BIN" | tr -d ' \n')
  [[ ${machine:0:8}${machine:38:2}${machine:36:2} == "$expected" ]] ||
    fail "$NUE_GUEST_BIN is not an ELF binary for $DISTRIBUTION_ARCHITECTURE"
  install -m 0755 "$NUE_GUEST_BIN" "$BUILDROOT/usr/local/bin/nue"
  guest /usr/local/bin/nue --version || fail "$NUE_GUEST_BIN does not run in the guest"
}

install_provider_clis() {
  local tool source help
  if [[ -z ${NUE_PROVIDERS_DIR:-} ]]; then
    [[ ${NUE_ALLOW_MISSING_PROVIDERS:-} == 1 ]] || fail "NUE_PROVIDERS_DIR is not set"
    echo "postinst: this image has no provider CLIs, so it cannot be promoted" >&2
    return 0
  fi
  [[ -d $NUE_PROVIDERS_DIR ]] || fail "the build sandbox cannot see NUE_PROVIDERS_DIR=$NUE_PROVIDERS_DIR"
  for tool in claude codex agy; do
    source=$NUE_PROVIDERS_DIR/$tool
    [[ -f $source && -x $source ]] || fail "NUE_PROVIDERS_DIR is missing executable $tool"
    install -m 0755 "$source" "$BUILDROOT/usr/local/bin/$tool"
    guest "/usr/local/bin/$tool" --version || fail "$tool does not run in the guest"
  done
  help=$(guest /usr/local/bin/agy acp --help 2>&1) || fail "agy acp --help failed in the guest"
  grep -Fq "agy acp" <<<"$help" || fail "agy acp --help does not describe agy acp"
}

install_chrome() {
  local key=/etc/apt/keyrings/nue-chrome-bootstrap.asc gnupg_home fingerprint
  guest install -d /etc/apt/keyrings
  guest curl --fail --silent --show-error --location --retry 3 --output "$key" "$CHROME_KEY_URL"
  gnupg_home=$(guest mktemp -d /var/tmp/gnupg.XXXXXX)
  fingerprint=$(guest gpg --homedir "$gnupg_home" --batch --show-keys --with-colons "$key" | awk -F: '$1 == "fpr" { print $10; exit }')
  guest rm -rf "$gnupg_home"
  [[ $fingerprint == "$CHROME_KEY_FINGERPRINT" ]] || fail "unexpected Chrome signing key ${fingerprint:-missing}"
  cat >"$BUILDROOT$CHROME_SOURCES" <<EOF
Types: deb
URIs: https://dl.google.com/linux/chrome/deb/
Suites: stable
Components: main
Architectures: $DISTRIBUTION_ARCHITECTURE
Signed-By: $key
EOF
  guest apt-get -o APT::Update::Error-Mode=any update
  guest apt-get install --yes --no-install-recommends google-chrome-stable
  rm "$BUILDROOT$key"
  if grep -Fq "$key" "$BUILDROOT$CHROME_SOURCES"; then
    fail "google-chrome-stable did not take over $CHROME_SOURCES"
  fi
  guest update-alternatives --install /usr/bin/x-www-browser x-www-browser /usr/local/bin/google-chrome 500
  guest google-chrome-stable --version
}

install_playwright() {
  local venv browser
  venv=$(guest mktemp -d /var/tmp/playwright.XXXXXX)
  guest python3 -m venv "$venv"
  guest "$venv/bin/pip" install --quiet --no-cache-dir playwright
  guest chmod -R a+rX "$venv"
  as_agent "$venv/bin/playwright" install chromium
  browser=$(as_agent "$venv/bin/python3" -c 'from playwright.sync_api import sync_playwright
with sync_playwright() as p: print(p.chromium.executable_path)')
  guest rm -rf "$venv"
  [[ $browser == "$GUEST_HOME"/.cache/ms-playwright/chromium-* && -x $BUILDROOT$browser ]] ||
    fail "Playwright did not install Chromium (${browser:-no path})"
  as_agent "$browser" --version
}

configure_services() {
  guest systemctl mask tmp.mount
  guest systemctl preset nue-firstboot.service nue-swap.service
  guest systemctl --global preset nue-spaced.service
}

remove_build_state() {
  rm -f "$BUILDROOT"/etc/ssh/ssh_host_*
  guest apt-get clean
  rm -rf "$BUILDROOT"/var/lib/apt/lists/*
}

normalize_overlay_modes
select_kernel
build_initrd
pin_kernel
configure_user
install_manifest
install_guest_binary
install_provider_clis
install_chrome
install_playwright
configure_services
remove_build_state
