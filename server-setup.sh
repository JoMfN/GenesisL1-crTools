#!/usr/bin/env bash
# =============================================================================
#  server-setup.sh — guided, security-baselined install of a Debian server
#  Target: Debian 12 "bookworm" and Debian 13 "trixie" (amd64 / arm64)
#  Context: GenesisL1 validator, sentry, backup and RPC hosts
#
#  Companion guide: server-setup-guide.html (same folder). Section numbers
#  (A1, B3, ...) match between the two.
#
#  USAGE
#  -----
#    sudo bash server-setup.sh            apply the baseline, then audit it
#    sudo bash server-setup.sh --audit    change nothing: only check and report
#    bash server-setup.sh --help
#
#  Every run writes a PASS / WARN / FAIL report to /var/log/server-baseline/.
#  That report is your compliance evidence: host, date, the checksum of this
#  script, and the result of every control.
#
#  HOW TO READ THIS FILE
#  ---------------------
#  * PART A runs on YOUR WORKSTATION (laptop/desktop), not on the server.
#    It is written as comments, so you can copy the commands one by one.
#  * PART B runs ON THE SERVER, as root.
#  * Sections marked [ACTIVE] run by default. Sections marked [OPTIONAL] are
#    commented out on purpose: read them, then use what you need. Optional
#    snippets are plain shell: paste them into a root shell as they are; they
#    do not need this script's helper functions.
#
#  TWO-PHASE HARDENING (so you never lock yourself out)
#  ----------------------------------------------------
#    Phase 1  Set ADMIN_USER below and run the script as root. It creates your
#             named sudo account and copies root's SSH keys to it.
#             Then give that account a sudo password:   passwd <ADMIN_USER>
#    Test     In a NEW terminal: log in as ADMIN_USER and run "sudo -v".
#    Phase 2  Set HARDEN_SSH="yes" and run the script again (sudo bash ...).
#             Password and root logins are switched off. The audit at the end
#             should now show no FAIL; any FAIL line says what is still missing.
#
#  IDEMPOTENCY
#  -----------
#  "Idempotent" means: running the script twice leaves the server in the same
#  state as running it once. We get there by
#    - apt-get install -y    (installing an installed package is a no-op)
#    - write_file            (only rewrites a file when its content changed)
#    - ensure_line           (only appends a line if it is not there yet)
#    - ufw allow / limit     (ufw itself skips rules that already exist)
#  So it is safe to re-run after you change a setting at the top.
#
#  REFERENCE
#  ---------
#  The controls follow the CIS Debian Linux Benchmark, Level 1 Server profile,
#  where it fits a validator host, plus validator-specific controls (key file
#  permissions, RPC ports off the public interface). Where this script
#  deliberately deviates, the comment says why.
# =============================================================================


# =============================================================================
#  PART A — ON YOUR WORKSTATION: SSH keys, and checking you reach the right server
# =============================================================================
#
#  Why keys? A password can be guessed; an Ed25519 private key cannot (2^128
#  work). The private key never leaves your machine; the server only stores
#  the public half in ~/.ssh/authorized_keys.
#
#  A0. Check the server's identity on the FIRST connection.
#      SSH asks "The authenticity of host ... can't be established. ED25519 key
#      fingerprint is SHA256:...". Typing "yes" blindly trusts whoever answers.
#      Compare it with the fingerprint you read in the provider's web console
#      (that path does not go through the network you are verifying):
#
#    # in the provider's web console, on the server:
#    ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub
#
#  A1. Generate a key pair (one per workstation, or one per purpose).
#      -t ed25519 : modern, short, fast elliptic-curve key
#      -a 100     : 100 KDF rounds, slows down brute force on the passphrase
#      -C         : a comment so you recognise the key later in authorized_keys
#      -f         : file name; keeps per-server or per-role keys apart
#
#    ssh-keygen -t ed25519 -a 100 -C "joe@workstation-$(date +%Y%m%d)" -f ~/.ssh/id_ed25519_genesis
#
#      Always set a passphrase. ssh-agent remembers it for your session:
#    eval "$(ssh-agent -s)"
#    ssh-add ~/.ssh/id_ed25519_genesis
#
#      Hardware-backed alternative (YubiKey / FIDO2, OpenSSH >= 8.2):
#    # ssh-keygen -t ed25519-sk -O resident -O verify-required -C "joe@yubikey"
#
#  A1b. Organise your keys BEFORE anything else. Decide which keys may log in
#      as you, and keep exactly those in one list: one PUBLIC key per line,
#      each with a comment that says whose key and which machine. Lines with
#      "#" are notes. This list is the record an auditor asks for.
#
#    cat ~/.ssh/id_ed25519_genesis.pub > admin_keys.pub      # this workstation
#    # cat laptop.pub yubikey.pub >> admin_keys.pub          # your other machines
#    ssh-keygen -lf admin_keys.pub     # one line per key: bits, fingerprint, comment, type
#      Never put a private key in it (no "-----BEGIN ... PRIVATE KEY-----").
#      Set ADMIN_KEYS_FILE in B0 and the script installs this list for your
#      admin account (B4); without it, root's keys are copied as they are.
#
#  A2. Copy the PUBLIC key to the server. A new VPS usually gives you root
#      with a password; this is the only time you use it.
#
#    ssh-copy-id -i ~/.ssh/id_ed25519_genesis.pub root@203.0.113.10
#    # custom port:   ssh-copy-id -i ~/.ssh/id_ed25519_genesis.pub -p 2222 root@203.0.113.10
#
#      No ssh-copy-id (e.g. Windows PowerShell)? Do the same by hand:
#    # type $env:USERPROFILE\.ssh\id_ed25519_genesis.pub | ssh root@203.0.113.10 \
#    #   "umask 077; mkdir -p ~/.ssh && cat >> ~/.ssh/authorized_keys"
#
#  A3. Test the key in a NEW terminal, and keep the old session open until
#      it works. This is the single most important habit in server admin.
#
#    ssh -i ~/.ssh/id_ed25519_genesis -o PasswordAuthentication=no root@203.0.113.10
#
#  A4. Give the server a short name in ~/.ssh/config on the workstation.
#      After phase 1 of PART B, change "User root" to your ADMIN_USER.
#
#    # Host genesis-val
#    #     HostName 203.0.113.10
#    #     User root               # later: User joe
#    #     Port 22
#    #     IdentityFile ~/.ssh/id_ed25519_genesis
#    #     IdentitiesOnly yes
#    #     ServerAliveInterval 30
#
#  A5. Copy this script to the server, check it arrived unchanged, run it:
#
#    sha256sum server-setup.sh                      # note the value
#    scp server-setup.sh admin_keys.pub genesis-val:/root/
#    ssh genesis-val 'sha256sum /root/server-setup.sh'   # must be the same value
#    ssh genesis-val 'bash /root/server-setup.sh'
#      (phase 2, as your admin user; -t lets sudo ask for your password:
#       ssh -t genesis-val 'sudo bash /root/server-setup.sh')
#
#  A6. (Server-to-server) Backup host pulling from the validator via sshfs or
#      rsync? Generate a SEPARATE key ON THE BACKUP HOST, without passphrase,
#      and fence it in on the target's authorized_keys, for example:
#    # from="198.51.100.7",no-agent-forwarding,no-port-forwarding,no-pty ssh-ed25519 AAAA... backup@host
#      After phase 2 the backup account must also be in the "sshusers" group.
# =============================================================================


# =============================================================================
#  PART B — ON THE SERVER
# =============================================================================

# -----------------------------------------------------------------------------
#  B0. Settings — the only place you should need to edit
# -----------------------------------------------------------------------------
ADMIN_USER=""                 # your named sudo account, e.g. "joe" (empty = skip)
ADMIN_KEYS_FILE=""            # reviewed list of public keys for ADMIN_USER (A1b), e.g. "/root/admin_keys.pub"; empty = copy root's keys
SSH_PORT="22"                 # takes effect in sshd with HARDEN_SSH="yes" (B5)
SSH_RATE_LIMIT="yes"          # ufw "limit": blocks an IP after 6 new SSH connections in 30 s
HARDEN_SSH="no"               # phase 2: "yes" once login + sudo as ADMIN_USER works
NGINX_CHANNEL="stable"        # "stable" (even minor, e.g. 1.30) or "mainline" (odd, e.g. 1.31)
NGINX_SITES_LAYOUT="yes"      # add Debian-style sites-available/sites-enabled to nginx.org's nginx
NGINX_HARDEN="yes"            # hide the version, refuse unknown host names (B2)
ENABLE_UFW="yes"              # "no" installs ufw but leaves it disabled
AUTO_SECURITY_UPDATES="yes"   # unattended-upgrades for Debian security fixes, no auto-reboot
KERNEL_HARDENING="yes"        # network and kernel sysctl hardening (B7)
INSTALL_MOUNT_TOOLS="yes"     # sshfs, davfs2, cifs-utils (B9)
REPORT_DIR="/var/log/server-baseline"   # audit reports and apply logs

# Signing keys we trust for the nginx.org repository, as full 40-hex
# fingerprints. Source: https://nginx.org/en/linux_packages.html, Debian
# section (checked 1 Dec 2026). Only these keys are written to apt's keyring;
# any other key in the downloaded file is ignored.
NGINX_KEY_FPRS=("573BFD6B3D8FBC641079A6ABABF5BD827BD9BF62")
# The key above expires on 2027-05-24; nginx.org extends it before then.
# Warn this many days ahead, then re-run the script to fetch the new one.
KEY_WARN_DAYS=90

# -----------------------------------------------------------------------------
#  Bash safety switches
#    -E  ERR trap also fires inside functions
#    -e  stop at the first failing command
#    -u  using an unset variable is an error (catches typos)
#    -o pipefail  a pipeline fails if ANY part fails, not only the last
# -----------------------------------------------------------------------------
set -Eeuo pipefail
trap 'echo "!! failed at line $LINENO: $BASH_COMMAND" >&2' ERR

export DEBIAN_FRONTEND=noninteractive   # apt never stops to ask questions

# -----------------------------------------------------------------------------
#  Helper functions
# -----------------------------------------------------------------------------
log()  { printf '\n\033[1;36m==> %s\033[0m\n' "$*"; }
warn() { printf '\033[1;33m!!  %s\033[0m\n' "$*" >&2; }
die()  { printf '\033[1;31mxx  %s\033[0m\n' "$*" >&2; exit 1; }

# One private temp folder per run, removed on exit (also after an error).
TMP_DIR=""
TEE_PID=""
init_tmp() {
  TMP_DIR="$(mktemp -d)"
  trap cleanup EXIT
}
cleanup() {
  set +e; trap - ERR                  # cleaning up must never fail or complain
  local h
  for h in "$TMP_DIR"/gpg.*; do       # stop any gpg helper started for a temp keyring
    if [[ -d "$h" ]]; then gpgconf --homedir "$h" --kill all >/dev/null 2>&1; fi
  done
  if [[ -n "$TMP_DIR" ]]; then rm -rf "$TMP_DIR"; fi
  if [[ -n "$TEE_PID" ]]; then         # let tee write the last lines of the log
    exec 1>&- 2>&-
    wait "$TEE_PID" 2>/dev/null
  fi
  return 0
}

# Downloads: HTTPS only, also after redirects, TLS 1.2 or newer.
fetch() { curl --proto '=https' --tlsv1.2 -fsSL --retry 3 "$@"; }

# write_file PATH MODE  (content on stdin) — rewrites only when content differs.
# Returns 0 if the file changed, 1 if it was already correct, so callers can
# decide whether a reload or an "apt-get update" is needed.
write_file() {
  local path="$1" mode="$2" tmp
  tmp="$(mktemp "$TMP_DIR/write.XXXXXX")"
  cat >"$tmp"
  if [[ -f "$path" ]] && cmp -s "$tmp" "$path"; then
    rm -f "$tmp"; echo "unchanged: $path"; return 1
  fi
  install -D -m "$mode" "$tmp" "$path"; rm -f "$tmp"
  echo "written:   $path"; return 0
}

# ensure_line FILE LINE — append LINE to FILE unless an identical line exists
ensure_line() {
  local file="$1" line="$2"
  touch "$file"
  grep -qxF -- "$line" "$file" || { echo "$line" >>"$file"; echo "appended to $file: $line"; }
}

has_systemd() { [[ -d /run/systemd/system ]]; }

# apt-get update, then report signature problems. apt only WARNS when a
# repository's signature is missing, expired or too weak, and then silently
# ignores that repository, so we look for those warnings ourselves.
apt_update() {
  apt-get update 2>&1 | tee "$TMP_DIR/apt-update.log"
  if grep -E 'NO_PUBKEY|EXPKEYSIG|KEYEXPIRED|BADSIG|Missing key|verification failed|not considered secure|is not bound|Policy rejected|is not signed' \
       "$TMP_DIR/apt-update.log" >"$TMP_DIR/apt-sig.log"; then
    warn "apt reported signature problems; the affected repository is NOT being used:"
    cat "$TMP_DIR/apt-sig.log" >&2
  fi
}

# verify_signing_keys SOURCE DEST FPR...
#   Reads the OpenPGP key file SOURCE, keeps ONLY the keys whose primary
#   fingerprint is in the allow-list, writes them as a binary keyring to DEST.
#   Fingerprints are compared field by field in gpg's machine-readable output,
#   never by searching text: a forged key can carry the right fingerprint
#   inside its name ("uid") and would fool a plain grep.
verify_signing_keys() {
  local src="$1" dest="$2"; shift 2
  local home f exp days now
  local -a found=() keep=()
  home="$(mktemp -d "$TMP_DIR/gpg.XXXXXX")"
  gpg --homedir "$home" --batch --quiet --import "$src" 2>/dev/null \
    || die "$src is not a valid OpenPGP key file"
  echo "--- keys in $(basename "$src") ---"
  gpg --homedir "$home" --batch --list-keys --keyid-format long 2>/dev/null | sed '/^\//d;/^-*$/d'
  echo "-----------------------------------"
  # "pub" record, then its "fpr" record: field 10 is the primary fingerprint
  mapfile -t found < <(gpg --homedir "$home" --batch --with-colons --list-keys 2>/dev/null \
                       | awk -F: '$1=="pub"{p=1; next} $1=="fpr" && p {print $10; p=0}')
  for f in "${found[@]}"; do
    if printf '%s\n' "$@" | grep -qxF -- "$f"; then
      keep+=("$f"); echo "trusted:  $f (on the allow-list)"
    else
      warn "ignored:  $f (not on the allow-list)"
    fi
  done
  ((${#keep[@]})) || die "none of the expected fingerprints ($*) is in the downloaded key file — refusing to trust it"
  now="$(date +%s)"
  for f in "${keep[@]}"; do
    exp="$(gpg --homedir "$home" --batch --with-colons --list-keys "$f" | awk -F: '$1=="pub"{print $7; exit}')"
    [[ -z "$exp" ]] && continue                      # key without expiry date
    days=$(( (exp - now) / 86400 ))
    ((days >= 0)) || die "key $f expired on $(date -u -d "@$exp" +%F); check nginx.org for a refreshed key"
    ((days >= KEY_WARN_DAYS)) || warn "key $f expires on $(date -u -d "@$exp" +%F) ($days days); re-run this script after nginx.org publishes the extended key"
  done
  gpg --homedir "$home" --batch --export "${keep[@]}" >"$dest"
}


# =============================================================================
#  B1. [ACTIVE] Updates, base packages, time sync, automatic security updates
# =============================================================================
#  htop  interactive process viewer (F6 sort, F5 tree, F9 kill)
#  curl  HTTP client; used below for keys and installers
#  git   version control; you will clone genesis-crypto with it
#  nano  simple editor (Ctrl+O save, Ctrl+X quit)
#  jq    JSON processor; essential for CometBFT RPC, e.g.
#          curl -s localhost:26657/status | jq -r .result.sync_info.latest_block_height
#
#  "full-upgrade", not "upgrade": "apt-get upgrade" never installs NEW
#  packages, and a Debian kernel security update often arrives as a new
#  package (linux-image-6.x.y-NN-amd64). With plain "upgrade" that kernel fix
#  would be "kept back" forever.
#  --force-confdef/--force-confold: if a package ships a new config file and
#  you changed the old one, keep yours instead of stopping to ask.
# -----------------------------------------------------------------------------
apply_updates() {
  log "B1. Updates, base packages, time sync, automatic security updates"
  apt_update
  apt-get -y -o Dpkg::Options::=--force-confdef -o Dpkg::Options::=--force-confold full-upgrade
  apt-get install -y htop curl git nano jq ca-certificates gnupg sudo

  # Time sync. Consensus nodes and log evidence both need an accurate clock.
  # chrony replaces systemd-timesyncd. Add your provider's NTP servers in
  # /etc/chrony/sources.d/ if they have them.
  apt-get install -y chrony
  if has_systemd; then systemctl enable --now chrony; fi

  # Automatic security updates: Debian security fixes install daily. The
  # server never reboots by itself; the audit tells you when a new kernel
  # waits for a reboot, and you choose the moment (not during an upgrade halt).
  if [[ "$AUTO_SECURITY_UPDATES" == "yes" ]]; then
    apt-get install -y unattended-upgrades apt-listchanges
    write_file /etc/apt/apt.conf.d/20auto-upgrades 0644 <<'EOF' || true
APT::Periodic::Update-Package-Lists "1";
APT::Periodic::Unattended-Upgrade "1";
EOF
    write_file /etc/apt/apt.conf.d/52server-baseline 0644 <<'EOF' || true
// managed by server-setup.sh
Unattended-Upgrade::Automatic-Reboot "false";   // you reboot, in a maintenance window
Unattended-Upgrade::Remove-Unused-Kernel-Packages "true";
Unattended-Upgrade::SyslogEnable "true";
// Also patch nginx from nginx.org automatically (restarts nginx for a moment):
// Unattended-Upgrade::Origins-Pattern:: "origin=nginx,codename=${distro_codename}";
EOF
  fi

  if reboot_required; then
    warn "a newer kernel is installed ($(newest_kernel)); running $(uname -r). Reboot when convenient."
  fi
}

newest_kernel() {
  find /boot -maxdepth 1 -name 'vmlinuz-*' -printf '%f\n' 2>/dev/null \
    | sed 's/^vmlinuz-//' | sort -V | tail -n1
}
reboot_required() {
  local newest; newest="$(newest_kernel)"
  [[ -n "$newest" && "$newest" != "$(uname -r)" ]]
}

# Handy extras, commented out — uncomment what you like:
# apt-get install -y tmux rsync unzip wget ncdu iotop dnsutils net-tools fail2ban


# =============================================================================
#  B2. [ACTIVE] nginx from the official nginx.org repository
# =============================================================================
#  Why not Debian's own "nginx" package? Debian freezes versions per release;
#  nginx.org ships current stable/mainline with security fixes fast.
#
#  Steps (from nginx.org/en/linux_packages.html#Debian):
#    1. prerequisites
#    2. fetch the signing key
#    3. VERIFY the fingerprint — the step people skip. Without it, a
#       tampered download would be trusted for every future update.
#    4. add the apt source; "signed-by" restricts that key to that repo only
#    5. pin nginx.org above Debian for nginx
#    6. install
#
#  Two improvements over the copy-paste version:
#   * verify_signing_keys (above) compares machine-readable fingerprints and
#     keeps ONLY the allow-listed key, before anything lands in the trusted
#     location /usr/share/keyrings.
#   * The pin is scoped: nginx and its modules get 900 (preferred over
#     Debian), everything else from that repository gets 100 (never replaces
#     a Debian package). The documented pin gives 900 to *every* package from
#     nginx.org, so a compromised repository could replace e.g. openssl.
# -----------------------------------------------------------------------------
NGINX_KEYRING=/usr/share/keyrings/nginx-archive-keyring.gpg

apply_nginx() {
  log "B2. nginx ($NGINX_CHANNEL) from nginx.org"
  # nginx.org's instructions say "gnupg2": that is the old, transitional name
  # of the "gnupg" package, so we install gnupg itself.
  apt-get install -y curl gnupg ca-certificates lsb-release debian-archive-keyring

  local need_update=0 codename repo_url
  fetch https://nginx.org/keys/nginx_signing.key -o "$TMP_DIR/nginx_signing.key"
  verify_signing_keys "$TMP_DIR/nginx_signing.key" "$TMP_DIR/nginx-keyring.gpg" "${NGINX_KEY_FPRS[@]}"
  write_file "$NGINX_KEYRING" 0644 <"$TMP_DIR/nginx-keyring.gpg" && need_update=1 || true

  # Same codename logic as `lsb_release -cs`, with /etc/os-release as fallback.
  codename="$(lsb_release -cs 2>/dev/null || echo "$CODENAME")"

  # Stable vs mainline differ only in the URL path. The original one-liners:
  #   echo "deb [signed-by=/usr/share/keyrings/nginx-archive-keyring.gpg] \
  #   https://nginx.org/packages/debian `lsb_release -cs` nginx" \
  #       | sudo tee /etc/apt/sources.list.d/nginx.list
  #   # mainline:
  #   # echo "deb [signed-by=/usr/share/keyrings/nginx-archive-keyring.gpg] \
  #   # https://nginx.org/packages/mainline/debian `lsb_release -cs` nginx" \
  #   #     | sudo tee /etc/apt/sources.list.d/nginx.list
  if [[ "$NGINX_CHANNEL" == "mainline" ]]; then
    repo_url="https://nginx.org/packages/mainline/debian"
  else
    repo_url="https://nginx.org/packages/debian"
  fi
  write_file /etc/apt/sources.list.d/nginx.list 0644 <<EOF && need_update=1 || true
deb [signed-by=${NGINX_KEYRING}] ${repo_url} ${codename} nginx
EOF

  # Scoped pinning ("origin" = the repository's host name). nginx.org's own
  # documentation uses one stanza, "Package: *" with priority 900.
  write_file /etc/apt/preferences.d/99nginx 0644 <<'EOF' && need_update=1 || true
# managed by server-setup.sh
# nginx and its modules: take them from nginx.org, even over Debian's version
Package: nginx nginx-*
Pin: origin nginx.org
Pin-Priority: 900

# anything else that repository might ship: never preferred over Debian
Package: *
Pin: origin nginx.org
Pin-Priority: 100
EOF

  # write_file returns 1 for "unchanged"; "|| true" keeps set -e from treating
  # that as an error. Update only when the repo files changed or on first run.
  if ((need_update)) || ! dpkg-query -W nginx >/dev/null 2>&1; then
    apt_update
  fi

  # If Debian's nginx was installed before, apt replaces it (nginx-common etc.).
  apt-get install -y -o Dpkg::Options::=--force-confdef -o Dpkg::Options::=--force-confold nginx
  echo "apt policy (the candidate must come from nginx.org):"
  apt-cache policy nginx | sed -n '1,3p'
  nginx -v

  # --- Debian-style layout on top of nginx.org's package ----------------------
  #  nginx.org packages ONLY read /etc/nginx/conf.d/*.conf and run workers as
  #  user "nginx". Debian's own package adds sites-available/sites-enabled and
  #  snippets/, and uses www-data. The rpc-nginx/SETUP.md guide in this
  #  project uses the Debian layout, so we recreate it here.
  if [[ "$NGINX_SITES_LAYOUT" == "yes" ]]; then
    mkdir -p /etc/nginx/sites-available /etc/nginx/sites-enabled /etc/nginx/snippets
    if ! grep -q 'sites-enabled' /etc/nginx/nginx.conf; then
      # insert our include right after the stock "include conf.d" line
      sed -i 's|^\([[:space:]]*\)include /etc/nginx/conf.d/\*.conf;|&\n\1include /etc/nginx/sites-enabled/*;|' /etc/nginx/nginx.conf
      echo "added 'include /etc/nginx/sites-enabled/*;' to nginx.conf"
    fi
  fi

  if [[ "$NGINX_HARDEN" == "yes" ]]; then
    harden_nginx
  fi

  nginx -t
  if has_systemd; then
    systemctl enable --now nginx
    systemctl reload nginx
  fi
}

# Information hiding for nginx:
#  * server_tokens off: no version number in headers and error pages.
#  * The stock default.conf answers ANY host name with the welcome page; it is
#    renamed to default.conf.disabled (dpkg will not bring it back).
#  * A catch-all default server: requests for unknown host names get no answer
#    (444 closes the connection) and TLS handshakes for unknown names are
#    refused, so scanners hitting the bare IP learn nothing.
harden_nginx() {
  local moved=0 v6="" d
  # Start from a configuration nginx accepts; otherwise a later error could
  # not be told apart from ours.
  if ! nginx -t 2>"$TMP_DIR/nginx-t.log"; then
    cat "$TMP_DIR/nginx-t.log" >&2
    warn "your nginx configuration already fails 'nginx -t'; fix that first. nginx hardening skipped."
    return 0
  fi

  # 1. http-wide defaults. If your nginx.conf already sets one of them at the
  #    same level, nginx refuses the second one ("directive is duplicate"):
  #    then yours stays and ours is left out.
  write_file /etc/nginx/conf.d/00-security.conf 0644 <<'EOF' || true
# managed by server-setup.sh — http-wide security defaults
server_tokens off;               # no nginx version in headers and error pages
ssl_protocols TLSv1.2 TLSv1.3;   # no TLS 1.0/1.1, whatever the built-in default; visible to auditors
EOF
  for d in server_tokens ssl_protocols; do
    if ! nginx -t 2>"$TMP_DIR/nginx-t.log" && grep -q "\"$d\" directive is duplicate" "$TMP_DIR/nginx-t.log"; then
      sed -i "/^$d /d" /etc/nginx/conf.d/00-security.conf
      echo "$d is already set in your nginx config; left it out of 00-security.conf"
    fi
  done

  # 2. The stock welcome site answers ANY host name; switch it off.
  if [[ -f /etc/nginx/conf.d/default.conf ]] && grep -q '/usr/share/nginx/html' /etc/nginx/conf.d/default.conf; then
    mv /etc/nginx/conf.d/default.conf /etc/nginx/conf.d/default.conf.disabled
    moved=1; echo "disabled the stock welcome site (conf.d/default.conf.disabled)"
  fi

  # 3. Catch-all default server, unless you already defined a default_server
  #    anywhere (nginx -T = the complete configuration nginx would load).
  if other_default_server; then
    warn "a default_server already exists in your nginx config; not adding the catch-all"
    return 0
  fi
  [[ -f /proc/net/if_inet6 ]] && v6="yes"     # no IPv6 in the kernel: no [::] listeners
  write_file /etc/nginx/conf.d/99-default-deny.conf 0644 <<EOF || true
# managed by server-setup.sh — catch-all for unknown host names
server {
    listen 80 default_server;
    listen 443 ssl default_server;
${v6:+    listen [::]:80 default_server;
    listen [::]:443 ssl default_server;
}    ssl_reject_handshake on;     # unknown name in TLS SNI: refuse, show no certificate
    server_name _;
    return 444;                  # unknown name over plain HTTP: close without answering
}
EOF
  if ! nginx -t 2>"$TMP_DIR/nginx-t.log"; then
    cat "$TMP_DIR/nginx-t.log" >&2
    rm -f /etc/nginx/conf.d/99-default-deny.conf
    if ((moved)); then mv /etc/nginx/conf.d/default.conf.disabled /etc/nginx/conf.d/default.conf; fi
    die "nginx rejected the catch-all server; it was rolled back (see the error above)"
  fi
}

# other_default_server — a "listen ... default_server" outside our own file
other_default_server() {
  nginx -T 2>/dev/null | awk '
    /^# configuration file / { ours = ($4 ~ /99-default-deny\.conf:$/); next }
    !ours && /^[^#]*listen[^;#]*default_server/ { found = 1 }
    END { exit !found }'
}

# Certificates (Let's Encrypt) — the nginx plugin works with nginx.org nginx:
# apt-get install -y certbot python3-certbot-nginx
# certbot --nginx -d rpc.example.net          # or: certbot certonly --nginx -d ...
# certbot renew --dry-run                     # a systemd timer renews automatically


# =============================================================================
#  B3. [ACTIVE] ufw — Uncomplicated Firewall
# =============================================================================
#  Policy: deny everything that comes IN, allow everything that goes OUT,
#  then open exactly the doors we need.
#
#  Lockout protection: SSH is allowed on SSH_PORT AND on every port sshd is
#  listening on right now. So changing SSH_PORT before sshd itself has moved
#  (B5) can never cut off your current way in.
# -----------------------------------------------------------------------------
apply_firewall() {
  log "B3. ufw firewall"
  apt-get install -y ufw

  # IPv6 must be filtered too; otherwise every rule below covers IPv4 only.
  if grep -q '^IPV6=' /etc/default/ufw; then
    sed -i 's/^IPV6=.*/IPV6=yes/' /etc/default/ufw
  else
    echo 'IPV6=yes' >>/etc/default/ufw
  fi

  ufw default deny incoming
  ufw default allow outgoing
  ufw default deny routed        # this host is not a router
  ufw logging low                # blocked packets go to the kernel log

  local p
  for p in $(ssh_listen_ports | sort -un); do
    if [[ "$SSH_RATE_LIMIT" == "yes" ]]; then
      ufw limit "$p/tcp" comment 'SSH (rate-limited)'
      ufw delete allow "$p/tcp" >/dev/null 2>&1 || true   # drop an older plain rule
    else
      ufw allow "$p/tcp" comment 'SSH'
      ufw delete limit "$p/tcp" >/dev/null 2>&1 || true
    fi
  done
  ufw allow 80/tcp  comment 'HTTP (nginx, ACME challenge)'
  ufw allow 443/tcp comment 'HTTPS (nginx)'

  if [[ "$ENABLE_UFW" == "yes" ]]; then
    ufw --force enable        # --force skips the "may disrupt ssh" prompt
  fi
  ufw status verbose || true
}

# SSH_PORT plus whatever sshd listens on now (sshd -T = effective config)
ssh_listen_ports() {
  echo "$SSH_PORT"
  sshd -T 2>/dev/null | awk '$1=="port"{print $2}' || true
}

# --- Alternatives (paste into a root shell as needed) ---------------------------
# SSH only from your own IP / VPN range. Add the restricted rule, log in from
# that network in a NEW terminal, THEN delete the open one:
#   ufw allow from 198.51.100.0/24 to any port 22 proto tcp comment 'SSH admin net'
#   ufw delete limit 22/tcp
#
# Custom SSH port: set SSH_PORT, run phase 2 (B5), log in on the new port,
# then remove the old rule:   ufw delete limit 22/tcp
#
# "Nginx Full" app profile: Debian's nginx ships ufw profiles, nginx.org's
# does not — hence the plain port numbers above. List profiles: ufw app list
#
# --- GenesisL1 / CometBFT ports ------------------------------------------------
# 26656/tcp  P2P gossip. Open on sentries, full and RPC nodes. On a validator
#            behind sentries: allow only the sentry IPs.
#   ufw allow 26656/tcp comment 'CometBFT p2p'
#   ufw allow from 192.0.2.21 to any port 26656 proto tcp comment 'p2p from sentry-1'
#
# 26657/tcp  CometBFT RPC. Keep it on 127.0.0.1 and publish via nginx (443),
#            see rpc-nginx/. If you must expose it raw, restrict by source:
#   ufw allow from 203.0.113.50 to any port 26657 proto tcp comment 'RPC for indexer'
#
# 26660/tcp  Prometheus metrics — only for your monitoring host:
#   ufw allow from 203.0.113.60 to any port 26660 proto tcp comment 'prometheus'
#
# 1317 (REST/LCD), 9090 (gRPC), 8545/8546 (EVM JSON-RPC), 6060 (pprof): bind
# them to 127.0.0.1 in app.toml / config.toml and proxy through nginx. The
# audit (check P2) fails if any of them listens on a public address.
#
# IMPORTANT: rootful Docker writes its own iptables rules and BYPASSES ufw for
# published ports (-p 8080:80). Rootless Docker (B8.4) does not, because its
# ports are ordinary user-space sockets — one more reason to prefer it.


# =============================================================================
#  B4. [ACTIVE] Accounts: named admin, sudo, password quality, login banner
# =============================================================================
#  Why a named admin instead of root? Every sudo command is then logged with
#  a person's name, and root can be closed for SSH entirely (phase 2).
#  The admin logs in with a key; the password is only for sudo.
# -----------------------------------------------------------------------------
apply_accounts() {
  log "B4. Accounts, sudo, password quality, login banner"
  apt-get install -y sudo libpam-pwquality

  # Password quality for local passwords (your sudo password, root's).
  write_file /etc/security/pwquality.conf.d/50-server-baseline.conf 0644 <<'EOF' || true
# managed by server-setup.sh
minlen = 14
minclass = 3
dictcheck = 1
enforce_for_root
EOF

  # sudo: run commands in their own pseudo-terminal (a hijacked command
  # cannot type into your session) and log every command to a file.
  # Checked with visudo first: a broken sudoers file disables sudo entirely.
  cat >"$TMP_DIR/sudoers" <<'EOF'
# managed by server-setup.sh
Defaults use_pty
Defaults logfile="/var/log/sudo.log"
EOF
  visudo -cf "$TMP_DIR/sudoers" >/dev/null || die "generated sudoers snippet is invalid"
  write_file /etc/sudoers.d/50-server-baseline 0440 <"$TMP_DIR/sudoers" || true
  write_file /etc/logrotate.d/sudo-baseline 0644 <<'EOF' || true
/var/log/sudo.log {
    weekly
    rotate 52
    compress
    missingok
    notifempty
}
EOF

  # Login banner: a legal notice, and no OS details for an attacker.
  local banner="Authorized access only. Activity on this system is logged and monitored."
  printf '%s\n' "$banner" | write_file /etc/issue.net 0644 || true
  printf '%s\n\n' "$banner" | write_file /etc/issue 0644 || true

  # Group that may log in over SSH after phase 2 (AllowGroups in B5).
  groupadd -f sshusers

  if [[ -n "$ADMIN_USER" ]]; then
    if ! id "$ADMIN_USER" >/dev/null 2>&1; then
      useradd --create-home --shell /bin/bash --comment "server admin" "$ADMIN_USER"
      echo "created user $ADMIN_USER"
    fi
    usermod -aG sudo,sshusers "$ADMIN_USER"
    local home
    home="$(getent passwd "$ADMIN_USER" | cut -d: -f6)"
    if [[ -n "$ADMIN_KEYS_FILE" ]]; then
      install_admin_keys "$home"
    elif [[ ! -s "$home/.ssh/authorized_keys" && -s /root/.ssh/authorized_keys ]]; then
      install -d -m 700 -o "$ADMIN_USER" -g "$ADMIN_USER" "$home/.ssh"
      install -m 600 -o "$ADMIN_USER" -g "$ADMIN_USER" /root/.ssh/authorized_keys "$home/.ssh/authorized_keys"
      echo "copied root's authorized_keys to $ADMIN_USER (review them, or use ADMIN_KEYS_FILE, see A1b)"
    fi
    echo "SSH keys that can log in as $ADMIN_USER:"
    ssh-keygen -lf "$home/.ssh/authorized_keys" 2>/dev/null | sed 's/^/  /' || echo "  (none)"
    if [[ "$(passwd -S "$ADMIN_USER" | awk '{print $2}')" != "P" ]]; then
      warn "give $ADMIN_USER a sudo password now (min. 14 characters):   passwd $ADMIN_USER"
    fi
  fi
}


# install_admin_keys HOME — install the reviewed key list (ADMIN_KEYS_FILE) as
# ADMIN_USER's authorized_keys. ssh-keygen silently SKIPS lines it cannot
# read, so we count key lines ourselves and refuse a list with a broken line,
# and we refuse any file that contains a private key.
install_admin_keys() {
  local home="$1" dest n_lines n_keys
  dest="$home/.ssh/authorized_keys"
  [[ -s "$ADMIN_KEYS_FILE" ]] || die "ADMIN_KEYS_FILE ($ADMIN_KEYS_FILE) is missing or empty"
  if grep -q 'PRIVATE KEY' "$ADMIN_KEYS_FILE"; then
    die "$ADMIN_KEYS_FILE contains a PRIVATE key. Only public (.pub) lines belong there; treat that private key as exposed and replace it"
  fi
  n_lines="$(grep -cvE '^[[:space:]]*(#|$)' "$ADMIN_KEYS_FILE" || true)"
  n_keys="$(ssh-keygen -lf "$ADMIN_KEYS_FILE" 2>/dev/null | grep -c . || true)"
  [[ "$n_keys" -gt 0 && "$n_keys" == "$n_lines" ]] \
    || die "$ADMIN_KEYS_FILE has $n_lines key line(s) but $n_keys valid key(s); find the bad line with: ssh-keygen -lf $ADMIN_KEYS_FILE"
  install -d -m 700 -o "$ADMIN_USER" -g "$ADMIN_USER" "$home/.ssh"
  if [[ -f "$dest" ]] && cmp -s "$ADMIN_KEYS_FILE" "$dest"; then
    echo "unchanged: $dest"
    return 0
  fi
  if [[ -s "$dest" ]]; then     # keep the previous list as evidence: root-only, outside the home
    install -m 600 "$dest" "$REPORT_DIR/authorized_keys.$ADMIN_USER.$(date -u +%Y%m%dT%H%M%SZ)"
  fi
  install -m 600 -o "$ADMIN_USER" -g "$ADMIN_USER" "$ADMIN_KEYS_FILE" "$dest"
  echo "installed $n_keys key(s) from $ADMIN_KEYS_FILE for $ADMIN_USER"
}

# key_inventory — every key that can log in, one line each:
#   account  file  bits  fingerprint  comment  (type)
# Reads authorized_keys and the legacy authorized_keys2, which Debian's sshd
# also reads unless AuthorizedKeysFile says otherwise (B5 does).
key_inventory() {
  local u home f
  while IFS=: read -r u _ _ _ _ home _; do
    [[ -n "$home" && -d "$home/.ssh" ]] || continue
    for f in "$home/.ssh/authorized_keys" "$home/.ssh/authorized_keys2"; do
      if [[ -s "$f" ]]; then
        ssh-keygen -lf "$f" 2>/dev/null | sed "s|^|$u  ${f##*/}  |"
      fi
    done
  done < <(getent passwd)
}


# =============================================================================
#  B5. [PHASE 2, guarded] SSH hardening
# =============================================================================
#  Runs only with HARDEN_SSH="yes". Guards against lockout:
#   * root login is closed ("no") only when ADMIN_USER has a key, a sudo
#     password and is in the sudo group; otherwise root keeps key-only login
#     ("prohibit-password") and the audit shows a FAIL until you finish phase 1.
#   * no account with a usable key = no hardening at all.
#   * the new file is checked with "sshd -t" and removed again if sshd
#     rejects it, so a typo can never stop sshd from starting at the next boot.
#
#  Crypto: only modern key exchange, ciphers and MACs. The lists are built
#  from what the installed OpenSSH supports (ssh -Q), so the same script works
#  on Debian 12 (OpenSSH 9.2) and Debian 13 (OpenSSH 10.0, which adds the
#  post-quantum hybrid mlkem768x25519-sha256).
#
#  The file is a drop-in in /etc/ssh/sshd_config.d/. Debian includes those
#  files at the TOP of sshd_config, and for sshd the FIRST value wins, so our
#  settings beat later ones (e.g. a cloud provider's 50-cloud-init.conf).
#  Exceptions: Port and ListenAddress ADD UP. If sshd_config itself has an
#  uncommented "Port 22", sshd listens on 22 and on SSH_PORT. "sshd -T | grep
#  ^port" shows what is really in effect.
#  Undo: delete the file and run "systemctl reload ssh".
# -----------------------------------------------------------------------------
SSHD_DROPIN=/etc/ssh/sshd_config.d/10-server-baseline.conf

# --- B4 + B5 by hand: the minimum, without this script -------------------------
#  Paste into a root shell, one block at a time.
#
#  0) Keys first (A1b). Which keys can log in today? Every account, every key:
# for f in /root/.ssh/authorized_keys* /home/*/.ssh/authorized_keys*; do
#   [ -s "$f" ] && { echo "== $f"; ssh-keygen -lf "$f"; }
# done
#    Anything you cannot name goes. Then check your reviewed list:
# ssh-keygen -lf /root/admin_keys.pub      # one line per key you meant to allow
#
#  1) The admin account, with the reviewed keys. passwd comes LAST in the
#     block: it reads from the terminal, and lines pasted after it would be
#     swallowed or thrown away.
# ADMIN=jo
# adduser --disabled-password --gecos '' "$ADMIN"
# apt-get update && apt-get install -y sudo
# groupadd -f sshusers && usermod -aG sudo,sshusers "$ADMIN"
# install -d -m 700 -o "$ADMIN" -g "$ADMIN" /home/"$ADMIN"/.ssh
# install -m 600 -o "$ADMIN" -g "$ADMIN" /root/admin_keys.pub /home/"$ADMIN"/.ssh/authorized_keys
# passwd "$ADMIN"                 # for sudo only: SSH will not accept passwords
#
#  2) TEST in a NEW terminal:  ssh jo@203.0.113.10   then   sudo -v
#
#  3) Only then: key-only SSH, no root login. Same file name as phase 2, so a
#     later run of this script replaces it with the full baseline. The file is
#     removed again if sshd rejects it (a rejected file left in place would
#     stop sshd at the next restart).
# ( umask 077; printf '%s\n' 'PermitRootLogin no' 'PasswordAuthentication no' \
#     'KbdInteractiveAuthentication no' 'AuthorizedKeysFile .ssh/authorized_keys' \
#     > /etc/ssh/sshd_config.d/10-server-baseline.conf )
# if sshd -t; then systemctl reload ssh
# else rm -f /etc/ssh/sshd_config.d/10-server-baseline.conf; echo "sshd rejected it; file removed"; fi

apply_ssh() {
  log "B5. SSH hardening"
  local root_login kex ciphers macs backup=""

  if admin_ready; then
    root_login="no"
  elif has_ssh_key root; then
    root_login="prohibit-password"
    warn "root keeps key-only SSH until the admin account is ready: $(admin_missing)"
    usermod -aG sshusers root
  else
    warn "neither ADMIN_USER nor root has an SSH key — skipping SSH hardening to avoid a lockout"
    return 0
  fi

  # AllowGroups (below) locks out every account outside "sshusers". Name the
  # accounts that have SSH keys but are not in the group, before it happens.
  local u f
  for u in $(key_accounts_outside_group); do
    warn "account '$u' has SSH keys but is not in group sshusers; it cannot log in after this. If it should:  usermod -aG sshusers $u"
  done
  for f in /root/.ssh/authorized_keys2 /home/*/.ssh/authorized_keys2; do
    if [[ -s "$f" ]]; then
      warn "$f is no longer read after this. Move keys you still need into authorized_keys next to it."
    fi
  done

  kex="$(pick_supported "$(ssh -Q kex)" mlkem768x25519-sha256 sntrup761x25519-sha512 \
          sntrup761x25519-sha512@openssh.com curve25519-sha256 curve25519-sha256@libssh.org \
          diffie-hellman-group16-sha512 diffie-hellman-group18-sha512 diffie-hellman-group-exchange-sha256)"
  ciphers="$(pick_supported "$(ssh -Q cipher)" chacha20-poly1305@openssh.com aes256-gcm@openssh.com \
          aes128-gcm@openssh.com aes256-ctr aes192-ctr aes128-ctr)"
  macs="$(pick_supported "$(ssh -Q mac)" hmac-sha2-512-etm@openssh.com hmac-sha2-256-etm@openssh.com \
          umac-128-etm@openssh.com)"
  [[ -n "$kex" && -n "$ciphers" && -n "$macs" ]] || die "could not build SSH algorithm lists (ssh -Q failed)"

  # An older version of this script wrote 10-hardening.conf; it would win
  # over ours (alphabetical order, first value wins), so remove it.
  if grep -qs 'managed by server-setup.sh' /etc/ssh/sshd_config.d/10-hardening.conf; then
    rm -f /etc/ssh/sshd_config.d/10-hardening.conf
  fi

  if [[ -f "$SSHD_DROPIN" ]]; then backup="$TMP_DIR/sshd-dropin.bak"; cp -p "$SSHD_DROPIN" "$backup"; fi
  # sshd config readable by root only (CIS): it shows how logins are guarded
  chmod 600 /etc/ssh/sshd_config
  write_file "$SSHD_DROPIN" 0600 <<EOF || true
# managed by server-setup.sh — SSH baseline (CIS Debian L1, "SSH Server")
Port ${SSH_PORT}
PermitRootLogin ${root_login}
PasswordAuthentication no
KbdInteractiveAuthentication no
PermitEmptyPasswords no
PubkeyAuthentication yes
# only authorized_keys: the legacy authorized_keys2 is a classic hiding place
AuthorizedKeysFile .ssh/authorized_keys
HostbasedAuthentication no
IgnoreRhosts yes
PermitUserEnvironment no
GSSAPIAuthentication no
# no X11, agent or TCP forwarding (see the Match example below to allow
# "ssh -L" tunnels, e.g. to reach the RPC on 127.0.0.1:26657, for one user)
DisableForwarding yes
MaxAuthTries 3
MaxSessions 10
MaxStartups 10:30:60
LoginGraceTime 30
ClientAliveInterval 300
ClientAliveCountMax 3
# VERBOSE logs the fingerprint of the key used for every login
LogLevel VERBOSE
Banner /etc/issue.net
# only members of this group may log in (add backup accounts too)
AllowGroups sshusers
KexAlgorithms ${kex}
Ciphers ${ciphers}
MACs ${macs}

# Allow local port forwarding for the admin only (uncomment, then reload):
# Match User ${ADMIN_USER:-joe}
#     DisableForwarding no
#     AllowTcpForwarding local
#     X11Forwarding no
#     AllowAgentForwarding no
#     AllowStreamLocalForwarding no
EOF

  if ! sshd -t 2>"$TMP_DIR/sshd-t.log"; then
    cat "$TMP_DIR/sshd-t.log" >&2
    if [[ -n "$backup" ]]; then cp -p "$backup" "$SSHD_DROPIN"; else rm -f "$SSHD_DROPIN"; fi
    die "sshd rejected the new configuration; the previous state was restored"
  fi
  if has_systemd; then
    if systemctl is-active --quiet ssh.socket; then
      warn "ssh.socket is active: the listening port comes from the socket unit, not from Port"
    fi
    systemctl reload ssh
  fi
  sshd -T | grep -E '^(port|permitrootlogin|passwordauthentication|allowgroups|kexalgorithms) '
  warn "SSH is now key-only. Test a NEW session before closing this one."
}

# pick_supported "SUPPORTED-LIST" PREFERRED... — keep the preferred algorithms
# this OpenSSH supports, in our order, comma-separated
pick_supported() {
  local supported="$1" a; shift
  local -a out=()
  for a in "$@"; do grep -qxF -- "$a" <<<"$supported" && out+=("$a"); done
  (IFS=,; echo "${out[*]}")
}

# key_accounts_outside_group — accounts with a non-empty authorized_keys that
# are not members of sshusers (root is handled separately in apply_ssh)
key_accounts_outside_group() {
  local u
  while IFS=: read -r u _; do
    [[ "$u" == root ]] && continue
    has_ssh_key "$u" || continue
    in_group "$u" sshusers || echo "$u"
  done < <(getent passwd)
}

# has_ssh_key USER — authorized_keys holds at least one public key line
has_ssh_key() {
  local home
  home="$(getent passwd "$1" | cut -d: -f6)" || return 1
  [[ -n "$home" ]] && grep -qsE '(^|[[:space:]])(ssh-(ed25519|rsa)|ecdsa-sha2-nistp[0-9]+|sk-(ssh-ed25519|ecdsa-sha2-nistp256)@openssh\.com)[[:space:]]+AAAA' \
    "$home/.ssh/authorized_keys"
}

# in_group USER GROUP
in_group() { id -nG "$1" 2>/dev/null | tr ' ' '\n' | grep -qx -- "$2"; }

# admin_missing — prints what ADMIN_USER still lacks (nothing = ready):
# a key to log in with, a password for sudo, groups sudo and sshusers
admin_missing() {
  local -a m=()
  [[ -n "$ADMIN_USER" ]] || { echo "ADMIN_USER is not set"; return 0; }
  id "$ADMIN_USER" >/dev/null 2>&1 || { echo "user $ADMIN_USER does not exist yet"; return 0; }
  has_ssh_key "$ADMIN_USER" || m+=("an SSH key in its authorized_keys")
  [[ "$(passwd -S "$ADMIN_USER" | awk '{print $2}')" == "P" ]] || m+=("a sudo password (passwd $ADMIN_USER)")
  in_group "$ADMIN_USER" sudo || m+=("group sudo")
  in_group "$ADMIN_USER" sshusers || m+=("group sshusers")
  if ((${#m[@]})); then printf '%s needs: ' "$ADMIN_USER"; (IFS=';'; echo "${m[*]}" | sed 's/;/, /g'); fi
  return 0
}
admin_ready() { [[ -z "$(admin_missing)" ]]; }


# =============================================================================
#  B6. [ACTIVE] Logging and audit trail
# =============================================================================
#  * journald keeps logs on disk across reboots (persistent), capped at 2 GB.
#    genesisd logs a lot: if 2 GB covers too few days, lower the node's
#    log_level or ship logs to a central server.
#  * sudo logs every command to /var/log/sudo.log (B4), kept for a year.
# -----------------------------------------------------------------------------
apply_logging() {
  log "B6. Logging"
  if write_file /etc/systemd/journald.conf.d/50-server-baseline.conf 0644 <<'EOF'; then
# managed by server-setup.sh
[Journal]
Storage=persistent
SystemMaxUse=2G
EOF
    if has_systemd; then systemctl restart systemd-journald; fi
  fi
}

# --- [OPTIONAL, CIS Level 2] auditd: a tamper-evident record of key events ----
# Paste into a root shell. Watches identity files, sudo rules, SSH config,
# time changes and the validator key (adjust the path to your node home).
# apt-get install -y auditd
# tee /etc/audit/rules.d/50-server-baseline.rules >/dev/null <<'EOF'
# -w /etc/passwd -p wa -k identity
# -w /etc/group -p wa -k identity
# -w /etc/shadow -p wa -k identity
# -w /etc/sudoers -p wa -k sudoers
# -w /etc/sudoers.d/ -p wa -k sudoers
# -w /etc/ssh/sshd_config -p wa -k sshd
# -w /etc/ssh/sshd_config.d/ -p wa -k sshd
# -a always,exit -F arch=b64 -S adjtimex,settimeofday,clock_settime -k time-change
# -w /home/joe/.genesis/config/priv_validator_key.json -p rwa -k validator-key
# EOF
# augenrules --load && systemctl enable --now auditd
# ausearch -k validator-key -i | tail          # who touched the key, and when

# --- [OPTIONAL] AIDE: notice changed system files ------------------------------
# AIDE stores checksums of system files and reports every change once a day.
# Exclude the chain data, which changes every block (adjust the path):
# apt-get install -y aide aide-common
# echo '!/home/joe/.genesis/data' > /etc/aide/aide.conf.d/99_genesis_data
# aideinit                                      # first database: takes a while
# cp /var/lib/aide/aide.db.new /var/lib/aide/aide.db
#   A daily systemd timer (dailyaidecheck) mails or logs the differences.


# =============================================================================
#  B7. [ACTIVE] Kernel and network hardening (sysctl)
# =============================================================================
#  One list drives both the config file and the audit check (K2).
#  Deliberate deviation: net.ipv6.conf.*.accept_ra stays on. CIS turns router
#  advertisements off, but many VPS providers configure IPv6 through them;
#  turning them off can silently cut IPv6. Check your provider first.
#  ip_forward = 0: this host routes nothing. Rootful Docker or Kubernetes would
#  need it on; rootless Docker (B8.4) does not.
# -----------------------------------------------------------------------------
SYSCTL_BASELINE=(
  "net.ipv4.ip_forward=0"
  "net.ipv6.conf.all.forwarding=0"
  "net.ipv4.conf.all.send_redirects=0"
  "net.ipv4.conf.default.send_redirects=0"
  "net.ipv4.conf.all.accept_redirects=0"
  "net.ipv4.conf.default.accept_redirects=0"
  "net.ipv6.conf.all.accept_redirects=0"
  "net.ipv6.conf.default.accept_redirects=0"
  "net.ipv4.conf.all.secure_redirects=0"
  "net.ipv4.conf.default.secure_redirects=0"
  "net.ipv4.conf.all.accept_source_route=0"
  "net.ipv4.conf.default.accept_source_route=0"
  "net.ipv6.conf.all.accept_source_route=0"
  "net.ipv6.conf.default.accept_source_route=0"
  "net.ipv4.conf.all.rp_filter=1"
  "net.ipv4.conf.default.rp_filter=1"
  "net.ipv4.conf.all.log_martians=1"
  "net.ipv4.conf.default.log_martians=1"
  "net.ipv4.icmp_echo_ignore_broadcasts=1"
  "net.ipv4.icmp_ignore_bogus_error_responses=1"
  "net.ipv4.tcp_syncookies=1"
  "kernel.randomize_va_space=2"
  "kernel.yama.ptrace_scope=1"
  "kernel.dmesg_restrict=1"
  "fs.suid_dumpable=0"
)

apply_kernel() {
  log "B7. Kernel and network hardening"
  { echo "# managed by server-setup.sh — see B7 in the script"
    printf '%s\n' "${SYSCTL_BASELINE[@]}" | sed 's/=/ = /'
  } | write_file /etc/sysctl.d/60-server-baseline.conf 0644 || true
  # No core dumps from any user: they can contain keys and passwords.
  write_file /etc/security/limits.d/60-server-baseline.conf 0644 <<'EOF' || true
# managed by server-setup.sh
*    hard    core    0
EOF
  sysctl --system >/dev/null 2>&1 || warn "some sysctl values could not be applied (container, or kernel without that feature)"
}


# =============================================================================
#  B8. [OPTIONAL] Developer runtimes — all commented out
# =============================================================================
#  Rule for every download below: verify it (checksum or key fingerprint)
#  before you run or trust it, and never pipe a script straight into a shell.

# -----------------------------------------------------------------------------
#  B8.1  Python: conda (Miniforge3) OR a plain venv
# -----------------------------------------------------------------------------
#  Miniforge3 is the conda installer from conda-forge (free channel, no
#  Anaconda licence questions). It installs "conda" and also "mamba", a faster
#  drop-in command; since conda 23.10, conda uses the same fast solver
#  (libmamba), so plain "conda" is all you need. Install as your normal user.
#
#  A pinned version, checked against the checksum published with it
#  (the "latest" download link has no checksum file next to it):
# MF_VER="26.9.4-2"     # newest on 1 Dec 2026: github.com/conda-forge/miniforge/releases
# MF="Miniforge3-${MF_VER}-$(uname)-$(uname -m).sh"
# BASE="https://github.com/conda-forge/miniforge/releases/download/${MF_VER}"
# cd /tmp && curl --proto '=https' --tlsv1.2 -fsSLO "$BASE/$MF" && curl --proto '=https' --tlsv1.2 -fsSLO "$BASE/$MF.sha256"
# sha256sum -c "$MF.sha256"                       # must print: ./Miniforge3-...sh: OK
# bash "$MF" -b -p "$HOME/miniforge3" && "$HOME/miniforge3/bin/conda" init bash && rm "$MF" "$MF.sha256"
#
#  Then (new shell):
#   conda config --set auto_activate_base false   # do not hijack every shell
#   conda create -n chem python=3.12 rdkit numpy pandas jupyterlab
#   conda activate chem
#
#  --- OR: Python's built-in venv (no conda, Debian's python3) ---
#  Debian 12+ marks system Python as "externally managed" (PEP 668), so
#  "pip install" outside a venv is refused. That is a feature: use a venv.
# apt-get install -y python3 python3-venv python3-pip
#   python3 -m venv ~/.venvs/tools
#   source ~/.venvs/tools/bin/activate
#   pip install --upgrade pip requests
#   deactivate

# -----------------------------------------------------------------------------
#  B8.2  Node.js — clean install
# -----------------------------------------------------------------------------
#  Step 0, "clean": remove Debian's nodejs/npm so two versions never fight
#  over /usr/bin/node:
# apt-get purge -y nodejs npm libnode-dev
# apt-get autoremove -y
#
#  Option A — NodeSource apt repo (system-wide, updated by apt). Pick an
#  *even* major = LTS line (check nodejs.org/en/about/previous-releases).
#  Trust decision: their setup script runs as root and installs their key.
#  NodeSource re-signed its repositories with new SHA-512 keys in January
#  2026 so they pass Debian 13's stricter checks; if "apt-get update" shows a
#  NodeSource signature error, run the current setup script again.
# NODE_MAJOR=24          # 26 became the newest LTS in Oct 2026; 24 is supported to 2028
# curl --proto '=https' --tlsv1.2 -fsSL "https://deb.nodesource.com/setup_${NODE_MAJOR}.x" -o /tmp/nodesource_setup.sh
# less /tmp/nodesource_setup.sh        # read before you run anything as root!
# bash /tmp/nodesource_setup.sh && apt-get install -y nodejs
# node -v && npm -v
#
#  Option B — nvm (per user, no root, several versions side by side; good for
#  development machines). A git checkout of a release tag instead of
#  "curl | bash"; check github.com/nvm-sh/nvm for the newest tag:
#   git clone --depth 1 --branch v0.40.3 https://github.com/nvm-sh/nvm.git ~/.nvm
#   echo '. "$HOME/.nvm/nvm.sh"' >> ~/.bashrc && . ~/.nvm/nvm.sh
#   nvm install --lts && nvm alias default 'lts/*'
#   node -v

# -----------------------------------------------------------------------------
#  B8.3  CUDA (only on hosts with an NVIDIA GPU)
# -----------------------------------------------------------------------------
#  Check first:   lspci | grep -i nvidia      (no output = stop here)
#  Secure Boot on? DKMS kernel modules must be signed: mokutil --sb-state
#
#  Option A — NVIDIA's own CUDA repo (newest toolkit). Check the key inside
#  the cuda-keyring package BEFORE installing it. NVIDIA's apt key (ID
#  3BF863CC) has the fingerprint EB693B3035CD5710E231E123A4B469963BF863CC.
#  Debian 13 caveat: since 1 Feb 2026 Debian 13's apt rejects keys bound with
#  SHA-1, and users report exactly that error for this key ("Signing key on
#  EB69...63CC is not bound"). If apt-get update shows it, use Option B.
#  NEVER work around a signature error by switching verification off.
# . /etc/os-release
# CUDA_DISTRO="debian${VERSION_ID%%.*}"          # debian12 or debian13
# ARCH_DIR="$( [ "$(uname -m)" = aarch64 ] && echo sbsa || echo x86_64 )"
# apt-get install -y "linux-headers-$(uname -r)" build-essential
# curl --proto '=https' --tlsv1.2 -fsSLo /tmp/cuda-keyring.deb \
#   "https://developer.download.nvidia.com/compute/cuda/repos/${CUDA_DISTRO}/${ARCH_DIR}/cuda-keyring_1.1-1_all.deb"
# rm -rf /tmp/cuda-keyring && dpkg-deb -x /tmp/cuda-keyring.deb /tmp/cuda-keyring
# find /tmp/cuda-keyring -name '*.gpg' -exec gpg --show-keys --with-colons {} \; \
#   | awk -F: '$1=="pub"{p=1} $1=="fpr"&&p{print $10; p=0}'
#   # must print exactly: EB693B3035CD5710E231E123A4B469963BF863CC
# dpkg -i /tmp/cuda-keyring.deb && apt-get update
# apt-get install -y nvidia-open cuda-toolkit           # open kernel modules (Turing and newer)
# # apt-get install -y cuda-drivers cuda-toolkit        # proprietary modules (older GPUs)
# echo 'export PATH=/usr/local/cuda/bin:$PATH' > /etc/profile.d/cuda.sh
# reboot   # then:  nvidia-smi   and   nvcc --version
#
#  Option B — Debian's packages (older but integrated, signed by Debian;
#  needs the contrib, non-free and non-free-firmware components):
# apt-get install -y linux-headers-amd64 nvidia-driver firmware-misc-nonfree nvidia-cuda-toolkit
#
#  GPUs inside containers: add nvidia-container-toolkit (NVIDIA repo) and run
#  "nvidia-ctk runtime configure --runtime=docker" (rootless: add --config
#  ~/.config/docker/daemon.json and restart the user service).

# -----------------------------------------------------------------------------
#  B8.4  Docker ROOTLESS under a dedicated user (RootlessKit)
# -----------------------------------------------------------------------------
#  Idea: the Docker daemon itself runs as an unprivileged user. A container
#  escape then gives the attacker that user, not root.
#
#  How it works: RootlessKit creates a *user namespace* (uid 0 inside maps to
#  your uid outside; extra ids come from /etc/subuid and /etc/subgid) plus a
#  network namespace (slirp4netns or pasta), and starts dockerd inside it.
#  Published ports are forwarded by RootlessKit's port driver as normal
#  user sockets. dockerd-rootless-setuptool.sh wires all of that into a
#  systemd --user service.
#
#  Limits: no ports < 1024 by default (let nginx on 443 proxy to e.g. 8080),
#  overlay storage needs kernel >= 5.11 (Debian 12/13 are fine), no AppArmor
#  profiles per container, and --net=host means RootlessKit's namespace.
#
#  1) Docker's key — check its fingerprint — and apt source (as root):
# install -m 0755 -d /etc/apt/keyrings
# curl --proto '=https' --tlsv1.2 -fsSL https://download.docker.com/linux/debian/gpg -o /tmp/docker.asc
# gpg --show-keys --with-colons /tmp/docker.asc | awk -F: '$1=="pub"{p=1} $1=="fpr"&&p{print $10; p=0}'
#   # must print exactly: 9DC858229FC7DD38854AE2D88D81803C0EBFCD88  (Docker Release (CE deb))
# install -m 0644 /tmp/docker.asc /etc/apt/keyrings/docker.asc
# tee /etc/apt/sources.list.d/docker.sources >/dev/null <<EOF
# Types: deb
# URIs: https://download.docker.com/linux/debian
# Suites: $(. /etc/os-release && echo "$VERSION_CODENAME")
# Components: stable
# Architectures: $(dpkg --print-architecture)
# Signed-By: /etc/apt/keyrings/docker.asc
# EOF
# apt-get update
# apt-get install -y docker-ce docker-ce-cli containerd.io docker-buildx-plugin docker-compose-plugin \
#             docker-ce-rootless-extras uidmap dbus-user-session slirp4netns fuse-overlayfs
#  (docker-ce-rootless-extras contains rootlesskit and dockerd-rootless-setuptool.sh)
#
#  2) We want ONLY rootless: switch off the system-wide (rootful) daemon. The
#     audit (check D1) fails while docker.service is enabled.
# systemctl disable --now docker.service docker.socket
# rm -f /var/run/docker.sock
#
#  3) Dedicated user, with subordinate ids and "linger" so its services run
#     without anyone logged in. No password, no SSH key: it is not a login.
# DOCKER_USER=dockerd
# id "$DOCKER_USER" >/dev/null 2>&1 || useradd --create-home --shell /bin/bash --comment "rootless docker" "$DOCKER_USER"
# grep "^$DOCKER_USER:" /etc/subuid /etc/subgid    # expect e.g. dockerd:100000:65536
# loginctl enable-linger "$DOCKER_USER"
#
#  4) Run the setup tool AS that user, inside its systemd user session.
#     "sudo -iu" alone lacks XDG_RUNTIME_DIR, so pass it explicitly:
# DUID=$(id -u "$DOCKER_USER")
# sudo -iu "$DOCKER_USER" env XDG_RUNTIME_DIR=/run/user/$DUID \
#      DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/$DUID/bus \
#      dockerd-rootless-setuptool.sh install
# #   cleaner alternative: apt-get install -y systemd-container
# #                        machinectl shell "$DOCKER_USER@" /usr/bin/dockerd-rootless-setuptool.sh install
#
#  5) Point the user's docker CLI at its own daemon:
# grep -q DOCKER_HOST "/home/$DOCKER_USER/.bashrc" || echo "export DOCKER_HOST=unix:///run/user/$DUID/docker.sock" >> "/home/$DOCKER_USER/.bashrc"
#  Test:   sudo -iu dockerd docker run --rm hello-world
#          sudo -iu dockerd docker info | grep -i rootless
#  Logs:   sudo -iu dockerd journalctl --user -u docker -f
#
#  Not recommended: net.ipv4.ip_unprivileged_port_start=80 would let the
#  container bind 80/443 directly, but it lets EVERY local user bind them.
#  Keep nginx on 80/443 and proxy to the container's high port instead.
#
#  Daemon-less alternative: Podman is rootless by design:  apt-get install -y podman


# =============================================================================
#  B9. Remote storage: sshfs, WebDAV (davfs2), CIFS/SMB, S3 (s3fs)
# =============================================================================
#  Typical use: off-site backups of ~/.genesis/config, snapshots, logs
#  (e.g. a Hetzner Storage Box or a NAS speaks sshfs, WebDAV and SMB).
#
#  Choose:
#    sshfs   — just needs SSH on the other side; encrypted; good for ad-hoc
#    WebDAV  — HTTPS; Nextcloud/ownCloud; slow-ish, caches locally
#    CIFS    — Windows/Samba/NAS shares; fastest of the three on a LAN; use
#              SMB 3 with "seal" (encryption) over the internet
#    S3      — object storage (AWS or compatible); cheap, durable archives
#
#  fstab options used everywhere below:
#    _netdev                 network filesystem: wait for the network
#    nofail                  boot continues if the mount fails (VERY important
#                            on a VPS — otherwise a dead NAS = unbootable server)
#    noauto,x-systemd.automount  mount lazily on first access, reconnects cleanly
#    nosuid,nodev,noexec     backups are data: no setuid programs, no device
#                            files, nothing executable from the remote side
#    x-systemd.mount-timeout=30
#
#  After editing fstab:  systemctl daemon-reload && ls /mnt/<mountpoint>
#  Credentials always live in a root-only file (mode 600), never in fstab
#  (readable by every user) and never in this script (it may end up in git).
#  Create such a file EMPTY with the right mode first, then edit it:
#      install -m 600 /dev/null /path/to/file && nano /path/to/file
#  The audit checks nofail, nosuid/nodev and the credential file modes (M1-M4).
# -----------------------------------------------------------------------------
apply_mount_tools() {
  log "B9. storage mount tools"
  # Pre-answer davfs2's debconf question: do NOT make mount.davfs setuid.
  echo "davfs2 davfs2/suid_file boolean false" | debconf-set-selections
  apt-get install -y sshfs davfs2 cifs-utils
}

# --- B9.0 Encrypt before it leaves the server ---------------------------------
#  Whoever runs the storage can read what you copy there. For configs and keys,
#  encrypt on this server first. restic does that, with deduplication:
# apt-get install -y restic
# install -m 600 /dev/null /root/.restic-pass && nano /root/.restic-pass
#   # one long random passphrase; keep a copy OFFLINE, without it backups are lost
# export RESTIC_PASSWORD_FILE=/root/.restic-pass
# export RESTIC_REPOSITORY="sftp:storagebox:/restic/genesis"   # "storagebox" = Host in /root/.ssh/config
# restic init
# restic backup /home/joe/.genesis/config
# restic snapshots
#  Validator rule: never restore an old priv_validator_state.json onto a node
#  that has signed since. It can make the validator double-sign (slashing).

# --- B9.1 sshfs ---------------------------------------------------------------
#  Root mounts it at boot, so root needs a key for the remote side:
# ssh-keygen -t ed25519 -N "" -C "root@$(hostname)-sshfs" -f /root/.ssh/id_ed25519_sshfs
#  Check the remote host key against the fingerprint your provider publishes
#  BEFORE trusting it, then record it:
# ssh-keyscan -p 23 u123456.your-storagebox.de 2>/dev/null | ssh-keygen -lf -
# ssh-keyscan -p 23 u123456.your-storagebox.de 2>/dev/null >> /root/.ssh/known_hosts
# ssh-copy-id -i /root/.ssh/id_ed25519_sshfs.pub -p 23 u123456@u123456.your-storagebox.de
# mkdir -p /mnt/backup-ssh
#
#  One-off mount (and unmount: fusermount3 -u /mnt/backup-ssh):
# sshfs -p 23 -o IdentityFile=/root/.ssh/id_ed25519_sshfs,reconnect,ServerAliveInterval=15 \
#       u123456@u123456.your-storagebox.de:/backups /mnt/backup-ssh
#
#  /etc/fstab line (add with: nano /etc/fstab). allow_other lets your user see
#  the files; default_permissions is REQUIRED with it, otherwise FUSE skips
#  permission checks and every local user can read and write the backup.
#  uid/gid/umask make the files yours and private:
# u123456@u123456.your-storagebox.de:/backups /mnt/backup-ssh fuse.sshfs noauto,x-systemd.automount,_netdev,nofail,nosuid,nodev,noexec,port=23,IdentityFile=/root/.ssh/id_ed25519_sshfs,reconnect,ServerAliveInterval=15,ServerAliveCountMax=3,allow_other,default_permissions,uid=1000,gid=1000,umask=077 0 0

# --- B9.2 WebDAV with davfs2 --------------------------------------------------
# mkdir -p /mnt/backup-dav
#  /etc/davfs2/secrets (Debian ships it with mode 600). Add one line:
#     <url-or-mountpoint>  <user>  <password>   — quote passwords with spaces
# nano /etc/davfs2/secrets
#     https://cloud.example.org/remote.php/dav/files/joe/ joe "app-password-here"
#
#  /etc/fstab line:
# https://cloud.example.org/remote.php/dav/files/joe/ /mnt/backup-dav davfs noauto,x-systemd.automount,_netdev,nofail,nosuid,nodev,noexec,uid=1000,gid=1000,file_mode=0600,dir_mode=0700 0 0
#  Tip: davfs2 caches in /var/cache/davfs2 and uploads on close/unmount —
#  set "use_locks 0" in /etc/davfs2/davfs2.conf for Nextcloud if writes hang.

# --- B9.3 CIFS / SMB ----------------------------------------------------------
# mkdir -p /mnt/backup-smb
# install -m 600 /dev/null /root/.smb-backup.cred && nano /root/.smb-backup.cred
#     username=u123456
#     password=change-me
#     domain=WORKGROUP
#
#  /etc/fstab line:
# //u123456.your-storagebox.de/backup /mnt/backup-smb cifs credentials=/root/.smb-backup.cred,vers=3.1.1,seal,uid=1000,gid=1000,file_mode=0600,dir_mode=0700,iocharset=utf8,noauto,x-systemd.automount,_netdev,nofail,nosuid,nodev,noexec,x-systemd.mount-timeout=30 0 0

# --- B9.4 S3 object storage with s3fs (default provider: AWS, by region) -------
#  S3 is OBJECT storage, not a filesystem: no real rename, no append, every
#  write uploads the whole object. Great for backups and snapshot archives,
#  never for live chain data (~/.genesis/data). Turn on versioning or object
#  lock on the bucket: then even a stolen key cannot erase old backups.
#
#  Region decides the endpoint. Default provider = AWS; other S3-compatible
#  providers only change URL + region:
# S3_BUCKET="genesisl1-backups"
# S3_REGION="eu-central-1"                                   # AWS region of the bucket
# S3_URL="https://s3.${S3_REGION}.amazonaws.com"             # AWS (default)
# # S3_URL="https://fsn1.your-objectstorage.com"; S3_REGION="fsn1"     # Hetzner Object Storage
# # S3_URL="https://s3.${S3_REGION}.wasabisys.com"                      # Wasabi
# # S3_URL="https://${S3_REGION}.digitaloceanspaces.com"                # DigitalOcean Spaces
# # S3_URL="https://minio.example.org"; S3_REGION="us-east-1"           # MinIO (add use_path_request_style)
#
# apt-get install -y s3fs
# mkdir -p /mnt/backup-s3
#  Credentials: one line ACCESS_KEY_ID:SECRET_ACCESS_KEY. Use a key that is
#  limited to this one bucket (IAM policy), never your account's root key.
# install -m 600 /dev/null /etc/passwd-s3fs && nano /etc/passwd-s3fs
#
#  One-off mount (unmount: fusermount3 -u /mnt/backup-s3):
# s3fs "$S3_BUCKET" /mnt/backup-s3 -o passwd_file=/etc/passwd-s3fs,url="$S3_URL",endpoint="$S3_REGION",allow_other,uid=1000,gid=1000,umask=0077
#   (s3fs calls the region "endpoint"; it is used to sign requests, SigV4)
#
#  /etc/fstab line — the bucket name takes the place of the device:
# genesisl1-backups /mnt/backup-s3 fuse.s3fs _netdev,nofail,noauto,x-systemd.automount,nosuid,nodev,noexec,passwd_file=/etc/passwd-s3fs,url=https://s3.eu-central-1.amazonaws.com,endpoint=eu-central-1,allow_other,uid=1000,gid=1000,umask=0077 0 0
#
#  Alternative — rclone (one tool for S3, B2, GCS, ...; better caching).
#  "rclone config" asks for the keys interactively and stores them in
#  /root/.config/rclone/rclone.conf with mode 600:
# apt-get install -y rclone fuse3
# rclone config                      # new remote "s3backup", type s3, provider AWS, region eu-central-1
# rclone mount s3backup:"$S3_BUCKET" /mnt/backup-s3 --daemon --vfs-cache-mode writes
#  (For plain backups, restic (B9.0) or "rclone sync" without a mount is simpler and more robust.)
#
#  Test any of the mounts:
#   systemctl daemon-reload && ls /mnt/backup-smb && df -h /mnt/backup-smb
#   findmnt -t fuse.sshfs,davfs,cifs,fuse.s3fs


# =============================================================================
#  B10. Audit — check every control and write the evidence report
# =============================================================================
#  Status words:
#    PASS  control in place          WARN  recommended, not in place
#    FAIL  required, not in place    SKIP  does not apply on this host
#    INFO  facts for the record (no verdict), e.g. the list of open ports
#  "--audit" exits with code 1 when any check FAILs (useful for automation,
#  e.g. Ansible or a monthly cron job).
# -----------------------------------------------------------------------------
N_PASS=0; N_WARN=0; N_FAIL=0; N_SKIP=0; N_INFO=0
REPORT=""
SSHD_T=""; UFW_V=""; NGINX_T=""

report_line() { printf '%s\n' "$*" | tee -a "$REPORT"; }

# check ID SEVERITY "description" FUNCTION
#   FUNCTION returns 0 = PASS, 1 = SEVERITY (WARN or FAIL), 2 = SKIP,
#   3 = FAIL regardless, 4 = INFO; whatever it prints is shown as the reason.
check() {
  local id="$1" sev="$2" text="$3" detail rc=0 status; shift 3
  detail="$("$@" 2>&1)" || rc=$?
  case "$rc" in 0) status=PASS ;; 2) status=SKIP ;; 3) status=FAIL ;; 4) status=INFO ;; *) status="$sev" ;; esac
  case "$status" in PASS) N_PASS=$((N_PASS+1)) ;; WARN) N_WARN=$((N_WARN+1)) ;;
                    FAIL) N_FAIL=$((N_FAIL+1)) ;; SKIP) N_SKIP=$((N_SKIP+1)) ;;
                    INFO) N_INFO=$((N_INFO+1)) ;; esac
  report_line "$(printf '%-4s  %-3s  %s' "$status" "$id" "$text")"
  if [[ "$status" != PASS && -n "$detail" ]]; then
    while IFS= read -r line; do report_line "           -> $line"; done <<<"$detail"
  fi
}

# run an SSH check only when the effective config could be read (else SKIP)
with_sshd() { [[ -n "$SSHD_T" ]] || return 2; "$@"; }
sshd_get() { awk -v k="$1" '$1==k { $1=""; sub(/^ /, ""); print; exit }' <<<"$SSHD_T"; }
ssh_ports_effective() { local p; p="$(awk '$1=="port"{print $2}' <<<"$SSHD_T")"; echo "${p:-$SSH_PORT}"; }

# --- System -------------------------------------------------------------------
c_os() {
  [[ "${ID:-}" == debian && ( "${VERSION_CODENAME:-}" == bookworm || "${VERSION_CODENAME:-}" == trixie ) ]] \
    || { echo "found ${PRETTY_NAME:-unknown}; supported: Debian 12, 13"; return 1; }
}
c_updates() {
  local n
  n="$(apt-get -s -o Debug::NoLocking=true full-upgrade 2>/dev/null | grep -c '^Inst ' || true)"
  [[ "$n" == 0 ]] || { echo "$n package(s) can be upgraded: apt-get update && apt-get full-upgrade"; return 1; }
}
c_lists_fresh() {
  # apt dates each downloaded index with the server's Last-Modified time, and
  # Debian re-signs the security and updates indexes (InRelease) every day.
  # The daily apt timer also touches /var/lib/apt/periodic/update-stamp.
  [[ -n "$(find /var/lib/apt/lists /var/lib/apt/periodic -maxdepth 1 \
             \( -name '*InRelease' -o -name '*_Release' -o -name 'update-*stamp' \) -mtime -7 2>/dev/null | head -n1)" ]] \
    || { echo "package lists not refreshed for 7+ days: the check above may miss fixes (apt-get update)"; return 1; }
}
c_auto_updates() {
  dpkg-query -W -f='${Status}' unattended-upgrades 2>/dev/null | grep -q 'install ok installed' \
    || { echo "unattended-upgrades is not installed"; return 1; }
  local conf; conf="$(apt-config dump 2>/dev/null)"
  grep -q '^APT::Periodic::Unattended-Upgrade "1";' <<<"$conf" \
    || { echo 'APT::Periodic::Unattended-Upgrade is not "1"'; return 1; }
}
c_reboot() { if reboot_required; then echo "running $(uname -r), installed $(newest_kernel): reboot"; return 1; fi; }
c_time() {
  if command -v timedatectl >/dev/null && [[ "$(timedatectl show -p NTPSynchronized --value 2>/dev/null)" == yes ]]; then return 0; fi
  if command -v chronyc >/dev/null && chronyc -n tracking 2>/dev/null | grep -q 'Leap status *: Normal'; then return 0; fi
  echo "clock is not synchronised (timedatectl / chronyc tracking)"; return 1
}
c_apparmor() {
  if command -v aa-enabled >/dev/null && [[ "$(aa-enabled 2>/dev/null)" == Yes ]]; then return 0; fi
  [[ "$(cat /sys/module/apparmor/parameters/enabled 2>/dev/null)" == Y ]] && return 0
  echo "AppArmor is not enabled"; return 1
}

# --- Firewall and exposure ------------------------------------------------------
c_ufw_active()  { grep -q '^Status: active' <<<"$UFW_V" || { echo "ufw is inactive or not installed"; return 1; }; }
c_ufw_default() {
  grep -q '^Default: deny (incoming), allow (outgoing)' <<<"$UFW_V" \
    || { grep '^Default:' <<<"$UFW_V" || echo "no ufw defaults found"; return 1; }
}
c_ufw_ipv6() { grep -qx 'IPV6=yes' /etc/default/ufw 2>/dev/null || { echo "IPV6 is not 'yes' in /etc/default/ufw: IPv6 traffic is not filtered"; return 1; }; }
c_ssh_exposure() {
  local p open=0
  [[ -n "$UFW_V" ]] || return 2
  for p in $(ssh_ports_effective); do
    grep -qE "^${p}/tcp( \(v6\))? +ALLOW IN +Anywhere" <<<"$UFW_V" && open=1
  done
  ((open == 0)) || { echo "SSH is open to every address without rate limit (SSH_RATE_LIMIT=yes, or restrict by source)"; return 1; }
}
# Public listeners: every TCP socket not bound to loopback
public_listeners() {
  ss -Htln 2>/dev/null | awk '{print $4}' | while read -r addr; do
    case "${addr%:*}" in 127.*|"[::1]"|"[::ffff:127."*) ;; *) echo "$addr" ;; esac
  done
}
c_admin_ports() {
  command -v ss >/dev/null || { echo "ss not installed"; return 2; }
  local bad
  bad="$(public_listeners | grep -E ':(26657|26660|1317|9090|9091|8545|8546|6060)$' || true)"
  [[ -z "$bad" ]] || { echo "admin/RPC port on a public address (bind it to 127.0.0.1): $(paste -sd' ' <<<"$bad")"; return 1; }
}
c_listeners() {
  command -v ss >/dev/null || { echo "ss not installed"; return 2; }
  local all; all="$(public_listeners | sort -u | paste -sd' ' -)"
  echo "public listeners: ${all:-none} (each one needs a reason)"
  return 4
}

# --- SSH ------------------------------------------------------------------------
c_sshd_t()     { [[ -n "$SSHD_T" ]] || { echo "sshd -T failed: cannot read the effective SSH configuration"; return 3; }; }
c_ssh_pw()     { local v; v="$(sshd_get passwordauthentication)"; [[ "$v" == no ]] || { echo "PasswordAuthentication ${v:-?} (phase 2: HARDEN_SSH=yes)"; return 1; }; }
c_ssh_root()   { local v; v="$(sshd_get permitrootlogin)"; [[ "$v" == no ]] || { echo "PermitRootLogin ${v:-?} (needs ADMIN_USER ready + HARDEN_SSH=yes)"; return 1; }; }
c_ssh_kbd()    { local v; v="$(sshd_get kbdinteractiveauthentication)"; [[ "$v" == no ]] || { echo "KbdInteractiveAuthentication ${v:-?}"; return 1; }; }
c_ssh_empty()  { local v; v="$(sshd_get permitemptypasswords)"; [[ "$v" == no ]] || { echo "PermitEmptyPasswords ${v:-?}"; return 1; }; }
c_ssh_tries()  { local v; v="$(sshd_get maxauthtries)"; [[ "$v" =~ ^[0-9]+$ ]] && ((v <= 4)) || { echo "MaxAuthTries ${v:-?}"; return 1; }; }
weak_in() { tr ',' '\n' <<<"$1" | grep -E "$2" | paste -sd, - || true; }
c_ssh_ciphers() { local b; b="$(weak_in "$(sshd_get ciphers)" 'cbc|3des|arcfour|blowfish|cast128|rijndael')"; [[ -z "$b" ]] || { echo "weak ciphers: $b"; return 1; }; }
c_ssh_macs()    { local b; b="$(weak_in "$(sshd_get macs)" 'md5|sha1|umac-64|ripemd')"; [[ -z "$b" ]] || { echo "weak MACs: $b"; return 1; }; }
c_ssh_kex()     { local b; b="$(weak_in "$(sshd_get kexalgorithms)" 'sha1')"; [[ -z "$b" ]] || { echo "SHA-1 key exchange: $b"; return 1; }; }
c_ssh_log()     { [[ "$(sshd_get loglevel)" =~ ^(VERBOSE|INFO)$ ]] || { echo "LogLevel $(sshd_get loglevel)"; return 1; }; }
c_ssh_fwd()     { [[ "$(sshd_get disableforwarding)" == yes ]] || { echo "DisableForwarding $(sshd_get disableforwarding)"; return 1; }; }
c_ssh_access()  { [[ -n "$(sshd_get allowgroups)$(sshd_get allowusers)" ]] || { echo "no AllowGroups / AllowUsers: every account with a key may log in"; return 1; }; }
c_ssh_banner()  { local v; v="$(sshd_get banner)"; [[ -n "$v" && "$v" != none ]] || { echo "no Banner"; return 1; }; }
c_ssh_akf() {
  local v; v="$(sshd_get authorizedkeysfile)"
  [[ "$v" == ".ssh/authorized_keys" ]] || { echo "AuthorizedKeysFile $v: keys in authorized_keys2 are accepted too"; return 1; }
}
c_ssh_perms() {
  local f; local -a bad=()
  for f in /etc/ssh/sshd_config /etc/ssh/sshd_config.d/*.conf; do
    [[ -e "$f" ]] || continue
    [[ "$(stat -c '%U %a' "$f")" =~ ^root\ [46]00$ ]] || bad+=("$f: $(stat -c '%U %a' "$f") (want root 600)")
  done
  ((${#bad[@]} == 0)) || { printf '%s\n' "${bad[@]}"; return 1; }
}
c_ssh_idle() {
  local i g; i="$(sshd_get clientaliveinterval)"; g="$(sshd_get logingracetime)"
  [[ "$i" =~ ^[0-9]+$ && "$g" =~ ^[0-9]+$ ]] && ((i > 0 && i <= 900 && g > 0 && g <= 60)) \
    || { echo "ClientAliveInterval ${i:-?}, LoginGraceTime ${g:-?}"; return 1; }
}

# --- Accounts -------------------------------------------------------------------
c_uid0()     { local u; u="$(awk -F: '$3==0{print $1}' /etc/passwd | paste -sd, -)"; [[ "$u" == root ]] || { echo "UID 0 accounts: $u"; return 1; }; }
c_empty_pw() { local u; u="$(awk -F: '$2==""{print $1}' /etc/shadow | paste -sd, -)"; [[ -z "$u" ]] || { echo "empty password: $u"; return 1; }; }
c_admin() {
  [[ -n "$ADMIN_USER" ]] || { echo "ADMIN_USER is not set: no named admin account"; return 1; }
  admin_ready || { admin_missing; return 1; }
}
c_nopasswd() {
  local f; f="$(grep -rlsE '^[^#]*NOPASSWD' /etc/sudoers /etc/sudoers.d | paste -sd, -)"
  [[ -z "$f" ]] || { echo "sudo without password in: $f (often a cloud image's default user)"; return 1; }
}
c_sudo_log() {
  # -q matters: without it grep exits 2 when one of the paths is missing,
  # even if it found the line in the other one
  grep -rqsE '^[[:space:]]*Defaults.*use_pty' /etc/sudoers /etc/sudoers.d \
    && grep -rqsE '^[[:space:]]*Defaults.*logfile=' /etc/sudoers /etc/sudoers.d \
    || { echo "missing: Defaults use_pty and/or logfile"; return 1; }
}
c_pwquality() {
  local v
  v="$(cat /etc/security/pwquality.conf /etc/security/pwquality.conf.d/*.conf 2>/dev/null \
       | awk -F= '/^[[:space:]]*minlen[[:space:]]*=/{gsub(/[[:space:]]/, "", $2); v=$2} END{print v}')"
  [[ "$v" =~ ^[0-9]+$ ]] && ((v >= 14)) || { echo "password minlen ${v:-not set} (want 14+)"; return 1; }
}
c_key_inventory() {
  local inv; inv="$(key_inventory)"
  echo "${inv:-no authorized keys found}"
  return 4
}
c_weak_keys() {
  local bad
  bad="$(key_inventory | awk '$NF=="(DSA)" || ($NF=="(RSA)" && $3+0 < 3072) || $2=="authorized_keys2"')"
  [[ -z "$bad" ]] || { echo "DSA, RSA under 3072 bits, or in the legacy authorized_keys2:"; echo "$bad"; return 1; }
}
c_banner() {
  [[ -s /etc/issue.net ]] && ! grep -qsE '\\[mrsv]' /etc/issue /etc/issue.net \
    || { echo "/etc/issue(.net) missing, or shows OS details (\\r \\s \\v \\m)"; return 1; }
}

# --- Kernel and logging ---------------------------------------------------------
c_sysctl() {
  local kv k want have; local -a bad=()
  for kv in "${SYSCTL_BASELINE[@]}"; do
    k="${kv%%=*}"; want="${kv#*=}"; have="$(sysctl -n "$k" 2>/dev/null || true)"
    [[ "$have" == "$want" ]] || bad+=("$k = ${have:-?} (want $want)")
  done
  ((${#bad[@]} == 0)) || { printf '%s\n' "${bad[@]}"; return 1; }
}
c_core() {
  [[ "$(sysctl -n fs.suid_dumpable 2>/dev/null)" == 0 ]] \
    && grep -rqsE '^\*[[:space:]]+hard[[:space:]]+core[[:space:]]+0' /etc/security/limits.conf /etc/security/limits.d \
    || { echo "core dumps are not restricted"; return 1; }
}
c_journal() { [[ -d /var/log/journal ]] || { echo "journal is not persistent: /var/log/journal is missing"; return 1; }; }
c_auditd()  { has_systemd && systemctl is-active --quiet auditd 2>/dev/null || { echo "auditd not running (CIS Level 2, optional: see B6)"; return 1; }; }
c_aide()    { command -v aide >/dev/null || { echo "no file integrity checker (AIDE, optional: see B6)"; return 1; }; }

# --- nginx ----------------------------------------------------------------------
primary_fprs() { gpg --homedir "$1" --batch --with-colons --show-keys "$2" 2>/dev/null | awk -F: '$1=="pub"{p=1; next} $1=="fpr" && p {print $10; p=0}'; }
c_nginx_keyring() {
  [[ -f "$NGINX_KEYRING" ]] || return 2
  local home fprs bad; home="$(mktemp -d "$TMP_DIR/gpg.XXXXXX")"
  fprs="$(primary_fprs "$home" "$NGINX_KEYRING")"
  [[ -n "$fprs" ]] || { echo "cannot read $NGINX_KEYRING"; return 1; }
  bad="$(grep -vxF -f <(printf '%s\n' "${NGINX_KEY_FPRS[@]}") <<<"$fprs" | paste -sd, - || true)"
  [[ -z "$bad" ]] || { echo "keyring also trusts keys not on the allow-list: $bad (re-run to fix)"; return 1; }
}
c_nginx_expiry() {
  [[ -f "$NGINX_KEYRING" ]] || return 2
  local home exp days; home="$(mktemp -d "$TMP_DIR/gpg.XXXXXX")"
  exp="$(gpg --homedir "$home" --batch --with-colons --show-keys "$NGINX_KEYRING" 2>/dev/null | awk -F: '$1=="pub" && $7!=""{print $7}' | sort -n | head -n1)"
  [[ -n "$exp" ]] || return 0
  days=$(( (exp - $(date +%s)) / 86400 ))
  ((days >= 0)) || { echo "nginx signing key expired on $(date -u -d "@$exp" +%F): apt ignores the repo"; return 3; }
  ((days >= KEY_WARN_DAYS)) || { echo "nginx signing key expires on $(date -u -d "@$exp" +%F) ($days days): re-run this script once nginx.org has extended it"; return 1; }
}
c_nginx_origin() {
  [[ -f /etc/apt/sources.list.d/nginx.list ]] || return 2
  local cand; cand="$(apt-cache policy nginx 2>/dev/null | awk '/Candidate:/{print $2; exit}')"
  apt-cache policy nginx 2>/dev/null | awk -v c="$cand" '
      /^ +(\*\*\* )?[^ ]+ -?[0-9]+$/ { v = ($1 == "***") ? $2 : $1; inv = (v == c); next }
      inv && /nginx\.org/ { found = 1 }
      END { exit !found }' \
    || { echo "nginx candidate $cand does not come from nginx.org"; return 1; }
}
c_nginx_tokens() { command -v nginx >/dev/null || return 2; grep -qE '^[[:space:]]*server_tokens[[:space:]]+off;' <<<"$NGINX_T" || { echo "server_tokens is not off"; return 1; }; }
c_nginx_default() {
  command -v nginx >/dev/null || return 2
  grep -q 'ssl_reject_handshake on' <<<"$NGINX_T" && grep -qE 'return[[:space:]]+444' <<<"$NGINX_T" \
    || { echo "no catch-all default server: unknown host names reach a real site"; return 1; }
}

# --- Storage --------------------------------------------------------------------
NET_FS='^(cifs|smb3|davfs|nfs|nfs4|fuse\.sshfs|fuse\.s3fs|fuse\.rclone|sshfs)$'
fstab_net() { awk -v re="$NET_FS" '$0 !~ /^[[:space:]]*#/ && NF >= 4 && $3 ~ re' /etc/fstab 2>/dev/null; }
c_fstab_nofail() {
  local bad; bad="$(fstab_net | awk '$4 !~ /(^|,)nofail(,|$)/ {print $2}' | paste -sd' ' -)"
  [[ -z "$bad" ]] || { echo "network mounts without nofail (a dead remote blocks the boot): $bad"; return 1; }
}
c_fstab_opts() {
  local bad; bad="$(fstab_net | awk '$4 !~ /(^|,)nosuid(,|$)/ || $4 !~ /(^|,)nodev(,|$)/ {print $2}' | paste -sd' ' -)"
  [[ -z "$bad" ]] || { echo "network mounts without nosuid,nodev: $bad"; return 1; }
}
c_fstab_fuse() {
  local bad; bad="$(fstab_net | awk '$3 ~ /sshfs/ && $4 ~ /allow_other/ && $4 !~ /default_permissions/ {print $2}' | paste -sd' ' -)"
  [[ -z "$bad" ]] || { echo "sshfs with allow_other but without default_permissions (any user can read/write): $bad"; return 1; }
}
c_cred_files() {
  local f; local -a bad=()
  for f in /etc/davfs2/secrets /etc/passwd-s3fs /root/.config/rclone/rclone.conf /root/.restic-pass /root/.*.cred; do
    [[ -e "$f" ]] || continue
    [[ "$(stat -c '%U %a' "$f")" =~ ^root\ [46]00$ ]] || bad+=("$f: $(stat -c '%U %a' "$f") (want root 600)")
  done
  ((${#bad[@]} == 0)) || { printf '%s\n' "${bad[@]}"; return 1; }
}

# --- Containers and validator -----------------------------------------------------
c_docker() {
  has_systemd || return 2
  systemctl list-unit-files docker.service --no-legend 2>/dev/null | grep -q '^docker.service' || return 2
  local s; s="$(systemctl is-enabled docker.service 2>/dev/null || true)"
  [[ "$s" == enabled ]] && { echo "rootful docker.service is enabled: root daemon, and published ports bypass ufw"; return 1; }
  return 0
}
c_validator_keys() {
  local f m seen=0; local -a bad=()
  for f in /root/.*/config/priv_validator_key.json /root/.*/config/node_key.json \
           /home/*/.*/config/priv_validator_key.json /home/*/.*/config/node_key.json; do
    [[ -f "$f" ]] || continue
    seen=1; m="$(stat -c '%a' "$f")"
    [[ "$m" =~ ^[46]00$ ]] || bad+=("$f has mode $m (want 600)")
  done
  ((seen)) || return 2
  ((${#bad[@]} == 0)) || { printf '%s\n' "${bad[@]}"; return 1; }
}

run_audit() {
  set +e; trap - ERR          # an audit must report failures, not stop at them
  install -d -m 0700 "$REPORT_DIR"
  REPORT="$REPORT_DIR/audit-$(date -u +%Y%m%dT%H%M%SZ).txt"
  install -m 0600 /dev/null "$REPORT"
  SSHD_T="$(sshd -T 2>/dev/null)"
  UFW_V="$(ufw status verbose 2>/dev/null)"
  NGINX_T="$(nginx -T 2>/dev/null)"

  log "B10. Audit"
  report_line "server-setup.sh baseline audit"
  report_line "host:    $(hostname)"
  report_line "date:    $(date -u +%Y-%m-%dT%H:%M:%SZ)"
  report_line "os:      ${PRETTY_NAME:-unknown}, kernel $(uname -r)"
  if [[ -f "$SCRIPT_PATH" ]]; then
    report_line "script:  $(sha256sum "$SCRIPT_PATH" | cut -d' ' -f1)  $SCRIPT_PATH"
  else
    report_line "script:  unknown (read from stdin; run it from a file to record its checksum)"
  fi
  report_line "mode:    $MODE    settings: ADMIN_USER=${ADMIN_USER:-<none>} ADMIN_KEYS_FILE=${ADMIN_KEYS_FILE:-<none>} HARDEN_SSH=$HARDEN_SSH SSH_PORT=$SSH_PORT"
  report_line ""

  report_line "[System]"
  check A1 FAIL "Debian 12 or 13 (receives security updates)"   c_os
  check A2 FAIL "no pending package updates"                    c_updates
  check A3 WARN "package lists refreshed in the last 7 days"    c_lists_fresh
  check A4 FAIL "automatic security updates enabled"            c_auto_updates
  check A5 WARN "running the newest installed kernel"           c_reboot
  check A6 FAIL "clock synchronised (NTP)"                      c_time
  check A7 FAIL "AppArmor enabled"                              c_apparmor
  report_line "[Firewall and exposure]"
  check F1 FAIL "ufw active"                                    c_ufw_active
  check F2 FAIL "default: deny incoming, allow outgoing"        c_ufw_default
  check F3 FAIL "IPv6 filtered too"                             c_ufw_ipv6
  check F4 WARN "SSH rate-limited or source-restricted"         c_ssh_exposure
  check P1 INFO "public listeners (for the record)"             c_listeners
  check P2 FAIL "RPC/REST/gRPC/EVM/metrics/pprof not public"    c_admin_ports
  report_line "[SSH]"
  check S0 FAIL "effective sshd config readable (sshd -T)"      c_sshd_t
  check S1 FAIL "password login off"                            with_sshd c_ssh_pw
  check S2 FAIL "root login off"                                with_sshd c_ssh_root
  check S3 FAIL "keyboard-interactive login off"                with_sshd c_ssh_kbd
  check S4 FAIL "empty passwords refused"                       with_sshd c_ssh_empty
  check S5 WARN "MaxAuthTries 4 or less"                        with_sshd c_ssh_tries
  check S6 FAIL "no weak ciphers"                               with_sshd c_ssh_ciphers
  check S7 FAIL "no weak MACs"                                  with_sshd c_ssh_macs
  check S8 FAIL "no SHA-1 key exchange"                         with_sshd c_ssh_kex
  check S9 WARN "LogLevel VERBOSE or INFO"                      with_sshd c_ssh_log
  check SA WARN "forwarding disabled"                           with_sshd c_ssh_fwd
  check SB WARN "login limited to a group (AllowGroups)"        with_sshd c_ssh_access
  check SC WARN "login banner"                                  with_sshd c_ssh_banner
  check SD WARN "idle and login-grace timeouts"                 with_sshd c_ssh_idle
  check SE WARN "sshd config files readable by root only"       c_ssh_perms
  check SF WARN "keys read from authorized_keys only"           with_sshd c_ssh_akf
  report_line "[Accounts]"
  check U1 FAIL "only root has UID 0"                           c_uid0
  check U2 FAIL "no account with an empty password"             c_empty_pw
  check U3 WARN "named admin account ready"                     c_admin
  check U4 WARN "no passwordless sudo rules"                    c_nopasswd
  check U5 WARN "sudo uses a pty and logs to a file"            c_sudo_log
  check U6 WARN "password minimum length 14"                    c_pwquality
  check U7 WARN "login banner without OS details"               c_banner
  check U8 INFO "SSH keys that can log in (inventory)"          c_key_inventory
  check U9 WARN "no weak or legacy SSH keys"                    c_weak_keys
  report_line "[Kernel and logging]"
  check K1 WARN "kernel/network sysctl baseline"                c_sysctl
  check K2 WARN "core dumps restricted"                         c_core
  check L1 WARN "persistent journal"                            c_journal
  check L2 WARN "auditd running (Level 2)"                      c_auditd
  check L3 WARN "file integrity checker (AIDE) installed"       c_aide
  report_line "[nginx]"
  check N1 FAIL "repo keyring holds only allow-listed keys"     c_nginx_keyring
  check N2 WARN "repo signing key valid for 90+ days"           c_nginx_expiry
  check N3 WARN "nginx comes from nginx.org"                    c_nginx_origin
  check N4 WARN "server_tokens off"                             c_nginx_tokens
  check N5 WARN "catch-all default server"                      c_nginx_default
  report_line "[Storage]"
  check M1 FAIL "network mounts have nofail"                    c_fstab_nofail
  check M2 WARN "network mounts have nosuid,nodev"              c_fstab_opts
  check M3 FAIL "sshfs allow_other has default_permissions"     c_fstab_fuse
  check M4 FAIL "credential files root-only (600)"              c_cred_files
  report_line "[Containers and validator]"
  check D1 FAIL "no rootful Docker daemon enabled"              c_docker
  check V1 FAIL "validator and node keys mode 600"              c_validator_keys

  report_line ""
  report_line "Result: $N_PASS PASS, $N_WARN WARN, $N_FAIL FAIL, $N_SKIP SKIP, $N_INFO INFO"
  report_line "Report: $REPORT"
}


# =============================================================================
#  Main
# =============================================================================
MODE="apply"
# BASH_SOURCE is empty when the script is piped in ("bash -s < server-setup.sh")
if [[ -n "${BASH_SOURCE[0]:-}" ]]; then
  SCRIPT_PATH="$(readlink -f "${BASH_SOURCE[0]}" 2>/dev/null || echo "${BASH_SOURCE[0]}")"
else
  SCRIPT_PATH=""
fi
CODENAME=""

usage() {
  cat <<'EOF'
Usage:
  sudo bash server-setup.sh            apply the baseline, then audit it
  sudo bash server-setup.sh --audit    change nothing: only check and report
  bash server-setup.sh --help          this text

Settings live at the top of the script (section B0). Reports and logs go to
/var/log/server-baseline/. Exit code of --audit: 0 = no FAIL, 1 = FAIL found.
EOF
}

preflight() {
  [[ $EUID -eq 0 ]] || die "run as root:  sudo bash $0 ${1:-}"
  [[ -r /etc/os-release ]] || die "/etc/os-release missing — is this Debian?"
  # shellcheck disable=SC1091
  . /etc/os-release
  [[ "${ID:-}" == "debian" ]] || warn "this script targets Debian; detected ID=${ID:-unknown}."
  CODENAME="${VERSION_CODENAME:-}"
  case "$CODENAME" in
    bookworm|trixie) log "Detected Debian ${VERSION_ID:-?} ($CODENAME), mode: $MODE" ;;
    *) warn "untested codename '$CODENAME' (tested: bookworm, trixie)" ;;
  esac
  [[ "$NGINX_CHANNEL" == "stable" || "$NGINX_CHANNEL" == "mainline" ]] || die "NGINX_CHANNEL must be 'stable' or 'mainline'"
  [[ "$SSH_PORT" =~ ^[0-9]+$ ]] && ((SSH_PORT >= 1 && SSH_PORT <= 65535)) || die "SSH_PORT must be a number from 1 to 65535"
  [[ -z "$ADMIN_USER" || "$ADMIN_USER" =~ ^[a-z_][a-z0-9_-]{0,31}$ ]] || die "ADMIN_USER is not a valid user name"
  [[ "$ADMIN_USER" != "root" ]] || die "ADMIN_USER must be a personal account, not root"
  [[ -z "$ADMIN_KEYS_FILE" || -n "$ADMIN_USER" ]] || die "ADMIN_KEYS_FILE is set, but ADMIN_USER is empty: whose keys are they?"
}

main() {
  case "${1:-}" in
    "")         MODE="apply" ;;
    --audit)    MODE="audit" ;;
    -h|--help)  usage; exit 0 ;;
    *)          die "unknown option '$1' (use --audit or --help)" ;;
  esac
  preflight "${1:-}"
  init_tmp

  if [[ "$MODE" == "apply" ]]; then
    install -d -m 0700 "$REPORT_DIR"
    # keep a full log of this run next to the audit reports (root-only file)
    APPLY_LOG="$REPORT_DIR/apply-$(date -u +%Y%m%dT%H%M%SZ).log"
    install -m 0600 /dev/null "$APPLY_LOG"
    exec > >(tee -a "$APPLY_LOG") 2>&1
    TEE_PID=$!
    apply_updates
    apply_nginx
    apply_firewall
    apply_accounts
    if [[ "$HARDEN_SSH" == "yes" ]]; then
      apply_ssh
    else
      log "B5. SSH hardening skipped (phase 1). Next: passwd ${ADMIN_USER:-<ADMIN_USER>}, test login + sudo, then HARDEN_SSH=\"yes\""
    fi
    apply_logging
    if [[ "$KERNEL_HARDENING" == "yes" ]]; then apply_kernel; fi
    if [[ "$INSTALL_MOUNT_TOOLS" == "yes" ]]; then apply_mount_tools; fi
  fi

  run_audit
  if [[ "$MODE" == "apply" ]]; then
    echo
    echo "Next: open a NEW ssh session to confirm you can still log in."
    exit 0
  fi
  ((N_FAIL == 0))
}


# =============================================================================
#  EPILOGUE — a note on Ansible (the HTML guide, section 13, has more)
#
#  * This script is already "half Ansible": idempotent, declarative-ish steps.
#    Ansible is the natural next step once there are 3+ servers: apt, ufw,
#    template, mount and authorized_key modules map 1:1 onto B1–B9, and an
#    inventory groups validator / sentry / rpc / backup hosts.
#  * The audit runs on every host in one command and gives you a report each:
#      ansible all -b -m ansible.builtin.script -a "server-setup.sh --audit"
#  * Keep priv_validator_key.json and node_key.json out of playbooks, and keep
#    height-triggered upgrades on the node (at / cosmovisor), not in Ansible.
# =============================================================================

# Run main only when executed, not when sourced (lets tests load the functions).
if [[ "${BASH_SOURCE[0]:-$0}" == "$0" ]]; then
  main "$@"
fi
