#!/usr/bin/env bash
#
# Automates gitolite key rotation (see gitoloite-steps) from your local machine.
#
# Automated:
#   Step 1  clone gitolite-admin using the existing admin key
#   Step 2  generate new admin key          (gitadmin@<label>)
#   Step 4  add pub key to keydir/, commit, push
#   Step 6  verify new admin key            (ssh ... info -> "hello gitadmin")
#   Step 7  generate git user key, update authorized_keys + /opt/git/.ssh/git{,.pub}
#           on the VM (with backups + auto-rollback), verify with `info`
#
# NOT automated (printed as a checklist at the end):
#   Step 3  store private keys in the vault   (script pauses and asks you to confirm)
#   Step 5 / 7.3.1  update Integration Live properties + rolling restart of CTP pods
#
# Usage (one git machine per run; run again for the next machine with the SAME -l and -o):
#   ./rotate-gitolite-keys.sh -H azureuser@10.10.0.15 -i ~/.ssh/vm.pem -l jcsahu -e jcsahu@ibm.com
#   ./rotate-gitolite-keys.sh -H azureuser@10.10.0.16 -i ~/.ssh/vm.pem -l jcsahu -e jcsahu@ibm.com
#
# Options:
#   -H  comma separated gitolite hosts (1 or 2); optional per-host user: user1@10.0.0.1,user2@10.0.0.2   [required]
#   -a  path to EXISTING gitolite admin private key. If omitted, it is copied from the
#       git machine itself (see -r) into a temp dir and removed when the script ends.
#   -r  path of the existing admin key ON the git machine (used when -a is omitted)
#                                                      [default: /opt/git/gitadmin]
#   -l  label used in key names (gitadmin@<label>, gituser@<label>)   [required]
#   -e  comment/email for the new keys                                [required]
#   -u  default ssh user on the VM (has sudo; overridden by user@host in -H)  [default: azureuser]
#   -i  ssh private key for the VM login (optional; default uses your ssh config/agent).
#       One key for all hosts, or comma separated list in the same order as -H: key1,key2
#   -o  output dir for new keys                        [default: ./new-keys-<label>]
#   -y  do not pause for the "stored in vault" confirmation
#   -n  dry run (print what would happen, change nothing)
#   -h  help
#
set -euo pipefail

HOSTS="" ADMIN_KEY="" REMOTE_ADMIN_KEY="/opt/git/gitadmin" LABEL="" EMAIL="" VM_USER="azureuser" VM_IDENT="" OUT_DIR="" ASSUME_YES=0 DRY=0

usage() { sed -n '2,36p' "$0" | sed 's/^# \{0,1\}//'; exit "${1:-0}"; }
log()  { printf '\n\033[1;34m==> %s\033[0m\n' "$*"; }
ok()   { printf '\033[1;32m  OK: %s\033[0m\n' "$*"; }
warn() { printf '\033[1;33m  WARN: %s\033[0m\n' "$*"; }
die()  { printf '\033[1;31m  ERROR: %s\033[0m\n' "$*" >&2; exit 1; }
run()  { if [[ $DRY -eq 1 ]]; then echo "  [dry-run] $*"; else "$@"; fi; }

while getopts "H:a:r:l:e:u:i:o:ynh" opt; do
  case $opt in
    H) HOSTS=$OPTARG ;; a) ADMIN_KEY=$OPTARG ;; r) REMOTE_ADMIN_KEY=$OPTARG ;; l) LABEL=$OPTARG ;; e) EMAIL=$OPTARG ;;
    u) VM_USER=$OPTARG ;; i) VM_IDENT=$OPTARG ;; o) OUT_DIR=$OPTARG ;;
    y) ASSUME_YES=1 ;; n) DRY=1 ;; h) usage 0 ;; *) usage 1 ;;
  esac
done
[[ -n $HOSTS && -n $LABEL && -n $EMAIL ]] || usage 1
if [[ -n $ADMIN_KEY ]]; then
  ADMIN_KEY=${ADMIN_KEY/#\~/$HOME}
  [[ -f $ADMIN_KEY ]] || die "admin key not found: $ADMIN_KEY"
  chmod 600 "$ADMIN_KEY"
fi
OUT_DIR=${OUT_DIR:-./new-keys-$LABEL}
IFS=',' read -r -a RAW_HOSTS <<< "$HOSTS"
[[ ${#RAW_HOSTS[@]} -ge 1 ]] || die "no hosts given"
# Each entry may be "host" (uses -u) or "user@host" (per-host SSH user).
declare -A HOST_USER=()
HOST_LIST=()
for e in "${RAW_HOSTS[@]}"; do
  if [[ $e == *@* ]]; then HOST_USER[${e#*@}]=${e%%@*}; HOST_LIST+=("${e#*@}"); else HOST_LIST+=("$e"); fi
done
user_for() { echo "${HOST_USER[$1]:-$VM_USER}"; }

# VM login key(s): one for all hosts, or one per host (same order as -H).
declare -A HOST_IDENT=()
if [[ -n $VM_IDENT ]]; then
  IFS=',' read -r -a IDENTS <<< "$VM_IDENT"
  [[ ${#IDENTS[@]} -eq 1 || ${#IDENTS[@]} -eq ${#HOST_LIST[@]} ]] \
    || die "-i must have 1 key or exactly ${#HOST_LIST[@]} keys (one per host in -H order)"
  for i in "${!HOST_LIST[@]}"; do
    k=${IDENTS[$(( ${#IDENTS[@]} == 1 ? 0 : i ))]}
    k=${k/#\~/$HOME}   # shell does not expand ~ after a comma
    [[ -f $k ]] || die "ssh key not found: $k"
    chmod 600 "$k"; HOST_IDENT[${HOST_LIST[$i]}]=$k
  done
fi

ADMIN_NEW="$OUT_DIR/gitadmin@$LABEL"
USER_NEW="$OUT_DIR/gituser@$LABEL"
WORK=$(mktemp -d); trap 'rm -rf "$WORK"' EXIT

SSH_OPTS=(-o IdentitiesOnly=yes -o BatchMode=yes -o StrictHostKeyChecking=accept-new)
vm_ssh() { # vm_ssh <host> <cmd...>
  local h=$1; shift
  local id=(); [[ -n ${HOST_IDENT[$h]:-} ]] && id=(-i "${HOST_IDENT[$h]}" -o IdentitiesOnly=yes)
  ssh "${id[@]}" -o BatchMode=yes -o StrictHostKeyChecking=accept-new "$(user_for "$h")@$h" "$@"
}

# ---------------------------------------------------------------- pre-flight
# Existing admin key per host: -a if given, else copied from the git machine (kept only in $WORK).
declare -A ADMIN_KEY_OF=()
log "Pre-flight checks"
for h in "${HOST_LIST[@]}"; do
  if [[ $DRY -eq 1 ]]; then
    echo "  [dry-run] check ssh $(user_for "$h")@$h"
    if [[ -n $ADMIN_KEY ]]; then echo "  [dry-run] use admin key $ADMIN_KEY"
    else echo "  [dry-run] copy admin key from $h:$REMOTE_ADMIN_KEY"; fi
    continue
  fi
  vm_ssh "$h" 'true' >/dev/null 2>&1 || die "$h: cannot ssh as $(user_for "$h") (check -i key / user)"
  vm_ssh "$h" 'sudo -n true' >/dev/null 2>&1 || die "$h: $(user_for "$h") has no passwordless sudo (sudo -n true failed)"
  vm_ssh "$h" 'sudo -n test -d /opt/git/.ssh' >/dev/null 2>&1 || die "$h: /opt/git/.ssh not found (checked with sudo)"
  if [[ -n $ADMIN_KEY ]]; then
    ADMIN_KEY_OF[$h]=$ADMIN_KEY
  else
    f="$WORK/admin-$h.key"
    (umask 077; vm_ssh "$h" "sudo cat '$REMOTE_ADMIN_KEY'" > "$f") \
      || die "$h: could not copy $REMOTE_ADMIN_KEY from the git machine (use -r <path> or -a <local key>)"
    chmod 600 "$f"
    ssh-keygen -y -f "$f" >/dev/null 2>&1 \
      || die "$h: $REMOTE_ADMIN_KEY is not a usable unencrypted private key (use -r <path> or -a <local key>)"
    ADMIN_KEY_OF[$h]=$f
    ok "$h: copied admin key from $REMOTE_ADMIN_KEY"
  fi
  GIT_SSH_COMMAND="ssh -i ${ADMIN_KEY_OF[$h]} ${SSH_OPTS[*]}" git ls-remote "git@$h:gitolite-admin" >/dev/null 2>&1 \
    || die "$h: existing admin key cannot access gitolite-admin (use -r <path> or -a <local key>)"
  ok "$h reachable, sudo works, admin key valid"
done

# ------------------------------------------------- Step 2 / 7.1: generate keys
log "Step 2 / 7.1 - Generate new keys in $OUT_DIR"
run mkdir -p "$OUT_DIR"; run chmod 700 "$OUT_DIR"
NEW_KEYS=0
for k in "$ADMIN_NEW" "$USER_NEW"; do
  if [[ -e $k ]]; then warn "$k exists - reusing (same key goes to every git machine)"; else
    run ssh-keygen -q -t rsa -b 4096 -N "" -f "$k" -C "$EMAIL"; ok "generated $k"; NEW_KEYS=1
  fi
done

# ------------------------------------------------------ Step 3: vault (manual)
log "Step 3 - Store PRIVATE keys in your vault (manual)"
echo "  $ADMIN_NEW"; echo "  $USER_NEW"
if [[ $NEW_KEYS -eq 0 ]]; then
  echo "  keys were created by an earlier run - vault step assumed done"
elif [[ $ASSUME_YES -eq 0 && $DRY -eq 0 ]]; then
  read -r -p "  Type 'stored' once both private keys are in the vault: " ans
  [[ $ans == stored ]] || die "aborted - back up keys first"
fi

# ----------------------------------------- Step 1/4/6: admin key, per host
for h in "${HOST_LIST[@]}"; do
  log "[$h] Step 1/4 - Add new admin public key to gitolite-admin"
  if [[ $DRY -eq 1 ]]; then echo "  [dry-run] clone, copy gitadmin@$LABEL.pub to keydir/, commit, push"; else
    export GIT_SSH_COMMAND="ssh -i ${ADMIN_KEY_OF[$h]} ${SSH_OPTS[*]}"
    repo="$WORK/admin-$h"
    git clone -q "git@$h:gitolite-admin" "$repo"
    pubname="gitadmin@$LABEL.pub"
    if [[ -f $repo/keydir/$pubname ]] && cmp -s "$repo/keydir/$pubname" "$ADMIN_NEW.pub"; then
      ok "key already present in keydir/ - skipping push"
    else
      cp "$ADMIN_NEW.pub" "$repo/keydir/$pubname"
      perm=$(stat -c %a "$repo/keydir/gitadmin.pub" 2>/dev/null || echo 644)
      chmod "$perm" "$repo/keydir/$pubname"
      git -C "$repo" add "keydir/$pubname"
      git -C "$repo" -c user.name="$LABEL" -c user.email="$EMAIL" commit -q -m "Add new gitolite admin key for $LABEL"
      git -C "$repo" push -q origin HEAD
      ok "pushed keydir/$pubname"
    fi
    unset GIT_SSH_COMMAND
  fi

  log "[$h] Step 6 - Verify new admin key"
  if [[ $DRY -eq 1 ]]; then echo "  [dry-run] ssh -i $ADMIN_NEW git@$h info"; else
    out=""; for _ in 1 2 3 4 5; do   # gitolite applies the push immediately; small retry for safety
      out=$(ssh -i "$ADMIN_NEW" "${SSH_OPTS[@]}" "git@$h" info 2>&1 || true)
      [[ $out == *"hello gitadmin"* ]] && break; sleep 2
    done
    [[ $out == *"hello gitadmin"* ]] || die "[$h] new admin key verification failed: $out"
    ok "$(head -1 <<<"$out")"
  fi
done

# ------------------------------------- Step 7.2-7.4: git user key on each VM
USER_PRIV_B64=""; USER_PUB_B64=""
if [[ $DRY -eq 0 ]]; then
  USER_PRIV_B64=$(base64 -w0 "$USER_NEW"); USER_PUB_B64=$(base64 -w0 "$USER_NEW.pub")
fi

for h in "${HOST_LIST[@]}"; do
  log "[$h] Step 7.2-7.4 - Update git user key on VM (backup + auto-rollback)"
  if [[ $DRY -eq 1 ]]; then
    echo "  [dry-run] backup /opt/git/.ssh/{git,git.pub,authorized_keys}; prepend pub to authorized_keys;"
    echo "  [dry-run] replace git/git.pub; verify 'ssh -i /opt/git/.ssh/git git@localhost info'"
    continue
  fi
  # Script is sent over stdin so the private key never appears in a process list.
  vm_ssh "$h" 'sudo bash -s' <<REMOTE
set -euo pipefail
D=/opt/git/.ssh; TS=\$(date +%Y%m%d%H%M%S)
cd "\$D"
cp -p git "git.bak.\$TS"; cp -p git.pub "git.pub.bak.\$TS"; cp -p authorized_keys "authorized_keys.bak.\$TS"
echo "  backups: *.bak.\$TS in \$D"

rollback() {
  echo "  !! verification failed - rolling back" >&2
  cp -p "git.bak.\$TS" git; cp -p "git.pub.bak.\$TS" git.pub; cp -p "authorized_keys.bak.\$TS" authorized_keys
}

NEWPUB=\$(echo '$USER_PUB_B64' | base64 -d)
KEYBODY=\$(awk '{print \$2}' <<<"\$NEWPUB")
if grep -qF "\$KEYBODY" authorized_keys; then
  echo "  new pub key already in authorized_keys"
else
  { echo "\$NEWPUB"; cat "authorized_keys.bak.\$TS"; } > authorized_keys.new
  chown --reference=authorized_keys authorized_keys.new; chmod --reference=authorized_keys authorized_keys.new
  mv authorized_keys.new authorized_keys
fi

echo '$USER_PRIV_B64' | base64 -d > git.new;     echo '$USER_PUB_B64' | base64 -d > git.pub.new
chown --reference=git git.new; chown --reference=git.pub git.pub.new
chmod 600 git.new; chmod --reference=git.pub git.pub.new
mv git.new git; mv git.pub.new git.pub

# ssh exits 255 only when the connection/authentication itself fails; otherwise it returns the remote
# command's status. This key may run gitolite ("hello ...") or a plain shell (GNU 'info'), so auth is the test.
set +e
OUT=\$(sudo -u git ssh -i "\$D/git" -o IdentitiesOnly=yes -o BatchMode=yes -o StrictHostKeyChecking=no \
        -o UserKnownHostsFile=/dev/null git@localhost info 2>&1)
RC=\$?
set -e
if [[ \$RC -ne 255 ]]; then
  if [[ "\$OUT" == *hello* ]]; then echo "  verified: \$(head -1 <<<"\$OUT")"
  else echo "  verified: new git user key authenticates (plain shell login, no gitolite 'hello' - expected for this key)"; fi
else
  echo "\$OUT" >&2; rollback; exit 1
fi
REMOTE
  ok "[$h] git user key updated and verified"
done

# ------------------------------------------------------------ manual checklist
log "DONE. Remaining MANUAL steps"
cat <<EOF
  [ ] Step 5    Update Integration Live (iLive) to use new admin key  gitadmin@$LABEL
                -> rolling restart of CTP pods
  [ ] Step 7.3.1 Update CTP iLive property "Git User Private Key" with: $USER_NEW
  [ ] Confirm both private keys are in the vault, then securely delete $OUT_DIR from this machine
  [ ] (Later) once everything works on the new keys, remove the old keys if required
EOF
