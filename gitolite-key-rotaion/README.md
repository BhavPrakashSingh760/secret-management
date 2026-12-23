# Gitolite Key Rotation Automation

[`rotate-gitolite-keys.sh`](rotate-gitolite-keys.sh) automates the key rotation described in [`gitoloite-steps`](gitoloite-steps). You run it from your **local machine**. It connects to a Gitolite VM over SSH, rotates the keys and verifies them.

**Run it once per git machine.** Run it for the first machine, then run it again for the second. Use the same `-l` label and the same output directory both times, so both machines get the **same new keys**.

## What it does

Two keys are rotated:

| Key | Purpose | Where it goes |
|---|---|---|
| `gitadmin@<label>` | New gitolite **admin** key | `keydir/` in the `gitolite-admin` repo |
| `gituser@<label>` | New OS-level **git user** key | `/opt/git/.ssh/` on the VM |

### Step mapping

| Doc step | Automated? | What the script does |
|---|---|---|
| Pre-flight | Yes | Checks SSH and passwordless sudo on the VM, and that `/opt/git/.ssh` exists. It gets the existing admin key (see below) and checks it can reach `gitolite-admin`. It stops before changing anything if a check fails. |
| 1. Clone gitolite-admin | Yes | Clones with the existing admin key, using `GIT_SSH_COMMAND` so no ssh-agent is needed. |
| 2. Generate admin key | Yes | `ssh-keygen -t rsa -b 4096` creates `gitadmin@<label>`. On a second run it reuses the key from the first run. |
| 3. Store in vault | **Manual** | The script pauses until you type `stored`. It skips the pause when the keys came from an earlier run. |
| 4. Add pub key, commit, push | Yes | Copies `gitadmin@<label>.pub` to `keydir/` with the same permissions as `gitadmin.pub`, then commits and pushes. It skips this if the key is already there. |
| 5. Update iLive + rolling restart of CTP pods | **Manual** | Printed as a checklist at the end. |
| 6. Verify admin key | Yes | Runs `ssh -i gitadmin@<label> git@host info` and expects `hello gitadmin`. |
| 7.1 Generate git user key | Yes | Creates `gituser@<label>`. On a second run it reuses the key from the first run. |
| 7.2 authorized_keys | Yes | Adds the new public key at the **top** of `/opt/git/.ssh/authorized_keys`. It skips this if the key is already there. |
| 7.3 Backup and replace key files | Yes | Backs up `git`, `git.pub` and `authorized_keys` as `*.bak.<timestamp>`. It then replaces `git` (mode 600) and `git.pub`, keeping the original ownership. |
| 7.3.1 Update iLive property | **Manual** | Printed as a checklist at the end. |
| 7.4 Verify git user key | Yes | Runs `ssh -i /opt/git/.ssh/git git@localhost info` on the VM. **If this fails, it restores the backups automatically.** |

## The existing admin key (`admin.key`)

You no longer need to bring `admin.key` to your local machine. If you leave out `-a`, the script copies the existing admin key **from the git machine** itself.

- It reads `/opt/git/gitadmin` on the VM with `sudo cat`. Use `-r <path>` if the admin key is somewhere else on the VM.
- The copy goes to a private temp directory on your machine (mode `600`). The script deletes it when it ends, including when it fails.
- The key must have no passphrase. The script checks that the copy is a usable private key and that it can reach `gitolite-admin`.
- The script copies the key fresh for each machine, so each run uses that machine's own key.
- If you already have the key locally, pass it with `-a ./admin.key` and nothing is copied.

> **Why `/opt/git/gitadmin`:** on the git machine, `/opt/git/` holds `gitadmin` (private key, mode `400`, owner `git`) and `gitadmin.pub`. `/opt/git/.ssh/git` looks like a copy of the same key, but the script replaces it in step 7, so the script does not use it. `/opt/git/gitadmin` is never changed by the script, so re-running on the same machine still works. If your admin key is a different file on the VM, pass its path with `-r`.

## Which key is which

| Flag / output | Key | Used for |
|---|---|---|
| `-i` | **VM login key** (e.g. `vm.pem`) | `ssh <user>@<vm>`. Only for logging in to the VM. |
| `-a` / `-r` | **Existing gitolite admin key** | Cloning and pushing to `gitolite-admin`. `-a` is a local file, `-r` is the path on the VM. |
| `gitadmin@<label>` | **New** gitolite admin key (generated) | Used as the admin key after rotation. |
| `gituser@<label>` | **New** git user key (generated) | Written to `/opt/git/.ssh/git` and `git.pub` on the VM. |

## Prerequisites

Run it on a local Linux, macOS or WSL machine that has `bash`, `ssh`, `ssh-keygen`, `git` and `base64`.

- You need SSH access from your local machine to the VM. The default login user is `azureuser`; change it with `-u` or per host with `user@host` in `-H`. The login key comes from `-i`, or from your ssh config/agent if you omit `-i`. That user needs **passwordless sudo**.
- The VM must have `/opt/git/.ssh/` with `git`, `git.pub` and `authorized_keys`.
- The local machine must be able to reach port 22 on the Gitolite host. The script uses the same address for the VM login and for `git@<host>`.
- **Files you need locally:** only the script and, if the VM needs one, the VM login key. The existing admin key is optional now.

## How to run

Run the script once per git machine, with the same `-l` and `-o` each time.

```bash
cd gitolite-key-rotaion
chmod +x rotate-gitolite-keys.sh

# --- Git machine 1 ---
# 1) Dry run first. It prints what would happen and changes nothing.
./rotate-gitolite-keys.sh -H azureuser@10.10.0.15 -i ~/.ssh/vm.pem -l bhas -e bhas@ibm.com -n

# 2) Real run (same command without -n). It generates the new keys and asks you to store them in the vault.
./rotate-gitolite-keys.sh -H azureuser@10.10.0.15 -i ~/.ssh/vm.pem -l bhas -e bhas@ibm.com

# --- Git machine 2 (same -l, same -o) ---
# It reuses the keys from the first run, so it does not ask about the vault again.
./rotate-gitolite-keys.sh -H azureuser@10.10.0.16 -i ~/.ssh/vm.pem -l bhas -e bhas@ibm.com
```

The dry run does not check that SSH works, so a successful dry run does not prove access.

The script also accepts both machines in one run (`-H user@10.10.0.15,user@10.10.0.16`), but running them one at a time lets you check the first before touching the second.

### Variations

**Different SSH user?** Use `-u` for all hosts, or set it per host in `-H`:
```bash
./rotate-gitolite-keys.sh -H ubuntu@10.10.0.15 -l bhas -e bhas@ibm.com
```
This user is only for the SSH login to the VM, and it needs sudo. Gitolite access always uses `git@<host>`.

**SSH key for the VM login?** Pass it with `-i`. For several hosts in one run, give one key for all or one key per host in `-H` order:
```bash
./rotate-gitolite-keys.sh -H ubuntu@10.10.0.15,root@10.10.0.16 -i ~/.ssh/vm1.pem,~/.ssh/vm2.pem -l bhas -e bhas@ibm.com
```
The script checks that the key files exist and sets mode `600` on them. It uses only that key for the login (`IdentitiesOnly`). Passphrase-protected keys must be loaded into `ssh-agent` first, because the script runs without prompts (`BatchMode`).

**Admin key already on your machine, or in a different place on the VM?**
```bash
./rotate-gitolite-keys.sh -H azureuser@10.10.0.15 -a ./admin.key -l bhas -e bhas@ibm.com   # local file
./rotate-gitolite-keys.sh -H azureuser@10.10.0.15 -r /home/git/.ssh/admin -l bhas -e bhas@ibm.com   # path on the VM
```

### Options

| Flag | Meaning | Default |
|---|---|---|
| `-H` | Gitolite host(s), comma-separated (1 or 2). Each can be `host` or `user@host` to set the SSH user per host | required |
| `-l` | Label for the new key names (`gitadmin@<label>`, `gituser@<label>`). **Use the same label on every run** | required |
| `-e` | Comment/email embedded in the new keys | required |
| `-a` | Path to the existing admin private key on your machine | copied from the VM |
| `-r` | Path of the existing admin key on the VM (used when `-a` is omitted) | `/opt/git/gitadmin` |
| `-u` | Default SSH user on the VM (needs sudo). A `user@host` entry in `-H` overrides it | `azureuser` |
| `-i` | SSH private key for the VM login. One key for all hosts, or a comma-separated list, one per host in `-H` order | your ssh config/agent |
| `-o` | Output directory for the new keys. **Use the same directory on every run** | `./new-keys-<label>` |
| `-y` | Skip the "stored in vault" pause | off |
| `-n` | Dry run | off |
| `-h` | Help | |

## Run flow

1. Pre-flight checks. The script copies the admin key from the VM, unless you gave `-a`.
2. Generate both new key pairs in `./new-keys-<label>/`, or reuse them if they exist from an earlier run.
3. **Pause (first run only).** Copy both private keys to your vault, then type `stored`.
4. Push the new admin public key and verify it.
5. Update the git user key on the VM and verify it, with automatic rollback on failure.
6. The script prints the manual checklist.

## After the script finishes (manual)

- [ ] **Step 5:** Update Integration Live to use the new admin key `gitadmin@<label>`, then do a rolling restart of the CTP pods.
- [ ] **Step 7.3.1:** Update the CTP iLive property **Git User Private Key** with the contents of `gituser@<label>`.
- [ ] After **both** machines are done and the keys are in the vault, **delete `./new-keys-<label>/`** from your machine.
- [ ] Once everything works on the new keys, remove the old keys if required.

Do not delete `./new-keys-<label>/` between the two runs, or the second machine gets different keys.

## Safety notes

- **The old keys keep working.** The admin key is added alongside `gitadmin.pub`, and the new git user public key is added to `authorized_keys` without removing the existing entries. This is additive.
- **Nothing is changed on the VM until pre-flight passes.** Keys are generated locally, and the vault pause comes before any change on the VM.
- **Rollback covers only the VM key files.** If the git user key check fails, the script restores `git`, `git.pub` and `authorized_keys` from the timestamped backups on the VM. It does not undo the admin-key push, which is harmless because it only adds a key.
- **The private key is never on a command line.** It is sent to the VM through SSH stdin, so it does not show in `ps`.
- **The copied admin key is temporary.** It sits in a `700` temp directory on your machine and is deleted when the script ends.
- **Re-running is safe.** The script reuses existing key files in the output dir. It skips the repo push and the `authorized_keys` entry if they are already present.
- **Two machines, one repo:** if both share the same `gitolite-admin` repo, the second push finds the key already there and is skipped.

## Troubleshooting

| Symptom | Likely cause |
|---|---|
| `cannot ssh/sudo as <user>` | Wrong SSH user (`-u` or `user@host`) or `-i` key, or sudo needs a password. |
| `ssh key not found: <path>` | The `-i` path is wrong. Check it. A leading `~` is expanded by the script, so `-i ~/.ssh/vm1.pem,~/.ssh/vm2.pem` works. |
| `-i must have 1 key or exactly N keys` | With a comma-separated `-i`, the number of keys must equal the number of hosts in `-H`, in the same order. |
| `could not copy <path> from the git machine` | The admin key is not at that path on the VM. Use `-r <path>`, or pass the key with `-a`. |
| `<path> is not a usable unencrypted private key` | The file is not a private key, or it has a passphrase. Use `-r` to point to the right file, or `-a`. |
| `existing admin key cannot access gitolite-admin` | The admin key (copied or from `-a`) is not accepted by gitolite, or the host is not a gitolite server. |
| `new admin key verification failed` | The push did not apply. Check `gitolite-admin/keydir/` and the hook output from the push. |
| `verification failed - rolling back` | The new git user key did not work. The old key files are restored, so check the VM's `sshd` and `authorized_keys` and retry. |
