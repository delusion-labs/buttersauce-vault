# Paired approvals

Pairing an approver makes every use of your vault wait for a signature from a
separate Ed25519 key. The package ships `bsv-approver` (`/usr/bin/bsv-approver`)
to create that key and sign requests. It works offline and never contacts the
daemon.

## Before you pair

Once one approver is paired, each of these needs a fresh signature:

- every `bsv run` session, whatever the profile (GitHub App, PAT, LLM keys,
  packages, SSH);
- `bsv import`, `bsv import-github-app` and `bsv rm`;
- `bsv vault export` and `bsv vault restore`;
- pairing another approver or removing one.

`bsv drill` is exempt because it uses only a built-in decoy and local test
hosts. Listing credentials, reading the audit log and locking the vault need no
approval. Pairing the first approver ends any sessions that are already running.

Keep a copy of the key file and its passphrase somewhere safe, or pair a second
approver. If every approver key is lost, only `root` can recover access (see
[Lost key](#lost-key)).

## Set up

Keep the approver key on a different machine from the one that runs agents.
Install the package there, or copy `/usr/bin/bsv-approver` to it.

```bash
# On the approver device
bsv-approver keygen
# key_id=0123456789abcdef
# pubkey=<64 hex characters>

# On the development machine
bsv approver pair --label laptop --pubkey <64 hex characters>
```

The key is stored encrypted with XChaCha20-Poly1305 under an Argon2id key
derived from a passphrase of at least 12 characters. The default location is
`~/.config/bsv-approver/approver.key`; use `--key FILE` to choose another.
`bsv-approver pubkey` prints the public key again.

## Approve a command

Run commands exactly as before. `bsv` asks the daemon what must be signed and
prints it together with a one-line command:

```bash
bsv import key --name openai
bsv vault export --out backup.json
bsv rm openai
bsv vault restore --in backup.json --overwrite
bsv run --profile github,llm -- my-agent
```

Copy the printed `bsv-approver sign bsvc1.…` command to the approver device.
Read the summary it shows, confirm, and enter the key passphrase. Paste the
`bsvs1.…` signature back into `bsv`. Each request expires after 60 seconds and
can be used once.

`bsv-approver inspect bsvc1.…` shows a request without signing it.

### Other ways to deliver a signature

These global options work with every gated command.

| Option | Environment | Use |
| --- | --- | --- |
| `--approval-dir DIR` | `BSV_APPROVAL_DIR` | `bsv` writes `<id>.challenge` into `DIR` and waits for `<id>.sig`. Sign with `bsv-approver sign --file <id>.challenge > <id>.sig`. |
| `--approver-key FILE` | `BSV_APPROVER_KEY` | Sign on the same machine. Convenient, but it gives up the protection of a separate device. |
| `--approval-grant ID` | | Use a grant returned earlier by `bsv approve`. |

Without a terminal and without one of these options, `bsv` exits immediately
with `APPROVAL_REQUIRED`.

For unattended signing, `BSV_APPROVER_PASSPHRASE` supplies the key passphrase
and `bsv-approver sign --yes` (or `BSV_APPROVER_YES=1` with `--approver-key`)
skips the confirmation. Anything that can read that environment can then
approve on your behalf.

### Queue a request

`bsv run --require-approval …` waits while the request is listed elsewhere.
From another terminal run `bsv pending`, sign the request it shows, and submit
the result with `bsv approve bsvs1.…`. The desktop app shows the same queue. When you import, remove, back up or
restore from the desktop app, it shows the `bsv-approver sign` command and
accepts the signature in the same dialog.

## Remove an approver

```bash
bsv approver list
bsv approver remove <key_id>
```

Removal needs a signature from any paired approver. Removing the last one turns
approvals off.

## Lost key

```bash
sudo systemctl stop buttersauce-vaultd
sudo mv /var/lib/buttersauce-vault/approvers.sqlite /root/approvers.sqlite.old
sudo systemctl start buttersauce-vaultd
```

Your credentials are untouched. Pair a new approver afterwards. Approvers
defined in `/etc/buttersauce-vault/approvers.toml` are managed by `root` there.

## What approvals protect against

This assumes the approver key lives on a separate device and you read each
request before signing.

Protected against another process running as your user:

- It cannot start a session, even while the vault is unlocked.
- It cannot add, replace, delete, export or restore credentials, or change the
  set of approvers.
- It cannot reuse a signature or apply it to a different request. Signatures
  cover the vault, the requesting user, the action and its content: the full
  command line, working directory, hosts, credentials and timeout for a
  session, and a hash of the data for imports and restores.
- It cannot connect to a running session's sockets, which accept only the
  process that opened the session and its descendants. Controlling the session
  also requires a random per-session token.

Not protected:

- **Root and root-equivalent access.** `root`, passwordless `sudo` and the
  `docker` group can read the vault or remove approvers.
- **Control of your processes.** If the host allows same-user `ptrace`
  (`kernel.yama.ptrace_scope = 0`) or similar access, malware can take over the
  `bsv` process that owns an approved session. `bsv` marks itself non-dumpable,
  which blocks the simplest attempts but is no substitute for an OS boundary.
- **A tampered shell or terminal.** Malware can alter your shell startup files
  or `PATH` and launch something other than what you typed. The daemon records
  the command line the caller reports and cannot verify what actually runs.
- **Misuse within an approved session.** Approval covers the whole session. The
  program may make any request its profiles and credentials allow until the
  session ends.
- **A key on the same machine.** With `--approver-key`, malware running as you
  can capture the key or its passphrase.
- **Denial of service.** Any member of `bsv-users` can lock the vault or trigger
  the passphrase rate limit.
- **Metadata.** Credential names and audit entries stay readable to
  `bsv-users`.

The daemon identifies session owners through `/proc`. If `/proc` is mounted
with `hidepid`, sessions fail to start.
