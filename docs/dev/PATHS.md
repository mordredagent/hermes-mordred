# Mordred-Owned Filesystem Paths (Hermes-base)

This is the complete inventory of persistent paths Mordred reads, writes, or
deliberately manages. `<home>` means the active, profile-aware Hermes home
returned by `hermes_constants.get_hermes_home()`; it defaults to `~/.hermes`
and honors `HERMES_HOME` when set before plugin discovery.

`<home>` must be given by its canonical physical path. An existing home whose
path differs from its fully resolved form (a symlinked home, or one reached
through a symlinked ancestor such as macOS `/tmp` or `/var`) is refused with
`database home must use its canonical physical path`; for the `hermes` and
`hermes-mordred` console scripts this refusal happens at interpreter startup.

Most private Mordred state is under `<home>/mordred/`, but that is not an
absolute containment rule. The extension uses Hermes's established
`<home>/extension/` directory, the encryption facade manages selected
Hermes-owned files, macOS/Linux native helper executables live outside the profile, and
the optional workspace target has user-home paths of its own.

## Overview

| Path | Owner/writer | Readers or purpose |
|---|---|---|
| `<home>/mordred/audit.log*` | shared audit writer | `audit` CLI and audit consumers |
| `<home>/mordred/.audit.log.lock` | shared audit writer | cross-process audit serialization |
| `<home>/mordred/policy.json` | wizard | privacy-check, LLM guard, network |
| `<home>/mordred/.policy-write.lock` | wizard | policy/config write serialization |
| `<home>/mordred/.policy-write.pending` | wizard | interrupted two-file transaction marker |
| `<home>/mordred/credentials/network.json` | wizard/network setup | non-secret network references |
| `<home>/mordred/tor-data/` | Mordred-launched Tor | Tor runtime state |
| `<home>/mordred/keyvault/` | keyvault | hardware-wrapped key records and envelopes |
| `<home>/bin/hermes-mordred-winkey.exe` | Windows helper build script | native CNG keyvault bridge |
| `<home>/.mordred-standalone` | `scripts/install-standalone.sh` (Mac package); `uninstall` writes it for a folder that has none | private `0600` record, `version=1`, `bin_dir=<folder of the hermes-mordred command>` and `home_created=<0\|1>` (1 when the installer created the folder or found it empty, recorded before anything is installed; `uninstall` deletes a folder other than the default one as a whole only then); `uninstall` reads it to recognize a Mordred.pkg folder and remove the whole install |
| `<home>/mordred/.keyvault.*` | keyvault | lifecycle lock, reset journal, generation epoch |
| `<home>/mordred/vault/` | vault/encryption CLI | at-rest file vault |
| `<home>/mordred/env-vault.optout` | encryption CLI | disables runtime `.env` injection |
| `<home>/mordred/config-vault.marker` | encryption CLI | enables config materialize/reseal lifecycle |
| `<home>/mordred/memory-key.wrapped` | Linux memory provider | 127-byte TPM-wrapped memory key; private `0600`, no portable recovery |
| `<home>/mordred/memory-key.lock` | Linux memory lifecycle | private interprocess provisioning/lifecycle lock |
| `<home>/mordred/memory-vault.marker` | encryption CLI | arms the agent-memory at-rest encryption runtime |
| `<root>/mordred/db-key-source.json` | explicit database source enrollment (Linux/macOS only) | private `0600` v1 metadata binding: checked physical root/provider, random 32-hex generation, and public wrapped-source/header digest; no key or plaintext-key digest. Only this validated root-local record is omitted from dependency inventory; copies, variants, and temporary records block cleanup. Retirement requires the existing exclusive root lease and a clean all-generations inventory before checked durable unlink; Windows uses its checked native memory-role generation without this file. |
| `<home>/mordred/db-encryption.marker` | `databases encrypt` / startup conversion | arms SQLCipher for every Hermes database (`mordred_hermes.dbcrypt`) |
| `<root>/mordred/db-encryption.pending` | Hermes Desktop **Encrypt databases**; removed by **Cancel** and by a finished conversion | `dbcrypt` converts the databases at the next Hermes start, before any database opens; it stays when that conversion could not run. See [startup conversion](SPEC.md#startup-conversion) |
| `<root>/mordred/startup-conversion.json` | `dbcrypt` startup conversion | non-secret attempt state and outcome of a scheduled conversion (no path, key or exception text); private permissions (`0600`, Windows private ACL); removed on success, by **Cancel**, or when a start finds nothing pending |
| `<home>/mordred/db-decryption.pending` | none today; retained from an earlier release | startup refuses while it exists; resolve it in Terminal |
| `<home>/mordred/db-encryption.journal.json` | database conversion | swaps still to do after an interrupted conversion |
| `<root>/mordred/db-backups.json` | registered backup publication | inventory of registered encrypted backups; each entry keeps its native key generation in use |
| `<root>/mordred/db-backups.journal.json` | registered backup publication/deletion | interrupted step to finish (`databases backup recover`) or forget (`--abandon --yes`, plus `--accept-unmanaged-copy` when a copy may remain) |
| `<root>/mordred/backup-registry/` | registered backup operations | metadata lock for the inventory and journal |
| `<destination>.mordred-backup-<hex>` | registered backup publication | staging copy beside the destination; encrypted and unmanaged once its journal is abandoned |
| `<home>/mordred/db-encryption.lock` | database runtime / maintenance | shared runtime leases until exit; exclusive conversion and protected-home uninstall; stable inode retained after purge |
| `<db>.mordred-enc` | database conversion | the verified converted copy (encrypted, or plain when decrypting), renamed over `<db>` |
| `<home>/mordred/memory-vault.optout` | encryption CLI | pauses the memory hook (paused by operator) |
| `<home>/mordred/telegram/` | extension (Telegram importer) | encrypted read-only Telegram archive |
| `<home>/mordred/mail/credentials.sealed` | `mail setup` | IMAP address, app password, host, port, own addresses and chosen mailboxes, sealed by the Secure Enclave role `hermes-mordred.mail.credentials.v1`; read by `mail fetch` and `mordred_mail_sync` |
| `<home>/mordred/mail/credentials.meta.json` | `mail setup` | non-secret flags (account label, Gmail path, mailbox roles, effective Touch ID policy, setup id); read by `mail status` and the tool's `check_fn` |
| `<home>/mordred/mail/.credentials.sealed.<16 hex>.staged`, `<home>/mordred/mail/.credentials.meta.json.<16 hex>.staged` | `mail setup`, the Desktop page (`/mail/setup/*`) | staging copies written before the two renames of a seal and removed on any failure; a killed seal can leave one, which `mail forget` removes |
| `<home>/mordred/mail/enclave-key.json` | `mail setup`, the Desktop page (`/mail/setup/*`) | `{public_sha256, touch_id}`: the Touch ID policy of the mail Enclave key this store created, bound to the SHA-256 of its public key; nothing secret; deleted by `mail forget` |
| `<home>/mordred/mail/generation` | `mail setup`, `mail forget`, the Desktop page (`/mail/setup/*`, `/mail/forget`) | setup generation tombstone: random 16-byte hex token (not secret), mode 0600, rewritten after every successful seal and by every forget, survives forget (`mail_setup_stale`) |
| `<home>/mordred/mail/.lock` | `mail fetch`, `mordred_mail_sync`, `mail import`, `mail forget`, `mail setup`, the Desktop page (`/mail/*`) | non-blocking per-home mail writer lock (`sync_in_progress`) |
| `<home>/mordred/reader_sessions.json` | privacy_check reader mode | durable record (SHA-256 digests) of sessions that used a reader tool |
| `<home>/mordred/pinned-hermes` | macOS standalone installer (`scripts/install-standalone.sh`) | one line, the pinned hermes-agent commit; while it exists, `hermes-mordred hermes update` refuses to update the bundled Hermes |
| `<home>/mordred/uninstall/` | `uninstall` | `.env` lines (`HERMES_MEMORY_KEY`, `MORDRED_*`) moved out of `.env`, mode `0600` |
| `<home>/extension/` | extension and keyvault signer | pairing, E2E, WebAuthn, history, wallet config |
| `<home>/extension/activity_pending.json` | none (legacy) | pending operator pair codes (SHA-256 of the code only), `0600`; inert since 2026-10-30, safe to delete |
| `<home>/extension/activity_peers.json` | none (legacy) | operator peer credentials (token SHA-256 only), `0600`; inert since 2026-10-30, safe to delete |
| `<home>/plugin-data/mordred/mordred.db` | `activity` component and `imports` library (SQLCipher only) | browser activity events and episodes (schema v3: `activity_meta`, `activity_events`, `activity_episodes`); `import_*` imported-message tables |
| `<home>/.env` | Hermes + Mordred writers | plaintext runtime secrets when present |
| `<home>/config.yaml` | Hermes + Mordred writers | Hermes config and Mordred plugin sections |
| `<home>/config.yaml.mordred-uninstall-<ts>.bak` | `uninstall` | copy of `config.yaml` taken before Mordred's entries are removed |
| `<home>/memories/*.md` | Hermes memory tool | sealed by Mordred's memory hook when armed, otherwise plaintext |
| user-home workspace paths | external `claude-private` tools | optional macOS encrypted workspace |

Unless a section says otherwise, private Mordred directories are mode `0700`
and private files are mode `0600`. Implementations additionally reject unsafe
symlink/special-file endpoints at security-sensitive boundaries.

## `~/.hermes/mordred/audit.log`

The displayed path uses the default home; substitute the active `<home>` for a
profile or isolated test.

### File contract

- The active file is either plaintext NDJSON or line-oriented encrypted MRAL.
- Rotation is daily or when the active file reaches 10 MiB. Rotated files use
  `audit.log.YYYY-MM-DD[.N][.gz]` and are retained for 30 days.
- Cooperating processes lock `<home>/mordred/.audit.log.lock` across format
  checks, rotation, append, and rollback.
- Before keyvault audit-key provisioning, NDJSON mode `0600` is the baseline.
  When encrypted logging is expected but cannot be created, Mordred writes a
  plaintext downgrade marker with reason
  `mordred.degraded.audit_encryption_unavailable` when possible.
- Encryption provides confidentiality and per-record AEAD integrity. It does
  not make the history append-only against another process running as the
  same user.

### Entry contract

Every logical entry has `ts`, `event`, `decision`, and `reason`, plus bounded
event-specific fields. Current writers use `allow`, `block`, `override`,
`warn`, `raise`, or `fallback`. The closed reason-code contract is
`privacy_check._audit_reasons.ReasonCode`; [`POLICY.md`](./POLICY.md) explains
live and reserved values.

Never write secret values, seed words, passphrases, raw key IDs, complete
untrusted documents, or arbitrary endpoint paths into an audit field.

### Writer layer

`privacy_check/audit.py` supplies the serialized NDJSON writer and the writer
factory. `keyvault/log_encryption.py` supplies MRAL. Other plugins append
through the shared writer protocol rather than inventing another log format.

### Consumer CLI

- `hermes-mordred audit tail [-n N]`
- `hermes-mordred audit grep <pattern>`
- `hermes-mordred audit decrypt --date YYYY-MM-DD`
- `hermes-mordred audit purge --before YYYY-MM-DD --yes`

### Tamper detection roadmap (v2)

Same-UID history deletion/rewrite is not detected. Mordred provides no
hash-chain or external-anchor tamper resistance, and none must be inferred from
file permissions or AES-GCM alone.

### Multi-process write serialization (M1 resolved)

The stable sidecar `flock` serializes cooperating processes. Each encrypted
file has its own wrapped DEK; a writer that observes an inode/header ownership
change discards its stale in-memory DEK and creates or adopts a valid successor
under the lock. This can create extra rotations but must not create an
undecryptable mixed-owner file.

### Cross-references

- [`SPEC.md`](./SPEC.md) §Audit log policy
- [`POLICY.md`](./POLICY.md) §Audit log `reason` enum (frozen)

## `~/.hermes/mordred/policy.json`

### Purpose

`policy.json` is a mode-`0600`, debuggable cross-plugin snapshot produced from
the Mordred sections of `<home>/config.yaml`. It is not an independent manual
configuration authority.

### File contract

- UTF-8 JSON, two-space indentation, atomic replacement.
- Wizard writers serialize on `.policy-write.lock`.
- `.policy-write.pending` spans the `config.yaml` + `policy.json` transaction.
  Readers that observe it fail closed rather than combine mismatched files.
- A successful `configure` or `upgrade` reconciles a stale pending marker.
- `provider_overrides` is intentionally preserved verbatim so malformed
  operator evidence remains visible to the strict transport gate instead of
  being silently normalized away.

### Schema sketch (Phase 1)

The current top-level shape is:

```json
{
  "policy": "strict | lenient | off",
  "allow_cloud_llm": false,
  "cloud_provider_allowlist": [],
  "audit_log_path": "<home>/mordred/audit.log",
  "local_llm_endpoint": "http://localhost:1234/v1",
  "local_llm_model_id": "",
  "cloud_attempt_action": "always-block | prompt-once",
  "disable_ipv6": true,
  "provider_overrides": {}
}
```

Network setup also writes its detailed route settings under
`plugins.mordred_network` in `config.yaml`; they are not all duplicated into
the snapshot. [`POLICY.md`](./POLICY.md) owns validation and defaults.

### Defaults

New and migrated installs default to `policy=lenient`. Strict readers use
failure-closed defaults for malformed cloud allowance, endpoint, and transport
evidence.

### Consumer CLI

- `configure` and `upgrade` write the snapshot.
- `policy show`, `policy explain`, and `policy dry-run` inspect/evaluate it.
- `policy reload` clears the in-process policy cache; it is not a filesystem
  watcher.

### Cross-references

- [`POLICY.md`](./POLICY.md) §`plugins.mordred_privacy_check` config schema

## `~/.hermes/mordred/credentials/`

### Purpose

`credentials/network.json` stores references and advisory network settings,
not the Mullvad account value itself. The secret lives in `<home>/.env` as
`MORDRED_MULLVAD_ACCOUNT` until the operator enrolls `.env` in the vault.

### File contract

- Directory `0700`; JSON file `0600`; atomic wizard writes.
- The current network runtime reads resolved settings from `config.yaml` /
  `policy.json`; `credentials/network.json` is a non-secret companion record.
- Writers reject secret-shaped values where an environment-variable reference
  is required.

### Schema sketch (v1, finalized in Phase 3 PR3a / 2026-05-14)

The historical heading remains an anchor. Current shape:

```json
{
  "mullvad": {
    "account_id_env": "MORDRED_MULLVAD_ACCOUNT",
    "relay_country": "auto",
    "killswitch": true
  }
}
```

Tor binary/port and pluggable VPN command settings belong in
`plugins.mordred_network`, not this file.

### Cross-references

- [`POLICY.md`](./POLICY.md) §Mullvad credential indirection
- [`SPEC.md`](./SPEC.md) §Plugin: `mordred_network`

## `~/.hermes/mordred/tor-data/`

### Purpose

DataDirectory for the Tor child process launched by Mordred. Tor owns its
consensus cache, keys, and state inside this directory; Mordred supplies and
owns the location but does not interpret those files.

### File contract

`network.register()` resolves the directory beneath the active home and passes
it to the Tor runtime. Do not copy it between profiles as configuration or
treat it as a backup.

### Native Windows contract (C9)

On native Windows the directory is a checked private directory: Mordred
creates it with the exact private ACL before any content, takes its exclusive
transaction without waiting, and refuses (never repairs) an existing unsafe
directory, reparse point or unsafe member. Mordred owns these members:

| Member | Writer | Contract |
|---|---|---|
| `torrc` | network runtime | rendered configuration; checked no-replace staging, then rename |
| `torrc-defaults` | network runtime | empty file pinned with `--defaults-torrc` |
| `daemon.json` | network runtime | at most 4 KiB; Tor PID, creation time, image and user, launching process PID and creation time, torrc path |
| `.mordred-fs.lock` | private filesystem | transaction lock; never deleted to make a busy operation succeed |

Tor owns everything else, including `control_auth_cookie` (created with the Tor
token's default DACL and read only through the checked bounded reader, at
most 32 bytes) and its `lock`. `daemon.json` is removed only by its own Tor's
teardown or by startup cleanup after identity revalidation; malformed or
uncertain state refuses bring-up and stays for inspection. POSIX keeps the
existing behavior (Tor configured through stdin; no Mordred members here).

The checked cookie read proves the cookie's integrity, not its
confidentiality (controller ruling R-C9-3). Confidentiality rests on this
directory's private ACL: its entries are not inheritable, so the cookie Tor
creates here receives the Tor token's default DACL, which grants no other
user. Mordred does not check the cookie's read grants. stem's
`authenticate()` re-reads the cookie with a raw `open()` at the `COOKIEFILE`
path Tor reports. On native Windows that path must equal this directory's
`control_auth_cookie`, or the liveness probe refuses with
`control-cookie-path-unreported` or `control-cookie-path-outside-tor-data`.
stem's raw read still follows reparse points, so a member swapped between
Mordred's precheck and authentication would be read; only principals that can
change this directory can swap it. A malformed or oversized `daemon.json` refusal names
`daemon.json` in this directory. Remove it only after confirming that no Tor
from the profile is running.

### Cross-references

- [`SPEC.md`](./SPEC.md) §Plugin: `mordred_network`
- [`SPEC.md`](./SPEC.md) §Windows network routes and VPN capability (C9)

## `~/.hermes/mordred/keyvault/`

### Purpose

Hardware-key metadata, verification-digest commitments, and purpose-bound
encrypted envelopes. It is distinct from `<home>/mordred/vault/`, which is the
file-encryption container used by the `encryption` facade.

No seed phrase, recovery passphrase, PoW input, unwrapped DEK, private Ethereum
key, or plaintext backup blob is persistently staged here. In particular, the
keyvault API returns backup bytes to its caller; it does not create a temporary
export file.

### File contract

- Root directory `0700`; subordinate regular files `0600`.
- `<home>/mordred/.keyvault.lifecycle.lock` serializes operations with reset.
- `.keyvault.reset.json` is a durable reset-recovery journal.
- `.keyvault.generation` prevents cached writers from crossing reset/re-init.
- Native-key deletion must succeed before `keyvault reset` removes the root.
- macOS chooses the native helper/key store with documented ordered fallback;
  Linux uses the TPM helper and deliberately has no software-key fallback.

### Expected substructure (Phase 4 PR4 step-0 freeze, 2026-05-15 — codex H3 / H4 corrected)

```text
<home>/mordred/
├── .keyvault.lifecycle.lock
├── .keyvault.reset.json          # only while reset is pending/uncertain
├── .keyvault.generation
└── keyvault/
    ├── .lock
    ├── meta.json
    ├── digests/<key-id-hash>.commit
    └── ciphertexts/<key-id-hash>/<purpose-hash>/<envelope-id>.gcm
```

Clear logical key IDs are metadata, never path components. Mutations use
parent lifecycle lock → root lock ordering, atomic writes, durable parent
flushes, and validated profile-scoped native-key IDs.

### Internal Python API (Phase 4 PR4 step-0 freeze, 2026-05-15)

The stable internal surface includes `prepare_generate`, `confirm_generate`,
`generate`, `encrypt`, `decrypt`, `verify_digest`, `export_backup`, and
`import_backup` in `mordred_hermes.keyvault.api`.

`export_backup()` returns bytes without choosing a path. The wizard's
`keyvault export --output <path>` command owns safe publication of those bytes.

### Consumer CLI

The current keyvault subtree provides `init`, `list`, `verify-digest`,
`export --output`, `recover --blob`, `reset`, `enable-se`, `enable-tpm`, and
`eth`. Export output is caller-owned and may be outside the managed layout.
Its immediate parent must be a real directory and the final path must not
exist. The wizard publishes a complete mode-`0600` file atomically without
replacement and leaves no partial final file on failure.

### Pre-Phase-4 behavior

Historical anchor: profiles created before keyvault initialization simply lack
this directory. Absence is a valid, side-effect-free “not initialized” state.

### Cross-references

- [`SPEC.md`](./SPEC.md) §Plugin: `mordred_keyvault`

## `<home>/mordred/vault/`

This separate file vault contains `manifest.<generation>.mvmf`,
content-addressed `blobs/*.blob`, `recovery.mrkv`, and `.lock`. A device-bound
anchor outside the directory pins the authoritative generation and master-key
fingerprint; the passphrase sidecar is the cold recovery path.

The low-level `vault` commands and file-vault env/config enrollment manage this
root. On macOS it also stores the memory key in its `.env` entry; `.env`
injection and config materialize/reseal make enrolled copies runtime sources.
On Linux these env/config startup shims are inactive. Dedicated Linux TPM and
Windows CNG memory custody do not use this directory. Windows file-vault
operations are excluded. Other non-macOS platforms refuse unsupported
production-default device anchors before native resolution, prompting or
enrollment; injected portable stores and cold reads/passphrase rotation retain
their existing paths. This file-vault gate does not apply to dedicated memory
custody.

The markers `<home>/mordred/env-vault.optout` and
`<home>/mordred/config-vault.marker` control those macOS lifecycles;
`<home>/mordred/memory-vault.marker` and `<home>/mordred/memory-vault.optout`
control the agent-memory at-rest encryption runtime the same way — marker
present arms the hook, optout present pauses it regardless of the marker. On
macOS, a copied vault can be re-keyed on a new device with `vault recover` and
its recovery passphrase; this is different from `keyvault recover --blob`.
Linux has a TPM wrapping backend but no production device-anchor store for
this file vault, so `vault recover` is unsupported there.

## `<home>/extension/`

The extension owns:

- `.lock`, `pending.json`, `state.json`, and `attest_key.pem` for pairing,
  tokens, channel keys, replay state, and local attestation;
- `webauthn.json` for the credential bound to the active pairing generation;
- `history.enc` for encrypted projected conversation history; and
- `.wallet.lock` / `wallet.json` for account and RPC selection (never a raw
  private key).

These are private mode-`0600` files beneath a real mode-`0700` directory.
Pairing state and the software attestation private key are security-sensitive;
do not publish them as diagnostics.

Two legacy files may remain here from the retired operator collector's
pairing (`activity/peers.py`, removed on 2026-10-30): `activity_pending.json`
(pending pair codes keyed by the SHA-256 of the code) and
`activity_peers.json` (`{peer_id: {token_sha256, label, kind, created_at,
revoked_at}}`, token digests only). Nothing reads or writes them any more and
nothing deletes them automatically; removing them by hand is safe, and
`uninstall --purge-data` removes them with the rest of `<home>/extension/`.

## `<home>/plugin-data/mordred/mordred.db`

- **Owner:** the `activity` component (`activity/_paths.py`). The directory
  `<home>/plugin-data/mordred/` is created `0700`; a symlink or non-directory
  there is refused. Hermes 0.19.0 has no plugin-data helper, so Mordred
  resolves the path from an explicit home rather than the process-global one.
- **Encryption:** `plugin-data` is not in `dbcrypt._policy.DENY_DIRS`, so the
  dbcrypt policy treats `mordred.db` as a Hermes database and the SQLCipher
  shim keys every connection to it. The activity store additionally refuses to
  open unless the whole protection chain holds: macOS, no conversion pending,
  encryption armed, shim installed, key resolvable, keyed connection, file not
  readable as plain SQLite, and the stored profile binding equal to this home.
  There is no plaintext fallback; on Linux and Windows the store is refused.
  The cross-platform database encryption contract in [`SPEC.md`](./SPEC.md)
  retains this store path and SQLCipher requirement while extending the shared
  lifecycle. It does not change the supported platforms or path handling.
- **Backup and restore:** `ActivityStore.backup` / `restore` take consistent
  SQLite-backup-API snapshots (a new `0600` file, keyed by the shim, refused if
  plaintext); restore keeps the profile binding, issues a new store
  generation and marks Hermes session references `unavailable`. Operators
  use `hermes-mordred activity backup --output PATH` (refuses an existing or
  unwritable destination) and `activity restore --input PATH --yes` (without
  `--yes` it only previews; a backup bound to another profile is refused with
  `profile_mismatch`). The backup is encrypted with this profile's database
  key. `sessions recover` is not the activity recovery command, and Hermes
  state recovery does not copy this file.
- **Schema:** version 3 holds `activity_meta`, `activity_events` and
  `activity_episodes` only. Older stores upgrade in place on open and on
  restore (v2 → v3 drops the removed lesson and review tables); a newer schema
  is refused.
- **Retention:** raw events older than `retention_raw_days` (default 365; `0`
  keeps everything forever) are deleted together with episodes left without
  events, under `plugins.mordred_activity`; since 2026-10-22 raw history is
  kept for Hermes's benefit. One bounded pass runs after a successful batch
  append at most once per hour per store, and on demand through
  `activity retention` (`--dry-run` only counts).
- **Hermes reads:** the history hooks and lookup tools read this file in the
  Hermes process through the same gate (never creating it when it is absent)
  and keep no copy on disk; what they inject is bounded text inside the turn
  or tool result (SPEC §"History for Hermes"). The master switch is
  `plugins.mordred_activity.history_enabled` in the profile's `config.yaml`;
  `history_tools_enabled` there turns off only the lookup tools.
- **Hermes writes:** with `enabled`, `collection_enabled`, `history_enabled`
  and `history_capture_hermes` on, the Hermes process records its own
  browser calls and the user's chat corrections into this file through the
  receiver and the same gate (creating the store, like the receiver, when it
  is absent), waiting at most 250 ms for another writer's lock (SPEC
  §"History for Hermes", "Hermes as a collector"). Per-session capture state
  stays in memory.

## `<home>/mordred/telegram/`

The optional Telegram importer (`mordred_hermes.extension.telegram`) owns:

- `index.enc` — encrypted dialog list, sync cursors and account label;
- `dialogs/<hmac>.enc` — encrypted segments of up to 2000 messages per chat;
  the name is `HMAC-SHA256(name_key, "dialog:<chat_id>:<segment>")` truncated
  to 40 hex chars; and
- `.lock` — non-blocking cross-process `flock`: a second sync (CLI vs. server)
  or `logout --forget` while a sync runs fails with `sync_in_progress`.

Each `.enc` file is `MTG1 || nonce(12) || AES-256-GCM(ciphertext)` with the
AAD bound to its logical name. `name_key` and the encryption key are HKDF-SHA256
subkeys of `store_key`, which is held — with the Telethon session, the API
credentials and the LLM API key — in:

- `credentials.sealed` — `MTC1 || u16 len || wrap_blob || nonce || AES-GCM`,
  where `wrap_blob` wraps the data key under the Secure Enclave key
  `hermes-mordred.telegram.credentials.v1` (its opaque Enclave blob lives in
  `<home>/mordred/keyvault/sekey/`); and
- `credentials.meta.json` — non-secret flags only (logged in, LLM backend and
  model) so status never unseals.

`telegram logout --forget` deletes these files, the archive and the Enclave
key. The directory is mode `0700`; files are mode `0600`.
Every directory here carries a `.gitignore` of `*` (rewritten if changed), so
not even the ciphertext can be committed if `HERMES_HOME` sits inside a git
working tree.

Imported-message provenance bumps the index: `index.enc` version 2 carries
`retired_to: mordred.db`, written by `telegram migrate-store --commit` or by the
first macOS sync of an account with no dialogs yet, and an older Mordred
refuses a version-2 index (`store_undecryptable`) instead of diverging. Version
1 stays the write version of every archive that is not retired (Linux, Windows,
macOS archives not yet migrated). Once the index is retired there is no `.enc`
fallback: a refusal of the `mordred.db` gate is `import_store_unavailable` for
sync, ask and history search alike. The `dialogs/*.enc` files remain until
`telegram migrate-store --finalize --yes` verifies every archived message in
`mordred.db` and deletes them; `index.enc` stays as the retirement marker. See
[SPEC.md](SPEC.md#imported-message-provenance-2026-10-22).

### Imported message tables

Written by the `mordred_hermes.imports` library (Telegram sync, `telegram
migrate-store`, `mail import`) and read by `telegram_ask` and
`mordred_history_search`:

- `import_meta` (`schema_version`), `import_conversations`, `import_messages`
  (including `recipients_json` for mail `to:` names and `run_id`, the run that
  last wrote the row), `import_parts` (with a stable `id` that anchors the FTS5
  index `import_parts_fts`, a trigram index), `import_runs` (staging journal;
  only committed runs are readable), `import_accounts` (the owner's mail
  addresses per account label; they are never written to `config.yaml`) and
  `import_mail_refs` (schema v2: the Message-IDs each IMAP-synced mail
  message references, so a parent fetched after its replies merges their
  conversations; deleted with the account's rows).
- Readers go through `ImportStore` (`search`, `parts_for`, `neighbors`,
  `find_messages` for the mail quote linker); every read sees committed runs
  only.
- `activity status` and activity retention ignore every `import_*` table, and
  the import code never touches `activity_*` tables.
- `ActivityStore.backup` / `restore` copy the whole file, so a restore also
  rewinds imported history; there is no per-table backup.
- Telegram deletion: `telegram logout --forget` removes the Telegram `import_*`
  rows (with `secure_delete=ON`).
- IMAP sync cursors live in `import_meta` (content-free markers set through
  `ImportStore.set_meta` / `commit_batch`): `mail_imap.<account>.m<12 hex>`
  (forward cursor per mailbox; the hex is the start of SHA-256 over host, port,
  address and mailbox name) and `mail_imap.<account>.m<12 hex>.back` (the
  `--since` backfill), JSON `{base, epoch, low, mailbox_digest, role, uid,
  uidvalidity}`, and `mail_imap.<account>.last` (`{"attempt": {at, error,
  partial}, "success": {at} | null}`; the flat `{at, error, gmail, partial}` of
  earlier versions is still read). `mail forget` deletes them; `mail forget --rows` also deletes the
  account's mail rows and their `import_mail_refs` rows.

## `<home>/mordred/mail/`

Owned by the IMAP mail sync (`mordred_hermes.imports.mail.secrets` and
`imap_sync`; macOS only). The directory is mode `0700` with a `.gitignore` of
`*`; files are mode `0600`, replaced atomically.

- `credentials.sealed` — `MMC1 || u16 len || wrap_blob || nonce(12) ||
  AES-256-GCM(json)` with AAD `mordred-mail-credentials-v1`; `wrap_blob` wraps
  the data key under the Secure Enclave key `hermes-mordred.mail.credentials.v1`
  (its opaque Enclave blob lives in `<home>/mordred/keyvault/sekey/`), through
  the same hardware-only backend as the Telegram credentials. Every fetch
  unseals it afresh; nothing decrypted is cached or written.
- `credentials.meta.json` — `{version, account, gmail, roles, touch_id,
  setup_id}`; never the address, host or password. `touch_id` is the key's
  effective policy.
- `.credentials.sealed.<16 hex>.staged`, `.credentials.meta.json.<16 hex>.staged`
  — the two files of a seal, written (each through `atomic_write`, which uses
  its own short-lived `<name>.<16 hex>.tmp`) before they are renamed in that
  order to their final names; any failure removes what the seal wrote. A seal
  killed between the steps can leave a staged file (never read as credentials);
  `mail forget` removes it. A sealed file whose flags are missing or unreadable is
  the residue state `credentials_left`.
- `enclave-key.json` — `{public_sha256, touch_id}`: the Touch ID policy of the
  Enclave key this store created, bound to the SHA-256 of the key's public
  point (the Enclave cannot report a key's policy). Not secret; replaced when
  `mail setup` replaces a leftover key, deleted by `mail forget`.
- `.lock` — the per-home mail writer lock (`flock`, non-blocking).
- `generation` — mode `0600`, a random 16-byte hex token, not secret; rewritten under
  the lock after every successful seal and by every forget (before it deletes
  anything), and survives `mail forget`. A setup flow (the CLI's or the Desktop
  page's) records it at `start` and refuses `finish` with `mail_setup_stale` when
  it changed; a seal that fails leaves it unchanged.

`mail forget --yes` deletes both credential files, staged leftovers,
`enclave-key.json` and the Enclave key, also
when `credentials.meta.json` is missing or corrupt (the label is then reported
as unknown). No fetched mail is ever written here or to a temporary file:
messages go only into `<home>/plugin-data/mordred/mordred.db`.

## `<home>/mordred/reader_sessions.json`

Durable record of Hermes sessions that have used a reader tool
(`telegram_ask`, `telegram_chats`, `mordred_history_search`), owned by
`privacy_check/_reader_sessions.py`. Mode `0600`, replaced atomically. It
holds at most 4096 digests (read bounded to 512 KiB, a full record is about
268 KiB) and never evicts one,
because dropping a digest would lift the restriction from that session when it
is resumed; when it is full, reader tools are refused for sessions not yet
recorded (`egress.reader_unrecorded`) until the operator prunes the file (no
pruning CLI is provided). Session ids are stored as SHA-256 digests, never
raw. The directory `<home>/mordred` must be private (`0700`): a wider-mode
directory makes the record refuse (`storage_unsafe`). An unwritable record
blocks reader tools (`egress.reader_unrecorded`); a missing record reads as
empty and is recreated at the next reader-tool call.
On Windows the file uses the checked private-storage path. It carries no
message content.

## `<home>/desktop-plugins/mordred/` and `<home>/plugins/mordred/`

Written by `hermes-mordred desktop install`, and re-placed by the `mordred`
plugin at every start (`desktop.install.ensure_page`, only changed files):
`<home>/desktop-plugins/mordred/plugin.js` (the Hermes Desktop setup page,
through the app's user-plugin folder, which loads enabled) and
`<home>/plugins/mordred/dashboard/{manifest.json,plugin_api.py}` (a shim
importing `mordred_hermes.desktop.api`). A page left at the older
`plugins/mordred/desktop/` location is removed, because the app would copy it
out as a second, switched-off row. No `plugin.yaml`, so Hermes'
agent-plugin scanner finds no directory plugin there and the `mordred`
entry-point plugin is not shadowed; Hermes Desktop pairs the page with that
plugin by name. Holds no secrets.

On pm-managed Hermes installs (Hermes Desktop and source installs, detected by
an importable `pm.workspace`) the plugin also keeps
`<home>/plugins/mordred/pyproject.toml` plus a vendored copy of the installed
`mordred_hermes/` package there (`desktop.member.ensure_member`, rewritten only
when the bytes differ, serialized by `<home>/mordred/.pm-member.lock`). Hermes's
package manager makes every enabled plugin folder with a `pyproject.toml` a uv
workspace member of each environment it builds, so a Hermes update rebuilds
Mordred in instead of dropping it. The member is a buildable project named
`hermes-mordred` with Mordred's requirements minus `hermes-agent` (the
workspace root is the Hermes checkout, version 0.0.0, which cannot satisfy
`hermes-agent>=0.13.0`). `[tool.hermes-mordred]` records the install source
(PyPI or local path) and extras. When the package is missing from Hermes's
environment, the `dashboard/plugin_api.py` shim serves a fallback API
(`/status` answers `mordred_not_installed`, `POST /repair` runs
`hermes pm install venv`).

## Hermes-owned and external targets

- `<home>/.env`: Hermes runtime secrets and the Mullvad account. Mordred's
  writer preserves unrelated keys; the macOS vault lifecycle can remove the
  plaintext after verified enrollment and inject values at startup.
- `<home>/config.yaml`: Hermes's canonical config. The wizard round-trips only
  Mordred sections and plugin enablement; the optional macOS vault lifecycle
  materializes plaintext while Hermes runs and reseals it at exit.
- `<home>/memories/*.md`: written by Hermes's memory tool. Files are
  plaintext unless Mordred's memory hook is armed; when armed, every write is
  sealed in the `HERMES-MEMORY-ENC-v1` format, and drift backups
  (`*.md.bak.<ts>`) are sealed too. On macOS Mordred stores `HERMES_MEMORY_KEY`
  in the file-vault `.env` (at runtime a vault-sourced key lives in a process-private
  holder and never enters `os.environ`; a plaintext-sourced one is evicted at startup,
  at session boundaries, at the start of each turn and before each tool call, with
  the limitations SPEC.md accepts); Linux uses `mordred/memory-key.wrapped`, and Windows
  uses that wrapper through dedicated checked CNG custody. Mordred owns the
  sealed container format; Hermes owns the entry
  format inside the plaintext and the memory tool itself. The legacy
  `memory.encryption.enabled` config flag is inert; `encryption status`
  reports a legacy flag without a marker as "legacy flag set — run
  `encryption enable memory`".
- `~/.local/bin/hermes-mordred-sekey` and
  `~/.local/bin/hermes-mordred-tpmkey`: helper executables installed by the
  native-helper commands. Explicit helper environment variables and a final
  `PATH` lookup can select another binary; that trust boundary is in SPEC.
- macOS workspace defaults:
  `~/Private/claude-private.sparsebundle`,
  `~/.config/claude-private/passphrase.wrapped`, and
  `~/.claude-private-mnt`. `CLAUDE_PRIVATE_*` overrides can relocate them.
  External `claude-private` tooling owns the volume format and mount lifecycle.

## Windows helper paths

`native/winkey-helper/build.ps1` installs `hermes-mordred-winkey.exe` into
`<home>/bin` by default, using the selected Python's shared Hermes home resolver.
`-InstallDir` selects another absolute directory. A verified temporary
`.winkey-<uuid>.tmp` in that directory is atomically published; failed builds and
in-use destinations preserve the previous executable. Build artifacts remain
under the helper source directory's `target/` and are excluded from distributions.

`MORDRED_WINKEY_HELPER` is an authoritative executable override. Otherwise the
bridge searches the selected home's `bin`, then absolute PATH directories,
without implicit current-directory or script lookup. Operators must trust those
installation directories; this is not executable signature verification.

Private keys belong to the user's Microsoft Platform Crypto Provider under
`hermes-mordred:<sha256(decoded_tag)>`, not to a Hermes-home blob directory.
Windows manages the underlying PCPKSP files (observed under
`%LOCALAPPDATA%\Microsoft\Crypto\PCPKSP`). Mordred accesses and deletes keys
through CNG, never by editing those opaque files. Copying them is not TPM-key
recovery. The native helper does not establish Windows support for the other
private-file paths or POSIX permissions described in this document.

## Migration from legacy OpenClaw paths

`hermes-mordred upgrade` can detect `~/.openclaw/mordred/` and migrate the
legacy audit log, policy snapshot/config, keyvault tree, and credentials tree.

On Windows, checked source admission precedes provider reads, plugin identity
changes and policy publication, including explicit targets and `--reset`.
Any `audit.log`, `keyvault` or `credentials` source entry refuses without opening
it or changing retained data. No legacy custody or audit copy is supported.
Absent/empty sources and policy-only `openclaw.json` use a single bounded,
checked snapshot; unsafe, inaccessible or invalid policy input refuses.
A destination audit marker alone does not block a no-legacy upgrade.

- Audit input must be plaintext UTF-8 NDJSON with valid object rows. Overlap
  requires `--audit-merge=skip|append-all|abort`; the migration marker prevents
  duplicate append on ordinary reruns.
- Policy conflicts require `--policy-conflict=keep-existing|overwrite|abort`
  in non-interactive use.
- Sensitive trees reject links/special files, stage privately, compare a final
  source rescan, and never overwrite differing destination data implicitly.
- Copying a native-key-backed keyvault is only useful where the corresponding
  native key remains available. For cross-machine migration, create a portable
  MRKV snapshot with `keyvault export` and restore it into a fresh profile with
  `keyvault recover` instead of copying the managed keyvault directory.
- `--reset` selects destructive overwrite behavior for migration conflicts; it
  is unrelated to `keyvault reset`.

## Access boundary discipline

- Resolve production profile paths through the shared home resolver; tests may
  inject explicit temporary roots.
- Prefer owning-module APIs and shared contracts over reaching into another
  component's private layout.
- Never broaden a user-supplied path, follow a final symlink at a secret/key
  boundary, or log contents when reporting a malformed file.
- Hermes core contains no Mordred path knowledge. Optional vendored enforcement
  is governed by [`UPSTREAM.md`](./UPSTREAM.md).
- This document, not package-local READMEs, is the path ownership authority.


## Shared private filesystem staging and lock paths

The opt-in `_private_fs` foundation reserves `.mordred-fs.lock` and
`.mordred-fs-tmp-<128-bit random hex>` inside caller-selected private directories.
The lock file is permanent and is never rotated/replaced/deleted by transactions.
Unpublished staging files may remain after a process crash; opening a directory
never glob-deletes them. No default component root or Hermes home changes in this
foundation slice. Existing component lock names remain authoritative until their
separate migration PRs define mixed-version behavior.

`inspect_managed_installation_image(path)` is a read-only Windows observation
of a caller-selected local NTFS image. It creates no lock, staging file or
directory alongside OS or vendor executables, reads no executable contents,
changes no ACL and grants no mutation capability. No environment variable,
known folder or vendor basename establishes a trusted installation root.
Checked descriptors and pinned file/ancestor identities establish admission;
source-only hardlinks are permitted. The existing stored private/confidential
single-link requirements are unchanged. Process ownership and supported-runtime
classification belong to their consumers, never this metadata operation.

## Windows wallet storage boundary

The keyvault caller migration uses `<home>/extension/wallet.json` and a permanent
`<home>/extension/.mordred-fs.lock` on Windows. Foundation-owned staging names
begin `.mordred-fs-tmp-`; consumers must never remove them by glob. The POSIX
wallet still uses `.wallet.lock`. Stop older Windows writers before adoption;
there is no automatic ACL repair or mixed-version lock compatibility.
See [the component contract](SPEC.md#windows-keyvault-wallet-configuration-2026-10-08).

# Windows completion path contract

The Windows completion work uses native absolute local NTFS paths.
Keep the existing Hermes-home resolution and explicit `HERMES_HOME` override;
do not add a second hidden Windows state root. Tests always set a disposable
home. Drive-relative, UNC/device paths, reparse ancestors and untrusted mutation
rights remain refused at sensitive storage boundaries.

The Hermes venv uses `Scripts/python.exe` and native console entry points;
do not infer the selected runtime from a Unix `bin/python` path or a package
version string. Check actual module locations in a subprocess. The CNG helper
default remains `<HERMES_HOME>/bin/hermes-mordred-winkey.exe`, with the explicit
`MORDRED_WINKEY_HELPER` override provided by the helper slice. Installer-owned
launchers must carry verifiable ownership before upgrade or removal.

Mordred-private directories retain the private DACL contract. Shared Hermes
home is a distinct trusted-parent boundary for `config.yaml` and `.env`; it is
not automatically adopted or repaired. Policy snapshots and pending markers
remain under `<HERMES_HOME>/mordred`. Document and test the canonical lock order
before combining transactions across these directories.

Private directory `.mordred-fs.lock` files remain permanent while their
namespace is live. Archive reset/purge cannot remove an active lock and then
recreate a competing lock namespace. Rotated audit targets and backup exports
publish without overwriting an existing path. Every recursive lifecycle action
must check each traversed entry and stay inside its declared root.

C1a lifecycle methods operate only on validated sibling names in the caller's
checked directory. Enumeration hides the reserved lock/staging names but counts
staging entries toward its scan budget. Delete/rename never accept those names;
there is no implicit stale-staging cleanup or recursive directory removal.


### Windows dedicated custody paths

These paths belong to the approved C5 contract; C5a implements flat ownership
and inert custody; hooks and user ceremonies are separate. All resolve beneath the selected `HERMES_HOME`.

| Path | Owner and contract |
| --- | --- |
| `mordred/windows-custody.json` | Keyvault; exact-private flat versioned ownership manifest, at most 64 KiB and 64 retained role generations; exact current/retained field schema frozen by C5a |
| `mordred/windows-{memory,audit,telegram}.pending.json` | Keyvault; record enrollment/deletion intent before native action; exact v1 role schemas frozen by C5a, never inferred from a native missing result |
| `mordred/memory-key.wrapped` | Keyvault; existing 127-byte MRKW container, create-no-replace enrollment and checked role binding |
| `mordred/memory-vault.marker` and `mordred/memory-vault.optout` | Memory lifecycle; checked markers, no raw writes/unlinks or uncertainty-to-absence conversion |
| `memories/*.md` and `memories/*.md.bak.*` | Upstream memory names through Mordred's checked Windows adapter; trusted/confidential existing parent/files, private new ciphertext/restored plaintext/backups, bounded flat inventory |
| `mordred/audit.log` and dated siblings, or the explicitly configured audit path | Audit consumer through C7a; exact-private storage and an independent retained audit-key role |

The home remains a shared trusted parent. Lock order is home, mordred, memories;
custom audit storage follows custody locks, using a nonblocking directory lock.
The C5d adapter reuses the permanent `.mordred-fs.lock`, never the POSIX
`.audit.log.lock`; custom exact-private audit directories must already exist. The protected C2 loan excludes policy,
pending-marker and coordinator-lock names. Independent memory and C5d audit publications report
through the owning coordinator's monotonic publication receipt. Permanent locks
remain after flat purge while their namespaces are live.

Windows CNG keys live in the user-scoped Platform Crypto Provider, not in a new
file-vault blob tree. Native role IDs bind checked home FileIdentity, current
binary SID and persisted profile/role nonces. A safe same-identity rename is
allowed; a copy/restore/recreation into another physical directory is refused
without automatic adoption. Decrypt before such a move. The legacy migration/export guidance above does not authorize Windows
TPM recovery or the excluded Windows file vault.

No recursive removal is implied by these flat paths. Unknown legacy vault trees
and retained ciphertext stay intact until a separately checked lifecycle supports
that operation; never remove live directory locks to force cleanup.

On Windows, `mordred/vault`, `mordred/env-vault.optout` and
`mordred/config-vault.marker` belong to excluded capabilities (file vault and
env/config seals). C5e reports them read-only through
`excluded_artifacts(home)` as preserved and unsupported; public entry points
refuse before reading, locking, adopting, erasing or reinitializing them. Flat
role reset (`reset_role`) changes only `mordred/windows-custody.json`, the
role's `mordred/windows-{role}.pending.json` journal and, for memory, the
existing wrapper/opt-out cleanup of `delete_role`; it never touches
`memories/` files, other roles or the permanent `.mordred-fs.lock`.
The generic secret store `mordred/keyvault/` (meta, ciphertexts, digests,
`.lock`) and its parent `mordred/.keyvault.lifecycle.lock` are not ported to
Windows: `_storage.ensure_layout` and the lifecycle lock refuse there before
creating directories or lock files, and retained store files are preserved.
### Windows extension state paths (C10a)

On Windows the files listed in the `<home>/extension/` section above live in an
exact-private directory checked by `_private_fs`. The permanent
`<home>/extension/.mordred-fs.lock`, shared with the wallet selection,
serializes pairing, attestation, WebAuthn, history and wallet access; `.lock`
is not created. Reads never create the directory or state files; an admitted
directory without `.mordred-fs.lock` receives the private lock file. Pairing
mutations may create only the final `extension` directory beneath an existing
trusted home. A missing `attest_key.pem` while `state.json` holds a pairing is
refused (`attestation_key_missing`), never regenerated; recover by removing the
pairing (`clear_pairing()`) and pairing again. Foundation
staging names (`.mordred-fs-tmp-*`) may remain after a crash and are never
glob-deleted. Existing directories or files with broader ACLs, extra links or
reparse points are refused without repair, adoption or migration; earlier
Windows builds could not pass the POSIX mode checks, so no mixed-version lock
compatibility is claimed. See
[the component contract](SPEC.md#windows-extension-checked-state-c10a).

### Windows Telegram paths (C10b)

On Windows the files in `<home>/mordred/telegram/` keep their names, formats
and roles; only their custody and storage change. `credentials.sealed` wraps
its data key to the C5a custody `telegram` role (logical id
`hermes-mordred.telegram.credentials.v1`, profile-scoped CNG selector) instead
of a Secure Enclave key, so there is no `<home>/mordred/keyvault/sekey/` blob.
`telegram/` and `telegram/dialogs/` are exact-private checked directories with
the permanent `.mordred-fs.lock` and `.gitignore`. The POSIX `.lock` file is
not used: the sync lock is the permanent `.mordred-fs.lock` of the private
directory `telegram/sync-lock/`, always taken non-blocking. Foundation staging
names may appear and are never removed by glob.

`logout --forget` (`store.wipe_archive(forget=True)`) deletes only the
enumerated, validated `dialogs/<hmac>.enc`, `index.enc`, `credentials.sealed`
and `credentials.meta.json`, then resets only the custody `telegram` role
(`mordred/windows-custody.json` and `mordred/windows-telegram.pending.json`).
Directories, `.gitignore`, locks, unknown files and the memory/audit roles
stay. See [the component contract](SPEC.md#windows-telegram-credential-custody-and-checked-archive-c10b).

### Windows Desktop page paths (C11)

On Windows the files in the `<home>/desktop-plugins/mordred/` and
`<home>/plugins/mordred/` section above keep their names and roles. The
Hermes-owned `desktop-plugins` and `plugins` folders are admitted as trusted
parents and created only when missing; `desktop-plugins\mordred`,
`plugins\mordred` and `plugins\mordred\dashboard` are exact-private checked
directories with the permanent `.mordred-fs.lock`. Existing folders with an
inherited or broadened DACL, a foreign owner, links or reparse points are
refused and never repaired. Removal deletes only `plugin.js`, `manifest.json`,
`plugin_api.py` and the legacy `plugins\mordred\desktop\plugin.js`; the
folders, their locks and unknown files stay and are listed, because Windows has
no checked recursive removal. See
[the component contract](SPEC.md#windows-desktop-integration-and-extension-server-shutdown-c11).
