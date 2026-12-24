# Mordred — usage guide

The command reference is the CLI itself: `hermes-mordred --help` lists every
command and `hermes-mordred <command> --help` its options. This guide covers
what help cannot: installation, first-run order, recovery material,
destructive operations, platform limits and the security boundary. Always use
the `hermes-mordred` command; it works before Mordred is configured.

## Install

### Mac package (Mordred.pkg)

On a Mac with Apple silicon, download
[**Mordred.pkg**](https://github.com/mordredagent/hermes-mordred/releases/download/mac-latest/Mordred.pkg),
open it and follow the installer. The link stays the same for every version
and always gives the newest package.
Nothing is installed first and nothing is typed: you confirm with Touch ID
twice, near the end. Setup then continues in the background with a progress
window; if it stops (for example after a restart), open Mordred.pkg again and
it continues. The log is `~/Library/Logs/Mordred/install.log`.

Everything goes into one folder, `~/.hermes-mordred`: a pinned Hermes Agent
(an existing `~/.hermes`, Hermes Desktop or `hermes` on `PATH` is left
alone), Mordred with the extension server, the Secure Enclave helper and the
local models. Setup creates the keys and encrypts `.env`, memory and the
databases. A generated passphrase is saved with the keyvault's backup in one
file, `~/Downloads/mordred-keyvault-backup.mrkv` (an existing backup is kept;
the new file then has the date in its name). That file alone restores the
keyvault on another Mac (`hermes-mordred keyvault recover --blob FILE`), so
keep a private copy somewhere other than the Mac.

Hermes runs through the package's command: `hermes-mordred hermes chat`,
`hermes-mordred hermes setup model`, and every other Hermes command after
`hermes-mordred hermes`. `hermes-mordred hermes update` is refused because
this Hermes is pinned; to update, download Mordred.pkg again and open it. If
macOS refuses an unsigned package, allow it once in System Settings > Privacy & Security
("Open Anyway"). An earlier `scripts/install.sh` install stays as it is; its
`~/.local/bin/hermes-mordred` is renamed `hermes-mordred-previously-installed`
until the package is uninstalled. Build, contents and safe trial runs:
[`packaging/macos/README.md`](../packaging/macos/README.md).

### Into an existing Hermes

You need an installed
[Hermes Agent](https://github.com/NousResearch/hermes-agent) (its installer:
`curl -fsSL https://hermes-agent.nousresearch.com/install.sh | bash`, then
open a new terminal). On macOS or Linux, install Mordred with:

```sh
curl -fsSL https://raw.githubusercontent.com/mordredagent/hermes-mordred/main/scripts/install.sh | bash
```

The installer finds the environment behind the `hermes` on your `PATH` (or
Hermes Desktop's managed environment), checks the Hermes version, installs
Mordred from PyPI with the platform dependencies and puts a `hermes-mordred`
launcher next to `hermes`. It does not change configuration, create keys or
encrypt data; `hermes-mordred setup` does that.

To include the browser-extension server and Ethereum wallet support, use
`bash -s -- --with-extension`:

```sh
curl -fsSL https://raw.githubusercontent.com/mordredagent/hermes-mordred/main/scripts/install.sh | \
  bash -s -- --with-extension
```

Add `--version VERSION` (a PyPI release number) for an exact release, for
example `bash -s -- --with-extension --version VERSION`. Use `--extras LIST`
for a custom comma-separated feature set, or `--all-extras` for every
user-facing extra. `--with-telegram` adds `extension` and `telegram`. The
SQLCipher driver and the platform key dependencies are installed
automatically.

| Extra | Use it for |
|---|---|
| `extension` | Browser-extension WebSocket server and wallet RPC transport |
| `ethereum` | HD-wallet derivation and signing |
| `tor-control` | Deep Tor liveness checks |
| `telegram` | Read-only import of your own Telegram account (Telethon) |

To inspect the script before running it:

```sh
curl -fsSLo mordred-install.sh \
  https://raw.githubusercontent.com/mordredagent/hermes-mordred/main/scripts/install.sh
less mordred-install.sh
bash mordred-install.sh    # add the same options as above
rm mordred-install.sh
```

`bash scripts/install.sh --help` lists the remaining options, including
`--from-source DIR` and `--editable` for a local checkout.

### Native Windows TPM workflow

Use the PowerShell installer from a native PowerShell session, with a native
Windows account and local NTFS profile. For unpublished code, build a wheel
from the sdist and supply that exact wheel:

```powershell
$env:HERMES_HOME = Join-Path $env:TEMP ('mordred-test-' + [Guid]::NewGuid().ToString('N'))
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\scripts\install.ps1 `
  -Python 'C:\test Hermes\venv\Scripts\python.exe' `
  -Source 'C:\builds\hermes_mordred-<version>-py3-none-any.whl' -InstallOnly
```

`-Version <exact-version>` selects a pinned release instead of `-Source`.
`-Uv <path>` selects uv explicitly; otherwise PATH or Desktop's bundled uv is
used. The installer validates the selected interpreter, Hermes's entry-point
loader and Mordred's Windows wizard code, prints actual module/interpreter paths,
and preserves Hermes dependency pins. Installation-only mode skips canonical
configuration, legacy plugin identity migration and setup. Without that flag,
legacy identity migration uses the existing writer; `-Action configure` or
`-Action setup` delegates the canonical CLI and propagates its failure.
`-Action uninstall -CommandArgs --dry-run` delegates the installed uninstall
command.

The exposed PowerShell launcher lives in `<HERMES_HOME>\bin`; add that directory
to PATH if desired. It receives a hash-bound ownership receipt. An unknown
launcher/executable is preserved, and unsafe reparse destinations are refused.
Windows helper installation uses the same ownership rules; `--install-dir`
takes a fully qualified destination, and verification uses that exact file:

```powershell
& 'C:\test Hermes\venv\Scripts\hermes-mordred.exe' keyvault enable-winkey `
  --install-dir 'C:\private helper Unicode\bin'
```

Custom helpers remain at their selected location; set `MORDRED_WINKEY_HELPER`
to that absolute executable when using them.

Install Rust MSVC and Visual C++ Build Tools, then run
`hermes-mordred keyvault enable-winkey`.
Stop Hermes gateways, run `hermes-mordred encryption enable memory`, and check
`hermes-mordred status` before restarting. Enable enrolls custody and verifies
the installed Hermes runtime. `keyvault init` is not available on Windows.

CNG keys are bound to the TPM, Windows account and profile; there is no per-use
presence or portable recovery. `keyvault native init --role audit` separately
enrolls encrypted audit custody; Telegram has its [own setup](#telegram-preview).

## First run

`hermes-mordred setup` runs seven steps in order, skips what is already done
and is safe to re-run after an interruption. Have pen and paper ready for step
5 (the keyvault Passphrase and 24-word Seed Phrase). A run asks for a
passphrase only once: when it also creates the file vault at step 6, the
keyvault Passphrase becomes the vault's recovery passphrase too (if the
keyvault already exists, step 6 asks for the vault's own passphrase). Run the
steps separately if you want two different passphrases.

| # | Command | Result |
|---|---|---|
| 1 | Upstream Hermes check; offers `hermes setup` if needed | Hermes itself is configured. |
| 2 | `hermes-mordred configure` | Writes Mordred policy and enables the `mordred` plugin. |
| 3 | `hermes-mordred network init` | Optionally selects Tor, VPN or clearnet. |
| 4 | `hermes-mordred keyvault enable-se` (Linux: `enable-tpm`, Windows: `enable-winkey`) | Builds and installs the platform key helper. |
| 5 | `hermes-mordred keyvault init` | Creates the main keyvault key and its seed/digest commitment. |
| 6 | `hermes-mordred encryption enable env` (macOS) | Enrolls `.env` in the file vault and injects it at startup. |
| 7 | `hermes-mordred encryption enable memory` | Seals agent memory (macOS file vault, Linux TPM or Windows CNG custody). |

Finish with `hermes-mordred status` (`--json` for machine-readable output); on
macOS a protected result shows an `env [on]` row. On macOS, steps 4 to 7 can
also be run from the Mordred page in Hermes Desktop.

Device keys are attended by default: macOS asks for Touch ID at each unwrap,
which a background Hermes (a launchd gateway, `extension serve`) cannot
answer. For those, create keys unattended: answer yes to setup's
background-services question, pass `--unattended-keys`, or prefix the
key-creating command with `MORDRED_SEKEY_UNATTENDED=1`. The choice is fixed
when a key is created; an unattended key is usable by any process running as
you while the Mac is unlocked.

On Linux, setup skips step 6 and seals memory with a dedicated TPM-wrapped key
(no file vault, no recovery passphrase). Windows skips the keyvault ceremony
and the env target and seals memory with CNG custody. Stop gateways before
enabling memory on Linux or Windows, and restart running gateways (or Hermes
Desktop) after any encryption change.

## Recovery material and backups

`keyvault init` is an interactive ceremony that needs a real terminal:

1. Choose a Passphrase (never stored).
2. Write down the 24-word Seed Phrase it shows (the screen clears after 60 s).
3. On a second device, run `python3 scripts/keyvault_offline_digest.py` (on a
   bare device, `python3 -m pip install blake3` first), enter the Seed Phrase,
   the Passphrase and the `top4(PoW)` value shown on screen, then type the
   64-character digest it prints at the `Verification digest` prompt.

Then export a portable snapshot to a new file in an existing private
directory, kept apart from the Passphrase and Seed Phrase:

```sh
hermes-mordred keyvault export --output /secure/path/keyvault-backup.mrkv
hermes-mordred keyvault recover --blob /secure/path/keyvault-backup.mrkv   # restore
```

The snapshot is point-in-time: export again after every keyvault change, and
test recovery in an isolated fresh profile before relying on it.
`keyvault init --backup-file PATH` (also `setup --backup-file PATH`) skips the
paper ceremony and saves the backup, seed included, under the Passphrase.

The at-rest file vault is a separate store. Two wrappers open its master key:

| | Device key | Recovery passphrase |
|---|---|---|
| Created by | First `encryption enable` (or `vault init`) | First `encryption enable` (or `vault init`) |
| What it is | Secure Enclave / TPM key, not exportable | A string you keep, ideally in a password manager |
| Used for | Everyday automatic opens | Recovery or moving to another Mac |
| Lost when | The device or its helper store is gone | You lose it |

The keyvault Seed Phrase and backup do not restore the file vault. To move the
vault to a new Mac, copy the directory and re-key it there (macOS only);
`encryption change-passphrase` rotates the recovery passphrase:

```sh
cp -a ~/.hermes/mordred/vault /path/to/transfer/   # old Mac
hermes-mordred vault recover                         # new Mac, after restoring it to the same place
```

Linux TPM and Windows CNG keys are machine-bound with no portable recovery: to
move memory, run `encryption disable memory` while the original machine works
and transfer the plaintext securely. Data is lost for good when both a store's
device key and its recovery material are lost.

## Encryption targets

```sh
hermes-mordred encryption enable config   # or: env, memory, workspace, all
hermes-mordred encryption status
```

An `on` mark means the target's protection is active on this OS, not that
plaintext never exists while the data is in use.

| Target and mark | Protected | Plaintext while in use | Restart |
|---|---|---|---|
| `env [on]` | The vault copy is encrypted; no plaintext `.env` on disk. | Values are injected into the Hermes process environment. | Restart a running gateway after a change. |
| `config [on]` | The vault copy is encrypted between managed Hermes processes. | A mode-`0600` `config.yaml` exists while a managed Hermes runs and is resealed on clean exit; an unclean exit can leave it until the next start and exit. | Restart a running gateway after a change. |
| `memory [on]` | `memories/*.md` and drift backups stay sealed; reads and writes pass through the hook. | In process memory. Approval-pending memory writes stay plaintext JSON until applied. | Restart a running gateway after a change. |
| `workspace [sealed]` | The encrypted APFS volume is unmounted. | `workspace [open]` means mounted and readable by the same user. | None; detach it to return to `sealed`. |

`paused` means the encrypted data is kept but protection is off, `off` means
never enabled, and `exposed` means plaintext was found on disk: re-run
`enable` to reseal it. On macOS, `memory` needs `env` first (the memory key
lives in the vault's `.env`). `disable` is reversible and keeps the encrypted
copy; `purge` deletes it and needs `--yes`.

Immediately after the first `encryption enable config`, the plaintext
`config.yaml` is still on disk. Run `hermes-mordred encryption status` once;
when it exits cleanly the hook reseals the config and removes the plaintext.
Do not re-run `encryption enable config` for this first seal, and do not delete
`config.yaml` by hand.

The audit log is separate: it is plaintext until a successful `keyvault init`,
then encrypted; `status` shows its actual state.

### Encrypt conversation databases

After memory encryption, encrypt `state.db` and Hermes's other SQLite stores
(macOS, Linux and Windows Server; Windows workstation editions are refused):

```sh
hermes-mordred databases encrypt --dry-run
hermes-mordred databases encrypt     # quit every Hermes process first
hermes-mordred databases status
```

`setup` and `encryption enable all` do not do this; the Mordred page in Hermes
Desktop can schedule it for the next restart. The key is derived from the
memory key. The conversion is all-or-nothing; after an interruption Hermes
refuses to start until you run the command again. Session JSONL, text logs
(including `agent.log` message previews) and existing ZIP backups stay outside
this protection. Run `databases decrypt` before purging the memory key or file
vault, and before moving a home off macOS.

## Network and policy

```sh
hermes-mordred network init      # Tor / VPN / clearnet; asks only what that route needs
hermes-mordred network use tor   # or: vpn, clearnet
hermes-mordred network status
```

A route change is saved at once, but a running Hermes keeps its route until it
restarts. The VPN route supports Mullvad (guided), `wireguard` (any provider's
`.conf`) and `custom` (your VPN's up, down and health commands; the health
command must exit `0` only while connected). Under `strict` policy only Mullvad
is admitted, because only its kill switch can be verified; WireGuard and custom
providers run under `lenient` or `off`.

Policy modes (`hermes-mordred configure`; `policy show` prints the result):

- `strict` refuses unapproved cloud LLMs, a declared AI harness and unsafe
  paths; it is the only mode that blocks.
- `lenient` (default) keeps the guards active and records audit warnings.
- `off` disables policy enforcement.

`hermes-mordred egress set LEVEL` separately limits what the agent's tools may
send out (`lockdown`, `search`, `ask`, `blocklist`, `off`). The default level,
when none is set, is `ask`; `hermes-mordred egress set ask` restores it.

## Platform limits

- **macOS (Apple silicon):** Secure Enclave key backend (`keyvault enable-se`,
  ad-hoc signed); without Secure Enclave access the keyvault can fall back to a
  software P-256 key in the login Keychain. Every encryption target works.
- **Linux:** TPM 2.0 key backend (`keyvault enable-tpm`), machine-bound with no
  per-use prompt. Memory and Telegram use dedicated TPM keys without portable
  recovery. Transparent `.env`/`config.yaml` loading and the workspace target
  are inactive, so plaintext stays the runtime source. `vault recover` is
  macOS-only.
- **Windows:** a native PowerShell installer, CNG custody for memory and
  Telegram, and the Desktop page. The env, config and workspace targets are
  excluded; database encryption is admitted on Windows Server only. This is not
  general Windows or Windows 11 product support.
- Linux and Windows have no software key fallback and fail closed without their
  TPM helper. Mobile platforms are not supported.

## Destructive commands

Each of these deletes material that nothing else restores.

- `hermes-mordred keyvault reset` (type `reset`, or pass `--yes`) destroys this
  profile's key material and all Mail and Telegram credentials and local
  history, including previous accounts and cursors. Other profiles, database
  encryption, independent memory and file keys, imported originals and backups
  are kept; a keyvault backup does not restore Mail or Telegram. Export a fresh
  snapshot first, and never reset while secrets or wallets still depend on the
  keyvault. On Linux, reset refuses while the TPM memory key exists.
- `hermes-mordred encryption purge TARGET --yes` deletes the target's
  encrypted copy. For `memory` it first restores the files, then removes the
  key, which makes old encrypted memory backups unreadable.
- `hermes-mordred telegram logout --forget` deletes the Telegram credentials,
  archive key, archive and imported rows.
- `hermes-mordred mail forget --rows --yes` deletes the sealed mail
  credentials, the cursors and the account's imported mail.
- `hermes-mordred uninstall --purge-data` and `--erase-encrypted`: see
  [Uninstall safely](#uninstall-safely).

## Upgrade and uninstall

### Upgrade the installed package

```sh
hermes-mordred update                    # newest release in your channel, same extras
hermes-mordred update --check            # only report (exit 10 when a newer release exists)
hermes-mordred update --version VERSION  # an exact release
```

`update` keeps your feature extras, never moves a package Hermes pins, asks
before installing (`--yes` skips that) and reinstalls the previous release if
a step fails. Restart the Hermes gateway or Hermes Desktop afterwards; Desktop
users can also press **Update Mordred** on the Mordred page. It refuses on
Windows, for source-checkout installs, outside a virtual environment, without
`uv`, when the release needs a newer Hermes, and when the running Mordred is
imported from somewhere other than the installed package.

The installer is the fallback, and the only method on Windows and for source
checkouts. Re-run it with the same `--extras`, `--all-extras` or
`--with-extension` flags as the original install: a Hermes self-update can
recreate `~/.hermes/hermes-agent/venv`, and the recreated environment gets only
what the re-run asks for. (`hermes-mordred upgrade` is different: it migrates
an existing Hermes or OpenClaw configuration and installs nothing.)

Releases up to 0.4.0a0 registered the browser host as `com.mordred.hermes`.
This release registers `com.mordred.hermes_mordred`, which the browser
extension asks for, and leaves the earlier file in place; browser extension
0.3.x asks only for `com.mordred.hermes`. `update` and **Update Mordred** do
not register the host. After upgrading such an install with either of them,
run `hermes-mordred extension browsers install` (opening Mordred.pkg again
does this itself; `scripts/install.sh` does not), then delete the earlier
files:

```sh
rm -f ~/Library/Application\ Support/BraveSoftware/Brave-Browser/NativeMessagingHosts/com.mordred.hermes.json \
      ~/Library/Application\ Support/Google/Chrome/NativeMessagingHosts/com.mordred.hermes.json
```

Those releases also named their login services
`com.mordred.hermes.extension[.<hash>]` and
`com.mordred.hermes.model-small.<hash>`; this release names them
`com.mordred.hermes_mordred.*`. Neither the upgrade, the installer,
`extension agent uninstall` nor `hermes-mordred uninstall` stops or removes
the earlier ones, and an earlier one keeps holding its port: Mordred.pkg then
starts the new one on another free port, and `extension agent install` (which
binds 47711 or its `--port`) cannot start the new one at all.
Before upgrading such an install, stop and delete them, then re-run the
installer (or, for a Hermes Desktop or `~/.hermes` home,
`hermes-mordred extension agent install`):

```sh
for plist in ~/Library/LaunchAgents/com.mordred.hermes.extension*.plist \
             ~/Library/LaunchAgents/com.mordred.hermes.model-small.*.plist; do
  [ -e "$plist" ] || continue
  launchctl bootout "gui/$(id -u)" "$plist"
  rm -f "$plist"
done
```

### Uninstall safely

**Hermes Desktop:** open **Mordred** in the sidebar, choose **Uninstall
Mordred…**, pick an option, check the plan and confirm; then restart Desktop.

- **Decrypt, then uninstall:** encrypted files become normal files again;
  Mordred's data and keys are kept unless you tick "Also delete…".
- **Erase encrypted data without decrypting:** encrypted memory, the vault
  copies of `.env` and `config.yaml` and all Mordred data and keys are deleted.

**Terminal:** quit Hermes Desktop and stop any `hermes gateway` first.

```sh
hermes-mordred uninstall --dry-run   # print the plan; change nothing
hermes-mordred uninstall             # show the plan, ask once, then run it
```

Without `hermes-mordred` on `PATH`, run the installer with
`bash -s -- --uninstall` (plus `--dry-run`, `--yes`, `--purge-data` or
`--remove-helper`). The steps run in order and are safe to repeat:

1. **Restore plaintext:** protected databases, then config, memory and `.env`;
   if anything cannot be restored, the command stops before removing anything.
2. **Hermes configuration:** the Desktop page, plugin names and Mordred's
   settings leave `config.yaml` (a `.bak` copy is kept); Mordred's `.env` lines
   move to `<home>/mordred/uninstall/`.
3. **Launchers:** the installer's launcher goes; native helpers only with
   `--remove-helper` or `--purge-data`.
4. **Package:** `uv pip uninstall hermes-mordred` in Hermes's environment.
5. **Data:** nothing is deleted by default; the plan lists what remains.

`--purge-data` also logs Telegram out, deletes the vault's device key, resets
the keyvault and removes `<home>/mordred/` and `<home>/extension/` data, after
you type `delete my data` (even with `--yes`). That data is then recoverable
only from a copy kept elsewhere, with the keyvault or vault recovery material.
`--erase-encrypted` deletes encrypted content instead of restoring it and
implies `--purge-data`; with database protection it deletes every in-scope
Hermes database, including profiles, backups and sidecars.

Normal uninstall stops if a ZIP under a `backups/` folder contains a protected
database or cannot be checked; restore it separately or use
`--erase-encrypted`. On Windows, uninstall restores memory, `--purge-data`
removes only the memory custody key (use `telegram logout --forget` for
Telegram) and `--erase-encrypted` is unsupported. Uninstall cannot undo
settings you pointed at Mordred yourself (for example
`model.provider: mordred-local`); the plan lists every remaining mention in
`config.yaml`. The external `claude-private` workspace is left as it is.

#### A Mac package (Mordred.pkg) install

For a folder the Mac package made (default `~/.hermes-mordred`),
`hermes-mordred uninstall` removes the whole install after you type
`delete my data`: it stops the folder's login services and model servers,
deletes keys and data as with `--erase-encrypted`, and removes the `/Library`
files and package receipt (`sudo` asks for your password), login services,
browser registrations, installer caches and logs, the keyvault backup file,
the command and finally the folder. Another program running from the folder
stops it before anything is removed. For the default folder, a Hermes gateway
of another home does not stop it: only a gateway recorded in the
`gateway_state.json` of this folder or of its profiles does. The backup file
alone restores the keyvault on another Mac: copy it first or pass
`--keep-backup-file` (a file of another keyvault, or one changed after the
plan, is kept). Shared items stay:
the PATH lines Hermes Agent's installer added, uv and Hugging Face caches,
`~/models` and macOS privacy permissions. Status 0 means everything in the
plan is gone; status 1 (for example after a declined password) prints the
commands that finish the job, and a second run is safe.

On a Mac set up by the Mordred package (`setup --no-prompts`) with keys that
ask for Touch ID, Touch ID is asked once, to open the vault before anything is
removed (one approval lasts at most 300 seconds; a vault opened after that asks
again); the Telegram or mail sign-in key and the administrator password are
asked for separately. On other homes, Touch ID is asked each time the vault is
opened.

#### Retained database recovery

Run `hermes-mordred uninstall --dry-run` from the root Hermes home first. The
plan includes its profiles, retained data and known blockers. Dry-run neither
authenticates keys nor guarantees restoration. A profile-specific invocation
refuses because the package is shared.

Ordinary uninstall restores and verifies live databases, memory and configuration
before removing integration and finally the package. Keep the retained native
keys, wrappers, source binding, backup registry and required helper. Registered
SQLCipher backups and supported ZIP database members must be verifiable with
those same keys; unknown or damaged state stops the operation.

After reinstalling Mordred on the **same physical home and device**, recover a
retained database to a new, nonexistent output in an existing private directory:

```sh
hermes-mordred databases backup export --source /absolute/path/backup.db --output /absolute/path/recovered.db
hermes-mordred databases backup export --source /absolute/path/backup.zip --member state.db --output /absolute/path/recovered.db
```

These commands leave the source unchanged. Output is a verified plaintext DB;
existing files are never overwritten. Keep it private. This is export, not an
automatic replacement of a live Hermes database.

If a backup was interrupted, `databases status` shows `backup recovery: required`
and later backup, restore and export commands refuse. Stop Hermes, then finish it,
or forget it if the destination cannot be finished:

```sh
hermes-mordred databases backup recover
hermes-mordred databases backup recover --abandon        # preview only
hermes-mordred databases backup recover --abandon --yes  # removes only the journal
```

`--abandon --yes` keeps the journal when a copy may remain, and the preview names
the flag that accepts it, `--accept-unmanaged-copy`. If `recover` can still finish
the backup, prefer that: an accepted copy loses its key dependency.

Abandoning never deletes files. A `<destination>.mordred-backup-*` file or a
published destination left behind is an unmanaged encrypted copy: key teardown
will not detect it, and its retention and key are your responsibility. A journal
that is unreadable or belongs to another generation is refused by both commands;
inspect `<root>/mordred/db-backups.journal.json` and remove it by hand only once you have
accounted for the destination and staging paths it names. Never remove a journal
containing `"operation": "delete"` by hand: if its backup file is already gone, the
registry keeps an entry with no file, and uninstall and key teardown refuse with
no command to clear it.

`--purge-data` refuses before restoration if known encrypted backups would be
stranded. Export or manage those backups separately; uninstall never silently
converts or deletes them. Unregistered external/offline copies cannot be
inventoried. Do not delete their keys unless you accept losing access to them.
Removing a helper required by retained data also refuses. POSIX
`--erase-encrypted` deletes only the exact reviewed targets and refuses if an
uncovered dependency would remain. Windows purge deletes only memory
custody; Windows erase and recursive data deletion are unsupported.

Incomplete conversion/backup journals and incomplete keyvault ownership require
separate recovery before destructive uninstall. In particular, a vault-only
native key directory without main-key ownership metadata cannot satisfy the
existing keyvault-reset contract: ordinary uninstall retains it, while purge
refuses before restoration. This command does not infer ownership or rewrite
that metadata. If later I/O or package removal fails, already completed restore
steps remain; retain the recovery files, resolve the reported failure and rerun.

## Telegram (preview)

Mordred imports your own Telegram account read-only: every request passes an
allowlist, so it can list chats and read history but cannot send, edit,
delete, react, mark as read or show you online. Imported text goes only to a
Venice.ai `private` model or a loopback model on this machine. Secret chats
and media are not imported. You need:

- the `telegram` extra (installer `--with-telegram`) and the platform key
  helper;
- your own application from <https://my.telegram.org> (*API development
  tools*) for `api_id` and `api_hash` (or `TELEGRAM_MORDRED_APP_ID` /
  `TELEGRAM_MORDRED_APP_HASH`);
- a Venice.ai API key or a local OpenAI-compatible server on `127.0.0.1`;
- on Linux, Rust, `pkg-config`, `libtss2-dev` and access to `/dev/tpmrm0`
  (normally the `tss` group; log in again after joining). EC2 needs a
  NitroTPM-enabled AMI and instance.

```sh
hermes-mordred telegram setup     # key helper, memory encryption, login, privacy LLM, first import
hermes-mordred telegram doctor    # health from metadata only
hermes-mordred telegram sync      # fetch new messages
```

The Mordred page in Hermes Desktop runs the same steps. Restart Hermes Desktop
or the gateway afterwards. Hermes then offers `telegram_ask` (the privacy LLM's
answer only), `telegram_chats` and `mordred_history_search` (matching message
parts), only while the chat's model is Venice `private` or local. A chat that
used one of them is in reader mode until a new session: no file writes,
commands, messages, scheduling or delegation, even at egress level `off`.
Under `strict` policy, allow Venice with `allow_cloud_llm: true` and
`"venice"` in `cloud_provider_allowlist` in `policy.json`.

On macOS with database encryption, a first sync into an empty archive writes
into the encrypted `mordred.db`. An older `.enc` archive moves in three steps:

```sh
hermes-mordred telegram migrate-store                    # dry run: counts only
hermes-mordred telegram migrate-store --commit           # copy every chat into mordred.db
hermes-mordred telegram migrate-store --finalize --yes   # delete the .enc files after checking
```

After `--commit` the old files are never read again; `--finalize` deletes
nothing if a message is missing (`finalize_mismatch`, `not_migrated`).

`telegram logout` ends the session and keeps the archive; `--forget` also
deletes this account's `mordred.db` rows, the credentials, the hardware key
and the archive (it stops first if the rows cannot be deleted; `--force` goes
on). Linux and Windows custody is machine-bound: losing the TPM, account or
profile loses the session and archive. Windows login needs
`--acknowledge-machine-bound` or an interactive acknowledgement.

## Mail over IMAP (preview)

### Sync new mail over IMAP

Prerequisites: `hermes-mordred databases encrypt` done,
`hermes-mordred encryption enable memory`, and the platform key helper. On
Linux and Windows, `mail setup` needs `--no-touch-id`.

1. **Create an app password.** Gmail: turn on 2-Step Verification, then create
   one at <https://myaccount.google.com/apppasswords>. Mordred never needs your
   account password.
2. **Run `hermes-mordred mail setup` in a terminal** (or the mail step on the
   Mordred page in Hermes Desktop). It asks for your address, the IMAP server,
   your other addresses and the app password, logs in once read-only and
   chooses what to fetch. Reuse the `--account` label of an earlier
   `mail import` of the same mailbox and the two merge.
3. **In a Hermes chat, say "sync my mail".** Hermes calls `mordred_mail_sync`
   and sees only counts; the tool is offered only with a Venice `private` or
   local model. If the answer says `partial`, ask again. If Hermes cannot reach
   the tool, see [Direct tool calls](#direct-tool-calls).
4. **Older mail:** the first sync takes the newest 2000 messages; run
   `hermes-mordred mail fetch --since 2025-01-01` for older ones.

A refused login shows its reason after the code, as in
`mail fetch failed (imap_auth_failed: authentication_failed)` (text output
only; `--json` and the chat tool carry the code alone):

- `authentication_failed`: the server rejected the address or app password;
  check that the app password was made in the same Google account, that the
  address is the primary sign-in address, and that 2-Step Verification is on.
- `server_alert`: the server refused with an alert; for Gmail this usually
  means an app password is required or Google wants a browser sign-in first.
- `login_disabled`: the server does not allow password login over IMAP.
- `gmail_app_password_length`: a Gmail app password is exactly 16 letters; what
  was pasted is probably the account password, and nothing was sent.

After `imap_auth_failed`, run `hermes-mordred mail forget --yes`, then
`mail setup` again (it refuses with `mail_already_configured` while
credentials exist).

If `mail setup` or `mail forget` refuses with `mail_orphan_key` (a native key
was left without sealed credentials, for example by a refused login), run
`hermes-mordred mail forget --yes --force-orphan` once, then set up again. The
repair deletes nothing it cannot prove; it refuses `--rows` and `--account`,
which run separately.

**Cron.** Set up with `--no-touch-id`, run the command once by hand from a
non-interactive shell to confirm nothing prompts, and use the full path of the
`hermes-mordred` in your Hermes venv:

```
*/30 * * * * HERMES_HOME=$HOME/.hermes /path/to/venv/bin/hermes-mordred mail fetch --max 500 >/dev/null 2>&1
```

With the VPN route a standalone `mail fetch` (cron included) refuses with
`routing_unavailable` because it cannot verify the tunnel; with Tor it uses
Tor's SOCKS proxy.

## Browser extension (preview)

Install with `--with-extension` (see [Into an existing Hermes](#into-an-existing-hermes)).
The browser client is a separate Chromium Manifest V3 bundle: run
`git clone https://github.com/mordredagent/mordred-extension-dist.git`, open
`chrome://extensions` (or the same page in Brave, Arc or Edge), enable
Developer mode, choose **Load unpacked** and select the cloned `dist/` folder.

```sh
hermes-mordred extension browsers install   # macOS: let the extension find this Mac (Brave, Chrome)
hermes-mordred extension serve              # foreground server on ws://127.0.0.1:47711/ext
hermes-mordred extension agent install      # macOS: start the server at every login
hermes-mordred extension devices            # list approved browsers; --remove ID removes one
```

Stock Hermes does not start this server. It refuses non-loopback hosts;
`--port` changes the port. To approve a browser, choose **Connect** in the
popup: it shows a check code and the Mac asks for Touch ID (or the login
password) with the same code. Approve only when the codes match. Removing a
browser needs no approval and closes its connections.

`extension agent install` writes a LaunchAgent without secrets and logs to
`<HERMES_HOME>/logs/extension-serve.log`. It refuses a home, `--env-script` or
interpreter inside `~/Documents`, `~/Desktop`, `~/Downloads` or iCloud Drive,
which macOS keeps login services out of. At start the server asks once for
Touch ID to open the vault; if nobody answers, it runs with the vault locked
and refuses browsers with `vault_locked` until the extension's **Unlock**
button is approved.

On macOS the extension can start, restart and stop the server and the small
model through the native host that `extension browsers install` registers. This
works only for a home whose server runs as a login service (`extension agent
install`), not for a server started with `extension serve`. **Stop** lasts
until **Start** or the next login. A service disabled with `launchctl disable`
is not started, and nothing changes while the Mac package's installer runs.

The extension's chat conversations are Hermes sessions with source
`extension` in `state.db`. The extension lists them and continues any of
them; it reaches only its own sessions, never those of the CLI, a gateway or
another client. A conversation that another client continued until Hermes
compressed it belongs to that client, and the extension no longer lists it.
Clearing the history in the extension deletes the session. Titles are unique
across all Hermes sessions, so a title that another client's session has is
refused.

A session holds the questions as they were sent, with the page address, the
selection and the search results added to them, and the answers as they were
shown. Tool calls, tool results, reasoning and the memory added to a turn are
not stored. Other Hermes clients can find these sessions with their
`session_search` tool, which the extension chat itself is never offered. The
sessions are encrypted at rest only when Hermes's databases are encrypted
(see [Encrypt conversation databases](#encrypt-conversation-databases)); then
a server process that did not load SQLCipher refuses to open them. Reader mode
lasts until a new session.

The single conversation that older versions kept in
`<HERMES_HOME>/extension/history.enc` is imported as one session when the
server first opens the sessions, and the file is removed once the import reads
back. The imported conversation stays in reader mode if it was in it. A file
that no longer decrypts (after a re-pairing), or that holds more than Hermes
imports at once (10,000 messages or 5 MiB), stays in place.

| Symptom | Resolution |
|---|---|
| `address already in use` | Inspect the port owner (`lsof -nP -iTCP:47711 -sTCP:LISTEN`); reuse only a known Mordred server. |
| The popup waits but no prompt appears | Run the server on the Mac where you are signed in, and run `extension browsers install`. |
| The extension shows no **Start** button | The native host is not registered or the server is not a login service: run `extension browsers install` and `extension agent install`. |
| A browser stopped connecting after a new vault | The extension refuses a changed approval key; remove the agent in the popup and connect again. |
| Wallet command says the extra is missing | Install `ethereum` in the same Hermes environment and restart the server. |
| Background server cannot open sealed secrets | The vault key is attended; see the unattended-key note in [First run](#first-run). |

### Gmail: sign in with Google

The extension can import Gmail after a Google sign-in instead of an app
password. Hermes needs a Google Cloud OAuth client of type **Desktop app**:

1. In Google Cloud Console, create a project and enable the **Gmail API**.
2. Configure the OAuth consent screen (External, your account as a test user)
   with the scopes `https://mail.google.com/`, `openid` and `email`.
3. Create an OAuth client ID of type *Desktop app*.
4. Give its ID and secret to Hermes as `MORDRED_GMAIL_CLIENT_ID` /
   `MORDRED_GMAIL_CLIENT_SECRET`, or in `config.yaml`:

```yaml
plugins:
  mordred_mail:
    gmail_client_id: 1234-abc.apps.googleusercontent.com
    gmail_client_secret: GOCSPX-...
```

While the consent screen is in *Testing*, Google expires the refresh token
after 7 days; a fetch then fails with `gmail_oauth_expired`: remove the mail
setup and sign in again. Tor (a SOCKS-only route) is refused.

## Direct tool calls

Hermes defers plugin tools behind its `tool_search` / `tool_call` bridge,
which costs a round trip and which smaller models sometimes break (for example
"sync my mail" never reaches `mordred_mail_sync`).
`hermes-mordred direct-tools on` sets Hermes's own Hermes-wide switch
`tools.tool_search.enabled: "off"` through `hermes config set`; `off` removes
it and `status` shows it. It is recommended with a Venice private model.
Trade-offs:

- every request carries all tool schemas (about 8,000 more prompt tokens);
- remote-connector tools, reachable only through the bridge, are unavailable;
- the setting affects every plugin, not only Mordred.

Restart Hermes (or Hermes Desktop) for a change to take effect. On a Hermes
whose `hermes config` lacks `get` / `unset`, the command prints the lines to
add to `config.yaml` by hand.

## Conversational read-only access (`mordred-status` skill)

The optional skill lets you ask Hermes "what's my mordred status?". Install it
by copying it into the Hermes skills directory:

```sh
mkdir -p ~/.hermes/skills/mordred-status
cp skills/mordred-status/SKILL.md ~/.hermes/skills/mordred-status/
```

It allows only `status [--json]`, `policy show`, `policy explain <id>`,
`network status` and `plugins list`; for anything else the agent prints the
command for you to run. That limit is a prompt-level instruction, not
enforcement; hard limits belong to Hermes's exec-tool approval settings.

## Troubleshooting

- Keyvault, Touch ID and recovery: see
  [Recovery material and backups](#recovery-material-and-backups) and the
  unattended-key note in [First run](#first-run).
- Browser extension: see the table in [Browser extension (preview)](#browser-extension-preview).
- Tor or VPN: run `hermes-mordred network status`, select the route with
  `hermes-mordred network use`, and restart Hermes if it changed.
- Audit log in plaintext with `mordred.degraded.audit_encryption_unavailable`:
  restart from a context that can reach the device key; recovery is automatic.

## Security boundary and accepted limitations

Mordred is designed for a cooperative Hermes process on a host whose operator
controls the account. It protects policy decisions and stored material against
common misconfiguration, accidental clearnet use through integrated routes,
and loss of plaintext files at rest. It does not create a hostile-code
security boundary.

Current defenses include:

- policy-gated skill installation through `hermes-mordred install`;
- generic strict runtime blocking for known network tools on clearnet;
- Tor/VPN route lifecycle and provider-transport compatibility checks;
- strict LLM identity and endpoint checks immediately before primary egress,
  plus dedicated guards for Hermes auxiliary LLM clients;
- strict startup refusal when a required Mordred sibling plugin is disabled;
- purpose-bound envelope encryption and native-key authorization;
- encrypted audit records when a keyvault-backed writer is available; and
- loopback-only, paired, encrypted browser-extension transport; and
- a read-only Telegram importer (see [Telegram (preview)](#telegram-preview)); and
- tool-egress levels (`lockdown` / `search` / `ask` default / `blocklist` / `off`)
  enforced in `privacy_check`'s `pre_tool_call`: free-form code tools are
  refused below `blocklist` except exact first-party read-only commands,
  unknown tools count as internet-capable, and a session that read private
  data is locked down (taint). The `ask` approval prompt, which Hermes also
  writes to its plaintext `logs/agent.log` (and quotes in the denial when no
  one can approve), shows an argument whose name has a free-text word
  (`text`, `value`, `password`, `secret`, `token`, `content`, `message`,
  `prompt`, … : `egress.free_text_argument`) only as `<N characters>`, and
  every other value and a network command with URL credentials scrubbed and
  free-text secrets redacted (the activity receiver's
  `contracts.scrub_urls` / `contracts.redact_text_secrets`).

Accepted limitations include:

- tool-egress control acts on tool calls, not sockets: under `blocklist` a
  `terminal` command can still reach any host not named in the blocklist, and
  a Hermes feature that sends data without a tool call (cron `no_agent`
  scripts, platform delivery, external ACP delegates) is outside the hook;

- a skill can open a direct socket or invoke an unwrapped executable;
- Hermes does not provide trusted `origin_skill` provenance to
  `pre_tool_call`, so runtime policy is tool-based rather than per-skill;
- provider or transport metadata supplied by an untrusted component can lie;
- same-UID malware can inspect process memory, modify local files, or remove
  audit history; the process-private memory-key holder does not change this;
- vault-enrolled `.env` values other than `HERMES_MEMORY_KEY` stay in
  `os.environ` and reach terminal children according to Hermes's own blocklist;
- a plaintext `.env` holding `HERMES_MEMORY_KEY` can put it in `os.environ`, and
  eviction points narrow that without closing it: (a) in the brief window between
  a `.env` reload and the next eviction point, another spawn can copy the key;
  (b) `HERMES_SAFE_MODE=1` makes Hermes load no plugin, so nothing evicts a
  plaintext key; (c) a running process keeps the key it holds, so a rotated
  plaintext key takes effect after restart; (d) evicting while another thread runs
  `dict(os.environ)` can raise `KeyError` in that thread, a Python `os.environ`
  property, only when a reload re-populated the key;
- plaintext necessarily exists while a secret is in use, and screen-capture
  detection cannot defeat a physical camera;
- traffic emitted by a parent harness such as Codex CLI, Claude CLI, Cursor,
  or an ACP client bypasses Hermes plugin hooks;
- if the Mordred plugin and the packaged interpreter-startup guard are
  removed, plugin-only enforcement no longer runs;
- helper discovery through writable PATH locations is not equivalent to
  signed-distribution attestation; and
- wallet signing and payment authorization are not isolated into a separate
  privilege domain; and
- the Telegram session is a full MTProto account credential (Telegram has no
  scoped or read-only token). Read-only behavior is enforced by the client,
  not by Telegram, and same-UID malware that can open the vault hot path can
  use the session.
