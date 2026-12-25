# Mordred.pkg — the one-step Mac installer

How the package is put together, how to build and check it, and how to try the
installer without touching a real install. For what the person installing sees,
see [`docs/USAGE.md`](../../docs/USAGE.md#mac-package-mordredpkg).

## How it works

```
Mordred.pkg
├── Distribution            distribution.xml: one choice, Apple silicon, macOS 14+,
│                           no destination step (rootVolumeOnly)
├── Resources/<lang>.lproj  welcome.html and conclusion.html in 25 languages
└── Mordred-core.pkg
    ├── Payload             this checkout → /Library/Application Support/Mordred/installer/source
    └── Scripts/postinstall
```

1. Installer.app copies the payload, a copy of this checkout without `tests/`
   and `docs/`, to `/Library/Application Support/Mordred/installer/source`.
   macOS asks for the administrator's approval here; that is the only prompt
   that is not Touch ID.
2. `postinstall` runs as root. It finds the user logged in at the screen and runs
   `scripts/install-standalone.sh --from-source <payload> --dialogs --background`
   **as that user, inside their login session** (`launchctl asuser`).
3. With `--background`, the script checks the Mac (system, tools, command paths,
   ports). Then it copies the source to `~/Library/Caches/com.mordred.installer`,
   starts itself again from there as the launchd job `com.mordred.installer.run`,
   and returns. macOS stops a package script after 10 minutes, and the downloads
   can take longer. The job belongs to the login session, so the Touch ID prompts
   and the installer's own dialogs show up on the user's screen.
4. In that job, `install-standalone.sh` does the actual install into `~/.hermes-mordred`:
   - Hermes Agent at a pinned commit;
   - hermes-mordred from the copied source, with the extension server and the Telegram importer;
   - the Secure Enclave helper, built on this Mac with Swift;
   - the `hermes-mordred` command in `~/.local/bin` (a launcher from `scripts/install.sh`
     is kept there as `hermes-mordred-previously-installed`; a file Mordred did not make stops
     the installer before it installs anything), together with the record file
     `~/.hermes-mordred/.mordred-standalone` that `uninstall` reads (for a folder the
     installer creates, the record is already written at the start of the install, so a
     run that stops early still leaves it);
   - the Bonsai runtime and models;
   - the setup (keys and encryption);
   - the login agents;
   - the browsers' native messaging host, which also starts and stops the two
     login services for the extension, and opens Terminal at
     `hermes-mordred uninstall` through `~/.hermes-mordred/bin/mordred-uninstall.command`.

   Its log is `~/Library/Logs/Mordred/install.log`.

5. While the job runs, a small window shows how far it is: the step, a bar for
   the whole install, how much of a model has downloaded, and the time so far.
   The job builds the window with `swiftc` from
   `packaging/macos/progress/MordredProgress.swift` into
   `~/Library/Caches/com.mordred.installer/progress/`, in the background, and
   writes `status.json` next to it at each step; the window only reads that
   file. Every text in it comes from that file, already translated. Closing the
   window does not stop the install. The window closes itself when the install
   ends, and the job's own dialog reports the result as before. When the window
   cannot be built or is closed, notifications report the downloads instead.

Installer.app reports a failure only when a check in step 3 fails. Its success
means that the install has started. The job reports its own result in a dialog.

The job does not survive a logout or a restart, and it does not start again at
login: open the package again. Opening the package while the job runs starts
nothing and says so.

Running the package again is the way to recover from an interrupted or failed
install: what is already installed is reused, not installed twice. Half-made keys (the keyvault's `meta.json` with neither a vault
nor a backup file) are started over. Leftover processes of the home can be
stopped from a dialog. Every error dialog has **Show Log**.

### What the package puts on the Mac

`hermes-mordred uninstall`, run as the user who installed, removes all of it in
one go (see
[`USAGE.md` § Uninstall safely](../../docs/USAGE.md#uninstall-safely)).
It recognizes the folder by the command the installer wrote for it, or by the
record file `<home>/.mordred-standalone` (`version=1`,
`bin_dir=<folder of the hermes-mordred command>`, `home_created=0|1`: 1 when the
installer created the folder or found it empty). The rows marked "default folder" belong to `~/.hermes-mordred`
only; an install with `--home` leaves them to the default one. The files in
`/Library` and the receipt serve every user of the Mac: Mordred installed for
another user keeps working without them.

| Item | Where | How `uninstall` removes it |
|---|---|---|
| The package's files | `/Library/Application Support/Mordred/installer` | `sudo rm -rf`, then `rmdir` of the empty `Mordred` folder (default folder) |
| Package receipt | `com.mordred.installer` | `sudo pkgutil --forget` (default folder) |
| Hermes Agent, tools, helper, models, settings, keys' data, logs | `~/.hermes-mordred` | keys and data through the guarded steps, then `rm -rf` of the folder, last (default folder, or a `--home` folder the installer created; another folder is kept and named) |
| Command | `~/.local/bin/hermes-mordred` | removed when it carries the installer's marker and names this folder |
| An earlier `install.sh` launcher | `~/.local/bin/hermes-mordred-previously-installed` | renamed back to `hermes-mordred` when that name is free |
| Login services | `~/Library/LaunchAgents/com.mordred.hermes_mordred.extension.<hash>.plist`, `com.mordred.hermes_mordred.model-small.<hash>.plist` | `launchctl bootout` first; the files go after the keys and data |
| Browser registrations | `~/Library/Application Support/{BraveSoftware/Brave-Browser,Google/Chrome}/NativeMessagingHosts/com.mordred.hermes_mordred.json` | removed when they name this folder's start script |
| Installer job, its copy of the source, progress window | launchd job `com.mordred.installer.run`, `~/Library/Caches/com.mordred.installer` | `launchctl bootout`, folder removed (default folder) |
| Install log | `~/Library/Logs/Mordred` | removed (default folder) |
| Keyvault backup file | `~/Downloads/mordred-keyvault-backup.mrkv`, or the path in `<home>/mordred/backup-file-location` | removed when it is this keyvault's backup, unless `--keep-backup-file` |

Left in place because other programs use them: the PATH lines below
`# Hermes Agent command` that Hermes Agent's installer adds to `~/.zshrc`,
`~/.zprofile` (or the bash and fish files), uv's Python downloads and cache
(`~/.local/share/uv`, `~/.cache/uv`), the Hugging Face cache
(`~/.cache/huggingface`), models in `~/models/bonsai/models`, and the privacy
permissions in System Settings.

When the command cannot run (for example the folder is already damaged), the
same can be done by hand. Stop the services and remove the files (replace
`<hash>` with what `ls ~/Library/LaunchAgents | grep com.mordred.hermes_mordred`
shows):

```sh
launchctl bootout "gui/$(id -u)/com.mordred.hermes_mordred.extension.<hash>"
launchctl bootout "gui/$(id -u)/com.mordred.hermes_mordred.model-small.<hash>"
rm -f ~/Library/LaunchAgents/com.mordred.hermes_mordred.extension.<hash>.plist \
      ~/Library/LaunchAgents/com.mordred.hermes_mordred.model-small.<hash>.plist
rm -f ~/.local/bin/hermes-mordred
rm -f ~/Library/Application\ Support/BraveSoftware/Brave-Browser/NativeMessagingHosts/com.mordred.hermes_mordred.json \
      ~/Library/Application\ Support/Google/Chrome/NativeMessagingHosts/com.mordred.hermes_mordred.json
rm -rf ~/Library/Caches/com.mordred.installer ~/Library/Logs/Mordred ~/.hermes-mordred
sudo rm -rf "/Library/Application Support/Mordred/installer"
sudo rmdir "/Library/Application Support/Mordred"
sudo pkgutil --forget com.mordred.installer
```

Check each browser file names `~/.hermes-mordred/bin/mordred-native-host`
before you delete it. Removing the folder by hand leaves the keys in the Secure
Enclave and the login keychain (items whose names start with `hermes-mordred`);
`hermes-mordred uninstall` deletes them, so prefer it while the folder still
works. Rename `~/.local/bin/hermes-mordred-previously-installed` back to
`hermes-mordred` if you use that earlier install.

### What the Mac needs at install time

- Apple silicon and macOS 14 or later (`distribution.xml`, `check_host`).
- Apple's Command Line Tools, for `git` and for building the Secure Enclave
  helper and the progress window. Without them, the installer opens Apple's own install window and asks
  the user to open Mordred.pkg again afterwards.
- A network connection to:
  - GitHub (the Hermes Agent installer at `HERMES_AGENT_COMMIT`);
  - the Python package index (Hermes's and Bonsai's packages, through `uv`);
  - Hugging Face (the models, unless `~/models/bonsai/models` already holds
    the pinned revisions).

  The installer tries a GitHub download up to five times (waiting 2, 4, 8 and
  16 seconds) before it stops; `uv` and `hf` retry and resume on their own.

### Pinned versions

These are at the top of `scripts/install-standalone.sh`. Change them only
together with a run of the installer:

| What | Where |
| --- | --- |
| Hermes Agent commit | `HERMES_AGENT_COMMIT` |
| Small / large Bonsai model and revision | `SMALL_MODEL_*`, `LARGE_MODEL_*` |
| Bonsai server's Python packages | `scripts/bonsai-runtime-macos.txt` |
| Ports (extension 47711, small model 47712, large model 47713) | `EXTENSION_PORT`, `SMALL_PORT`, `LARGE_PORT` |

A default port that another program already uses is replaced by a free one in
47714–47799. The extension finds the server's port through the native host
(`mordred/extension-endpoint.json`), so nobody types it.

## Build

```bash
packaging/macos/build-pkg.sh              # → dist/Mordred.pkg
packaging/macos/build-pkg.sh /path/out.pkg
```

- The version is `__version__` in `src/hermes_mordred/__about__.py`.
- **The payload is the working tree, not a commit.** It is every tracked file
  plus every untracked file that `.gitignore` does not exclude
  (`git ls-files -co --exclude-standard`). Edits that are not committed go into
  the package as they are. Build from a clean checkout (`git status` empty) for
  anything you hand to someone.
- It uses `pkgbuild` and `productbuild` (in `/usr/bin`) and `rsync`.
- The package is unsigned unless `MORDRED_PKG_SIGN` names a signing identity
  (see [Signing](#signing-and-notarization)).

## Check a built package

```bash
pkgutil --check-signature dist/Mordred.pkg    # "no signature" until it is signed
spctl -a -vv -t install dist/Mordred.pkg      # Gatekeeper: "rejected" while unsigned
pkgutil --expand dist/Mordred.pkg /tmp/mordred-pkg-expanded
ls /tmp/mordred-pkg-expanded/Resources        # one <lang>.lproj per language
(cd /tmp/mordred-pkg-expanded/Mordred-core.pkg && gunzip -dc < Payload | cpio -it | grep -v '/\._' | less)
```

The payload listing also shows a `._name` entry next to most files. These are
the files' extended attributes (`com.apple.provenance`), which `pkgbuild`
stores that way. Installer.app turns them back into attributes, so none of them
are left in the installed `source` folder.

## Try the installer without touching a real install

Run the installer script straight from the checkout, into a scratch folder:

```bash
scratch="$(mktemp -d)"
scripts/install-standalone.sh --from-source . \
  --home "$scratch/home" --bin-dir "$scratch/bin" \
  --backup-file "$scratch/backup.mrkv" \
  --no-services
```

- **`--no-services` matters.** The login agents are named per home, but the
  browsers' native messaging host (`com.mordred.hermes_mordred`) is one file per
  browser. Without `--no-services`, a scratch run would point Brave and Chrome
  at the scratch home instead of the real one.
- Add `--unattended-keys` for keys that never ask for Touch ID (automated
  runs). Without it, the setup asks for Touch ID twice, as the package does.
- Add `--dialogs` to see the same macOS dialogs as the package. With
  `--from-source`, it also builds and opens the progress window;
  `MORDRED_PROGRESS_WINDOW=0` turns the window off.
- Add `--model-dir DIR` to reuse models that were downloaded earlier.
- `--help` lists every option. `--home ~/.hermes` is refused.

The installer's own tests run without any of this:

```bash
.venv/bin/python -m pytest -q tests/test_install_standalone.py tests/test_install_progress_window.py tests/test_i18n_mac.py
```

## Development builds of the extension

The native host answers only the extension IDs in `mordred/extension-ids`.
The Chrome Web Store ID is always included; an unpacked development build has
another ID. Add it at install time with `--extension-id ID` (repeatable), or
afterwards, with the `hermes-mordred` command the installer added (it already
points at the install's folder, `~/.hermes-mordred`):

```bash
~/.local/bin/hermes-mordred extension browsers install --extension-id ID
```

This keeps the IDs already accepted, adds the new one, and rewrites the native
host for each installed browser (Brave, Chrome). An unpacked build's ID is shown
on the browser's extensions page.

## Languages

The installer's dialogs, its welcome and conclusion pages, and the Touch ID
reasons follow the Mac's preferred language (`defaults read -g
AppleLanguages`). They use the extension's 25 languages, and anything else
shows English.

| Text | Files |
| --- | --- |
| Dialogs and notifications (`msg KEY "English"` in `install-standalone.sh`), the progress window's texts (the same `msg` calls), Touch ID reasons | `src/hermes_mordred/i18n/strings/<lang>.json` |
| Welcome and conclusion pages | `resources/<lang>.lproj/{welcome,conclusion}.html` |

- The English text lives in the code that shows it, so a missing file or key
  still shows English.
- To add a text:
  - write the English text in the code;
  - add the key, with that same text, to `en.json`;
  - add the key to the other 24 files.
- `tests/test_i18n_mac.py` checks two things:
  - every language has the same keys and the same `{placeholders}`;
  - the English in the code matches `en.json`.

## Signing and notarization

An unsigned package is rejected by Gatekeeper. The person installing has to
allow it once in **System Settings → Privacy & Security → Open Anyway**. To hand
the package to people, Apple's usual path is:

1. A **Developer ID Installer** certificate (Apple Developer Program) in the
   login keychain.
2. `MORDRED_PKG_SIGN="Developer ID Installer: NAME (TEAMID)" packaging/macos/build-pkg.sh`
3. `xcrun notarytool submit dist/Mordred.pkg --keychain-profile PROFILE --wait`
4. `xcrun stapler staple dist/Mordred.pkg`
5. `spctl -a -vv -t install dist/Mordred.pkg` should then say `accepted`.

## Publishing

The download link is the same for every version:
<https://github.com/mordredagent/hermes-mordred/releases/download/mac-latest/Mordred.pkg>.
It is the asset of one permanent GitHub Release, tagged `mac-latest`; only the file in
it is replaced. The `v<version>` Release keeps its own copy, for that version.
GitHub's `releases/latest/download/` link does not work here: it skips
prereleases, and every alpha is one.

Upload the signed, notarized and stapled package, and only after the `spctl`
check above says `accepted`:

```bash
gh release upload "v<version>" dist/Mordred.pkg --repo mordredagent/hermes-mordred
gh release upload mac-latest dist/Mordred.pkg --clobber --repo mordredagent/hermes-mordred
curl -fsSL https://github.com/mordredagent/hermes-mordred/releases/download/mac-latest/Mordred.pkg | shasum -a 256
shasum -a 256 dist/Mordred.pkg    # the same hash
```

`--clobber` deletes the old file before it uploads the new one, so the link
gives a 404 for a moment. The `mac-latest` tag stays on its original commit and says
nothing about the version of the package.

## The Secure Enclave helper

The Secure Enclave helper is built on the user's Mac, which is why the Command
Line Tools are needed. A helper built and signed ahead of time, shipped in the
payload, would remove that need.

The keychain records of an existing vault trust only the helper that wrote
them. That is why `install_helper` keeps an existing helper when a vault
exists: a different helper would make macOS ask for the login password.
