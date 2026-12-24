# hermes-mordred

[![Latest release (including pre-releases)](https://img.shields.io/github/v/release/mordredagent/hermes-mordred?include_prereleases&sort=date&filter=v*&label=release&color=orange)](https://github.com/mordredagent/hermes-mordred/releases)
[![PyPI](https://img.shields.io/pypi/v/hermes-mordred)](https://pypi.org/project/hermes-mordred/)
[![CI](https://github.com/mordredagent/hermes-mordred/actions/workflows/ci.yml/badge.svg)](https://github.com/mordredagent/hermes-mordred/actions/workflows/ci.yml)

Privacy-preserving plugins for the
[Hermes agent](https://github.com/NousResearch/hermes-agent): hardware-backed
keys, Tor/VPN routing, local-LLM policy enforcement, encrypted audit data,
encrypted memory and databases, and a read-only private Telegram import.

Mordred is a cooperative control layer inside Hermes, not an operating-system
sandbox. See the
[security boundary and accepted limitations](https://github.com/mordredagent/hermes-mordred/blob/main/docs/USAGE.md#security-boundary-and-accepted-limitations).

**Status: active alpha.** See the
[latest alpha release and release notes](https://github.com/mordredagent/hermes-mordred/releases).

## Install on a Mac (recommended)

Install both parts, in this order: **Mordred.pkg** sets up Hermes and Mordred
on your Mac, and the **browser extension** lets you use them from your browser.

**[1. Download Mordred.pkg](https://github.com/mordredagent/hermes-mordred/releases/download/mac-latest/Mordred.pkg)**
&nbsp;→&nbsp;
**[2. Add the extension to Chrome or Brave](https://chromewebstore.google.com/detail/mordred/hjdjaknfdfcmlndipbcoflplecpofdbl)**

You need a Mac with Apple silicon and macOS 14 or later.

### 1. Install Mordred.pkg

Open the downloaded package and follow the installer (the link always gives the
newest one). It installs a pinned Hermes Agent and Mordred together into
`~/.hermes-mordred`, creates the keys and encrypts `.env`, memory and the
databases; nothing is typed, and you confirm with Touch ID twice. An existing
`~/.hermes` or Hermes Desktop is left alone.

Setup continues in the background after the installer closes. Stay logged in
until a message says that Mordred is installed. Then keep the keyvault backup
that setup saves to `~/Downloads/mordred-keyvault-backup.mrkv` somewhere other
than the Mac.

### 2. Add the browser extension

1. Add [Mordred from the Chrome Web Store](https://chromewebstore.google.com/detail/mordred/hjdjaknfdfcmlndipbcoflplecpofdbl)
   to Chrome or Brave.
2. Click the Mordred button in the browser's toolbar. The extension finds
   Hermes on your Mac by itself and asks to connect.
3. Check that the extension and the Mac show the same code, then approve with
   Touch ID.

### Check, use and update

```sh
hermes-mordred status        # check the result
hermes-mordred hermes chat   # run Hermes through the package
```

To update, download Mordred.pkg again from the same link and open it. Details:
[Mac package (Mordred.pkg)](https://github.com/mordredagent/hermes-mordred/blob/main/docs/USAGE.md#mac-package-mordredpkg).

## The plugin

The package registers one Hermes plugin, `mordred` (a single
`hermes_agent.plugins` entry point), made of these components:

| Component | Purpose |
|---|---|
| `keyvault` | Secure Enclave / TPM-backed key management and at-rest secrets |
| `llm_guard` | Strict-mode local-LLM enforcement |
| `network` | Tor, VPN, and clearnet path management |
| `privacy_check` | Skill-metadata policy enforcement and audit logging |
| `dbcrypt` | SQLCipher encryption of Hermes's SQLite databases |
| `e2e` | Read-only Telegram tools for the Hermes agent |
| `activity` | Encrypted record of browser activity for Hermes (preview) |
| `recall` | Searches the encrypted `mordred.db` and adds matching events to chats |
| `wizard` | The `hermes-mordred` CLI |

Enabling or disabling `mordred` turns every component on or off together.
`hermes-mordred plugins migrate` replaces the six plugin names of releases up
to 0.1.0a20 (`mordred_network`, ...) with `mordred`.

## Requirements

Mordred.pkg brings its own Hermes and Python. To install into an existing Hermes:

- Python 3.11 or newer and `hermes-agent>=0.19.0`.
- macOS or Linux with TPM 2.0; scoped native Windows support.
  What each platform supports is in
  [Platform limits](https://github.com/mordredagent/hermes-mordred/blob/main/docs/USAGE.md#platform-limits).

## Install into an existing Hermes (from PyPI)

On Linux, or to add Mordred to a Hermes you already run, start with
an installed Hermes Agent, then run the Mordred installer:

```sh
curl -fsSL https://raw.githubusercontent.com/mordredagent/hermes-mordred/main/scripts/install.sh | bash
hermes-mordred setup
hermes-mordred status
```

To use the browser extension with this Hermes, install with `--with-extension`
and start its server; see
[Browser extension (preview)](https://github.com/mordredagent/hermes-mordred/blob/main/docs/USAGE.md#browser-extension-preview).

`install.sh` only installs the package; `hermes-mordred setup` configures
Mordred, enables the `mordred` plugin and creates keys. The step-by-step order
is in
[First run](https://github.com/mordredagent/hermes-mordred/blob/main/docs/USAGE.md#first-run)
and the installer options in
[Into an existing Hermes](https://github.com/mordredagent/hermes-mordred/blob/main/docs/USAGE.md#into-an-existing-hermes).

### Keep it up to date

```sh
hermes-mordred update          # newest release, same extras, Hermes's own packages untouched
hermes-mordred update --check  # only tell me
```

Restart the Hermes gateway (or Hermes Desktop) afterwards. Hermes Desktop
users can also press **Update Mordred** on the Mordred page. Refusals and the
installer fallback:
[Upgrade the installed package](https://github.com/mordredagent/hermes-mordred/blob/main/docs/USAGE.md#upgrade-the-installed-package).

### Use it

Use `hermes-mordred status` for the overall state. On macOS, guided setup also
offers agent-memory protection through `hermes-mordred encryption enable memory`.
To protect conversation databases too, follow
[Encrypt conversation databases](https://github.com/mordredagent/hermes-mordred/blob/main/docs/USAGE.md#encrypt-conversation-databases).
For native Windows, follow the
[TPM workflow](https://github.com/mordredagent/hermes-mordred/blob/main/docs/USAGE.md#native-windows-tpm-workflow).
`hermes-mordred <command> --help` documents every command and option.

Once Hermes 0.19.0+ is configured and the plugins are enabled,
`hermes mordred <command>` exposes the same command tree. On older Hermes
versions, or before the first `configure`, keep using `hermes-mordred`.

### Verify discovery

```sh
hermes-mordred plugins list
```

It shows the `mordred` plugin and whether each component registered. Some
Hermes versions omit package entry points from `hermes plugins list`.

## Documentation

The [usage guide](https://github.com/mordredagent/hermes-mordred/blob/main/docs/USAGE.md)
covers installation, first run, recovery, destructive commands, upgrades,
removal, the Telegram, mail and browser extension previews and the security
boundary. Contributors start with
[AGENTS.md](https://github.com/mordredagent/hermes-mordred/blob/main/AGENTS.md).

## License

MIT
