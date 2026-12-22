# GoH Engine Bridge (`version.dll`)

Open-source, reproducible Windows `version.dll` proxy for **Call to Arms - Gates of Hell** (`x64`).

This standalone bridge enables external Dynamic Campaign overlays — such as **Hearts of Conquest - Dynamic Campaign** — to launch Dynamic Campaign tactical battles cleanly via a local loopback HTTP API and return focus to the campaign overlay after battle completion. It is 100% optional: mods can operate in DLL-free Manual Save Mode whenever `version.dll` is not installed.

## Download

- **[Download Windows Installer (`GoH_Bridge_Setup.exe`)](https://github.com/chris-nos/goh_bridge/releases/latest/download/GoH_Bridge_Setup.exe)** *(Recommended — auto-detects Call to Arms - Gates of Hell across all Steam libraries & includes a Windows uninstaller)*
- **[Download Portable ZIP (`GoH_Bridge.zip`)](https://github.com/chris-nos/goh_bridge/releases/latest/download/GoH_Bridge.zip)** *(Manual extraction into `binaries\x64\`)*
- **[Browse All Releases & SHA-256 Checksums](https://github.com/chris-nos/goh_bridge/releases)**

> [!NOTE]
> **Windows SmartScreen & Security Notice:**
> Because new open-source releases take time to build download reputation, Windows SmartScreen may initially display *"Windows protected your PC"* when launching `GoH_Bridge_Setup.exe` — click **More info -> Run anyway** to proceed.
>
> All official binaries are compiled reproducibly from this public repository via [GitHub Actions](.github/workflows/build-and-sign.yml) with published SHA-256 checksums and Authenticode signing via SignPath Foundation *(pending approval)*. You should **never** disable Windows Defender or Windows Smart App Control to run this bridge: if a strict system policy blocks third-party DLLs, simply omit `version.dll` and use the built-in DLL-free **Manual Save Mode** instead.

## Security & Architecture Invariants

1. **Loopback-Only IPC (`127.0.0.1`)**:
   - Binds strictly to `127.0.0.1` (`INADDR_LOOPBACK`) using `SO_EXCLUSIVEADDRUSE` across automatic fallback ports `4711..4719` (or `CONQUEST_BRIDGE_PORT`).
   - Publishes active port and hook health to `%LOCALAPPDATA%\digitalmindsoft\gates of hell\bridge_port.json`.
   - Zero external network traffic, zero telemetry, zero outbound sockets.
2. **Zero Executable Code Patching / Zero RWX Memory**:
   - Never allocates `PAGE_EXECUTE_READWRITE` pages and never patches `.text` instructions.
   - Uses only clean pointer replacements in `.rdata` virtual method tables and `steam_api64.dll!SteamAPI_RunCallbacks` in the PE Import Address Table (`PAGE_READWRITE`, immediately restored).
3. **3-Layer Update-Proof Address Resolution + Crash-Safe Mode**:
   - **Layer 1 (Automatic Discovery)**: Resolves all engine functions and VTables dynamically at startup via position-independent `.text` byte-signature (`AOB`) scanning and `.rdata` VTable slot cross-referencing.
   - **Layer 2 (External JSON & Runtime Reconfiguration)**: Supports overriding any RVA, VTable slot index, or struct field offset via `bridge_offsets.json` (in `%LOCALAPPDATA%\digitalmindsoft\gates of hell\` or `<GoH>\binaries\x64\`) or live via `POST /configure` without recompiling or re-signing `version.dll`.
   - **Layer 3 (Crash-Safe Hook Validation & Main-Menu Readiness Gate)**: Validates every pointer against the live `.text` and `.rdata` section bounds before installing any hook, and verifies `page_main` readiness before loading a campaign. If a future game update alters internal structures beyond auto-discovery, hooks are skipped cleanly (`"hook_status": "offset_mismatch"`, zero crash risk).
4. **Taskbar-Visible Background State (`SW_SHOWMINNOACTIVE`)**:
   - Keeps *Gates of Hell* visibly parked as a normal minimized icon in the Windows taskbar between 3D battles.

## Installation & Removal

Download the latest release from the **[GitHub Releases](https://github.com/chris-nos/goh_bridge/releases)** page:

- **Option 1 — Windows Installer (Recommended):**
  Run `GoH_Bridge_Setup.exe`. It automatically detects your *Call to Arms - Gates of Hell* Steam directory across all drives, installs `version.dll` and `bridge_offsets.json` into `binaries\x64\`, and registers a standard Windows uninstaller under *Apps & Features*.
- **Option 2 — Portable ZIP (Manual):**
  Extract `GoH_Bridge.zip` and copy `version.dll` (and optionally `bridge_offsets.json`) into:
  ```text
  <SteamLibrary>\steamapps\common\Call to Arms - Gates of Hell\binaries\x64\version.dll
  ```
- **Uninstall:** Use the Windows uninstaller (*Apps & Features -> GoH Engine Bridge*), or simply close *Gates of Hell* and delete `binaries\x64\version.dll`.

## Reproducible Build (MinGW-w64 / GitHub Actions)

Built reproducibly from `version_proxy.cpp` and `version.def` using MinGW-w64 (`UCRT64`):

```bat
g++ -shared -O2 -std=c++17 -static -fno-ident -Wl,--build-id=none -o version.dll version_proxy.cpp version.def -lws2_32 -luser32
```

Or run `build_dll.bat` on Windows with MinGW-w64 installed.

## Local HTTP Endpoints (`http://127.0.0.1:<port>`)

| Endpoint | Method | Description |
| :--- | :--- | :--- |
| `/status` | `GET` | JSON status (`ok`, `hook_status`, `menu_ready`, `active_page`, `resolution_mode`, `port`, `pid`, `hwnd`, `in_battle`, `loading_seq`, `load_done_seq`, `battles_started`, `battles_finished`, `active_campaign`, `stage`). |
| `/campaigns` | `GET` | Scans disk and lists Dynamic Campaign `.sav` names on the game thread. |
| `/load` | `POST` | Loads the specified Dynamic Campaign savegame name (UTF-8 body, e.g. `Hearts of Conquest`). |
| `/launch` | `POST` | Loads the specified Dynamic Campaign savegame and triggers battle start once Main Menu readiness is confirmed. |
| `/window` | `POST` | `minimize` (parks visibly in taskbar via `SW_SHOWMINNOACTIVE`), `show` (restores to foreground), or `force_hide`. |
| `/configure` | `POST` | Applies JSON offset overrides at runtime and re-validates hooks without restarting the game. |

## Code Signing Policy

Free code signing provided by [SignPath.io](https://signpath.io/), certificate by [SignPath Foundation](https://signpath.org/) *(pending Open-Source Foundation approval)*.

- **Build & Signing Pipeline**: All official release binaries are compiled reproducibly via [GitHub Actions](.github/workflows/build-and-sign.yml) directly from this repository's public source tree.
- **Privacy**: This software does not collect, store, or transmit any user data or telemetry. All HTTP communication is strictly confined to `127.0.0.1` loopback.

## License

Released under the [MIT License](LICENSE).
