# DWRoot

**Locked-bootloader temporary root for Android, with two kernel page-cache engines and your choice of SU framework.**

DWRoot figures out which exploit works on your device, gets `uid=0` for the current boot, and sets up **SukiSU Nova** (default) or **KernelSU** — without unlocking the bootloader, flashing boot images, or touching the AVB chain. A reboot cleanly restores the stock system; run DWRoot again to get root back.

| Component | What it does |
|---|---|
| **Android app** (`dw.root`) | One-tap engine detection → root → `ksud late-load` → manager install |
| **Windows CLI** (`tools/dwroot-cli.ps1`) | Same flow driven over adb, USB or wireless |
| **KPM support** (planned/opt-in) | KPM via community LKM implementations, see below |

---

## Exploit engines

| Engine | CVE | Primitive works on | Used when |
|---|---|---|---|
| **DirtyWrap** | CVE-2026-145930 | kTLS `net/tls` sk_msg cursor wrap → page-cache write | `CONFIG_TLS=y/m` (kTLS available) |
| **DirtyFrag** | CVE-2026-43284 | AES-CBC ESP decryption into spliced file pages | XFRM/ESP via `IpSecManager` |

`dwroot --probe` prints `dw`, `df`, or `none`; the app selects automatically. You can force an engine with `--engine dw` / `--engine df`. Actual write success is verified during the run — a patched kernel is reported, not silently ignored.

**Tested:** OPPO PKB110 (Android 17, `6.6.118-android15-8`, `android15-6.6` KMI, locked BL, SELinux Enforcing):
DirtyWrap → `insmod dfroot.ko` → `ksud late-load` → `/system/bin/su` → SukiSU Nova installed and working.

### Galaxy S26+ (`SM-S947`, `m2q` / `m2s`)

This fork builds `dfroot-android16-6.12.ko` in addition to the `android15-6.6` module, so the DirtyWrap chain
also targets Samsung's Android 16 / Linux 6.12 GKI kernels used by the Galaxy S26 series.

Requirements to check on the phone:

- `uname -r` is in the `6.12.*-android16-*` family and **below** `6.12.122` (the DirtyWrap fix).
- kTLS is available: `tls` appears in `/proc/modules` or `/proc/sys/net/ipv4/tcp_available_ulp`.
  If the kernel was built with `CONFIG_TLS=n`, DirtyWrap cannot run; the app will report `df`/`none`.
- 4 KB pages, arm64, SELinux Enforcing (starting state).

If DirtyWrap is unavailable, DWRoot's built-in DirtyFrag engine (DFRoot's original ESP primitive) is still
selected by `--probe` as a fallback. S26/S26+ device validation of root, manager, modules and SusFS is still
pending on both Snapdragon and Exynos variants — report results with build number and firmware.

On Samsung, pick **KernelSU (Samsung)** in the dropdown (it is the default in this fork). Samsung firmware
enforces KDP/DEFEX credential handling, so the stock/SukiSU LKMs may report success without giving working
root. The bundled manager is diabl0w's `samsung-v2.2` with its matching `ksud` and `android16-6.12` LKM.

## Why no bootloader unlock is needed

The page-cache write never touches disk or sets dirty bits. DWRoot patches shellcode into the in-memory copy of `libc++.so`, wins execution as `init` (uid 0, tid 1), loads a tiny LKM that flips SELinux to permissive and runs a bootstrap, which launches `ksud late-load`. `late-load` installs the SU kernel module and userspace for this boot only. Everything is restored on reboot (or by dropping page caches).

## SU frameworks

- **KernelSU (Samsung) `samsung-v2.2`** (default on this fork) — diabl0w's Samsung-patched KernelSU with KDP/RKP/DEFEX support; required on most One UI / S26 devices. Bundles `ksud` and the `android16-6.12` LKM.
- **SukiSU Nova v3.0.0** (optional) — full feature set (modules, App Profile, Zygisk, KPM CLI surface, SUSFS command surface, resetprop, boot-patch, etc.).

Manager APKs and standalone `ksud` binaries are bundled:
`assets/SukiSU.apk`, `assets/KernelSU.apk`, `jniLibs/.../libksud_suki.so`, `libksud_ksu.so`.
Prebuilt `kernelsu.ko` for the matching KMI (`android12-5.10` … `android17-6.18`; this build ships `android15-6.6` and `android16-6.12`, others can be added by `device/build.sh <kmi...>`) is selected by `ksud late-load --kmi`.

## Android app usage

1. Install `DWRoot_*.apk`.
2. Pick **SukiSU Nova** or **KernelSU** in the dropdown.
3. Tap **Launch Root** and wait (page-cache writes are probabilistic; a couple of minutes is normal).
4. On success, the app opens the system installer for the manager APK — install it once. (On some OEMs the umh/bootstrap domain can't reach PackageManager, so installation is done through the normal installer UI. Subsequent roots don't need a reinstall.)
5. Open the manager: it should show **working**, and `adb shell su -c id` returns `uid=0`.
6. Optional: enable **Start at Boot** in Settings to re-root automatically after reboot.

Root is per-boot. Re-run the app after every reboot.

## Windows CLI

```powershell
# USB, default SukiSU Nova
.\tools\dwroot-cli.ps1

# wireless adb (developer options → wireless debugging)
.\tools\dwroot-cli.ps1 -Wireless 10.1.1.4:36305

# KernelSU instead
.\tools\dwroot-cli.ps1 -Framework kernelsu
```

Requires `adb` on PATH and prebuilt binaries (`device/prebuilt/*` or `app/src/main/jniLibs/`). Option `-Kpm` selects the experimental KPM direct-first-load path described below.

## Windows GUI

`win/DWRoot.Win` is a minimal WinForms frontend (.NET 9):

```powershell
dotnet build -c Release win/DWRoot.Win
# executable: win/DWRoot.Win/bin/Release/net9.0-windows/DWRoot.Win.exe
```

Features: adb device list, wireless-adb `IP:port` connect, exploit-engine detection via `--probe`, SU framework selector, one-click ROOT, and **auto re-root on reconnect** (keeps the GUI running; re-runs when the device comes back without root).

## KPM

`ksud kpm` commands and the manager KPM page are exposed by SukiSU Nova, but a real KPM loader is not part of the stock prebuilt `kernelsu.ko` (upstream only ships stubs that normally get patched in at kernel-build time). DWRoot can integrate community LKM loaders:

- **`youyao666/SukiSU-KPM-Module`** — full KernelPatch loader (`module.c`/`relo.c`) inside `kernelsu.ko`; enables the manager KPM page and `ksud kpm` without flashing the kernel. Needs to be built for your KMI (tested upstream on `android12-5.10`).
- **`quanwei91/supatch`** — standalone `kpm_host` LKM agent; kallsyms resolved at runtime, loads arbitrary `.kpm` via `/dev/suzhi_loader`. KPM-API-independent, CLI only.

**Status in DWRoot (verified on OPPO PKB110):** the bundled android15-6.6 KPM module loads directly on a fresh boot and the loader works: `v4.2.0-release`, KPM Loader `5.0.0 (KernelPatch-port 2026-09-27)`. `demo-hello.kpm` from upstream KernelPatch 0.14.0 loads successfully (`kpm: [kpm-hello-demo] succeed with [FINAL]`). The resolver patches `printk -> _printk` for modern kernels. Enable it in the app's Settings → **Enable KPM**, or with CLI `-Kpm` / the Windows checkbox. Do **not** replace an already-loaded stock kernelsu.ko at runtime; use a fresh boot. A standalone `kpmctl` client is bundled (`load`, `unload`, and version/listing queries), so KPM operations do not depend on the Nova/Ultra userspace version.

## Build

```bash
# device-side binaries + dfroot.ko (Linux host or GitHub Actions)
cd device && bash build.sh android15-6.6

# app (uses prebuilt binaries from device/, no NDK needed)
cp device/dwroot    app/src/main/jniLibs/arm64-v8a/libdwroot.so
cp device/bootstrap app/src/main/jniLibs/arm64-v8a/libbootstrap.so
./gradlew :app:assembleDebug
```

GitHub Actions: `.github/workflows/dwroot.yml` builds the device binaries and the APK on every push, and uploads `DWRoot-debug-apk` as an artifact. The project debug keystore is fixed so CI builds can be upgraded in place.

## Risks and honest limitations

- **Temporary root only.** Not a Magisk/SukiSU boot-image install. AVB and the locked bootloader are intact — by design this route can never persist across reboot.
- Shellcode and the LKM live in kernel/page-cache memory. A crash may soft-reboot the device; reboot always restores the stock state.
- Probability-based page-cache writes mean a run takes seconds to minutes; the tool retries automatically.
- A vulnerable-looking device may still fail if the OEM backported the fix, kept `CONFIG_TLS=n` (many Android kernels, e.g. vivo V2359A), or restricts the IPsec API.
- KSU modules marked broken can be mass-disabled with the "Disable KSU Modules" setting.
- OEM quirks handled in code: OPPO `oplus_shell` umh domain cannot read app-private config files or call PackageManager, and `u:r:ksu:s0` transition is denied, so configuration is passed through KO image placeholders (`DW_FW`/`DW_RUN`) and all executables are staged from `nativeLibraryDir`.

## Credits

- **DFRoot by @diabl0w** — the whole exploitation chain (libc++ hook, init trigger, LKM approach, bootstrap design) this project is forked from. https://github.com/diabl0w/DFRoot
- **DirtyWrap** — Juan Agustin Niccolini (@AgusNicco), https://agus.red/DirtyWrap
- **SukiSU Nova** — https://github.com/SukiSU-Nova/SukiSU-Nova
- **KernelSU** — https://github.com/tiann/KernelSU
- **KPM references** — `youyao666/SukiSU-KPM-Module`, `quanwei91/supatch`
- DWRoot rework by **VoidInTheShell** — DirtyWrap engine port, dual-engine build, env-driven umh bootstrap, SukiSU Nova integration, Android app + Windows CLI.

GPL-2.0 (same as DFRoot). For authorized testing on your own devices only.
