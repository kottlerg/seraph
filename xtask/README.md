# xtask

Build task runner for Seraph, invoked as `cargo xtask <command>`.

---

## Source Layout

```
xtask/
├── Cargo.toml
├── clippy.toml                 # Clippy settings; frame threshold of a host thread's stack
├── README.md
├── baselines/
│   ├── bench/                  # Checked-in benchmark baselines and bands (see bench-check)
│   └── ktest-timing/           # Checked-in ktest timing baselines (see ktest-timing)
├── fuzz/                       # The fuzzing engine (engine/) and the fuzz targets (targets/);
│                               #   see Sub-crates and § `cargo xtask fuzz`
├── path-account-plugin/        # The QEMU TCG plugin of `path-account trace` (see Sub-crates)
├── src/
│   ├── main.rs                 # Entry point; dispatches CliCommand
│   ├── cli.rs                  # The command table: every command's arguments
│   ├── argparse/               # Command-line parser of the table; its reference corpus
│   │                           #   (§ Command-line parsing)
│   ├── context.rs              # Resolved workspace and build-output paths
│   ├── crash_check.rs          # The check of a log's crash-report blocks (run --crash-reports)
│   ├── crash_log.rs            # Symbolized crash reports from a serial log (symbolize --log)
│   ├── debug_stub.rs           # GDB stub staging (--debug-target)
│   ├── diag.rs                 # Diagnostics of the pull-request, record, and Issue checks
│   ├── arch.rs                 # Supported architectures and per-arch constants
│   ├── accel.rs                # Per-host QEMU acceleration-backend selection
│   ├── apps/                   # The packer, the stores and sets every pack writes (mod.rs),
│   │                           #   the test sets and refusal fixtures (test_sets.rs), the image
│   │                           #   check of the stores and sets (check.rs), the manifest's
│   │                           #   agreement with the seal (manifest.rs)
│   ├── benchmark.rs            # Benchmark runs, baselines, bands and their comparison
│   │                           #   (bench-check, bench-baseline)
│   ├── built_from.rs           # The commit an image was built from (sysroot/.built-from), and
│   │                           #   whether a tree's run counts at its commit
│   ├── bundle.rs               # Bootloader bundle composition from the installed bundle lists
│   ├── disk.rs                 # GPT disk-image construction from the sysroot
│   ├── error.rs                # Error type with its context chain; Context, err!, bail!, ensure!
│   ├── fat.rs                  # FAT16/FAT32 volume writer on fatfs-parse (mkdisk)
│   ├── fat_read.rs             # FAT volume reader on fatfs-parse (the image check, the disk tests)
│   ├── firmware.rs             # Host-side discovery of QEMU pflash firmware
│   ├── fs_compat.rs            # Portable file-materialisation helpers
│   ├── fuzz_targets.rs         # The fuzz targets' names: what `fuzz` runs, `cells` lists as owed
│   ├── gh.rs                   # GitHub CLI wrappers for the pull-request and Issue commands
│   ├── gpt.rs                  # GPT writer: protective MBR, both headers, entry arrays
│   ├── guest.rs                # A QEMU process a host-driven harness drives, its serial reader,
│   │                           #   and the report of QEMU's exit under a harness
│   ├── host_lock.rs            # Host launch rules: the lock, the load check, admission
│   ├── image_check.rs          # The check every pack makes of the images it wrote (fsck.fat, ESP);
│   │                           #   its volume checks, which the fs-persist case makes too
│   ├── release_note.rs         # The release note's rule for each binary; the release fixtures
│   ├── layers.rs               # The layer record: the class of each path, which sets the CI
│   │                           #   cells a change to it owes (cells)
│   ├── log_lint.rs             # The log message lint of the build's lint pass
│   ├── markdown.rs             # Fenced code blocks, as lint-docs and the PR and Issue checks read
│   │                           #   Markdown
│   ├── path_account.rs         # The per-path instruction account: the images a boot placed,
│   │                           #   attribution, the result file, the documents' blocks
│   ├── path_record.rs          # The path-account plugin's record: reads, windows, rows
│   ├── proof_runs.rs           # The proof harnesses a change adds or changes: what `cells` lists
│   │                           #   as owed a local run, and `pr-check` looks for in the records
│   ├── qemu.rs                 # Shared QEMU argv construction
│   ├── qmp.rs                  # Minimal QMP client for the QMP-driven tests, capture-acpi and wake
│   ├── qemu_gdb.rs             # GDB remote client: QEMU's gdbstub and the GDB stub service
│   ├── regex/                  # Pattern matching: Pike VM over the syntax of § Pattern syntax
│   ├── run_record.rs           # The records the local runs leave (§ `cargo xtask runs-report`)
│   ├── rust_src.rs             # In-project toolchain sysroot with the ruststd overlay
│   ├── signing/                # Signing of packed images, the signing identity, the trust
│   │                           #   store (§ Signing); trust requests (request.rs)
│   ├── shadow_stack_check.rs   # The riscv64 kernel return-address check over the machine code
│   ├── sleep_launch.rs         # What a launch adds so that its guest can sleep (run --suspend)
│   ├── socket_dir.rs           # Private short directory for the unix sockets QEMU and swtpm serve
│   ├── stack_sizes.rs          # The riscv64 kernel frame check over `.stack_sizes`
│   ├── stall_record.rs         # The stall record of a virtio-blk request in flight (run --runs,
│   │                           #   the blk-stall case)
│   ├── symbolize/              # ELF address resolution: DWARF, symbol-table fallback; the
│   │                           #   symbols store (store.rs: build ids, the manifest); the
│   │                           #   tests' ELF and DWARF fixture writer (fixture.rs)
│   ├── tasklist.rs             # GitHub task-list items, as the PR and Issue checks read them
│   ├── sys.rs                  # Hand-declared host C library and Windows API bindings
│   ├── sysroot.rs              # Sysroot arch checks and the rootfs/ mirror
│   ├── timing.rs               # ktest log timing parser, reports, and baseline format
│   ├── util.rs                 # Step printing, command execution, tool lookup
│   ├── whole_lines.rs          # The check of a log's console lines (run --whole-lines)
│   ├── commands/               # Subcommand modules (build, capture_acpi, run (the
│   │   │                       #   interactive boot; run/classified.rs, --runs),
│   │   │                       #   ktest_timing, bench_check, bench_baseline, path_account,
│   │   │                       #   symbolize, hash_tree,
│   │   │                       #   mkdisk, clean, crypto_vectors, fuzz, kani, cells,
│   │   │                       #   compare_images, lint_docs, runs_report, pr_check, review,
│   │   │                       #   release_scope, threat_scope, issue, orch, hook, host,
│   │   │                       #   trust_request, wake)
│   │   └── test/               # `test`: the unit tests, the cases, the cells
│   │       ├── mod.rs          # Dispatch: the unit tests, a case, a cell
│   │       ├── cases.rs        # The case registry; the runners of a case and of a cell
│   │       ├── host.rs         # The unit tests (TEST_RELAXED_LINTS)
│   │       ├── terminal.rs     # One module per case: terminal, wedge, machine_check, cet,
│   │       │                   #   vmgenid, tpm, kaslr, signing, dma_confinement,
│   │       │                   #   rollback, enrolment, secureboot, hotplug, zicfiss,
│   │       │                   #   fs_persist
│   │       ├── debug_port/     # The debug-port case: mod.rs; echo.rs (the transport boot),
│   │       │                   #   gdb.rs (the GDB stub boot)
│   │       └── shutdown/       # The shutdown case: mod.rs; reboot.rs, power_button.rs,
│   │                           #   core_death.rs, wake_devmgr.rs; sleeper.rs
│   └── term/                   # Host-terminal adapters for the QEMU launch pipeline
├── targets/                    # Custom target JSON specs (see targets/README.md)
└── wrapper-shim/               # rustc / clippy-driver dispatch shim (see Sub-crates)
```

---

## Commands

### `cargo xtask build`

Build Seraph components and populate `sysroot/`.

```
cargo xtask build [--arch x86_64|riscv64] [--release] \
    [--component <name>|all] [--debug <comp>[,...]] [--limited-debug <comp>[,...]] \
    [--opt-level <pkg>=<level>[,...]] [--ktest-bench-only | --ktest-only <prefix>[,...]] \
    [--sched-stages]
```

| Option | Default | Description |
|---|---|---|
| `--arch` | `x86_64` | Target architecture |
| `--release` | off | Build in release mode |
| `--component` | `all` | Build a single component: `boot`, the crate name of any component the build installs (an entry of the `SPECS` table in `xtask/src/commands/build.rs`: `kernel`, `init`, `ktest`, each service, driver, program, fixture, and tester crate), or `all` |
| `--debug` | (none) | Emit debuginfo (`debug=2`, `opt-level=1`) for the named component(s) only, each named as `--component` names it, e.g. `--debug kernel,crashme`; applies within the active profile. See [Build Profiles](../docs/build-system.md#build-profiles). |
| `--limited-debug` | (none) | Emit limited debuginfo (`debug="limited"`: line tables and function frames, inlined ones included, without types or variables) for the named component(s), at the active profile's own opt-level, so their instructions are a plain build's; a component `--debug` also names takes `--debug`. `path-account` reads the kernel's and ktest's. See [Debuginfo is opt-in](../docs/build-system.md#debuginfo-is-opt-in). |
| `--opt-level` | (none) | Build the named workspace package(s) at another opt-level within the active profile, as `<package>=<level>` with the level one of `0`, `1`, `2`, `3`, `s`, `z`, e.g. `--opt-level shmem=3,framebuffer=3`: `--config profile.<active>.package."<pkg>".opt-level=<level>` on every cargo build of the build, so a library takes it wherever it is compiled, `-Z build-std`'s crates included. Refused for a package the workspace does not have, for one named twice, and for a component `--debug` names (`all` names every component, not the libraries), which builds it at opt-level 1. Under `--release`, fat LTO optimizes the merged module at the linking binary's level, so a library's override may not survive into the image. `compare-images` builds each commit without `--opt-level`: whether an override survives is read by committing it as a `[profile.<p>.package."<pkg>"]` table in a scratch commit and comparing that commit with its parent. See [Opt-level overrides](../docs/build-system.md#opt-level-overrides). |
| `--ktest-bench-only` | off | Build ktest with its `bench-only` feature, which runs Tier 3 at its benchmark iteration count, then Tier I ([core/ktest/README.md](../core/ktest/README.md#compile-time-options) § Compile-time options). The build records `bench-only` in `sysroot/.ktest-selection`, and `run --runs` boots such an image only as a measurement, under `--icount` or `--timing`, never as a validation boot. Refused with a `--component` other than `ktest` or `all` |
| `--ktest-only` | (none) | Build a focused ktest, which runs only the tests whose names start with one of the comma-separated prefixes, each of ASCII letters, digits, `_` and `:` ([core/ktest/README.md](../core/ktest/README.md#test-selection) § Test selection): ktest's compile reads them from `SERAPH_KTEST_ONLY`, which every other build clears, and the build records them in `sysroot/.ktest-selection`, which a build of the full ktest removes. `run --runs` refuses the image without `--ktest-only-ok`. Refused with `--ktest-bench-only` and with a `--component` other than `ktest` or `all` |
| `--sched-stages` | off | Build the kernel with its `sched-stages` feature: `schedule()` stamps the cycle counter at its stages and answers `SYS_SYSTEM_INFO(SchedStages)`, whose means ktest's `context_switch_pair` line reports ([core/kernel/docs/scheduler.md](../core/kernel/docs/scheduler.md#stage-breakdown) § Stage Breakdown). The stamps add their own cycles to every switch, so such an image measures where a switch's cycles go, not how many it takes. Refused with a `--component` that builds no kernel |

Before it compiles, the build checks that the workspace's Rust source is formatted as
`cargo fmt` formats it (`cargo fmt --all --check`) and fails on a file that is not, printing
rustfmt's diff, each hunk headed by the file and line, and the command that fixes it
(`cargo fmt --all`). It rewrites no source: running the formatter is the contributor's, as
[docs/coding-standards.md](../docs/coding-standards.md) § Formatters requires. It then checks the
log messages of every Rust source file of the tree outside build output and hidden directories
(`src/log_lint.rs`), and runs Clippy over the host crates, and over each component before it
builds it.

The log message lint reads the first string literal of each log call (`log!`, the kernel's
`kprintln*!`, `dump_println!`, `dump_serial!` and `fatal`; init's `logging::log`, called bare
in a file that imports or defines it, `log_fmt`, whose `format_args!` it reads, and `log_parts`,
whose first part it reads when that is a literal, each after its `LEVEL_*` constant, which gives
the call its level; ktest's `crate::log`, called bare in the file that defines it, `log_u64` and
`log_version`, whose prefix it reads, and `log_args`, whose `format_args!` it reads; logd's
`self_log`, `fatal` and `retain_own`, whose level argument it skips; and std's `__emit` and
`__emit_at`, whose `format_args!` it reads), after the message's level keyword, and checks the
properties of [docs/coding-standards.md](../docs/coding-standards.md#log-messages) § Log Messages
that the literal shows by itself, each by its name:

| Property | A message breaks it when it |
|---|---|
| `trailing-punctuation` | ends with `.` or `!` |
| `explanation` | has a word that starts with `etc.`, `e.g.` or `i.e.` |
| `level-word` | starts with a level word and a colon (`error:`, `warning:`), or with `FAILED` at a level from emergency to warn |
| `sender-name` | starts with its crate's package or binary name and a colon, the crate being the one whose manifest is nearest above the file; a file under no package's manifest, as the std overlay's `runtime/ruststd/src` is, has no name |
| `hex-prefix` | has a hexadecimal placeholder (`{:x}`, `{:X}`) with no `#` flag and no `0x` before it, outside a group of them joined by `:` (a PCI location or a vendor and device id) |
| `capitalised` | starts with a capitalised word: an upper-case letter followed only by lower-case ones, not an acronym, a type name or an identifier (a word that runs on into `_`, a digit, `<`, `::` or `(`) |

The rest of the section (one event, no explanation, a value's unit, the same words for one event,
the level) needs a reader, and review judges it. The lint prints each finding as
`<path>:<line>: <finding>` and fails the build. A call whose literal must break a property, a line
a check matches that changes only with its check, carries an allow comment on the line right above
it, naming the property and the reason, as a lint suppression does
([docs/coding-standards.md](../docs/coding-standards.md) § E. Exception Policy):

```rust
// log-lint: allow(<property>[, <property>]) <the check that matches the line>
std::os::seraph::log!(...);
```

An allow that suppresses nothing, names no property the lint knows, or gives no reason is a finding
too. A log function the list above does not name is not read.

Cargo judges each unit of the build current by the checksums of the files rustc read for it, not
by their modification times (`.cargo/config.toml`), so a checkout, a cache restore or a `touch`
rebuilds nothing whose content is unchanged; no package of the tree has a build script, whose
`rerun-if-changed` files Cargo still judges by time, and the build passes the kernel's and the
riscv64 bootloader's linker scripts itself
([docs/build-system.md](../docs/build-system.md#custom-targets) § Custom Targets). CI carries
`target/` between runs on that basis
([docs/build-system.md](../docs/build-system.md#continuous-integration) § Continuous Integration).

The sysroot is architecture-specific. Building for a different arch than the
existing sysroot is an error — run `cargo xtask clean` first (per
[docs/build-system.md](../docs/build-system.md) § Build Output: the Sysroot).

The build installs every image under `system/services/`, `programs/` and `system/tests/` stripped
(`llvm-objcopy --strip-all`: no symbol table, no DWARF), and the kernel and the bootloader as
linked. It keeps the link output of every installed image, its symbols and DWARF with it, in the
symbols store `symbols/`, beside `sysroot/`, as `<build-id>.elf` with a manifest (a stripped
image's laid out as the strip lays it out, so the two have the same program headers, which the
build checks), and the x86-64 bootloader's PDB
as `<GUID><age>.pdb` ([docs/build-system.md](../docs/build-system.md#symbols-store) § Symbols
Store).

Every cargo command of the build runs with `CARGO_INCREMENTAL=0`, as CI's jobs build, so a local
build of a commit orders its binaries' statics as CI's does (see
[Build Profiles](../docs/build-system.md#build-profiles)); its addresses can still be offset from
CI's ([docs/testing.md](../docs/testing.md#troubleshooting) § Troubleshooting).

A riscv64 kernel build runs with `-Zunstable-options -Zemit-stack-sizes` and the LLVM arguments of
its shadow stacks in `RUSTFLAGS`, which reach the `-Z build-std` crates as well, and its Clippy pass
with the same flags, both under the wrapper shim's `shadow-stack-rustc` mode
([docs/build-system.md](../docs/build-system.md) § riscv64 Kernel Shadow Stacks). An x86-64
kernel build and its Clippy pass run with
`RUSTFLAGS="-Zunstable-options -Zretpoline-external-thunk"`, which sends every indirect branch of
the kernel and its `-Z build-std` crates through the kernel's retpoline thunk. After the link,
and before the image is installed, the riscv64 build checks that no function of the image returns
through an address its shadow stack has not checked (`src/shadow_stack_check.rs`), naming each that
does. It also reads the image's `.stack_sizes` section and fails,
naming each function and its frame, when a frame passes `RISCV64_KERNEL_FRAME_MAX` (2032 bytes,
`src/stack_sizes.rs`), the kernel frame bound of
[docs/coding-standards.md](../docs/coding-standards.md) § Kernel Stack Frames. It fails as well
when the image has no such section. No other build has the check.

#### Signing

Every object a build packs is signed once, in the sysroot, as [docs/signing.md](../docs/signing.md)
§ Signing specifies: each packing of a disk image (`build`, `mkdisk` and every command that repacks)
signs in place the kernel installed at `system/kernel/kernel` (`kernel`, the kernel role), every ELF
image under `system/services/` and `system/tests/` outside an app store (under its
install path with the role of its location, and the boot-module role when a bundle list names it
as an entry;
`/system/services/init` as `init` with the init role, and `/system/tests/ktest` too when the pack
composes the ktest harness's bundle), every regular file under a data tree (`DATA_TREES` in
`src/signing/mod.rs`: `system/config/devmgr/platform/` and `data/owners/svctest/signed/`, where the
pack first writes `root.pin`, the pin of the root its signing key chains to), under its install
path with the data role, which procmgr's verified read accepts, and the role of its bundle
entry when a bundle list names it, every regular file of a configuration directory (`CONFIG_TREES`
in `src/signing/mod.rs`: `system/config/svcmgr/services/`, whose files are `.svc` recipes,
`system/config/devmgr/classes/`, whose files are `.class` files, `system/config/profiles/` and
`system/config/grants/`, whose files are `.profile` and `.grants` files) under its install path in
the configuration role, the directory's `index`, which the pack writes from the files the directory
holds and signs in the configuration role under `<dir>/index` (a subdirectory or a file of another
suffix in those directories fails the pack), the drivers directories' index (`DRIVER_TREES` in
`src/signing/mod.rs`: `system/services/drivers/` and `system/tests/drivers/`), which the pack writes
from the driver images the directory holds that the image it composes holds (`test-dma` and
`system/tests/drivers/` only in a services-layer image or a test image), naming each with the
SHA-512 of its signed body, and signs in the configuration role under `<dir>/index` (a subdirectory
or a file that is not an ELF image fails the pack), and every other file a bundle list names, the
configuration files installed under `/system/config/` (the configuration role, in which the
bootloader verifies a bundle entry under `/system/config/`, a platform table excepted, and the
boot-time policy in boot-configuration too). A pack refuses a bundle whose list does not name the
boot-time policy `/system/config/boot/policy.conf`, or whose policy
[`shared/boot-policy`](../shared/boot-policy/README.md) refuses. A pack signs for the harness
recorded in `sysroot/.harness` ([docs/build-system.md](../docs/build-system.md) § Build Output: the
Sysroot), then composes the ESP (`src/esp.rs`): it copies the installed bootloader and kernel to the
ESP and composes the bundle by copying the installed files the harness's list in
`system/config/bundle/` names (`src/bundle.rs`). The composition signs nothing and reads no key; it
verifies the kernel and each bundle entry as the bootloader will before it writes them, and once it
has written the ESP, reads it back and refuses it unless every object on it equals its installed
file and it holds no other file than a presence-only knob, a staged trust request ([§ `cargo xtask
trust-request`](#cargo-xtask-trust-request)) or a key file under `\EFI\seraph\keys\` (named by the
128 lowercase hex digits of a pin, of 1,984 bytes, whose SHA-512 equals its name;
[docs/boot-media.md](../docs/boot-media.md) § The ESP; [§ The image check](#the-image-check) makes
the same check of the image the pack writes). Every signed object is verified under the build's
trust store, with each of its roles, its name and the architecture its loaders expect, before it is
written. Each command derives the store from the signing identity and the deployer's store its
environment names. `cargo xtask build` passes the store's path to the bootloader's build in
`SERAPH_BOOT_TRUST_STORE` (set by xtask, not by a user), and the bootloader embeds it. Every pack
after that (the build's own, `mkdisk` including `--repack-only`, and the harness commands that
repack) reads the store out of the installed bootloader, `system/kernel/boot.efi`, and refuses to
sign when it is missing, holds no marker or two, or embeds another store; the error names the image
and tells to run `cargo xtask build` (docs/signing.md § Signing). Signing a pack's images takes
about half a second (`src/signing/`).

The build also Authenticode-signs the installed bootloader for UEFI Secure Boot, in place once it is
compiled, when `SERAPH_SECURE_BOOT_KEY` and `SERAPH_SECURE_BOOT_CERT` name a db key (the table
below; [docs/signing.md](../docs/signing.md) § Secure Boot): `sbsign` (sbsigntools), then
`sbverify` against the certificate, so a key that does not match its certificate fails the build.
That signature is the firmware's, apart from the objects' signatures above: the packs copy the
signed file to the ESP and read the trust store out of it as out of an unsigned one. With neither
variable set, the bootloader is not signed, and the build says so.

The signing identity is a directory outside the work tree; xtask refuses one, or a key file in
one, whose canonical path lies inside it, `target/` included. When the directory is absent or
empty and no external signer is named, the first build generates a local identity in it: a root
that certifies an intermediate, an intermediate that certifies a signing key, both discarded once
they have certified, and a store that lists the root as `LOCAL`. Each certificate is of version 3,
for every role, with no prefix ([docs/signing.md](../docs/signing.md) § Signing). In the same
generation the root certifies the fixture intermediate, for the app role alone under the prefix
`test.seraph.prefixed`, also discarded, which certifies the two fixture keys, each for the app role
alone, the inside key under `test.seraph.prefixed` and the elsewhere key under
`test.seraph.elsewhere`, which the test sets' prefix refusal fixtures are signed with (§ Apps and
sets). The directory holds:

| File | Content |
|---|---|
| `signer.seed` | The signing key's 64-byte secret, its Ed25519 seed and its ML-DSA-65 seed ([docs/signing.md](../docs/signing.md) § Composite Signature; mode `0600`, the directory `0700`); absent when an external signer holds the key |
| `signer.cert` | The certificates of the signing key's chain in chain order, back to back: one or two, each of version 2 (5,409 bytes) or 3 (5,474 bytes), the intermediate's first when the chain has one; a generated identity's holds two of version 3. Or, for a key that is itself a root, `signer.pub`, its 1,984-byte composite public key; such a root signs only as an anchor of the build's trust store without `CERTIFY`, and an identity without a certificate whose key is an anchor holding `CERTIFY` is refused, since a root that certifies signs no record ([docs/signing.md](../docs/signing.md) § Certificate Format, Chains) |
| `trust.store` | The trust store of the anchors the identity contributes |
| `prefix-fixtures/` | `inside.seed` and `elsewhere.seed`, the fixture keys' secrets (mode `0600`), and `inside.cert` and `elsewhere.cert`, each the two version-3 certificates of its chain, the fixture intermediate's first. A generated identity always holds them; one `SERAPH_SIGNING_DIR` names may lack the directory, and then the pack writes no prefix refusal fixture and the image check requires none |
| `machine-test-root/` | `root.seed`, the seed of the machine test root (mode `0600`), a root key outside the trust store that the pack writes the test statement's trust file with and signs the machine test app's seal under (§ Apps and sets). A generated identity always holds it; without it the pack writes no test statement. The machine local test root has no file: each half of its seed is the first 32 bytes of the SHA-512 of a domain string and this seed (`MachineRoot::local`), and `cargo xtask mkdisk --svctest` stages a trust request that enrols it (§ `cargo xtask mkdisk`) |

The build writes the trust store it signs under to `target/xtask/signing/trust-store`, before
it builds the bootloader, and rewrites the file only when the store changes. It is the store the
bootloader embeds.

| Variable | Default | Description |
|---|---|---|
| `SERAPH_SIGNING_DIR` | `seraph/signing/ed25519-ml-dsa-65-chain-3-roles-1-13-prefix-fixtures-machine-root` in `XDG_DATA_HOME`, else in `$HOME/.local/share`, else in `LOCALAPPDATA` | The signing identity's directory; one that holds an identity of the earlier Ed25519 format is refused, and so is a signing key the build's trust store does not trust for every role, the error naming the roles it lacks, and an identity without a certificate whose key is an anchor of that store holding `CERTIFY`. CI sets it to `$RUNNER_TEMP/seraph-signing`, so each job that builds signs with keys it generates, which `build-test.yml`'s build job ships to the cells of its run ([docs/build-system.md](../docs/build-system.md#continuous-integration) § Continuous Integration) |
| `SERAPH_SIGNER` | (none) | An external signer program, which signs in place of `signer.seed`: it reads the encoded signed attributes on its standard input and writes the 3,373-byte composite signature to its standard output. The identity directory MUST already hold the certificate (or public key) and store |
| `SERAPH_TRUST_STORE` | (none) | A deployer's trust store file, combined with the identity's |
| `SERAPH_SECURE_BOOT_KEY` | (none) | The PEM private key of the db key `build` Authenticode-signs the installed bootloader, `/system/kernel/boot.efi`, with (`sbsign`, then `sbverify` against the certificate), so a firmware that enrols its certificate in db boots it under UEFI Secure Boot ([docs/signing.md](../docs/signing.md) § Secure Boot). Set together with `SERAPH_SECURE_BOOT_CERT`; with neither set the bootloader is not signed, and one alone is refused |
| `SERAPH_SECURE_BOOT_CERT` | (none) | The PEM X.509 certificate of `SERAPH_SECURE_BOOT_KEY`, the one a machine enrols in its db |
| `SERAPH_TRUST_STORE_MODE` | `merge` | `merge`: the union of both stores' anchors and revoked key ids, under the higher floor; two anchors of one key that differ are refused. `replace`: the deployer's store alone. Set without `SERAPH_TRUST_STORE`, it is refused |

#### Apps and sets

Every pack writes the image store and the image set, and in a services-layer image or a test image
the test sets, after it has signed the ELF images and before the bundle's index (`src/apps/`;
[docs/application-model.md](../docs/application-model.md) § Stores and sets,
[docs/signing.md](../docs/signing.md) § Seals and Sets).

The packer (`src/apps/mod.rs`) takes an app's identifier, version, groups, entries and files with
their roles and contents, and writes its seal: one line per file, with its length, its SHA-512 and,
for a file over 4,096 bytes, its hash tree's root, the lines inline in the seal's root while they
fit and in sub-listings otherwise; for each root, the store holds the tree's nodes in a tree file,
`seal.tree/<root in hex>` (`objsig::app::tree::stored`). It refuses an app no reader would admit: a
file in a role other than program or data, a path whose first component is a name the app's
directory holds beside its files (`seal`, `seal.<n>`, `seal.tree`; `objsig::app::store`), two files
of one path, no `manifest` file, an entry whose executable is no program-role file, an interpreted
entry whose interpreter the set does not hold as an entry marked `interpreter`, a manifest that does
not decode or disagrees with the seal (`src/apps/manifest.rs`, through `shared/app-manifest`), and
every form the seal's encoder refuses. The one exception to the manifest's check is a test-set path
no shipped app takes: the image builder seals the programs test set's `DISAGREEING_APP`, whose
manifest disagrees with its seal on purpose, through `pack_unagreed`. It signs the seal with the app
role alone under the identifier, and writes the app's directory, named by the seal hash in hex, with
the files, the
signed seal and its sub-listings. A set (`encode_set`) holds a row per app, the identifier, the pin
of the root its seal's chain ends in, the seal hash, and the command names of its unhidden
`terminal` and `none` entries, refuses two rows of one identifier, and carries a `sequence`:
`APP_SET_SEQUENCE`, 1, in the image set and the test sets under `/system/tests/apps/`
([docs/signing.md](../docs/signing.md) § Seals and Sets says who raises it), and the test
statement's own in its machine set and the image set written from it.
The pack signs each set with the configuration role under its install path, and writes its
sub-listings beside it as `<set>.0` onwards. The pack rewrites each store whole, so it holds exactly
the directories of its set's rows.

The image set, `/system/config/apps.set`, and the image store, `/system/apps/`, hold the base apps
(`src/apps/base.rs`): `seraph.commands`, whose entries are the command-line tools, `seraph.hello`,
`seraph.log`, `seraph.run` and `seraph.shell`, each entry's executable the body of the program the
build installs at `programs/<name>` in the sysroot (the sign leaves it unsigned, and no image holds
it), presenting `terminal` to any caller but the runner's, which admits a leader
alone, its manifest asking `namespace:read` for a tool that reads the files its operands name,
`namespace` for one that writes them or for the shell, `logd.control logd.read` for `log`, and
`commands files runtime temp` for the runner. The shell's entry and the runner's carry
`runs-unsealed` ([docs/signing.md](../docs/signing.md) § Code with no signer). An app is packed when
the sysroot installs every program it holds, so a build of some components alone packs fewer, and
none is packed on a sysroot that stages a services-layer harness, whose image holds no program. The
test sets
(`src/apps/test_sets.rs`) are written each when the sysroot installs every file its apps copy (its
`Place::sources`), and a set whose files are not all installed is removed: the services layer's two
sets copy `/system/tests/fixtures/programs/program-modes`, whose body is each test app's program
(its `app` mode is what svctest's procmgr phases run), `/system/tests/fixtures/programs/leader`,
the leader app's executable, and `/system/tests/fixtures/programs/crashme`, the crashme app's
executable; the programs layer's set copies `program-modes`,
`/system/tests/usertest`, `/system/tests/usertest.conf` and
`/system/tests/fixtures/programs/stdiotest`. They lie only at install paths whose install row
carries the test role (`src/layers.rs`), so no image without the test features holds them
([docs/testing.md](../docs/testing.md) § Harnesses in sessions, § Sysroot layout):

| Set | Store | Layer | Apps |
|---|---|---|---|
| `/system/tests/apps/fixtures.set` | `/system/tests/apps/fixtures/` | services | The fixture apps svctest's procmgr phases launch: an app that reports its identity, an interpreter app and an app whose entry it interprets, an app with a hidden entry, the leader app sessiond runs as the `app-leader` profile's leader, whose entry declares `storage` and `settings` and whose app names the group `test.seraph.leader.shared` (`LEADER_GROUP`), whose data file `share/changed` (`LEADER_CHANGED_FILE`) its store copy changes a block of, an app with a second program-role file, whose seal lists its files in sub-listings, the crashme app `test.seraph.crashme`, whose entry `crashme` (executable `bin/crashme`) svctest runs as a session job, the reader app `test.seraph.reader`, whose shown entry `reader` (executable `bin/reader`, the leader fixture) asks `crashd.read` and `logd.read` and runs as a session job in svctest's crash-read step; then the refusal fixtures, below |
| `/system/tests/apps/composition.set` | `/system/tests/apps/composition/` | services | An app exporting a command name the fixtures set's identity app exports, and a row naming that app's identifier and seal under another root pin: the machine test root's when the identity holds one, else a pin no store holds |
| `/system/tests/apps/programs/usertest.set` | `/system/tests/apps/programs/usertest/` | programs | The app marked `library`, with a data file of less than a block and one of several; its broken copies (`BROKEN_LIBRARIES`), each the library app under an identifier of its own with one file changed, one byte short, one byte long, a file its seal does not name beside its files, a node of the large file's tree file changed, or that tree file absent, which usertest reads under `/apps` and the image check finds broken as listed; the broken-data app (`BROKEN_APP`), whose bundle holds a file with a block changed, one a byte short and one its seal does not name, which usertest reads through `/self/bundle` and the image check finds broken as listed; the app whose manifest disagrees with its seal's entry table (`DISAGREEING_APP`), the one app the packer seals without checking the manifest, which the view service refuses at `LAUNCH_VIEW`; one app for each ask and declaration usertest's launches exercise; and the two apps any caller may launch (`NESTED_APP`, and `NESTED_FILES_APP`, which asks `files`), which a launch view's process launches or spawns; usertest's app (`USERTEST_APP`, `test.seraph.usertest`, `usertest_apps`), whose hidden entry `usertest` (executable `bin/usertest`, the installed usertest) leads the test profile's session, whose data file `usertest.conf` is the installed plan file, and which holds each installed tester `/system/tests/programs/<name>` as a hidden entry `<name>` (callers leader, executable `testers/<name>`) that asks `commands` and what its subject's entry asks; the app `test.seraph.stdiotest` (entry `stdiotest`, callers any, from the installed `stdiotest`); and `test.seraph.shell.targets` (entries `display`, which presents `display`, and `plain`), which the shell tester's shell launches |

The svctest fixtures crate holds the catalogue the boot and the image check share
(`svctest_fixtures::apps`): the sets' paths, the fixture apps' identifiers and entries, and
`APP_FIXTURES`, each refusal fixture's identifier with the defect it shows. The pack writes each
refusal fixture into the fixtures set and its store by a test-only path past the packer's own
refusals: a seal signed below the floor (which loads); a seal with a changed file whose line names
a body no other app has, one whose line names the body the fixture apps share, a missing file,
a file whose length differs from its line, a sub-listing whose hash differs from its reference, and
a line in a role other than program or data; set rows with the wrong root pin, identifier or seal
hash; an interpreted entry whose interpreter the set does not name, and one naming an entry not
marked `interpreter`; and the prefix fixtures, a seal whose identifier, and one one of whose groups,
lies outside its chain's prefix, and a seal whose key's certificate carries a prefix that does not
lie under its intermediate's. The prefix fixtures, and their control, `test.seraph.prefixed.ok`, a
seal inside the prefix, are signed with the fixture keys of the signing identity (§ Signing); a pack
under an identity without them prints that it writes the fixtures set without them.

The test statement (`src/apps/statements.rs`, `svctest_fixtures::statements`) is written beside the
test sets when the identity holds the machine test root (§ Signing): a provisioning statement under
`/data/machine/config/` ([docs/signing.md](../docs/signing.md) § Scopes) whose index, of `sequence`
2, names `apps.set` and `trust/machine-test`, each file signed in the machine-configuration role
under its install path; the trust file holds the machine test root, labelled `machine test root`,
for the app role; the machine set, of `sequence` 2, holds one app, `test.seraph.machine`, whose seal
the machine test root signs directly, with an entry of the `program-modes` fixture and a hidden
`leader` entry of the leader fixture, in the machine store `/data/machine/apps/`, so procmgr creates
it only in a tree whose anchor set holds the trust file. The index also names six machine profiles
under `profiles/` (`MACHINE_PROFILES`), which sessiond's configuration reader reads:
`machine-owned`, whose owner the registry records; `machine-server`, a server started when the
statement is applied, which admits `machine-client`, of another owner, to its endpoint `echo` by its
own `clients`; `machine-client`, which uses it; `machine-ceiling`, which sets a key image policy's
`machine-config.profile-fields` does not name; `operator`, an image profile's name; and
`machine-damaged`; and `machine-owned`'s machine grants under `grants/` (`MACHINE_GRANTS`), one line
the grants ceiling the sign writes bounds and one it bounds in neither scope; and its spaces file,
`spaces.conf` (`fixture::STATEMENT_SPACES`): `machine-files` and `machine-image` granted to
`machine-owned`, the second a name the image's spaces file defines, and `machine-unheld` granted to
`machine-damaged`. Beside the statement the pack writes the owner registry,
`/data/machine/state/sessiond/owners` (`write_registry`), with one record each of the owners of
`machine-owned`, `machine-server` and `machine-client`, one of `machine-files`' owner, and one
record of `machine-damaged` whose checksum is broken. The pack writes it only when the sysroot
installs both programs. It writes the same machine set signed as an image set at
`/data/machine/apps.set`, in the configuration role, which the `machine-unadmitted`,
`machine-excluded` and `system-trust` profiles name. Under `/system/tests/statements/` it writes the
statements procmgr refuses, `unsigned/`, an index with no signature; `older/`, the test statement of
`sequence` 1 with a machine set of `sequence` 1; `wrong-role/` and `boot-role/`, whose indexes are
signed in the configuration and the boot-configuration role in place of the machine-configuration
role (`IndexSignature::WrongRole`, `IndexSignature::BootRole`); `local-signed/`, whose index and one
file, `local.pin`, the machine local test root's pin, the machine local test root signs as a root
(`Signer::sign_with_machine_local`), and `build-signed/`, the same statement signed by the build's
key; and `bad-usage/`, whose one file is the trust file, holding the machine test root for the app
and data roles, written past the encoder, which refuses that usage; their files signed under the
install paths of `/data/machine/config/`. svctest's `procmgr_trust` phase opens `unsigned/`,
`local-signed/` and `build-signed/`, and its `session_trust` phase puts `older/`, `unsigned/` and
`bad-usage/` in place of the test statement, and its `machine_config` phase reads the test statement
through sessiond's configuration reader, with `wrong-role/` and then `boot-role/` in its place for a
read each ([services/svctest/README.md](../services/svctest/README.md) § Fixtures).

---

### `cargo xtask run`

Boot Seraph under QEMU. `run` is a pure runner — it does not build.
Run `cargo xtask build` first; `run` errors fast if the sysroot is empty
or stamped for a different architecture.

`run` has two modes, which launch the same machine from the same launch options. Without
`--runs` it is one interactive boot: QEMU's serial output is the terminal's, and the guest has
a display window unless `--display` says otherwise. With `--runs N` it boots N times unattended,
in waves of `--parallel`, and classifies each run from its log (Classified boots below): how
CI's cells, burn-in and the local and release host runs boot, and how timing-dependent bugs
(races, lost wakeups, scheduling order) that one boot cannot reliably expose are shaken out.

```
cargo xtask run [--arch x86_64|riscv64] \
    [--cpus N] [--threads-per-core N] [--numa-nodes N] [--mem MIB] [--riscv-mmu sv39|sv48|sv57] \
    [--riscv-zkr on|off] [--riscv-zicfiss on|off] [--x86-paging 4|5] \
    [--x86-shadow-stack off|on] [--idle-wait off|on] [--iommu attached|absent] \
    [--second-disk PATH [--second-disk-block-size BYTES] [--second-disk-shared-line]] \
    [--debug-port PORT [--debug-target NAME]] [--test-devices] [--suspend] [--icount] \
    [--display window|framebuffer|headless] [--debug-listen] [--gdb] [--verbose]

cargo xtask run --runs N [launch options] [--display framebuffer|headless] [--debug-listen] \
    [--parallel N] [--timeout SECONDS] [--pass REGEX] [--fail REGEX] [--fail-also REGEX] \
    [--require REGEX]... [--crash-reports reports|none] [--whole-lines TAG]... \
    [--fail-grace-secs SECONDS] [--hold-on-hang] [--save-logs DIR] [--ktest-only-ok]
```

The launch options, the same in both modes:

| Option | Description |
|---|---|
| `--arch` | Target architecture (default: `x86_64`) |
| `--cpus` | Number of vCPUs to expose to the guest (default: `4`; bounded by `1..=8192`, `boot_protocol::MAX_CPUS`, the boot protocol's CPU ceiling) |
| `--threads-per-core` | Logical CPUs per core in the guest's topology (default: `1`; must divide `--cpus`). Above 1 the launch passes `-smp <cpus>,threads=<n>`, and QEMU derives the cores from it. On x86_64 the guest's `CPUID` leaf 0BH reports the SMT level under TCG and KVM alike, so `2` boots SMT sibling pairs, which the kernel's placement spreads threads across ([core/kernel/docs/scheduler.md](../core/kernel/docs/scheduler.md) § SMT Awareness); ktest's `integration::smt_siblings` logs the cores it finds. On riscv64 the kernel takes each hart as a core of its own whatever the topology says |
| `--numa-nodes` | NUMA nodes in the guest's machine (default: `1`, which passes no `-numa`; bounded by `1..=256`, `boot_protocol::MAX_NUMA_NODES`). Must divide `--cpus` into whole cores of `--threads-per-core` and `--mem` into whole MiB. Above 1 each node is a socket (`-smp` `sockets=<n>`) with an equal, contiguous share of the vCPUs and the memory, and every pair of nodes is 21 apart, not 20, the distance the kernel takes when the firmware gives none, so a boot's reported distances show that the firmware's were read. The firmware's tables (the ACPI SRAT and SLIT, and the device tree's `numa-node-id` and `distance-map`) name the nodes, which the kernel reports. A multi-node ktest boot runs at `--mem 1024`: ktest's retype cases need about 280 MiB in the largest RAM cap, and at the default 512 MiB split over two nodes the cut at the node boundary leaves each RAM cap under 256 MiB. After `cargo xtask mkdisk --harness ktest`, `cargo xtask run --arch <a> --runs 1 --timeout <s> --cpus 4 --numa-nodes 2 --mem 1024 --require '\[ktest\] numa nodes=2 cpu_nodes=2 ram_nodes=2 remote=21'` boots it and checks ktest's `integration::numa_topology` line. A multi-node svctest boot runs svctest's `memmgr_numa_refill` phase, which skips on one node: after `cargo xtask mkdisk --svctest ci`, `cargo xtask run --arch <a> --runs 1 --timeout 3420 --cpus 4 --numa-nodes 2 --mem 1024 --test-devices --suspend --require '\[svctest\] numa refill nodes=2 local'` boots it and checks the phase's line |
| `--mem` | Guest memory size in MiB (default: `512`) |
| `--riscv-mmu` | Guest RISC-V paging-mode ceiling (default: `sv48`; riscv64 only, ignored on x86_64). Sets the QEMU `svNN` CPU properties, which cap the `satp` modes the CPU implements (and the DTB `mmu-type` QEMU authors); the bootloader takes the DTB `mmu-type` as the candidate (Sv57 when the firmware publishes no DTB, as under EDK2) and confirms it with a `satp` write-probe that falls back to the next-narrower mode ([core/boot/docs/page-tables.md](../core/boot/docs/page-tables.md) § Mode negotiation), and the kernel recovers the active mode from `satp`, per [docs/memory-model.md](../docs/memory-model.md) § RISC-V (Sv39 / Sv48 / Sv57). The default sets `sv48` because QEMU's `rva23s64` CPU otherwise offers `sv39` alone |
| `--riscv-zkr` | Whether the guest RISC-V CPU implements the Zkr entropy source (default: `on`; riscv64 only, ignored on x86_64). Appends `zkr=on` or `zkr=off` to the QEMU `-cpu` model. With it, OpenSBI grants S-mode the `seed` CSR and the kernel's pool seeds from it beside the firmware boot seed (`entropy: seeded from hardware RNG`); `off` boots the path without the source, where the kernel's probe of the CSR traps and the pool seeds from the boot seed and jitter ([core/kernel/docs/entropy.md](../core/kernel/docs/entropy.md) § Sources and graceful degradation). Runs with `off` are manual ([docs/testing.md](../docs/testing.md#coverage-tiers) § Coverage tiers) |
| `--riscv-zicfiss` | Whether the guest RISC-V CPU implements Zicfiss, the shadow stacks the kernel runs on (default: `on`; riscv64 only, ignored on x86_64). Appends `zicfiss=on` or `zicfiss=off` to the QEMU `-cpu` model. With it the kernel logs `shadow stacks: on`; `off` boots the same kernel without them ([core/kernel/docs/return-address-integrity.md](../core/kernel/docs/return-address-integrity.md) § riscv64 Mechanism), which the `zicfiss` case also does |
| `--x86-paging` | Guest x86-64 paging depth (default: `4`; x86_64 only, ignored on riscv64). Appends `la57=off` (`4`) or `la57=on` (`5`) to the QEMU `-cpu` model on every accelerator, which sets the CPUID LA57 bit the bootloader negotiates the depth from ([core/boot/docs/page-tables.md](../core/boot/docs/page-tables.md) § x86-64: Negotiated Paging Depth); the kernel recovers the depth from `CR4.LA57`, per [docs/memory-model.md](../docs/memory-model.md) § x86-64. The default pins `4` because TCG's `-cpu max` otherwise advertises LA57. `5` on a native accelerator (KVM, HVF, WHPX, NVMM) whose host CPU lacks LA57 fails before launch, naming the TCG route (`SERAPH_ACCEL=tcg`), since QEMU would drop the property with a warning and boot 4-level |
| `--x86-shadow-stack` | Whether the guest x86-64 CPU offers CET supervisor shadow stacks (default: `off`; x86_64 only, ignored on riscv64). Appends `cet-ss=off` (`off`) or `cet-ss=on,enforce` (`on`) to the QEMU `-cpu` model on every accelerator, so whether the kernel runs on shadow stacks ([core/kernel/docs/return-address-integrity.md](../core/kernel/docs/return-address-integrity.md)) is the run's choice and never the host's: `-cpu host` would otherwise pass `CET_SS` through wherever the host's KVM offers it. `on` refuses to start where the accelerator cannot offer the feature, TCG among them, rather than boot without it. The `cet` case, `cargo xtask test cet`, is where shadow stacks are booted ([docs/testing.md](../docs/testing.md#coverage-tiers) § Coverage tiers) |
| `--idle-wait` | Whether the guest CPU offers the monitored wait the kernel's idle loop takes where every CPU has it, so that waking an idle CPU sends no IPI ([core/kernel/docs/scheduler.md](../core/kernel/docs/scheduler.md) § Idle Thread) (default: `off`). `off` appends `monitor=off` (x86-64, every accelerator) or `zawrs=off` (riscv64) to the QEMU `-cpu` model, and the kernel idles in `HLT` or `WFI`. `on` appends `zawrs=on` on riscv64 and `monitor=on` under x86-64 TCG, where an idle vCPU then spins on its host thread, since TCG returns from `WRS.NTO`, and from `MWAIT` with more than one vCPU, at once. Under x86-64 KVM, `on` passes `-overcommit cpu-pm=on`, under which KVM runs the guest's `MWAIT` without an exit and QEMU reports `MONITOR` to the guest only where the host's KVM can disable `MWAIT` exits; it is refused when the host CPU reports no `MONITOR`, and this path is untested on the project's hosts. `on` is refused under HVF, WHPX and NVMM. The kernel's boot log names the wait it took (`idle: wait mwait`, `hlt`, `wrs.nto` or `wfi`) |
| `--iommu` | Whether the machine's IOMMU is attached (default: `attached`): `intel-iommu` on x86-64, with interrupt remapping and 32-bit destinations offered (`intremap=on,eim=on`, under KVM on a `kernel-irqchip=split` machine) for every image but one that boots ktest alone, whose IOMMU remaps DMA alone (`intremap=off`, under KVM on KVM's I/O APIC; see Attached devices), `riscv-iommu-pci` in Bare mode (`off=off`) at 00:01.0 on riscv64, with the `virtio-pci` devices a driver of the system binds behind it (`iommu_platform=on`). `absent` boots the no-IOMMU variant, the no-iommu device cell of the local and release host runs ([docs/testing.md](../docs/testing.md#coverage-tiers) § Coverage tiers), which keeps devmgr's unconfined path covered while the attached IOMMU confines every device a driver binds, on both architectures ([docs/device-management.md](../docs/device-management.md#dma-safety-model) § DMA Safety Model) |
| `--second-disk` | Attach `PATH` as a second disk: its own `virtio-blk-pci` device (drive `hd1`) beside `disk.img`, presenting the logical block size of its GPT (see Attached devices). `mkdisk --split-data` authors `disk-data.img` for it; any GPT image at 512- or 4096-byte blocks serves too, and any other image needs `--second-disk-block-size` |
| `--second-disk-block-size` | Logical and physical block size, in bytes, of the second disk's device, overriding the size read from its image: a power of two of at least 512, up to QEMU's own limit. A size above virtio-blk's `MAX_BLOCK_SIZE` (4096), such as `8192`, stages the refused second disk of the disk variations ([docs/testing.md](../docs/testing.md) § Coverage tiers) |
| `--second-disk-shared-line` | Place the two disks' devices on one `INTx` line instead of a line each, the first disk moved onto the second disk's line so the second keeps the location the storage statement `mkdisk --split-data` stages names, and launch both disks with no MSI-X (see Attached devices), staging the boot in which two virtio-blk devices share one line. Requires `--second-disk` |
| `--debug-port` | Attach the debug port (see Attached devices): a `virtio-serial-pci` device with one `virtconsole` port, which devmgr binds as the debug port ([services/drivers/virtio/console/README.md](../services/drivers/virtio/console/README.md)), its host end a TCP server on `127.0.0.1:PORT` that does not wait for a client. A host debugger connects with `target remote localhost:PORT`. The console keeps the UART on `-serial stdio` |
| `--debug-target` | Stage the GDB stub ([system/services/gdbstub/README.md](../services/gdbstub/README.md)) for this boot, attached to the process whose `argv[0]` is `NAME` (for a service, the first word of its recipe's `argv`): write the stub's template from `system/config/svcmgr/debug/` into `system/config/svcmgr/services/` with `NAME` appended to its `argv`, repack the disk images in the layout they have (`disk.img`'s block size, and `disk-data.img` when it is there), and print the host GDB command line, with the store file of the process binary's build id (`symbols/<build-id>.elf`) for symbols when a staged recipe names it or it is installed in `programs/`, `system/services/`, `system/tests/fixtures/programs/` or `system/tests/fixtures/`, searched in that order; the stub reports the load bias, so GDB relocates the symbols itself. `NAME` is one word of at most 64 bytes, procmgr's name length. The stub is removed and the images repacked in that layout when QEMU exits; a `run` interrupted before that leaves it staged until a `build` or a full `mkdisk` reinstalls the sysroot's recipes, or the next `run --debug-target`; `mkdisk --repack-only` keeps it. Requires `--debug-port` |
| `--test-devices` | Attach the test devices (see Attached devices): `edu` and five `pci-testdev` functions, which svctest's devmgr phases drive and which no other launch attaches. svctest fails, naming this flag, when they are missing. The svctest boot also needs the test class files staged ([docs/testing.md](../docs/testing.md#gating) § Gating) |
| `--suspend` | Launch a machine whose guest can sleep ([docs/power-management.md](../docs/power-management.md)). On x86_64 it passes `-global ICH9-LPC.disable_s3=0`, after the `ICH9-LPC.disable_s3=1` of every x86_64 launch, and the interactive boot also serves a QMP socket and prints the [`cargo xtask wake`](#cargo-xtask-wake) command that names it. On riscv64 it starts QEMU once more, before the boot, to write the machine's device tree, adds the node that has OpenSBI offer System Suspend, and passes the result with `-dtb` (`src/sleep_launch.rs`; [docs/build-system.md](../docs/build-system.md#qemu-and-firmware) § QEMU and Firmware); an interrupt the guest armed wakes it. With `--runs` no wake socket is served, so on both architectures the guest arms its own wake. A svctest boot needs this flag: its `system_sleep` phase sleeps the machine and wakes it by the clock's alarm, and fails, naming the flag, without it |
| `--icount` | Count instructions: QEMU runs the machine on single-threaded TCG (`-accel tcg,thread=single`) with `-icount shift=0,sleep=on,align=off`, so while a vCPU runs, the guest's clock, and the cycle counters the benchmarks read, advance one tick per retired instruction, and at one CPU a window that does not idle, and that no interrupt or other thread enters, counts the same from run to run unless its path's cost depends on the order of earlier host-timed events; at more than one CPU the vCPUs share the clock, so a window also counts the other vCPUs' instructions ([docs/testing.md § Benchmarks](../docs/testing.md#benchmarks-bench-cell)). While every vCPU idles, the clock follows the host's time up to the next timer deadline (`sleep=on`), so a device completion, which lands on the host's clock, ends the idle as it would on hardware; under `sleep=off` the clock would jump to that deadline ahead of the host's I/O, and a guest's I/O timeout would expire before the device answered. A window that idles therefore counts host time: a gated benchmark's window must not idle, and a benchmark that waits on a device is reported, not gated ([§ `cargo xtask bench-check`](#cargo-xtask-bench-check)). Always TCG, whatever `SERAPH_ACCEL` says. On x86_64 the `-cpu` model also takes `-x2apic`: QEMU's icount cannot serve the x2APIC timer (`Bad icount read` once the kernel arms it), so the kernel runs its xAPIC paths. The bench cell's boots ([§ `cargo xtask bench-check`](#cargo-xtask-bench-check)); a functional boot does not take it |
| `--display` | What the guest presents for display (see Attached devices): `window`, QEMU std VGA in a display window; `framebuffer`, the adapter with no window (`-display none`), on a host with or without a graphical backend, so the bootloader hands the kernel a GOP framebuffer and devmgr spawns the framebuffer driver: the framebuffer device cell ([docs/testing.md](../docs/testing.md#coverage-tiers) § Coverage tiers); `headless`, no adapter, so devmgr spawns no framebuffer driver. Default: `window` for the interactive boot, `headless` with `--runs`, which refuses `window` |
| `--debug-listen` | Expose the guest's gdbstub without pausing it (QEMU `-s`, tcp::1234), so a wedged guest can be attached to post hoc: `gdb -ex 'target remote :1234'`. With `--runs`, requires `--parallel 1` (one gdbstub port). Conflicts with `--gdb` |

The interactive boot's own options, which `--runs` refuses:

| Option | Description |
|---|---|
| `--gdb` | Start QEMU with a GDB server on localhost:1234; QEMU pauses at startup. Userspace binaries are PIE with a per-spawn randomized base (ASLR, #39; see [docs/userspace-memory-model.md](../docs/userspace-memory-model.md) § Image Placement): take the bias from the creator's log line (procmgr `spawn image bias=0x… (<argv0>)`, init `[init] <svc> image bias=0x…`, kernel `init: PIE bias=0x…`) and load symbols with `add-symbol-file symbols/<file> -o <bias>`, `<file>` being the store file `symbols/manifest` lists for the image's install path: the installed image is stripped and carries no symbols ([docs/build-system.md](../docs/build-system.md#symbols-store) § Symbols Store) |
| `--verbose` | Show all serial output; by default output is filtered until `[--------] boot:` appears |

**x86-64** selects an acceleration backend per host: KVM on Linux,
HVF on macOS, WHPX on Windows, NVMM on NetBSD, or TCG everywhere else
(see `SERAPH_ACCEL` below to override). KVM/HVF hosts must advertise
x86-64-v3 (AVX2/BMI2/FMA — Haswell+ / Excavator+) because the userspace
target is pinned to that psABI level
([docs/build-system.md](../docs/build-system.md) § Custom Targets); TCG mode uses
`-cpu max,migratable=no` which emulates the same baseline. Requires
OVMF firmware (`dnf install edk2-ovmf` / `apt install ovmf` /
`pacman -S edk2-ovmf` / Homebrew `brew install qemu` /
FreeBSD `pkg install edk2-qemu-x64`).

**RISC-V** always uses TCG with edk2 UEFI firmware and OpenSBI (loaded
automatically by QEMU's `virt` machine). Requires edk2 RISC-V firmware
(`dnf install edk2-riscv64` / `apt install qemu-efi-riscv64`) and
riscv64 QEMU. `xtask` passes QEMU's `rva23s64` CPU model with the AIA properties, and
`-machine virt,aia=aplic-imsic,aclint=on` (the IMSIC as the firmware's only IPI device), on every
riscv64 QEMU launch (see [docs/build-system.md](../docs/build-system.md) § QEMU and Firmware).

**QEMU version**: every command that launches a guest refuses a QEMU older than 11.1, on either
architecture, naming the minimum ([docs/build-system.md](../docs/build-system.md) § QEMU and
Firmware).

#### Attached devices

Every `run` attaches, on both architectures, the disk image as `virtio-blk-pci` (drive `hd0`), a
`virtio-keyboard-pci` keyboard (`id=kbd0`, the device the `terminal` case injects keys into over
QMP), a modern-only `virtio-rng-pci,disable-legacy=on` entropy source, the guest UART on `-serial
stdio`, and, unless `--iommu absent`, the machine's IOMMU: on x86-64 `intel-iommu`, and on
riscv64 `riscv-iommu-pci` in Bare mode, with the disks, the keyboard, and the RNG behind it
(`iommu_platform=on`). The x86-64 IOMMU offers interrupt remapping with 32-bit destinations
(`intel-iommu,intremap=on,eim=on`), which makes a KVM launch's machine `q35,kernel-irqchip=split`,
to every image but one that boots ktest alone, and an image whose harnesses the sysroot does not
record takes it too. The IOMMU of a ktest image remaps DMA alone (`intel-iommu,intremap=off`), and a
KVM launch of it keeps KVM's I/O APIC (`q35,kernel-irqchip=on`): ktest never turns interrupt
remapping on, and on the split irqchip every access to an I/O APIC redirection entry exits to
QEMU's process, which ktest's interrupt cases would pay on every delivery. svctest and usertest boot
devmgr, which turns remapping on, so remapped delivery is tested there. A run's launch line names
the x86-64 irqchip: `irqchip=kvm`, `irqchip=split`, or, under any other accelerator, `irqchip=qemu`.
The firmware drives the RNG first (EDK2's `VirtioRngDxe` serves the bootloader's `EFI_RNG_PROTOCOL`
draw on riscv64; OVMF binds it on x86-64, where its RDRAND driver answers the draw), and at run time
devmgr binds the `virtio-rng` driver of the `hwrng` class to it. A launch of the `tpm` case alone
(x86-64) attaches a TPM 2.0, `tpm-tis` or `tpm-crb` on an `swtpm` socket, and leaves the RNG
out ([§ The `tpm` case](#the-tpm-case)). The riscv64 IOMMU is the first
device of the command line, pinned at 00:01.0, so every auto-placed device takes a slot above it:
QEMU's ACPI RIMT describes the IOMMU as translating only the requester IDs above its own.
`--test-devices` adds, on both architectures, `-device edu,dma_mask=0xffffffff`, QEMU's DMA test
device (PCI `1234:11e8`) with a 32-bit DMA mask so its engine reaches the interrupt addresses the
forged-message phase writes, behind the IOMMU when one is attached, which only svctest's DMA
confinement and MSI phases drive
([services/drivers/test-dma/README.md](../services/drivers/test-dma/README.md)), and five QEMU
`pci-testdev` functions (PCI `1b36:0005`) at pinned addresses 0x15 (`multifunction=on`), 0x15.1
(`membar=16K`), 0x16, 0x17 (`membar=4K`) and 0x18 (`membar=8K`), which the test-only `test-fault`
driver binds ([services/drivers/test-fault/README.md](../services/drivers/test-fault/README.md)). No
other launch attaches them, and no production driver binds them. On x86-64 a launch also attaches
`-device vmgenid,guid=auto`, the VMGENID generation-ID device
([core/kernel/docs/entropy.md](../core/kernel/docs/entropy.md) § Whole-VM-snapshot detection
(VMGENID)); QEMU's riscv64 `virt` machine has no VMGENID. `--display window` adds QEMU std VGA: the
q35 default adapter on x86-64, and on riscv64 `-device VGA` with a `qemu-xhci`/`usb-kbd` pair, added
only when a `gtk` or `sdl` display backend is available. `--display headless` drops the display
adapter, so no framebuffer is advertised. `--display framebuffer` keeps the adapter with no display
window (`-display none`): the q35 default adapter on x86-64 and `-device VGA` alone on riscv64,
whatever display backends QEMU has. `--debug-port` adds a `virtio-serial-pci` device, behind the
IOMMU when one is attached, carrying one `virtconsole` port on the character device `seraph-debug`,
a TCP server on `127.0.0.1` at the given port (`server=on,wait=off`).

The disk device presents the logical block size of the image it boots, 512 or 4096 bytes
(`logical_block_size` and `physical_block_size`), read from the LBA its GPT header sits at, so a
4Kn image from `mkdisk --block-size 4096` boots as a 4Kn disk with no launch option; every
launcher (`run` and the `test` cases) does the same. `run` attaches `--second-disk` as a
second `virtio-blk-pci` device on drive `hd1`, at its own image's block size unless
`--second-disk-block-size` sets it. A two-disk launch pins the
disks to PCI slots `0x10` and `0x12`, which OVMF (x86-64) and the `virt` host bridge (riscv64)
route to distinct `INTx` lines, so each disk has a line of its own. The
second disk is at slot `0x12` (PCI `0000:00:12.0`) in every launch, the location the statement
`mkdisk --split-data` stages names. With `--second-disk-shared-line` the first disk sits at slot
`0x0e` instead, which both machines route to the second disk's line, and both disks are launched
with `vectors=0`, so they present no MSI-X
capability and devmgr gives their driver the line they share
([docs/device-management.md](../docs/device-management.md) § Interrupt Delivery). OVMF routes
every x86-64 PCI slot to one of two lines, so in a two-disk x86-64 boot the keyboard shares a
line with a disk.

Every disk a launch attaches (the boot disk, the second disk, and the data disk behind a hotplug
port) and every block node the `hotplug` case adds over QMP (`blockdev-add`) drops the guest's
flushes of its image: `cache.no-flush=on` (`DISK_CACHE_NO_FLUSH`, `src/qemu.rs`), which the image's
file node inherits. The virtio-blk driver negotiates `VIRTIO_BLK_F_FLUSH`, and fatfs flushes the
disk for every request that writes
([fs-driver-protocol.md](../services/fs/docs/fs-driver-protocol.md#durability) § Durability), so
with flushes on every such request would wait for flushes of the host's file system, whose latency
is the host disk's, or on a host that is itself a virtual machine its own host's, and moves with
that storage rather than with the system's code: the boots' timings, and the `fsbench.write`
benchmark's ([docs/testing.md](../docs/testing.md#benchmarks-bench-cell) § Benchmarks), would follow
it. A write the device completes is in the host's page cache, which every later reader of the image
sees, a later boot of it included; only a crash of the host loses it. The firmware's flash
(`if=pflash`) keeps QEMU's default.

#### Environment variables

These override `cargo xtask run`'s built-in firmware and accelerator
selection. None are required when the host follows FHS conventions
and the distro ships standard firmware packages.

| Var | Effect |
|---|---|
| `SERAPH_OVMF_CODE` | Direct path to the OVMF code firmware. Must be set together with `SERAPH_OVMF_VARS`, as the RISC-V pair is; the two skip the per-platform default search. CI sets the pair to Arch's `edk2-ovmf` images; a host whose OVMF predates edk2-stable202602 (Ubuntu's 2025.11 among them) sets it to a build with the warm-reset fix ([docs/build-system.md](../docs/build-system.md) § QEMU and Firmware). |
| `SERAPH_OVMF_VARS` | Direct path to the OVMF variable-store template of the same build (`OVMF_VARS.fd`). See the pairing rule of `SERAPH_RISCV_CODE`. |
| `SERAPH_RISCV_CODE` | Direct path to `RISCV_VIRT_CODE.fd`. Must be set together with `SERAPH_RISCV_VARS` — partial overrides are rejected (a custom code image paired against the system vars template corrupts NVRAM state). |
| `SERAPH_RISCV_VARS` | Direct path to `RISCV_VIRT_VARS.fd`. See pairing rule above. |
| `SERAPH_OVMF_SECURE_CODE` | Direct path to an OVMF code image built with Secure Boot and SMM, for the boots of `cargo xtask test secureboot` and `cargo xtask test varstore` alone. Set together with `SERAPH_OVMF_SECURE_VARS`. CI sets the pair to Arch's `edk2-ovmf` images, as it does the default pair. |
| `SERAPH_OVMF_SECURE_VARS` | Direct path to the variable-store template of the same build. |
| `SERAPH_RISCV_SECURE_CODE` | Direct path to a `RISCV_VIRT_CODE.fd` built with Secure Boot, for the boots of `cargo xtask test secureboot` alone. Set together with `SERAPH_RISCV_SECURE_VARS`. CI sets the pair to Arch's `edk2-riscv64` images ([docs/build-system.md](../docs/build-system.md) § QEMU and Firmware). |
| `SERAPH_RISCV_SECURE_VARS` | Direct path to the variable-store template of the same build. |
| `SERAPH_ACCEL` | One of `auto` / `tcg` / `kvm` / `hvf` / `whpx` / `nvmm`. `auto` (the default) runs per-host detection. Cross-arch guests (e.g. riscv64 on x86) always resolve to `tcg`; an explicit non-`tcg`/`auto` override in that case emits a stderr warning. Unrecognized values also warn and fall through to detection. |

Default firmware search paths per host:

- **Linux** OVMF, each a code image with the variable-store template beside it, the first pair
  whose two files exist: `/usr/share/OVMF/OVMF_CODE_4M.fd` with `OVMF_VARS_4M.fd` (Debian,
  Ubuntu), `/usr/share/edk2/ovmf/OVMF_CODE.fd` with `OVMF_VARS.fd` (Fedora),
  `/usr/share/edk2/x64/OVMF_CODE.4m.fd` with `OVMF_VARS.4m.fd` (Arch),
  `/usr/share/edk2-ovmf/x64/OVMF_CODE.fd` with `OVMF_VARS.fd` (older Arch),
  `/usr/share/OVMF/OVMF_CODE.fd` with `OVMF_VARS.fd` (older Debian and Ubuntu)
- **Linux** RISC-V, the first directory holding both `RISCV_VIRT_CODE.fd` and `RISCV_VIRT_VARS.fd`:
  `/usr/share/edk2/riscv`, `/usr/share/edk2-riscv`, `/usr/share/qemu-efi-riscv64`
- **Linux** Secure Boot, for the `secureboot` case and, on x86_64, the `varstore` case alone: OVMF's
  SMM build with the template of its default pair, `/usr/share/OVMF/OVMF_CODE_4M.secboot.fd`
  (Debian, Ubuntu), `/usr/share/edk2/ovmf/OVMF_CODE.secboot.fd` (Fedora) or
  `/usr/share/edk2/x64/OVMF_CODE.secboot.4m.fd` (Arch); RISC-V `/usr/share/edk2/riscv64`
  (Arch's `edk2-riscv64`, the one distribution build known to have Secure Boot). On macOS and
  BSD, QEMU's `edk2-x86_64-secure-code.fd` with `edk2-i386-vars.fd`, and no RISC-V default
- **macOS** (both): `/opt/homebrew/share/qemu`, `/usr/local/share/qemu`; OVMF is QEMU's
  `edk2-x86_64-code.fd` with `edk2-i386-vars.fd`
- **BSD** (both): `/usr/local/share/qemu`, `/usr/local/share/uefi-firmware`; OVMF is QEMU's pair
  in `/usr/local/share/qemu`
- **Windows / other**: no defaults; the relevant `SERAPH_*` env var pair is required.

Every launch, on both architectures, boots on a variable store of its own: a fresh copy of the
firmware's template, `target/xtask/vars/<pid>-<serial>.fd`, writable pflash unit 1 beside the
read-only code image, removed once its QEMU has exited. A variable the firmware or the bootloader
writes (the bootloader's security floor, [docs/signing.md](../docs/signing.md) § Rollback Floor,
and its enrolled trust store, § Trust Store) is therefore seen by no later launch; the `rollback`
and `enrolment` cases alone boot several times on one store.


#### Classified boots (`--runs`)

With `--runs N`, `run` boots the sysroot N times unattended and classifies each run's outcome
from its log by patterns in the syntax of § Pattern syntax. Each run boots its own copy of the
disk images (and of the riscv64 firmware variables), so the runs of a wave never share a writable
drive. The options below require `--runs`; `--debug-port` requires `--parallel 1` (one host
port), and `--debug-target` stages the GDB stub, repacking the images in the layout they have,
before the runs copy them, and removes it after the last run; it is refused for an image that
boots ktest, which runs no svcmgr to launch the stub.

| Option | Default | Description |
|---|---|---|
| `--runs` | (interactive boot) | Total runs, dispatched in waves of `--parallel`; selects the classified boot |
| `--parallel` | `1` | Concurrency: QEMU instances in flight at once |
| `--timeout` | `30` | Per-run timeout in seconds; expired runs are SIGKILLed and classified `HANG` (unless a pass marker matched first) |
| `--pass` | the marker of the image's harness | Regex marking a successful run. The default is `\[<harness>\] ALL TESTS PASSED`, and `\[[^\]\s:]+:usertest\] ALL TESTS PASSED` for usertest, whose lines logd renders with its session's profile name first, the terminal marker ([docs/testing.md](../docs/testing.md) § Reporting marker) of the one harness the image boots, which its pack recorded in `sysroot/.image-harness`: `ktest` for the ktest bundle, otherwise each of `svctest`, `usertest` and `ubench` whose recipe was staged on a layer the image holds. An image that boots no harness, or several, has no default, and `--runs` refuses to start without `--pass`; an image with no record is refused until it is packed again (`cargo xtask mkdisk`). An image of a focused ktest runs only with `--ktest-only-ok`, and its default is `\[ktest\] SELECTED TESTS PASSED`. On match, and every `--require`, `--crash-reports` and `--whole-lines` check holding, the log is discarded and the run is classified `PASS` |
| `--fail` | `SOME TESTS FAILED\|KERNEL EXCEPTION\|FATAL:\|PANIC( at \|: )\|=== WATCHDOG\|entropy: SELFTEST FAIL` | Regex marking a failed run; the **first** match wins, the log is preserved as `FAIL-<run>.log`, and failure takes precedence over success. The default's markers are explained below the table |
| `--fail-also` | (none) | A further regex marking a failed run, matched beside `--fail` rather than in its place, so the default's markers still apply: a log matching either is `FAIL`, at `--fail`'s precedence and with its `--fail-grace-secs` kill. The framebuffer device cell passes `'framebuffer case skipped'`, so a boot in which svctest's framebuffer case skips fails |
| `--require` | (none) | A regex a line of the log must match for the run to pass; repeatable, each must match a line. A run whose `--pass` matched but whose log has no line matching one of them is `FAIL`, its reason naming the pattern |
| `--crash-reports` | (none) | Check the crash service's report blocks in each passing run's log: every block must be complete and hold the fields its kind, thread, and status require, read with `shared/crash-report`, the crate crashd emits them with ([services/crashd/docs/block-format.md](../services/crashd/docs/block-format.md)); the copies of a block sent again read as one and must agree, a marker or value that a line inside a stall span (as `--whole-lines` defines one) ends in is read, unless a line outside gives it, and held against nothing, and a block may lack as many other lines as are torn in such spans between its markers, their values not required. A block may be incomplete only when a line of svctest's `logd_reserve`, `logd_restart` or `logd_crash_block` phase, one of each at the most, names its id as not checked, crashd's bounds having passed on a slow host, and then lacks its last lines alone: it has no end marker, no required field is absent before the last field that is there, beyond as many as are torn as above, each value has the form of its key, and its copies agree; the run's report names each. `reports` also requires one `vm` and one `exception` block of the `crashme` fixture's main thread and one `exception` block of a `spawned` thread (its `worker` mode), found through the badge logd's `reclaim:` line names it by, each complete, its walk starting at its instruction pointer, matched by the kernel's `handler declined, reason=0x<id>` line, and carrying the stack pointer the kernel's `USERSPACE FAULT` register dump of that line's thread prints, so the block read the thread the kernel killed; the `vm` block's `addr` must also be the faulting address that dump prints (`cr2` on x86_64, `stval` on riscv64). `none` requires no block at all. A run whose check fails is `FAIL`, its reason the check's; a `QEMU-CRASH` run is not checked. CI's svctest boot passes `reports`, its `crash-endpoint` svctest boot and its usertest boot `none`; the model is in [docs/testing.md](../docs/testing.md) § Crash reports |
| `--whole-lines` | (none) | Check the console in each passing run's log between the lines `<TAG> begin` and `<TAG> end ...`: every line there is one console line, and each sender's numbered lines arrive whole, in order, none missing, except in a stall span: from the kernel's `klog: reader stalled` report to its `klog: reader attached again` record, a line that is not one console line is torn and accepted, and each sender's numbers may skip, and the end line's counts exceed the lines seen, by no more lines than the span's torn lines hold ([docs/testing.md](../docs/testing.md#console-whole-lines) § Console whole lines). Repeatable: each tag's window is checked. A run whose check fails is `FAIL`, its reason the check's, naming the tag; a passing run whose window a stall span reached prints a `note:` line naming it; a `QEMU-CRASH` run is not checked. CI's svctest boot passes `--whole-lines whole-lines --whole-lines serial-burst --whole-lines log-flood`, the tags svctest's `console_whole_lines`, `serial_transmit` and `logd_flood` phases log ([services/svctest/README.md](../services/svctest/README.md); the console is in [docs/console-model.md](../docs/console-model.md)) |
| `--fail-grace-secs` | `10` | After the first `--fail` match, the first launch-failed or death line of rule 2 below, or the first refusal line of rule 3, wait this many seconds (bounded by `--timeout`) before SIGKILL, so the trailing fault dump still lands in the log. A crashed run thus aborts ~grace seconds after the first match instead of idling to `--timeout` |
| `--hold-on-hang` | off | On a hard-timeout `HANG` (no `--fail` match), do not kill QEMU: print the attach instructions and block until the instance is terminated externally, preserving the wedged guest for a debugger. Pair with `--debug-listen`. Requires `--parallel 1` |
| `--ktest-only-ok` | off | Accept an image whose ktest a focused build made (`build --ktest-only`), as the image's pack recorded it in `sysroot/.image-harness`, whatever ktest a later build installed: without it `--runs` refuses such an image, since a focused boot validates nothing, and with it the default `--pass` is the focused run's marker. Refused for an image that boots no focused ktest |
| `--save-logs` | off | Also copy every run's log, whatever its outcome, to `DIR/<arch>-<cpus>cpu-<run>.log`, with a trailer line `[run] arch=<a> cpus=<n> accel=<kvm\|tcg\|...> icount=<on\|off> run=<r> outcome=<STATUS> wall_s=<secs> clocksource=<name> commit=<sha\|->` appended, `commit` being the one the run counts at (§ `cargo xtask runs-report`), `-` for none, and `clocksource` being the host kernel's clocksource as the run ended (`/sys/devices/system/clocksource/clocksource0/current_clocksource`, `unknown` on a host that reports none). DIR is created if absent and never purged, and a file of the same name is overwritten. The copies are what `ktest-timing`, `bench-check` and `bench-baseline` read |

The default `--fail` regex matches the cross-harness terminal marker
`[<harness>] SOME TESTS FAILED` ([docs/testing.md](../docs/testing.md)) plus the
kernel's own death markers: `KERNEL EXCEPTION` and `FATAL:` for a hardware trap,
`PANIC at` or `PANIC:` for a Rust `panic!`, `=== WATCHDOG` for a scheduler
wedge-detector dump, and `entropy: SELFTEST FAIL` for a kernel entropy self-test
failure ([core/kernel/docs/entropy.md](../core/kernel/docs/entropy.md) § Testing), so a crash
classifies `FAIL` rather than `HANG`. The benign `USERSPACE FAULT` path matches none of these.
Override with a never-matching pattern (for example `'$.^'`) to disable.

**Harness-bound defaults**: the default `--pass` and the death line of rule 2 below are bound to
the harnesses the image's pack recorded, so a line of another process, or of another harness,
holding `ALL TESTS PASSED` is not a pass. The `--fail` markers are the invoker's. Override
`--pass` for other configurations:

```sh
# Default (the marker of the harness the image boots)
cargo xtask run --arch x86_64 --parallel 4 --runs 100

# Custom marker
cargo xtask run --arch x86_64 --parallel 4 --runs 100 \
    --pass 'my-app: shutdown clean' --fail 'PANIC'
```

**Output**: one line per completed run, plus a summary block. Logs for
non-passing runs are preserved under `target/xtask/run/` as
`OK-<run>.log`, `RESET-<run>.log`, `FAIL-<run>.log`, `HANG-<run>.log`, `ERR-<run>.log`, or
`QEMU-CRASH-<run>.log`. PASS logs are discarded there (`--save-logs` keeps a copy of every log
elsewhere). A run that did not pass prints a `note:` line for each line of its log that reports a
VirtIO driver's wired line delivering nothing (`interrupt: no delivery on the wired line`) or
delivering again (`interrupt: delivery resumed on the wired line`), in log order and at most 8 with
a count of the rest: on such a line the driver's timed ISR read completes every request up to
`ISR_POLL_MS` late, so the run fails on a phase's time or the boot's timeout with no line of its
own naming the cause
([services/drivers/virtio/core/README.md](../services/drivers/virtio/core/README.md)). Beside each
log it keeps, in either place, whose log holds a crash-report block, a run writes the block's
symbolized report, `cargo xtask symbolize --log`'s output against the current sysroot and symbols
store, as `<name>.crash.txt` for `<name>.log`, and removes a stale `<name>.crash.txt` of a log
without one; it symbolizes only for a run that keeps its log, and a failure writing the report is a
warning that changes no outcome. Each invocation first removes the run logs, crash reports and stall
records an earlier one left under `target/xtask/run/`, so the preserved files are its own.

**Stall record**: each boot carries a second QMP monitor, `-qmp unix:<socket>,server=on,wait=off`
on a socket of the run's private directory, beside the run's own, which the shutdown watcher holds
from QEMU's start. QEMU does not wait for a client on it, and nothing queries it unless the record
below is taken, so it changes neither the boot nor its verdict. The live log scan feeds a watch the
bytes the log gained at each poll. At the first `request in flight: ` line of a virtio-blk driver
(of any instance, `[virtio-blk#2]` included), a request the device has not completed 5 s after its
submission ([services/drivers/virtio/blk/README.md](../services/drivers/virtio/blk/README.md)
§ Slow requests), the watch takes the stall record on a thread of its own, so the scan never waits
on it. The record reads the host first: the name, state and wait channel of each thread of the
QEMU process (`/proc/<pid>/task`), the host's `/proc/pressure/io`, and the `Dirty` and
`Writeback` lines of `/proc/meminfo`. It then queries the queue state of each virtio-blk device
on that monitor (`x-query-virtio-queue-status`, then `x-query-virtio-queue-element` of queue 0
for the driver's available index as the device reads it), which waits on QEMU's main loop. Its
reading names the layer holding the request: `held` (`inuse` of 1 or more: the device took it,
and QEMU's block layer is waiting on the host), `not taken` (the available index is past the
device's `last-avail-idx`: the device missed its notification or read the ring wrong),
`completed` (neither, and the used index has caught up: it completed after the driver's check),
or `unknown`. The run prints a `note:` line with the reading, and writes the record as
`<name>.stall.txt` beside each log it keeps, removing a stale one of a log without one. A query
that fails is recorded as failed, and neither the record nor its failure changes the outcome.

**Outcome precedence**:
1. `--fail` regex matches → `FAIL` (a live match also triggers early abort
   after `--fail-grace-secs`, bounded by `--timeout`; the verdict is unchanged)
2. svcmgr's `[svcmgr] launch failed: <harness>` or `[svcmgr] service died: <harness>` line for a
   recorded harness that svcmgr launches (`svctest`, `ubench`), before the first `--pass` match →
   `FAIL`, its reason naming the line. svcmgr logs the first when it gives up the harness's launch,
   its retries spent, so the harness never runs; a fault in the harness's own process logs no
   marker. Either leaves the system idle; a live match arms the `--fail-grace-secs` kill as rule 1's
   does. A death line after the pass marker, the harness's own exit after a `SHUTDOWN` that pwrmgr
   answered, changes nothing, and a marker a restarted instance logs after the death does not make
   the run a `PASS`. usertest leads the test profile's session, so for its image sessiond's
   `[sessiond] session <slot> ended: its leader …` line, and svcmgr's two lines for `sessiond`,
   whose death ends that session, take the harness's lines' place. ktest has no supervisor to log
   its death: a fault of its own thread stays a `HANG`
3. svcmgr's report of a file of one of its configuration directories,
   `/system/config/svcmgr/services/` (the recipes) and `/system/config/devmgr/classes/` (devmgr's
   class files), or of a directory's index, that it did not apply: a `[svcmgr]` line at `WARN` or a
   more severe level whose text names a path of one of them, anywhere in the log → `FAIL`, its
   reason naming the line. svcmgr logs each such file it refuses, cannot parse, does not read or
   drops, and a pass that applies no file of a directory, on such a line
   ([services/svcmgr/docs/service-definitions.md](../services/svcmgr/docs/service-definitions.md) §
   Reconciliation and § Device class files), and the boot runs on without what the file configures,
   so a pass marker before or after the line does not make the run a `PASS`. A live match arms the
   `--fail-grace-secs` kill as rule 1's does. The check is always on: `--fail` does not replace it.
   The `signing` case, whose boots refuse such files on purpose, boots through its own judge, not
   `run`
4. `--pass` regex matches → `PASS` (even if QEMU was watchdog-killed,
   which is the normal case for kernels that idle after success), unless a `--require` pattern
   matches no line of the log or the `--crash-reports` or `--whole-lines` check fails → `FAIL`, its
   reason naming the pattern or the defect
5. init-logd's last line, `handover complete; init-logd thread exiting`, with no userspace line
   (`[<seconds>] LEVEL  [<name>] ...`, a name other than `kernel`) after it → `FAIL`, its reason
   naming the lost console: real-logd, which owns the console from the handover on, wrote nothing
   to it. A `[kernel]` line does not count, since the kernel writes its own lines in the same
   shape as the ones logd relays. A run with nothing at all after that line, as one the watchdog
   cut off there, is not judged by it, nor is a run killed by SIGSEGV or SIGABRT (rule 8), nor a
   boot with no handover (ktest)
6. Watchdog timeout → `HANG`
7. Exit code 0 with no marker → `RESET` when the reason of QEMU's QMP `SHUTDOWN` event is
   `guest-reset`: the guest reset the machine (a triple fault, or a reset it asked for), which
   `-no-reboot` turns into an exit as a power-off is. Each run serves QEMU a QMP socket that QEMU
   waits on before it runs the guest, so no event comes before the run's watcher has connected.
   With another reason (`guest-shutdown`, a power-off) → `OK`. A run whose watcher failed
   after it connected reads no reason and is `OK` too, with a warning naming the error: there the
   two cannot be told apart. A watcher that cannot connect leaves the guest unstarted, so the run
   is a `HANG`, with the same warning. `RESET` fails the set as `OK` does
8. Killed by SIGSEGV/SIGABRT with no marker → `QEMU-CRASH` — the host emulator
   crashed. Tallied in the summary and preserved as `QEMU-CRASH-<run>.log`. It fails the set, since
   QEMU also aborts on assertions in its device models that a guest can trigger. SIGKILL is
   excluded (the `--timeout` kill, or an OOM).
9. Other exit code → `ERR rc=<n>` (a signal death is reported as `128 + signum`,
   e.g. `139` for SIGSEGV)

---

### `cargo xtask wake`

Wake the sleeping guest of an interactive `cargo xtask run --suspend` on x86_64.

```
cargo xtask wake SOCKET [--timeout SECONDS]
```

`SOCKET` is the QMP socket the launch printed. The command waits up to `--timeout` seconds
(default: 10) for QEMU to report the guest asleep, since QEMU refuses a wake while the guest runs,
then sends `system_wakeup`. It fails when the guest does not fall asleep in that time, naming the
state QEMU reports, and on a machine that takes no wake request from the host, as QEMU's riscv64
`virt` does not. A `cargo xtask test` case that drives a sleep calls the same code
(`qmp::wake`, with `sleep_launch::SleepLaunch` for the launch).

---

### `cargo xtask mkdisk`

Re-mirror `rootfs/` into `sysroot/`, re-synthesise test fixtures, choose what the image boots
(the harness whose bundle it composes, the bootloader's knobs, the log-level configuration), and
regenerate `disk.img` without invoking cargo. Use after editing `rootfs/` to refresh the boot
image without paying for a full `cargo xtask build` (which would also check formatting, run
clippy, and compile and install every binary). Requires a populated, arch-tagged sysroot from a
prior `cargo xtask build`.

The mirror is authoritative over the rootfs-managed subtrees (`system/config/`,
`system/tests/data/`, `data/`): files deleted from `rootfs/` are pruned from the sysroot, while
build-owned trees (`system/kernel/`, `esp/`, `system/services/`, `programs/`, the rest of
`system/tests/`) and the synthesised fixtures, which the build keeps by name, are left untouched. To
pack a hand-staged sysroot that diverges from `rootfs/` — e.g. a test recipe copied from
`sysroot/system/config/svcmgr/tests/` into `sysroot/system/config/svcmgr/services/` — use
`--repack-only`, which skips the re-mirror and packs the sysroot as it stands (a plain repack would
prune the hand-added recipe); the repository's data files (the log-level configuration and the
platform tables) are installed in either case. Every pack, `--repack-only` included, re-signs the
kernel, the ELF images and the other files a bundle list names in place ([§ Signing](#signing)), so
a hand-staged image is packed with the local identity's signature, not its own. The mirror rules are
owned by [rootfs/README.md](../rootfs/README.md).

Every pack, `mkdisk`'s included, composes the ESP from the installed files: the bootloader and
the kernel, and `sysroot/esp/EFI/seraph/bootstrap.bundle` for the harness recorded in
`sysroot/.harness`, which `cargo xtask build` records as `init` and `mkdisk --harness` as the
harness it is given; every later pack composes the same harness's bundle until another
`mkdisk --harness` or a full `cargo xtask build`. An edit to a bundle list in
`rootfs/system/config/bundle/` therefore reaches the bundle at the next `mkdisk`. The image carries
exactly the knobs `--knob` names: each `mkdisk` removes every other knob from `\EFI\seraph\`, so
a knob an earlier pack staged does not outlive the next `mkdisk` that omits it.

The bundle's entries are the installed files the harness's bundle list names, each by its install
path: `/system/config/bundle/init.x86_64.list` or `init.riscv64.list` for `init`, and
`/system/config/bundle/ktest.list` for `ktest`, installed from
[`rootfs/system/config/bundle/`](../rootfs/system/config/bundle/). A list holds one `init <path>`
line, naming the object of the bundle's `init` slot, and one install path per line for every other
entry; `#` starts a comment. A harness has either one list for every architecture or one per
architecture, never both. The bootloader and init address entries by name, so order is not
significant. The compose appends one entry no list names, the bundle's signed index
`/system/config/boot/bundle.index`, as its last entry ([docs/signing.md](../docs/signing.md) § Which
Stage Verifies What); the counts below leave it out. `init`'s bundle holds 10 entries: `init`, the 6
boot modules, the IOMMU driver of the architecture's family (`iommu-vtd` on x86-64, `iommu-riscv` on
riscv64), the log-level configuration `/system/config/init/log-levels.conf`, installed from the
repository's `services/init/log-levels.conf`, or from the file `--log-levels` names, and the
boot-time policy `/system/config/boot/policy.conf`, which every bundle carries
([docs/signing.md](../docs/signing.md) § Configuration). The log-level configuration names the log
level of each service init spawns
([services/init/docs/bootstrap.md](../services/init/docs/bootstrap.md) § Log levels); an edit to it
takes effect at the next `mkdisk` or `build`, with no rebuild of a component, as does an edit to a
list. `ktest`'s bundle holds 2 entries: `ktest` as its `init` entry and the boot-time policy, which
ktest does not read; ktest is monolithic and does not spawn userspace.

`disk.img` carries four GPT partitions: the EFI System Partition
(from `sysroot/esp/`), the arch-specific Seraph root (from `sysroot/`,
excluding `esp/` and `data/owners/`), an arch-neutral `SERAPH_DATA`
partition (from `sysroot/data/owners/`), and a 256 MiB raw swap partition of the arch-neutral
`SERAPH_SWAP` type GUID (no filesystem, left zero), always the last partition of its image. The
data partition is authored unconditionally; `mkdisk --split-data` authors it and the swap
partition on a second image, `disk-data.img` beside `disk.img`, which then carries the ESP and
root, for a boot that attaches the pair (`run --second-disk disk-data.img`), and stages the storage
statement naming the two by their unique GUIDs on the disk at the second disk's PCI location,
`pci:0000:00:12.0`, at `sysroot/system/config/vfsd/storage.conf`, which the pack signs in the
configuration role under `/system/config/vfsd/storage.conf`: vfsd gives a disk other than the boot
disk a role only where the statement names its partition on that disk. The `hotplug` case stages its
own statement naming the location behind the first hotplug port instead. Every other authoring
removes a `disk-data.img` left beside it, and a statement whose body is the staged one. vfsd
auto-mounts the data partition at `/data/owners` and never serves that path from the root partition
([docs/storage.md](../docs/storage.md) § GPT Role-GUID Discovery), so owners' storage is on the data
partition or nowhere. The root partition of a services-layer or harness image also carries a decoy
copy of `sysroot/data/owners/`, which svctest's unmount phases show no walk reaches; the default
and ktest images carry none (`disk::root_carries_decoy`). Every GUID the images carry is fixed
(each image's disk GUID and each partition's unique GUID), and so is every FAT volume's metadata, so
two authorings of one layout from one sysroot write identical images. The images' logical block
size, the unit of their GPT LBAs and the sector size of their FAT volumes, is 512 bytes, or 4096
bytes (4Kn) from `mkdisk --block-size 4096`. `build` and `mkdisk` both author the partitions above;
`build` authors them at 512 bytes on a single image, so a 4Kn or split boot runs `mkdisk` after it.
`run --debug-target` and the `terminal`, `debug-port`, `shutdown`, `hotplug`, `kaslr`, `signing` and
`dma-confinement` cases repack the images in the layout they find: `disk.img`'s block size, and the
data partition on `disk-data.img` when that image is there. The cases boot that layout, attaching
`disk-data.img` as the second disk when it holds the data partition; `run` attaches a second disk
only as `--second-disk` names it.

`src/fat.rs` writes each FAT volume in one pass, with its variant chosen by its cluster count as
the FAT specification's type rule chooses it: at 4 KiB clusters the ESP (64 MiB), root
(192 MiB) and data (256 MiB) volumes are FAT16, and a volume too large for FAT16's 65524
clusters is FAT32. Each volume's data region starts on a cluster boundary, every timestamp is
1980-01-01, and the volume serial number is the first four bytes of the partition's unique GUID.
Each file's clusters are contiguous and allocated in the order of the tree, but for the files a
volume places first, which take the data region's first clusters: the root partition places
`system/tests/data/bench.bin` first, so its chain lies in the first FAT sector at both block sizes
and fsbench's read counts do not move with the files the image holds before it
([services/fixtures/fsbench/README.md § Fixture](../services/fixtures/fsbench/README.md#fixture)).
A name that is an upper-case 8.3 name is stored as that alone, and any other with a long name;
mkdisk refuses a host name FAT cannot store (one not UTF-8, one with a reserved character or a
trailing space or period, two names of one directory that differ only in case, or an upper-case
8.3 name another name of its directory is looked up as), and gives no long name a short name
another name of its directory is looked up as.

#### The image check

Every pack (`build`'s, `mkdisk`'s, and each case's that repacks) checks the images it has just
written (`src/image_check.rs`), so no image exists unchecked. It reads each image's GPT through
vfsd's parser (`vfsd-gpt`), copies every partition but the raw swap partition to
`target/xtask/image-check/`, and runs `fsck.fat -n` from dosfstools, a reader independent of the
writer in `src/fat.rs` that changes nothing, on the copy. The pack fails on the first volume
`fsck.fat` does not pass, printing what `fsck.fat` printed, and when `fsck.fat` is not on
`PATH`, naming the package to install.

It then reads the ESP, the root and the data partition with xtask's FAT reader (`src/fat_read.rs`,
built on the `fatfs` service's decoders) and checks that the root and data partitions hold only what
the kind of image the pack wrote holds (the image's kind, below), each file placed by its install
path as the layer record's install rows place it (`src/layers.rs`). It fails naming every file the
kind does not hold and every file no install row places.

It then reads the release note of every ELF file on the root and data partitions outside
`/system/kernel/` (the kernel and the bootloader, which neither procmgr nor init loads) with the
decoder procmgr refuses a create with (`elf::check_release`, `src/release_note.rs`;
[abi/process-abi/README.md](../abi/process-abi/README.md) § Release note): each must declare the
image's release, apart from the release fixtures `svctest_fixtures::RELEASE_FIXTURES` lists, each of
which must be refused exactly as listed. The build derives those from the installed `spawn-target`,
changing the fields of its release-note records and no other byte. It fails naming every binary
judged otherwise, with its judgement.

It then reads the stores and sets on the root partition (`src/apps/check.rs`): the image set and the
image store in every image that holds the services layer (the ktest image holds none of it), and
each test set the image's kind holds, when the image installs every file the set's apps copy or
holds the set; a test set in an image whose kind does not hold it fails the check. Each set must
parse, its sub-listings open under its references, and each row's directory, named by its seal hash,
agree with its seal: the seal parses, its body's SHA-512 is the row's seal hash and its identifier
the row's, every sub-listing opens, every file a line names is present with the line's length,
SHA-512 and hash tree root, beside each such file that carries a root its tree file, holding the
nodes the packer writes for it, and the directory holds no file its seal does not name, a tree file
no line's root names among them. A store may hold no directory no row names. In the fixtures set, a
refusal fixture of `svctest_fixtures::apps::APP_FIXTURES` must show exactly the faults its defect
gives (the changed, missing, length, sub-listing, line-role, seal-hash and identifier fixtures one
each, the others, which a later reader refuses on the set or the chain, none), and every fixture
must have its row: the prefix fixtures and their control only when the signing identity holds the
fixture keys, as a generated one always does (§ Apps and sets); and the leader app
(`svctest_fixtures::apps::LEADER_APP`) must show exactly a changed file, its
`LEADER_CHANGED_FILE`. In the programs set, a broken copy
of the library app (`test_sets::BROKEN_LIBRARIES`) must show exactly the one fault it is made with:
the changed copy a changed file, the short and the long copies a length, the unnamed copy a file its
seal does not name, and the node and no-tree copies a tree file; the broken-data app
(`test_sets::BROKEN_APP`) must show exactly three, a changed file, a length and a file its seal does
not name. The test statement's machine set,
`/data/machine/config/apps.set`, and its copy signed as an image set, `/data/machine/apps.set`,
are each checked against the machine store as a set without refusal fixtures, where the pack wrote
them. It fails naming every set, row and file judged otherwise.

It then reads every service recipe on the root partition, each file named `*.svc` wherever it lies,
so a test recipe a staging would copy into svcmgr's directory is read too, with svcmgr's own parser
(`svcmgr_defs::parse`): no recipe but one whose binary is sessiond's
(`/system/services/sessiond`) may set `session_creator = yes`, since sessiond is the one holder of
procmgr's session-creator kind ([docs/threat-model.md](../docs/threat-model.md)). A recipe the
parser refuses, which svcmgr never launches, carries no flag. It fails naming every other recipe
that sets it, with its binary.

It then makes the check every pack makes of the ESP it composes (`src/esp.rs`), of the image this
time ([docs/boot-media.md](../docs/boot-media.md) § The ESP): the bootloader at both of its paths
equals `/system/kernel/boot.efi`, the kernel `/system/kernel/kernel`, and each entry of the bundle
the installed file its bundle list names, the lists read from the root partition's
`/system/config/bundle/` and the harness chosen by the bundle's entries; the bundle holds every
entry its list names, and its index, and no other; and the ESP holds no other file than an empty
presence-only knob in `\EFI\seraph\`, a trust request at `\EFI\seraph\trust-request` or a key file
under `\EFI\seraph\keys\`, which the bootloader writes. The architecture is the root partition's
type. For the kernel layer's image, whose root partition holds nothing, the installed files and the
lists are the sysroot's, and the ktest bundle's list must name only files of the kernel layer. It
fails naming every object that differs, is missing, or copies a file that is not installed. A pack
that writes substitutes in place of installed files, as the `signing` case's refusal images do,
skips the ESP check, since its ESP is by design no copy of the installed files. The check adds about
half a second to a pack at 512-byte blocks, and under a second at 4096.

```
cargo xtask mkdisk [--arch x86_64|riscv64] [--repack-only] [--harness init|ktest] \
    [--svctest ci|burn-in|none|crash-endpoint | --ubench | --usertest] \
    [--knob nokaslr|mapredo|nopstore]... [--log-levels FILE] \
    [--block-size 512|4096] [--split-data]
```

| Option | Default | Description |
|---|---|---|
| `--arch` | `x86_64` | Target architecture — must match the existing sysroot's arch tag |
| `--repack-only` | `false` | Skip the `rootfs/` re-mirror and pack the sysroot as it stands, the repository's data files installed and its objects re-signed as every pack signs them — preserves a hand-staged service set the authoritative mirror would otherwise reconcile |
| `--harness` | the recorded one | Record the harness whose bundle this and every later pack composes: `init` for the regular userspace init, `ktest` for the kernel-test harness |
| `--svctest` | none | Stage the svctest boot with a fixture set, on the services layer (below): svctest's recipe, sessiond's test recipe and the set's fixture recipes copied from `system/config/svcmgr/tests/` into `system/config/svcmgr/services/`, every other fixture's recipe removed from it, oomd's and logdisk's test recipes copied over the default ones, crashd's test recipe copied over the default one (no crashd at all for `crash-endpoint`), the test class files of `system/config/devmgr/tests/` copied into `system/config/devmgr/classes/`, and the set's record written into the staged recipe's `env` line as `SVCTEST_FIXTURES` (with `SVCTEST_PHASES` for a set that selects phases); `ci` stages every fixture, as the canonical svctest cells do, `burn-in` `memhog`, `reserve-creator` and `stopsrc`, as the burn-in cell does, `none` no fixture, and `crash-endpoint` no fixture and no crashd, with svctest running only its startup phases, `svctest_fixtures` and `crash_endpoint`; and the trust request that enrols the machine local test root marked `MACHINE_LOCAL` staged in the ESP (`svctest_stage::stage_machine_local_request`), signed by the identity in the enrolment role, which every svctest boot applies on its fresh firmware variables, so the policy's `admit local` admits what that root signs; refused when a recipe the set needs is missing, when the bundle to be packed is ktest's, which launches no service, and when another trust request is staged, which `cargo xtask trust-request --clear` removes ([docs/testing.md](../docs/testing.md#gating) § Gating, svctest fixture sets). Every pack of a sysroot that does not stage svctest clears that request and keeps any other |
| `--ubench` | `false` | Stage the ubench boot on the services layer, as `--svctest` stages svctest's: ubench's recipe copied from `system/config/svcmgr/tests/` into `system/config/svcmgr/services/`, and logdisk's recipe, svctest's fixture recipes, and each staged profile that starts its session at boot with its image grants removed, whose work would run beside the measurements; refused when crashd's or oomd's staged recipe is svctest's test recipe, which an earlier svctest staging left and only the re-mirror replaces (a `--repack-only` pack), and when the bundle to be packed is ktest's; conflicts with `--svctest` |
| `--usertest` | `false` | Stage the usertest boot, led by a session of the test profile: sessiond's usertest recipe, pwrmgr's and acpid's test recipes copied from `system/config/svcmgr/tests/` over the default ones in `system/config/svcmgr/services/`, the terminal's recipe removed, and the test profile copied from `system/config/sessiond/usertest/` into `system/config/profiles/`; refused when svctest's or ubench's recipe is staged, which an earlier staging left and only the re-mirror replaces, and when the bundle to be packed is ktest's (`--harness ktest`, or recorded with no `--harness` given); conflicts with `--svctest` and `--ubench` |
| `--knob` | none | Stage a presence-only bootloader knob in `\EFI\seraph\`, repeatable or comma-separated: `nokaslr` boots the kernel at its deterministic (un-randomized) layout ([core/boot/docs/boot-flow.md](../core/boot/docs/boot-flow.md) § Step 5d: Apply the KASLR Slide), for GDB / symbolization; `mapredo` makes the first attempt of the bootloader's steps 6 and 7 redo whatever its memory map's size ([core/boot/docs/memory-map.md](../core/boot/docs/memory-map.md) § Sizing the Entry Array); `nopstore` makes the bootloader reserve no persistent-store region. Every knob not named is removed |
| `--log-levels` | the repository's | Install `FILE` at `/system/config/init/log-levels.conf` in place of `services/init/log-levels.conf`; refused, before anything changes, unless init's parser (`services/init/log-levels`) accepts every line, since init ignores a line it refuses |
| `--block-size` | `512` | Logical block size of the authored images: `4096` writes the GPT at 4096-byte LBAs and formats every FAT volume with 4096-byte sectors (a 4Kn disk) |
| `--split-data` | `false` | Author the data and swap partitions on `disk-data.img` and the ESP and root on `disk.img`, both at `--block-size`, and stage the storage statement naming the two on the disk at the second disk's slot; omit to author all four on `disk.img` and remove a stale `disk-data.img` and the staged statement |

A boot that redoes the bootloader's steps 6 and 7 logs `boot: memory map: mapredo knob present;
redoing steps 6 and 7`, which `run --runs --require` matches, once in the run
([docs/testing.md](../docs/testing.md#steps-6-and-7-redo-ktest-cell) § Steps 6 and 7 redo). A
log-levels file that sets only `vfsd = debug` (`services/init/log-levels-vfsd-debug.conf`), with
logd's serial sink at debug, makes `DEBUG  [vfsd] ` and `DEBUG  [fatfs] ` lines appear, fatfs
logging at the level of vfsd, which spawns it, and no `DEBUG  [devmgr] ` or `DEBUG  [procmgr] `
line, which `run --runs --require` and `--fail-also` match
([docs/testing.md](../docs/testing.md#log-levels-usertest-cell) § Log levels).

The image's kind. Every pack writes on the root and data partitions what the kind of image its
sysroot's staging asks for holds, each file judged by its install path in the layer record's install
rows (`src/layers.rs`; [docs/testing.md](../docs/testing.md#harnesses) § Harnesses), a recipe also
by the install paths it names. With the ktest bundle (`--harness ktest`) it writes the kernel
layer's image, whose root and data partitions hold no file. When the staged services hold
`svctest.svc` or `ubench.svc`, it writes a services-layer image, which holds no file of the programs
layer (`/system/tests/programs/`, `/system/tests/usertest`, and every recipe that
names one). When a staged recipe names a test feature (usertest's, a case's fixture's) or publishes
a negative-test twin (pwrmgr's and acpid's test recipes), it writes a test image, the whole system
with its test features. Otherwise it writes the default image, the whole system without any test
feature: nothing under `/system/tests/`, and neither `test-dma`, nor the test recipes, class files
and data files, nor the ktest bundle's list. A file no install row places fails the pack, and so
does a staging of two harnesses (the recipes `svctest.svc` and `ubench.svc`, and the test
profile `system/config/profiles/usertest.profile`): an image boots one harness, so the pack names
each recipe and how it is staged rather than leave one out, and the way back is a full `mkdisk`,
then the one harness's staging.
`--svctest` and `--ubench` remove from `system/config/svcmgr/services/` every recipe that names a
file of the programs layer or another services-layer harness, and the autostarted terminal's
`terminal.svc` by name, and stage sessiond's test recipe
(`system/config/svcmgr/tests/sessiond.svc`) over the default one and the services layer's profiles
and image policy (`system/config/sessiond/tests/`, whose profiles are led by test apps, most of
them by `test.seraph.leader` of the fixtures set: `src/svctest_stage.rs`) over the image's, so a
later `--repack-only` keeps the composition and the boot runs no program. In a sysroot that stages
the svctest boot, the sign writes into that image policy, before it signs the configuration trees,
the lines that admit the test statement when the pack writes it (§ Apps and sets):
`machine-config = admit local` and the
pin of the build's root, which signs the statement, and `machine-config.trust = 1`
(`svctest_stage::write_machine_admit`), and beside it image policy's grants ceiling,
`/system/config/sessiond/machine.grants`, which bounds the test statement's machine grants, and
the image's spaces file, `/system/config/sessiond/spaces.conf` (`fixture::IMAGE_SPACES`,
`machine-image` granted to `operator`); the policy in the tree carries neither line, since the pin
is the build identity's, and a sign whose pack writes no statement drops them, the ceiling and the
spaces file.

Example — stage `svctest` as the canonical cells do and run it (`--repack-only` keeps the staging;
a plain repack would restore the removed recipes):

```sh
cargo xtask mkdisk --repack-only --svctest ci --arch x86_64
cargo xtask run --arch x86_64 --test-devices --suspend
```

Example — boot the staged svctest set from a 4Kn disk, then with the data
partition on a second disk:

```sh
cargo xtask mkdisk --repack-only --block-size 4096
cargo xtask run --arch x86_64 --suspend
cargo xtask mkdisk --repack-only --split-data
cargo xtask run --arch x86_64 --suspend --second-disk disk-data.img
```

Example — switch to ktest, run, then switch back to regular init:

```sh
cargo xtask mkdisk --arch x86_64 --harness ktest
cargo xtask run --arch x86_64 --display headless

# Reset to default-init for the next boot:
cargo xtask mkdisk --arch x86_64 --harness init
cargo xtask run --arch x86_64
```

See [docs/testing.md](../docs/testing.md) for the test-harness gating
contract.

---

### `cargo xtask clean`

Remove the sysroot, the symbols store `symbols/`, the disk images `disk.img` and
`disk-data.img`, and any per-launch variable store a killed launch left under
`target/xtask/vars/` (and optionally `target/`).

```
cargo xtask clean [--all]
```

| Option | Description |
|---|---|
| `--all` | Also run `cargo clean` to remove the `target/` directory |

---

### `cargo xtask test`

Run Seraph's tests: the unit tests, and the host-driven QEMU cases.

#### Unit tests

Check the formatting of the selected packages, lint the test code and, over the whole workspace,
the host crates, then run Seraph unit tests on the host target and under riscv64 emulation.

```
cargo xtask test [--component boot|protocol|kernel|init|all]
```

The formatting check runs `cargo fmt --check` over the selected packages (`--all` for `all`)
and fails on unformatted source as `cargo xtask build`'s check does, rewriting nothing, so a change
tested before its push is checked before CI reads it.

The lint pass runs `cargo clippy --tests` over the selected packages, once for
`x86_64-unknown-linux-gnu` and once for `riscv64gc-unknown-linux-gnu`, with all warnings treated as
errors, so test code gated on either architecture is linted on any host. Each pass only checks: it
builds `std` from source for its target (`-Zbuild-std=std,panic_unwind,test`), needs no rustup
target, and links nothing. `xtask` reaches the `object`, `addr2line` and `rustc_demangle` crates of
the toolchain sysroot under `rustc_private`, which link the prebuilt `core` and so cannot build
beside a `std` built from source; those two passes leave it out (`PREBUILT_STD_ONLY`), and a third
lints its test configuration for the host target alone, against the prebuilt `std`. It is
host-only, so no riscv64 Linux build of it runs. Every pass allows the lints `TEST_RELAXED_LINTS`
in `src/commands/test/host.rs` names, as [docs/coding-standards.md](../docs/coding-standards.md)
§ Clippy states.

Over the whole workspace (`all`), it then lints the host crates' non-test code as
`cargo xtask build` does (`clippy_host` of `src/commands/build.rs`: `xtask`, the wrapper shim and
the path-account plugin under the workspace lints, then the fuzz engine and targets with
`--cfg fuzzing`), so CI's `host-tests` job, which runs on every change, proves the pass every
build job's build runs.

Tests compile for the host — no `--arch` flag needed. The workspace-level
`panic=abort` profile does not affect the test harness.

Then the tests of the selected packages, the host-only `xtask` and `seraph-wrapper-shim` left
out (`HOST_ONLY`), build for `riscv64gc-unknown-linux-gnu` with `std` from source, link with
`riscv64-linux-gnu-gcc`, and run under QEMU's user-mode emulator
(`qemu-riscv64 -L /usr/riscv64-linux-gnu`), so a test gated on riscv64 runs on an x86_64 host.
That build uses an unwinding `dev` profile (`CARGO_PROFILE_DEV_PANIC=unwind`), since the test
harness cannot link with a `std` built for `panic=abort`. The command fails, naming the packages
to install, when the emulator, the cross compiler or its C library is missing
([docs/build-system.md](../docs/build-system.md) § Toolchain).

The command is admitted as a build under the [Host launch rules](#host-launch-rules), and takes
their `--wait-host`, `--host-override` and `--grant` options. The unit-test form refuses `--arch`,
`--cpus`, `--mem`, `--release`, `--alone` and `--timing`.

#### Cases

The host-driven QEMU tests, which boot the current sysroot and drive or watch the boot from the
host, are cases of one registry, not commands of their own:

```
cargo xtask test <CASE> [--arch x86_64|riscv64] [--cpus N] [--mem MIB] [case options] [host options]
cargo xtask test --cell svctest|usertest|ktest [--arch A] [--cpus N] [--mem MIB] [--release] \
    [--lanes N] [host options]
```

Without `--arch`, `--cpus` and `--mem` a case boots `x86_64` with 4 vCPUs and 512 MiB. The host
options are `--wait-host SECS`, `--host-override`, `--alone`, `--timing` and `--grant HOLDER`
([Host launch rules](#host-launch-rules)); a case or a cell is a boot under them. A case refuses a
case option it does not take, and `--cause`, `--port`, `--gdb`, `--riscv-mmu` and `--x86-paging`
require a case.

A case or a cell boots images that carry no trust request: when one is staged in the sysroot's ESP
([`cargo xtask trust-request`](#cargo-xtask-trust-request)), the runner checks that the sysroot was
built for the architecture, changing nothing when it was not, then removes the request and packs the
images again before the cases, then stages it and packs them again after them, whatever their
outcome, since each boot of a case starts on a fresh variable store and would decide the request
again. The `enrolment` case stages requests of its own for its boots.

The registry is `src/commands/test/cases.rs`. Each case's entry states the architectures it runs
on with its boots on each, the bundle its image must compose, the cell that runs it, and the case
options it takes:

| Case | Arches (boots) | Bundle | Cell | Case options |
|---|---|---|---|---|
| `terminal` | x86_64 (1), riscv64 (1) | init | usertest | none |
| `wedge` | x86_64 (2), riscv64 (4) | init | usertest | none |
| `cet` | x86_64 (2) | ktest | host run | none |
| `zicfiss` | riscv64 (2) | ktest | ktest | none |
| `machine-check` | x86_64 (1) | init | usertest | none |
| `vmgenid` | x86_64 (2) | init | usertest | none |
| `tpm` | x86_64 (2) | init | host run | none |
| `kaslr` | x86_64 (3), riscv64 (3) | ktest | ktest | `--riscv-mmu`, `--x86-paging` |
| `pstore` | x86_64 (3), riscv64 (3) | ktest | ktest | none |
| `varstore` | x86_64 (5), riscv64 (1) | ktest | ktest | none |
| `pstore-logd` | x86_64 (3), riscv64 (3) | init | usertest | none |
| `shutdown` | x86_64 (12), riscv64 (11) | init | usertest | `--cause` |
| `debug-port` | x86_64 (2), riscv64 (2) | init | host run | `--port`, `--gdb` |
| `signing` | x86_64 (16), riscv64 (16) | init | usertest | `--release` |
| `dma-confinement` | x86_64 (2), riscv64 (2) | init | usertest | none |
| `rollback` | x86_64 (3), riscv64 (3) | init | usertest | `--release` |
| `enrolment` | x86_64 (23), riscv64 (23) | init | usertest | none |
| `secureboot` | x86_64 (5), riscv64 (5) | init | usertest | `--release` |
| `hotplug` | x86_64 (4), riscv64 (3) | init | host run | none |
| `storage-roles` | x86_64 (6), riscv64 (6) | init | usertest | none |
| `fs-persist` | x86_64 (2), riscv64 (2) | init | svctest | none |
| `blk-stall` | x86_64 (1), riscv64 (1) | init | usertest | none |
| `launch-stall` | x86_64 (1), riscv64 (1) | init | usertest | none |

Before a case runs, `test` checks that the case runs on the architecture, that the sysroot was built
for it, and that the recorded harness is the case's bundle (`ktest` for `kaslr`, `pstore`,
`varstore`, `cet` and `zicfiss`, `init` for every other), and when it is not, names the
`cargo xtask mkdisk --arch A --harness X` that records it. A case is a pure runner: it builds
nothing but the `signing` case's revoking, role-scoped and chain bootloaders, the `rollback`
case's raising one and the `secureboot` case's one whose lock requires Secure Boot, boots the
sysroot as the
last pack left it but for a staged trust request, which the runner sets aside (above), stages and
removes only what it needs itself, and leaves the images in the layout it found them in; the
sections below state each one's staging. A new host-driven QEMU test is a case, added to the
registry and to `TestCase` in `src/cli.rs`, not a command; `cargo xtask lint-docs` fails until the
table above, a section of its own below, a heading of [docs/testing.md](../docs/testing.md#gating)
§ Gating, and the cell table of its § Coverage tiers state it (its `md-test-cells` rule, [§ `cargo
xtask lint-docs`](#cargo-xtask-lint-docs)). See [docs/testing.md](../docs/testing.md) for the
harness model.

Every unix socket a case (or `capture-acpi`) has QEMU or `swtpm` serve, a QMP socket or QEMU's
gdbstub, is in a directory of its own, `seraph-sock-<pid>-<n>` under the host's temporary directory
(`TMPDIR`, else `/tmp`), mode 0700, which the case removes with its sockets when it returns; a
process killed first leaves that directory behind and nothing else. The directory keeps a socket's
path within the host's `sun_path` limit (108 bytes on Linux) whatever the checkout's path: a path
past it, from a `TMPDIR` that long, is refused before QEMU starts, naming the path and its length,
not shortened. A QEMU that exits under a case, its command line refused or the guest powered off
early, is reported with its exit status and the last lines of its stderr, which the case echoes as
QEMU writes them, not as a marker that did not appear.

#### Cells

`cargo xtask test --cell T` runs every case the registry assigns to CI tester T's cells (the Cell
column above), on the architecture and in the registry's order, each whatever another's outcome, and
fails naming the cases that failed; for a tester with no case on the architecture it says so and
succeeds. A cell takes no case option but `--release`, which it passes on to `signing`, `rollback`
and `secureboot`. The cell table of [docs/testing.md](../docs/testing.md#coverage-tiers) § Coverage
tiers lists every cell with the cases it runs.

`--lanes N` (1 to 3; default 1) runs the cell's cases in up to N lanes side by side. The cell
assigns its cases to the lanes heaviest first, each to the lane with the least weight so far, by the
weight each registry entry gives (about the seconds the case takes in its slowest CI cell, 60 for an
entry that gives none); a lane runs its cases in the registry's order. The weights only balance the
lanes: the cell checks that the lanes hold every case of the cell exactly once before they start and
that they ran exactly those cases after, and a wrong or missing weight changes only which lane a
case runs in. Each lane runs in a private copy of the checkout under the host's temporary directory,
removed when the cell ends, and runs each of its cases as its own `xtask test <CASE>` process in
that copy, so every path a case reads or writes resolves inside the copy. The copy holds the source
tree (`git ls-files`, untracked files not ignored included) and the state the cases read or write:

| State | Cases that write it |
|---|---|
| `sysroot/` | every case but `fs-persist`, which packs from a copy, whose boots repack the images from it; `signing`, `rollback`, `enrolment` and `secureboot` also stage substitutes, requests, key files or knobs on its ESP |
| `disk.img`, `disk-data.img` | every case but `fs-persist`, through its packs |
| `symbols/` | none; a case's crash reports are symbolized against it |
| `target/xtask/signing/` | every case, whose packs sign under the trust store (with `SERAPH_SIGNING_DIR` set, CI's signing keys are outside the checkout and shared read-only) |
| `target/x86_64-unknown-uefi/`, `target/riscv64imac-seraph-uefi/`, and the host's `target/debug/build/` and `target/release/build/` | `signing`, `rollback` and `secureboot`, which build their bootloaders there, with their build scripts |
| `target/xtask/test/`, `target/xtask/run/` | every case, its logs |

A lane's case boots are admitted against the checkout's own host lock, as small boots
([Host launch rules](#host-launch-rules)): its copy is no git checkout, so the cell names the lock
directory to each case. Each lane's output is echoed prefixed `[lane N]` and kept in
`target/xtask/lanes/<N>/lane.log`, with the lane's `test/` and `run/` logs copied beside it when
the lane ends. The cell then reports each case's outcome, wall time and CPU time (its process's and
its boots', from `/proc`, where the host has it) and each lane's, and fails naming the cases that
failed. A failed case's report line ends with the last `error:` line the case printed, so its
cause reads from the report and not only from the lanes' interleaved output. Around the lanes it
records `sysroot/`, `symbols/`, the images and `target/xtask/signing/` of the checkout itself, and
fails, naming each path, when a lane changed one: a case that wrote outside its copy fails the cell
rather than racing another lane. `--lanes` above 1 refuses
`--alone` and `--timing`, which run a boot beside no other QEMU, and a `--cpus` above 4, whose
boots need the host to themselves.

CI (`.github/workflows/build-test.yml`) runs, in every cell after the cell's own boot, the
shipped `xtask` binary of the cell's build job (the tree action puts `target/debug` on the
`PATH`): `xtask mkdisk --arch A` (the plain repack: the `rootfs/`
re-mirror, the repository's log levels, no knobs, the recorded harness kept) and then
`xtask test --cell <tester> --arch A [--release] --lanes 3`: each
boot keeps about one of the runner's four vCPUs busy. The cases no cell runs, which are host runs
([docs/testing.md](../docs/testing.md#coverage-tiers) § Coverage tiers), are `hotplug`, `cet`,
`tpm` and `debug-port`.

#### The `terminal` case

Boot the terminal interactive test, exercising keyboard input end-to-end through the live
virtio-input driver and the autostarted `terminal`. Stages the GDB stub on the virtio-input driver
(`/system/services/drivers/virtio-input`), as `run --debug-target` stages it, launches QEMU headless
with a QMP control socket and the debug port, connects to the stub once it attaches and detaches,
which releases the driver, waits for the guest to print `terminal: READY for injection` on the
serial log, injects a known key sequence (`help`, a stray `x`, Backspace, Return) via QMP
`input-send-event`, and asserts — host-side — that the terminal's local echo, the shell's `$ `
prompt, and the relayed `help` output (`shell built-ins:`) appear on the serial stream. The shell's
first prompt goes to the serial driver directly while the terminal's READY line passes through
logd's journal, so the prompt can come first; the keyboard round counts a prompt seen before the
READY line. After the keyboard round passes, the transcript is cleared and the same sequence is
written to the guest UART over QEMU's bidirectional `-serial stdio`, with the same echo, prompt, and
`shell built-ins:` assertions (the serial RX round, #291). On the serial line it then writes
`hello`, `absent` and `commands`, each on a cleared transcript once the one before shows its output,
and asserts `hello from seraph userspace`, `shell: command not found: absent`, and the listing's
first line, `cat: seraph.commands cat, system root` (the app round: the shell launches a base app's
command through the view service, refuses a name `/commands` does not hold, and lists the commands
with their roots). It then kills the virtio-input driver through the stub, moving its main thread to
program counter 0, waits for the terminal's `[terminal] input driver at ordinal 1` line once devmgr
has restarted it, and injects the key sequence again on a cleared transcript, with the echo and
`shell built-ins:` assertions (the input restart round). Last it kills the serial driver through
QEMU's gdbstub, at a hardware breakpoint in the function that driver runs on each of the terminal's
reads, waits for `[terminal] serial driver at ordinal 1`, and writes the sequence to the guest UART
again on a cleared transcript, with the same assertions (the serial restart round). The stub's
recipe is removed and the disk images repacked in the layout they had afterwards. Once the rounds
pass, the case checks the boot's serial log: init-logd's window, from its first line to `handover
complete; init-logd thread exiting`, holds whole console lines only, and svcmgr's `serial clients
released: log sink open` line follows that last line, so the terminal was launched on logd's signal
and not on the bound; that line is read wherever it starts on a console line, since the shell's
first prompt, which ends no line, can stand before it ([svcmgr service
definitions](../services/svcmgr/docs/service-definitions.md#serial-clients) § Serial clients). The
case fails on an injection or stub error, a failed log check, or the 300 s timeout. This subsumes
the former standalone keyboard smoke test: the echoed `help` proves keysym decode, and
Return/Backspace prove the named-key decodes.

It stages only the GDB stub, which it removes again. `terminal.svc` is in the default
boot set, so the terminal autostarts
([services/terminal/README.md](../services/terminal/README.md) § Scope); just build and repack:

```sh
cargo xtask build
cargo xtask mkdisk
cargo xtask test terminal [--arch x86_64|riscv64] [--cpus N] [--mem MIB]
```

See [docs/testing.md](../docs/testing.md#interactive-input-terminal-case) § Interactive input.

#### The `wedge` case

Check the softlockup watchdog's report of a CPU wedged in the kernel with interrupts off, on either
arch ([docs/testing.md](../docs/testing.md#interrupts-off-wedge-wedge-case) § Interrupts-off wedge).
Boots the current sysroot's default boot headless twice, with QEMU's gdbstub on a unix socket ([§
Cases](#cases)), and waits for the terminal's `terminal: READY for injection` line, reading the
KASLR slide and each CPU's hardware id from the kernel's boot lines. It then stops the VM over the
GDB remote serial protocol, moves the chosen CPU's program counter from the idle loop's halt to the
kernel's `halt_loop`, which masks interrupts and halts for good, resumes the VM, and checks the
watchdog's report. The first boot wedges the highest-numbered AP, the second the BSP. On x86_64 the
report must also hold the wedged CPU's NMI frame with its `rip` inside `halt_loop`. Two more boots
check the hardlockup detector, on riscv64 under icount at `shift=3` and on x86_64 on the host's
accelerator: each
writes a jump to itself over `halt_loop`'s halt (`j .` over `wfi`, `jmp .` over `hlt`), moves every
CPU there in one stop, and requires each CPU's own frame (`SSE FRAME` or `NMI BACKTRACE`) with its
pc inside `halt_loop` before its `watchdog: cpuN hardlocked` line, and one dump; one boots at the
case's CPU count, one at a single CPU. A boot whose `hardlockup: not armed` line names a reason of
the platform skips that check, and the second boot then goes unmade (an x86_64 guest without a PMU,
under TCG or under KVM without a virtual PMU, names `no-counter`); any other reason fails it.

It reads the kernel's symbols from the sysroot's kernel image:

```sh
cargo xtask build [--arch x86_64|riscv64]
cargo xtask mkdisk [--arch x86_64|riscv64]
cargo xtask test wedge [--arch x86_64|riscv64] [--cpus N] [--mem MIB]
```

The guest has at least 2 vCPUs. The boot to the READY line is bounded by five minutes (ten under
icount), each gdbstub reply by twenty seconds, the search for the CPU halted in the idle loop, or
for every CPU halted there at once, by 100 stops 100 ms apart, and the report by two minutes (five
for the spin boots'). The case fails, killing QEMU, on any of those bounds, on a gdbstub it cannot
reach, and on a report line that is missing or wrong.

#### The `machine-check` case

Raise a machine check on the last application processor and then on the boot CPU, and check the
kernel's report of each and its log of an error left in their banks before it started, x86_64 only
([docs/testing.md](../docs/testing.md#machine-checks-machine-check-case) § Machine checks). Boots
the current sysroot's default boot headless with a QMP socket, runs the monitor's `mce` command for
each CPU while the firmware runs, waits for the terminal's `terminal: READY for injection` line, and
runs it for each CPU again.

```sh
cargo xtask build
cargo xtask mkdisk
cargo xtask test machine-check [--cpus N] [--mem MIB]
```

The boot to the READY line is bounded by five minutes and each report by 30 s. The case fails,
killing QEMU, on either bound, on a line of the log or of a report that is missing or wrong, and
when QEMU resets the machine or refuses a command. With `--cpus 1` it raises one on the boot CPU
alone.

#### The `cet` case

Check the kernel's CET supervisor shadow stacks, x86_64 only
([docs/testing.md](../docs/testing.md#cet-shadow-stacks-cet-case) § CET shadow stacks). Boots the
current sysroot headless twice under KVM with `-cpu host,cet-ss=on,enforce`: the first runs ktest
to its pass marker and requires the kernel's `shadow stacks: on` line before it (a kernel that
logs `shadow stacks: off` instead, which it does on a CPU reporting `CET_SS` without enhanced or
Automatic IBRS, since it then takes the retpoline sequence, fails the case naming that cause);
the second, with
QEMU's gdbstub on a unix socket ([§ Cases](#cases)), sets a hardware breakpoint at
`syscall::dispatch` once ktest has started, overwrites the return address at the stopped CPU's
stack pointer, resumes, and requires the kernel's report of `#CP` (vector 21, error code 1) at an
address inside `dispatch`, trying up to five calls.

A boot whose kernel faults with the exception report's `cet:` line showing `s_cet` without
`SH_STK_EN` and `int_ssp_table=0` ran on a host that lost the guest's CET state. On a host with the
CPUID hypervisor bit the case reports the run as inconclusive and boots again, up to four runs
of each boot, passing only on a run without it and failing as inconclusive after four; on any other
host that report fails the case
([docs/testing.md](../docs/testing.md#cet-shadow-stacks-cet-case) § CET shadow stacks).

The sysroot must hold the composed ktest bundle, and the case reads the kernel's symbols
from the sysroot's kernel image:

```sh
cargo xtask build --arch x86_64
cargo xtask mkdisk --harness ktest
cargo xtask test cet [--cpus N] [--mem MIB]
```

Each boot is bounded by five minutes and each gdbstub reply by 30 s. The case fails, killing
QEMU, on any of those bounds, on a gdbstub it cannot reach, and on a missing or wrong line. It
fails before the boots without KVM, and QEMU refuses to start, which fails it naming the refused
feature, when the host's CPU or KVM cannot give the guest CET shadow stacks: it never passes
without running them.

#### The `zicfiss` case

Check the kernel's Zicfiss supervisor shadow stacks, riscv64 only
([docs/testing.md](../docs/testing.md#zicfiss-shadow-stacks-zicfiss-case) § Zicfiss shadow stacks).
Boots the current sysroot headless twice under TCG:

- The first, with `zicfiss=on` and QEMU's gdbstub on a unix socket ([§ Cases](#cases)), requires the
  kernel's `shadow stacks: on` line. Once ktest has started, the case sets a hardware breakpoint at
  each instruction of `syscall::dispatch` that reloads its return address, overwrites the saved
  address in memory at the first hit, resumes, and requires the kernel's report of the
  software-check exception (`scause` 0x12, `stval` 3) at an address inside `dispatch`. It then
  walks the page tables of the reported `satp` in physical memory and requires a 4 KiB
  shadow-stack leaf over the reported `ssp`.
- The second, with `zicfiss=off`, requires the bootloader's report of a CPU without Zicfiss, no
  `shadow stacks: on` line, and ktest's pass marker.

The sysroot must hold the composed ktest bundle, and the case reads the kernel's symbols
from the sysroot's kernel image:

```sh
cargo xtask build --arch riscv64
cargo xtask mkdisk --harness ktest
cargo xtask test zicfiss --arch riscv64 [--cpus N] [--mem MIB]
```

Each boot is bounded by ten minutes to ktest's start or its pass marker, the fault's report by 30 s
and each gdbstub reply by one minute. The case fails, killing QEMU, on any of those bounds, on a
gdbstub it cannot reach, and on a missing or wrong line.

#### The `vmgenid` case

Boot the VMGENID snapshot-resume test (#395), x86_64 only — QEMU's riscv64
`virt` machine has no VMGENID. Boots headless with a fixed generation GUID,
waits for the kernel's `entropy: vmgenid armed` and the terminal's READY
markers, saves the guest via QMP `migrate` to a state file, quits the source,
then boots a second QEMU with a different GUID and `-incoming` restoring the
state. Asserts — host-side — the kernel's `entropy: VM generation change
detected` marker and a post-resume interactive liveness round (`help` over
QMP → `shell built-ins:` on serial). The case fails on a QMP error, a failed
migration, or a timeout: 180 s per marker-wait phase, 120 s for the
migrate-to-file poll, 30 s for the source to quit. Each failure names its step
(`setup`, `boot A`, `migrate to file`, `quit source`, `boot B`, `liveness`)
and its cause: the QMP error, the timeout with its bound, or the markers
awaited.

```sh
cargo xtask build
cargo xtask mkdisk
cargo xtask test vmgenid [--cpus N] [--mem MIB]
```

See [docs/testing.md](../docs/testing.md#snapshot-resume-vmgenid-case) § Snapshot resume for the
harness model and [core/kernel/docs/entropy.md](../core/kernel/docs/entropy.md) for the
snapshot-detection design.

#### The `tpm` case

Check the TPM 2.0 driver, x86_64 only: QEMU's TPM devices sit in the PC Client TPM range, which the
riscv64 `virt` machine does not decode ([docs/testing.md](../docs/testing.md#tpm-tpm-case) § TPM).
Boots the current sysroot headless twice, once with QEMU's `tpm-tis` device (the FIFO interface) and
once with `tpm-crb` (the CRB interface), each backed by an `swtpm` emulator the case starts on a
fresh state directory under `target/xtask/tpm/`, so each boot meets a TPM no firmware or earlier
boot has used. A TPM launch leaves `virtio-rng-pci` out, so the TPM driver is the `hwrng` class's
only member, and OVMF's own RDRAND-backed `EFI_RNG_PROTOCOL` answers the bootloader's draw. Each
boot passes on the TPM driver's line naming the interface it found, its `first READ answered` line,
entropyd's `entropy contribution accepted:` line naming `hwrng ordinal 0`, which can then only be
the TPM's, and two lines of the device phase of a sleep that is aborted: the TPM driver's `resumed`,
and the `hwrng read=16` of the fixture that asks for the phase. The case stages that fixture's
recipe, `rootfs/system/config/svcmgr/tests/device-sleep.svc`, repacks the disk, and restores both at
its end.

The host needs `swtpm` (the `swtpm` package; the case names the install command of each common
distribution when it is missing):

```sh
cargo xtask build --arch x86_64
cargo xtask mkdisk
cargo xtask test tpm [--cpus N] [--mem MIB]
```

Each boot is bounded by three minutes, and `swtpm` by ten seconds to create its control socket.
The case fails, killing QEMU and the emulator, on either bound, on an emulator that exits
early, and on a missing line. See
[services/drivers/docs/tpm.md](../services/drivers/docs/tpm.md) for the driver's design.

#### The `kaslr` case

Verify KASLR (#252) on either arch. Boots the ktest bundle headless twice with
KASLR enabled, scrapes the kernel's serial-only
`kaslr: slide=… image_base=… dm_base=…` line, and asserts the joint
`(slide, dm_base)` differs between boots (joint compare + one retry bounds a
false failure at ~1e-8). Then stages the `nokaslr` knob, repacks the disk
images in the layout they have, boots once, and asserts the deterministic layout
(slide 0, image at link base, direct map at the mode floor) — always restoring
the KASLR-enabled images in that layout.

The sysroot must hold the composed ktest bundle:

```sh
cargo xtask build [--arch x86_64|riscv64]
cargo xtask mkdisk --harness ktest [--arch x86_64|riscv64]
cargo xtask test kaslr [--arch x86_64|riscv64] [--cpus N] [--mem MIB] \
    [--riscv-mmu sv39|sv48|sv57] [--x86-paging 4|5]
```

`--riscv-mmu` and `--x86-paging` have the semantics of `cargo xtask run`'s and select the mode
whose floor the `nokaslr` boot expects.

See [docs/testing.md](../docs/testing.md#kaslr-randomization-kaslr-case) § KASLR randomization for
the harness model and [docs/memory-model.md](../docs/memory-model.md) for the randomized layout.

#### The `pstore` case

Verify that the 64 KiB persistent-store region of RAM keeps its bytes across a warm reset at the
same base, that its boot count rises, and that the `nopstore` knob switches it off, on either arch.
Boots the ktest bundle headless on one QEMU with a QMP socket and without `-no-reboot`, on a fresh
copy of the firmware variable store. Boot 1 must show the bootloader's `region placed fresh` line,
the kernel's `zeroed, fresh` line and ktest's `boot count 0, previous record absent` line. A QMP
`system_reset` restarts the guest on the same serial stream, and boot 2 must show `region kept`,
the kernel's `region kept, boot count 1` and ktest's `boot count 1, previous record found`. Then
stages the `nopstore` knob, repacks the disk images in the layout they have, boots a second QEMU,
and requires the bootloader's `switched off by the nopstore knob` line, the kernel's
`pstore: no region` and ktest's `[ktest] pstore: no region`; the knob is removed and the images
packed again on every path. Each boot's serial log is saved under
`target/xtask/test/pstore/<arch>/`, and a failure names the line that was missing or wrong.

```sh
cargo xtask build [--arch x86_64|riscv64]
cargo xtask mkdisk --harness ktest [--arch x86_64|riscv64]
cargo xtask test pstore [--arch x86_64|riscv64] [--cpus N] [--mem MIB]
```

See [docs/testing.md](../docs/testing.md#persistent-store-pstore-case) § Persistent store.

#### The `varstore` case

Show, in the launch's variable-store file, whether the running system can change and delete a
firmware variable written with the boot-chain lock's attributes, on each firmware of the
architecture's run table, each run requiring the result measured on its firmware: on riscv64 the
EDK2 (`unreachable`); on x86_64 OVMF without SMM (`unreachable`), OVMF with SMM, launched with SMM
(`unreachable`), and each again with an ACPI `MCFG` (`-acpitable`) whose one ECAM window is the
store's flash, so the bootloader hands the flash on as a named window and the write reaches the
device (without SMM `writable`, with SMM `refused`). A run without that window requires
`unreachable`: the bootloader hands on no aperture over the store. Each run seeds `SecurityFloor`
at the build's floor under the lock's attributes in a fresh copy of its firmware's variable store
with `virt-fw-vars`, and parses the store: one valid record, at offset `O`. The attack boot runs
the ktest bundle headless on that store until ktest's
`integration::varstore_isolation` verdict, and must show the bootloader's
`boot: security floor: machine F, trust store F` line (it read the seeded floor and writes none),
its `boot: lock: not in force` line where the run expects it and not elsewhere, and the case's pass
line with the run's verdict. QEMU is then stopped and the store file parsed again. After
`writable` the case's lines must name `O` as the record it changed and deleted and the offset `R`
it restored the record at; the record at `O` must hold 0 and be deleted, and the one valid
`SecurityFloor` must be at `R`, holding the build's floor; the reuse boot then runs the same store
to the bootloader's floor line, which must again read the build's floor. After `refused` (whose
lines must name `O`) or `unreachable` the record at `O` must be the one valid `SecurityFloor`, as
seeded. A failure names the firmware and the line or the record that was missing or wrong.

```sh
cargo xtask build [--arch x86_64|riscv64]
cargo xtask mkdisk --harness ktest [--arch x86_64|riscv64]
cargo xtask test varstore [--arch x86_64|riscv64] [--cpus N] [--mem MIB]
```

See [docs/testing.md](../docs/testing.md#variable-store-isolation-varstore-case) § Variable-store
isolation.

#### The `pstore-logd` case

Verify that lines logd retained before the kernel took its fatal path are shown after the warm reset
that follows it, and that an orderly end clears them, on either arch. Stages the `pstore-writer`
fixture's recipe (`rootfs/system/config/svcmgr/tests/pstore-writer.svc`: svctest's `pstore-writer`
role, seeded with `pwrmgr.shutdown` and `logd.query`) into the default boot set, repacks the disk
images in the layout they have, and boots one QEMU headless with a QMP socket and the gdbstub on a
unix socket, without `-no-reboot`, on a fresh copy of the firmware variable store. In boot 1 the
fixture, finding no slot of a previous boot in logd's table, logs 16 `mark index=<i> nonce=<n>`
lines and `marks written count=16 nonce=<n>`. The host then stops the VM over the gdbstub, moves the
boot CPU from the idle loop's halt to address 0, as the `wedge` case moves a CPU, and waits for the
end of the kernel's report of the instruction fault, the fatal path's
`FATAL: unhandled kernel exception` line, before a QMP `system_reset`. Boot 2 must show the kernel's
`region kept, boot count 1` and, between logd's `previous boot: <n> lines follow` and
`previous boot: end`, every mark with the nonce; the fixture, finding the previous boot's slots,
logs `reboot requested previous_slots=<n>` and sends pwrmgr `REBOOT`, an orderly end that clears
logd's ring before the reset. Boot 3 must show the kernel's `region kept, boot count 2` and no
`previous boot` line before the fixture's marks again. The fixture's recipe is removed and the
images packed again on every path. The serial log is saved under
`target/xtask/test/pstore-logd/<arch>/boots.log`, and a failure names what was missing or wrong.

```sh
cargo xtask build [--arch x86_64|riscv64]
cargo xtask mkdisk [--arch x86_64|riscv64]
cargo xtask test pstore-logd [--arch x86_64|riscv64] [--cpus N] [--mem MIB]
```

See [docs/testing.md](../docs/testing.md#persistent-store-across-a-kernel-fault-pstore-logd-case)
§ Persistent store across a kernel fault.

#### The `shutdown` case

Check that the machine shuts down for each cause, on either arch, one boot per cause. The boots
run one at a time, admitted once as the case starts, and each runs whatever another's outcome; the
case fails naming the causes that failed. It requires a populated sysroot with the default boot set
(terminal + shell):

```sh
cargo xtask build [--arch x86_64|riscv64]
cargo xtask test shutdown [--arch x86_64|riscv64] [--cause NAME[,NAME...]] [--cpus N] [--mem MIB]
```

| Option | Default | Description |
|---|---|---|
| `--cause` | every cause of the arch | The causes to boot for, one boot each, in the order below however they are named: `reboot`, `power-button` (x86_64 only), `wake-devmgr`, `memmgr`, `memmgr-loop`, `memmgr-deadlock`, `procmgr` (a request worker), `procmgr-reaper` (procmgr's reaper thread), `svcmgr`, `devmgr`, `vfsd`, `logd`; repeatable, or comma-separated |

Without `--cause` the case makes twelve boots on x86_64 and eleven on riscv64. A cause the arch does
not have is refused. Each boot is headless with a QMP socket, and passes on QMP's `SHUTDOWN` event
giving the cause's reason, with QEMU exiting on its own; each boot to its marker is bounded by
five minutes.

**Reboot.** Stages the `reboot` fixture's recipe
(`rootfs/system/config/svcmgr/tests/reboot.svc`: svctest's `reboot` role, seeded with
`pwrmgr.shutdown`) from `system/config/svcmgr/tests/` into `system/config/svcmgr/services/`, repacks
the disk images in the layout they have, and boots the current sysroot. The fixture sends pwrmgr
`REBOOT`, and pwrmgr ends every session through sessiond first. QEMU runs with `-no-reboot`, so the
reset ends it, and QMP's `SHUTDOWN` event names the cause. It then removes the recipe and repacks
the images in that layout again, whatever the outcome. It passes when the fixture's
`reboot fixture: requesting REBOOT` line appears, sessiond's `every session ended for shutdown` line
and then pwrmgr's `sessions ended: ` line appear before the reset (on `x86_64` before acpid's
`resetting, RESET_REG=` line, which appears too), the `SHUTDOWN` event's reason is `guest-reset` (a
power-off gives `guest-shutdown`), and QEMU exits on its own with success within 30 seconds of the
event;
[docs/testing.md](../docs/testing.md#reboot-shutdown-case) § Reboot says what each architecture's
path is. The QMP socket is `reboot.qmp` in the case's socket directory ([§ Cases](#cases)).

**Power button** (x86_64 only: QEMU's riscv64 `virt` machine has no fixed power button). Presses the
button before a sleep, to end one, and on the running machine, in one boot. It stages the
`suspend-press` recipe (svctest's `suspend` role, seeded with `pwrmgr.suspend`) as the reboot boot
stages its own, boots the current sysroot as `run --suspend` does with QEMU's gdbstub on a unix
socket, and waits up to five minutes for the fixture's `suspend fixture: the first request follows`
line. It stops the machine at a hardware
breakpoint on devmgr's last step before the sleep, presses the ACPI power button with QMP
`system_powerdown` and lets it run on: the fixture must be answered `INTERRUPTED`. In the second
request it waits for QMP's `SUSPEND` event and wakes the machine with `system_wakeup`: the fixture
must be answered `SUCCESS`, with no shutdown begun. It then presses the button once more. It passes
when pwrmgr's `power button: shutting down` line,
then sessiond's `every session ended for shutdown` line, then pwrmgr's `sessions ended: ` line,
then acpid's `sleep: entering S5, PM1a_CNT=` line appear, in that order, within a minute of that
press, with acpid's `power button pressed` line anywhere before the last, the `SHUTDOWN` event's
reason is `guest-shutdown`, and QEMU exits on its own within 30 seconds;
[docs/testing.md](../docs/testing.md#power-button-shutdown-case) § Power button says what each
press runs through. The sockets are `power-button.qmp` and `power-button.gdb` in the case's socket
directory ([§ Cases](#cases)).

**Failed wake** (`wake-devmgr`: devmgr stops answering as the machine wakes). Stages the
`suspend-alarm` recipe (the same role, asking for one sleep of 5 s), boots as the power-button boot
does, sets a hardware breakpoint on devmgr's first step after a wake once the fixture's line has
appeared, and wedges devmgr at that stop by writing a jump to itself there. It passes when QMP's
`SHUTDOWN` event gives reason `guest-shutdown` 175 to 240 seconds after the wedge, pwrmgr's
180-second bound on one step being what ends the wait, and QEMU exits on its own;
[docs/testing.md](../docs/testing.md#failed-wake-shutdown-case) § Failed wake says why devmgr is
wedged and not killed. The sockets are `wake-devmgr.qmp` and `wake-devmgr.gdb` in the case's socket
directory ([§ Cases](#cases)).

**Core death** (`memmgr`, `procmgr`, `procmgr-reaper`, `svcmgr`, `devmgr`, `vfsd`, `logd`: the death
of a core or critical service powers the system off). Each boot kills its cause's service by moving
one of its threads to program counter 0. svcmgr, devmgr, vfsd and logd are reached through the GDB
stub service, which the case stages naming the target and boots with the debug port, as `run
--debug-target` does, removing it again and repacking the disk images in the layout they had,
whatever the outcome; logd is killed four times, once more than svcmgr's restart budget allows, and
when init-logd's last line, `handover complete; init-logd thread exiting`, has not appeared before
the first kill (the first instance died before its bootstrap request or after it, before its
release), the restart must produce it. memmgr and procmgr are reached through QEMU's own gdbstub, on
a unix socket, with a hardware breakpoint on a function of the target's binary, read from the
symbols store's file of its build id, hit (for memmgr, on a receive thread other than the main one:
the kill takes only a stop whose stack pointer lies in memmgr's receive-thread zone, so the boot has
at least 2 CPUs) by a `hello` the case
types at the shell, up to 8 times until such a stop, once the terminal's READY line and pwrmgr's
`core-death power-off armed` line have appeared. It passes for a cause when QMP's `SHUTDOWN` event,
after the kill, gives reason `guest-shutdown`, and QEMU exits on its own within two minutes of the
kill; [docs/testing.md](../docs/testing.md#core-death-shutdown-case) § Core death says when each
target is killed and which path powers the system off. A main thread whose program-counter write the
stub refuses as held in a call (`E06`) has its program counter read and written again every 100 ms
until the call returns, for up to 60 s. A boot whose kill fails names the step it failed at (for
QEMU's gdbstub: the breakpoint, the continue to a numbered stop, the read of the stopped CPU, the
act on it, the step past the breakpoint, its removal or the detach) and the packet it was sending,
awaiting or acknowledging, and says what QEMU did 8 s later: its exit status, or that it still ran,
and the reason QMP's `SHUTDOWN` event gave, or that QMP gave none. A detach whose reply `OK` has
arrived is complete: the VM runs from then, so an acknowledgement of that reply that finds the
socket closed, by a QEMU the death powered off and ended at once, fails no boot, and the kill's
moment, which the power-off must follow, is taken before the detach is sent. The QMP and
gdbstub sockets are `core-death.qmp` and `core-death.gdb` in the case's socket directory
([§ Cases](#cases)).

**memmgr wedged** (`memmgr-loop`, `memmgr-deadlock`: a memmgr that is alive and serves nothing
powers the system off once the run limit on its threads ends one). Each boot reaches memmgr as its
kill does, through QEMU's gdbstub at the breakpoint on `memmgr::admit`, but takes a stop on any
memmgr thread, so it runs at 1 CPU too, and wedges it instead of killing it: `memmgr-loop` writes a
jump to itself at the stopped program counter, and `memmgr-deadlock` adds one to the 32-bit ticket
dispenser of the ledger lock's exclusive side, at `memmgr::LEDGER`'s address read from the symbols
store's file. It passes as a kill does, and only when the `SHUTDOWN` event comes at least 4 s after
the wedge, a second under memmgr's 5 s run limit;
[docs/testing.md](../docs/testing.md#core-death-shutdown-case) § Core death says what each wedge
leaves memmgr doing.

#### The `debug-port` case

Check the debug port on either arch in two boots, the second whatever the first's outcome: the
transport against the `debug-echo` fixture, then the GDB stub from a host GDB.

```sh
cargo xtask build [--arch x86_64|riscv64]
cargo xtask test debug-port [--arch x86_64|riscv64] [--port PORT] [--gdb GDB] [--cpus N] [--mem MIB]
```

| Option | Default | Description |
|---|---|---|
| `--port` | a free port | The host TCP port the debug port is served on; without it, a port free on `127.0.0.1` when each boot starts (below) |
| `--gdb` | `gdb` | The host GDB the stub boot runs: one built with every target, or `gdb-multiarch` |

**The transport boot.** Stages the `debug-echo` fixture's recipe
([services/fixtures/debug-echo/README.md](../services/fixtures/debug-echo/README.md)) from
`system/config/svcmgr/tests/` into `system/config/svcmgr/services/`, repacks the disk images in the
layout they have, boots the current sysroot once with the debug port attached (as `run --debug-port`
attaches it, headless), waits for the fixture's `[debug-echo] READY on the debug port` line on the
serial stream, connects to the port, and drives one GDB remote serial protocol exchange with the
fixture, framed at both ends by `shared/gdb-rsp`
([shared/gdb-rsp/README.md](../shared/gdb-rsp/README.md)), then a restart round on the same
connection: through QEMU's gdbstub, which the boot attaches on a unix socket ([§ Cases](#cases)),
the host kills the port's `virtio-console` driver at a hardware breakpoint in its code, its bias
taken from procmgr's `spawn image bias=0x… (/system/services/drivers/virtio-console)` line, waits
for the fixture's `[debug-echo] debug port driver at ordinal 1` line, and echoes through the
restarted driver. It then kills QEMU, removes the recipe, and repacks the images in that layout
again, whatever the outcome. It passes when every answer of the exchange and of the restart round
arrives as expected; [docs/testing.md](../docs/testing.md#debug-port-debug-port-case) § Debug port
lists the exchange.

**The GDB stub boot.** Checks the GDB stub
([services/gdbstub/README.md](../services/gdbstub/README.md)) from a host GDB. Stages the
`gdb-target` recipe (`services/fixtures/debugger --gdb-target`) from `system/config/svcmgr/tests/`
and the stub's template from `system/config/svcmgr/debug/` naming it, as
`run --debug-target gdb-target` does, repacks the disk images in the layout they have, boots the
current sysroot once with the debug port attached (headless), and waits for the stub's
`[gdbstub] attached to gdb-target` line on the serial stream. It then runs `gdb -nx -batch` against
the port with the symbols store's file of the target binary's build id for symbols: the session
lists the threads, single-steps from where the attach stopped the main thread, breaks on the
target's tick function and continues to it, rewrites a variable and a register and reads each back,
single-steps again, selects the second thread and reads its registers, and detaches; the case then
waits up to 30 s for the stub's `[gdbstub] detached from gdb-target, crash_bindings_restored=...`
line. A reconnect round follows: connections that vanish without a detach, one in no-ack mode with
the target running and one with the target stopped at a breakpoint it planted, and what the next one
finds. Then a restart round: the case connects to the stub, which attaches to the target anew,
kills the port's driver through QEMU's gdbstub as the transport boot does, waits for the stub's
`[gdbstub] debug port driver at ordinal 1` line, and requires the session to go on on the same
connection (`?`, `Hg1`, the pointer read, `D`). It kills QEMU, removes both recipes, and repacks the
images in that layout again, whatever the outcome, and passes when GDB's output shows each of those
results, the stub's line reports the crash bindings restored, and the reconnect and restart rounds
pass;
[docs/testing.md](../docs/testing.md#gdb-stub-debug-port-case) § GDB stub lists them. The host needs
a GDB that debugs the architecture.

Without `--port` the case asks the host for a port free on `127.0.0.1` (a listener bound to port
0, closed again) right before each QEMU starts, so boots from several worktrees never meet on one
port; a process that binds that port in the moment between leaves QEMU unable to start, and the
boot fails. GDB connects to `127.0.0.1:<port>`. The boot to the fixture's line or the stub's is
bounded by five minutes, each answer of the exchange by twenty seconds and the GDB session by
three minutes. The two boots are the debug-port device cell of the local and release host runs
([docs/testing.md](../docs/testing.md#coverage-tiers) § Coverage tiers).

#### The `signing` case

Check that every signature verifier refuses an object that does not verify, with the refusal it
owes, on either arch ([docs/signing.md](../docs/signing.md) § Which Stage Verifies What). The
case packs the disk images once with the default-init bundle, so the sysroot is signed and the
ESP holds that bundle, composed from the installed files; writes each boot's objects into
`target/xtask/test/signing/<arch>/` from the signed ones; and boots the current sysroot sixteen
times, each from images packed with the default-init bundle and those objects in place of the
ESP's or the sysroot's files (`disk::create_disk_image_substituting`):

| Boot | Objects in place of the sysroot's | Owed lines |
|---|---|---|
| `kernel` | the kernel with a body byte flipped | `SERAPH BOOT FATAL: signature verification refused: kernel: Failed(BodyHash)` |
| `bundle` | the bundle with a body byte of its `/system/services/drivers/virtio-blk` entry flipped | `SERAPH BOOT FATAL: signature verification refused: /system/services/drivers/virtio-blk: Failed(BodyHash)` |
| `bundle-added` | the bundle with `/system/services/drivers/serial` added, validly signed under its install path in the driver and boot-module roles as a boot-bundle driver is, its index as it was, which does not name it | `SERAPH BOOT FATAL: bootstrap.bundle does not match its signed index: /system/services/drivers/serial: the index does not name it` |
| `bundle-mixed` | the bundle's `/system/services/drivers/virtio-blk` entry validly signed (same roles and name) over its body with one byte appended, its index as it was | `SERAPH BOOT FATAL: bootstrap.bundle does not match its signed index: /system/services/drivers/virtio-blk: its body is not the one the index names` |
| `policy-missing` | the bundle without its `/system/config/boot/policy.conf` entry, its index signed again without that line | `` SERAPH BOOT FATAL: bootstrap.bundle is malformed or missing: bundle missing `/system/config/boot/policy.conf` entry `` |
| `revoked` | both ESP copies of the bootloader, built under the build's trust store with the id of the signing key's intermediate revoked, or the signing key's when its chain has no intermediate | `SERAPH BOOT FATAL: signature verification refused: kernel: Failed(Revoked)` |
| `rootfs` | `/system/services/timed` with a body byte flipped, `/system/services/pwrmgr` signed with the data role alone, `/system/services/crashd` signed by a key no anchor holds; the kernel and `/system/services/terminal` each with a record of that key before their own; `/system/services/drivers/virtio-console` with a byte of its declaration note flipped and the drivers directory's `/system/services/drivers/virtio-blk` unsigned; `/system/services/drivers/index`, validly signed, not naming one driver whose device the launch does not attach (`tpm` on x86_64, `framebuffer` on riscv64) and naming a `removed` driver the directory lacks; the directory's copy of the IOMMU driver (`iommu-vtd` on x86_64, `iommu-riscv` on riscv64; bound from its boot module) validly signed over another body; on riscv64 also `/system/config/devmgr/platform/qemu-virt.platform` with a body byte flipped | procmgr's `signature verification refused: <path>: <refusal>` (`Failed(BodyHash)`, `Failed(Role)`, `Untrusted`) and svcmgr's `create: "<path>" refused: its signature did not verify` for each of the three, and `terminal: READY for injection`, and procmgr's `signature verification refused: /system/services/drivers/virtio-console: Failed(BodyHash)` and `signature verification refused: /system/services/drivers/virtio-blk: Parse(Magic)`, and devmgr's `/system/services/drivers/<tpm|framebuffer>: not named by the index`, `/system/services/drivers/removed: named by the index, not read, err=NotFound` and `/system/services/drivers/<iommu>: body does not match the signed index`; on riscv64 also procmgr's `signature verification refused: /system/config/devmgr/platform/qemu-virt.platform: Failed(BodyHash)` and devmgr's `platform table /system/config/devmgr/platform/qemu-virt.platform: verified read refused, err=InvalidData` and `no platform description table` |
| `configuration` | a bootloader built under the build's trust store with two more anchors, one trusted for every role but configuration and one for configuration alone; in `/system/config/svcmgr/services/`, `timed.svc` with a body byte flipped, `pwrmgr.svc` unsigned, `crashd.svc` signed by the first anchor's key, `oomd.svc` signed by the second's, which signs `/system/services/oomd` as a service too, `logdisk.svc` signed by the build's key in machine-configuration and `acpid.svc` in boot-configuration, `entropyd.svc` validly signed over a body other than the one the index holds, and an index, validly signed, that names a `removed.svc` the directory lacks and omits the `swapd.svc` it holds; `/system/config/devmgr/classes/rtc.class` with a body byte flipped | procmgr's `signature verification refused: <path>: <refusal>` for `timed.svc` (`Failed(BodyHash)`), `pwrmgr.svc` (`Parse(Magic)`), `crashd.svc` (`Failed(KeyUsage)`), `logdisk.svc` and `acpid.svc` (`Failed(Role)`) and `rtc.class` (`Failed(BodyHash)`), each followed by svcmgr's `<path>: named by the index, not read, err=InvalidData`; procmgr's refusal of `/system/services/oomd` (`Failed(KeyUsage)`) and svcmgr's `create: "/system/services/oomd" refused: its signature did not verify`; svcmgr's `/system/config/svcmgr/services/entropyd.svc: body does not match the signed index`, followed by its `named by the index, not read, err=InvalidData`; `/system/config/svcmgr/services/removed.svc: named by the index, not read, err=NotFound`; `/system/config/svcmgr/services/swapd.svc: not named by the index`; and `terminal: READY for injection` |
| `policy-key` | the `configuration` boot's bootloader; the bundle with its `/system/config/boot/policy.conf` entry signed in the configuration role by the key that bootloader's store trusts for every role but configuration | `SERAPH BOOT FATAL: signature verification refused: /system/config/boot/policy.conf: Failed(KeyUsage)` |
| `policy-role` | the bundle with its `/system/config/boot/policy.conf` entry signed by the build's key in machine-configuration alone, its index signed again | `SERAPH BOOT FATAL: signature verification refused: /system/config/boot/policy.conf: Failed(Role)` |
| `floor-roles` | the bundle with its `/system/config/boot/policy.conf` entry signed by the build's key in boot-configuration alone at security version 1, below the build's floor, its index signed again; `/system/services/timed` signed in its roles at that version (`Signer::sign_below_floor`) | procmgr's `signature verification refused: /system/services/timed: Failed(SecurityFloor)`, svcmgr's `create: "/system/services/timed" refused: its signature did not verify`, and `terminal: READY for injection` |
| `index` | the indexes of `/system/config/svcmgr/services/`, `/system/config/devmgr/classes/` and `/system/services/drivers/` each with a body byte flipped | procmgr's `signature verification refused: <index path>: Failed(BodyHash)` for each, svcmgr's `<index path> not read, err=InvalidData` for its two, devmgr's `/system/services/drivers/index not read, err=InvalidData`, and `registered without definition: ` |
| `chain` | both ESP copies of the bootloader, built under the build's trust store with a chain root added, an anchor of every role that may certify, and one of two intermediates it certifies revoked; the kernel and `/system/services/terminal` each with one record alone, of a signing key the root certifies through the other intermediate, a chain of a version-3 and a version-2 certificate; `/system/services/timed` signed through the revoked intermediate, `/system/services/pwrmgr` by the root with no certificate, `/system/services/crashd` by the intermediate under its own certificate, which holds `CERTIFY`, `/system/services/oomd` under a certificate a key other than the intermediate issued, and `/system/services/swapd` under a certificate with the prefix `org.example` and roles other than app | procmgr's `signature verification refused: <path>: <refusal>` (`Failed(Revoked)`, `Failed(SignerCertifies)`, `Parse(CertificateCertify)`, `Failed(IssuerMismatch)`, `Failed(Prefix)`) and svcmgr's `create: "<path>" refused: its signature did not verify` for each of the five, and `terminal: READY for injection` |
| `prefix-module` | the `chain` boot's bootloader; the bundle with its `/system/services/drivers/virtio-blk` entry signed in its roles under the certificate with the prefix `org.example`, its index as it was | `SERAPH BOOT FATAL: signature verification refused: /system/services/drivers/virtio-blk: Failed(Prefix)` |
| `policy-boot-role` | sessiond's image policy, `/system/config/sessiond/policy.conf`, signed by the build's key in boot-configuration alone | procmgr's `signature verification refused: /system/config/sessiond/policy.conf: Failed(Role)`, sessiond's `/system/config/sessiond/policy.conf not read, no interface opens a profile`, the terminal's `OPEN_SESSION of the console profile refused`, and `terminal: READY for injection` |
| `policy-machine-role` | sessiond's image policy signed by the build's key in machine-configuration alone | as `policy-boot-role` |

The `chain` boot's keys are drawn for the run and held only by the process, and its certificates
written by `xtask/src/signing/chain.rs`, a writer no build uses; a record the encoder refuses to
write, `/system/services/crashd`'s, is written with the intermediate's key certified without
`CERTIFY` and its own certificate then put in that one's place. The untrusted key is a local
identity generated for the run in a directory under the host's temporary directory, outside the work
tree, and removed again. A boot passes once every owed line has appeared, in any order; it fails at
once on another refusal line or a fatal marker (`KERNEL EXCEPTION`, `FATAL:`, a panic, the watchdog,
the entropy self-test), and fails at its deadline, three minutes for a boot the bootloader ends and
six for one that reaches the root filesystem, naming the lines still missing. A staged test
harness's own verdict is not judged. The host kills QEMU. Every boot's serial log is saved as
`target/xtask/test/signing/<arch>/<boot>.log`, and the case reports every boot before it fails. The
images are packed again from the sysroot in the layout they had, with the recorded harness's bundle,
whatever the outcome; no boot changes a sysroot file, so a later pack cannot sign a tampered body.

The case compiles three bootloaders, the `revoked` boot's, the one the `chain` and `prefix-module`
boots share and the one the `configuration` and `policy-key` boots share, so the host admits each
compile as a build and then each boot as one boot of `--cpus` vCPUs (§ Host launch rules). The
compile reuses the bootloader's cargo output directory, so the next `cargo xtask build` compiles the
bootloader again.

It requires a populated sysroot of the profile `--release` names:

```sh
cargo xtask build [--arch x86_64|riscv64] [--release]
cargo xtask test signing [--arch x86_64|riscv64] [--release] [--cpus N] [--mem MIB]
```

| Option | Default | Description |
|---|---|---|
| `--release` | `false` | Build the `revoked`, `configuration`, `policy-key`, `chain` and `prefix-module` boots' bootloaders in release mode, as the sysroot's was built; a cell passes it on |

#### The `dma-confinement` case

Check that, with the boot policy's `dma-confinement = required`, devmgr gives no driver to a
DMA-capable device no IOMMU unit confines, and that the boot set runs when every device is
confined, on either arch ([docs/device-management.md](../docs/device-management.md) § Required DMA
Confinement). The case packs the disk images once with the default-init bundle; writes into
`target/xtask/test/dma-confinement/<arch>/` that bundle with its `/system/config/boot/policy.conf`
entry replaced by one that sets `dma-confinement = required`, signed in the configuration role by
the build's key; and boots the current sysroot twice from images carrying it:

| Boot | Machine | Owed lines |
|---|---|---|
| `absent` | no IOMMU (`--iommu absent`) | devmgr's `boot policy: dma-confinement = required`, its `DMA-capable devices not bound, dma-confinement=required`, a device's `<driver>: unconfined device not bound, dma-confinement=required device=<BDF>`, and vfsd's `no block device available` |
| `attached` | the default, every `virtio-pci` device behind the IOMMU | devmgr's `boot policy: dma-confinement = required` and `terminal: READY for injection` |

A boot is judged as the `signing` case judges one, with a line holding
`dma-confinement=required` a refusal: the `attached` boot fails on one. Each boot's deadline is
six minutes. Every boot's serial log is saved as
`target/xtask/test/dma-confinement/<arch>/<boot>.log`, and the images are packed again from the
sysroot in the layout they had, with the recorded harness's bundle, whatever the outcome. The case
builds nothing; the host admits each boot as one boot of `--cpus` vCPUs (§ Host launch rules).

It requires a populated sysroot whose recorded harness is `init`:

```sh
cargo xtask build [--arch x86_64|riscv64]
cargo xtask test dma-confinement [--arch x86_64|riscv64] [--cpus N] [--mem MIB]
```

#### The `rollback` case

Check that the bootloader keeps the machine's security floor in firmware storage, raises it, and
refuses itself below it, on either arch ([docs/signing.md](../docs/signing.md) § Rollback Floor).
The case packs the disk images once with the default-init bundle, so the sysroot is signed; reads
the floor `F` of the build's trust store; writes the `raised` boot's objects into
`target/xtask/test/rollback/<arch>/`; and boots the current sysroot three times on one variable
store, one fresh copy of the firmware's template kept across the three boots and removed after the
last, so each boot reads the floor the one before it left:

| Boot | Objects in place of the sysroot's | Owed lines |
|---|---|---|
| `first` | none | `boot: security floor: machine none, trust store F` and `boot: security floor: machine raised to F` |
| `raised` | both ESP copies of the bootloader, built under the build's trust store with the floor `F + 1`; the kernel and every bundle entry signed again at security version `F + 1` | `boot: security floor: machine F, trust store F + 1` and `boot: security floor: machine raised to F + 1` |
| `older` | none | `SERAPH BOOT FATAL: this bootloader is older than the machine's security floor: machine floor F + 1, trust store floor F` |

A boot is judged as the `signing` case judges one, with a deadline of three minutes; a boot after
a failed one is not made, since it would read a floor its predecessor did not leave. Every boot's
serial log is saved as `target/xtask/test/rollback/<arch>/<boot>.log`. The images are packed
again from the sysroot in the layout they had, with the recorded harness's bundle, whatever the
outcome. A firmware that refuses the floor's write is not reached by any QEMU firmware on demand;
the bootloader's host tests cover it (`core/boot/src/rollback.rs`).

The case compiles the `raised` boot's bootloader, as the `signing` case compiles its own, and is
admitted the same way. It requires a populated sysroot of the profile `--release` names:

```sh
cargo xtask build [--arch x86_64|riscv64] [--release]
cargo xtask test rollback [--arch x86_64|riscv64] [--release] [--cpus N] [--mem MIB]
```

| Option | Default | Description |
|---|---|---|
| `--release` | `false` | Build the `raised` boot's bootloader in release mode, as the sysroot's was built; a cell passes it on |

#### The `enrolment` case

Check that the bootloader enrols, rotates and revokes roots in the trust store it keeps in firmware
storage through trust requests on the ESP, with no rebuild of the bootloader; that it keeps the
roots' pins and the boot chain's lock in the variable and their keys in key files; and that the
lock decides who may change the store, on either arch ([docs/signing.md](../docs/signing.md)
§ Trust Store). The case packs the disk images once with the default-init bundle, so the sysroot is
signed; generates four local identities `G`, `E`, `F` and `H`, as the `signing` case generates
its untrusted one, whose roots no built-in anchor trusts; writes the `revoked` boot's objects into
`target/xtask/test/enrolment/<arch>/`; and boots the current sysroot twenty-three times on one
variable store, one fresh copy of the firmware's template, given an enrolled store of version 1
holding `G`'s root (`virt-fw-vars`), kept across the twenty-three boots and removed after the last,
so each boot reads the enrolled store the one before it left. `R` is the build's identity; `F` is
enrolled as the machine's local root (`MACHINE_LOCAL`). Before each boot the case stages its trust
request in the sysroot's ESP ([§ `cargo xtask trust-request`](#cargo-xtask-trust-request)), with
the key file of each enrolled root the boot should find under `EFI/seraph/keys/`, and the boot's
pack carries them. Staging and the image check refuse a request that does not parse and a key file
whose SHA-512 is not its name, so `both-flags`'s and `machine-local-usage`'s requests and
`closed-add`'s key file holding another key are written in the boot's image alone, in place of a
request that parses and the root's own key file in the sysroot. A key file not named below is staged
as it should be:

| Boot | Trust request | Beside it | Console | Owed lines |
|---|---|---|---|---|
| `migrated` | none | no key file | nothing typed | `boot: enrolled trust store: version 1, 1 anchors, 0 revoked key ids`, `boot: enrolled trust store: migrated to version 2, 1 key files written, machine_id <id>` |
| `restored` | carries `G`'s key alone, unsigned | `G`'s key file missing | nothing typed | `G`'s key file line, `... is missing; the root is unusable this boot`, and `boot: trust request: applied, restoring key files alone: 0 anchors added, 0 removed, 0 key ids revoked, lock unchanged, 1 key files restored` |
| `signed` | adds `E`'s root, signed by `R` for enrolment | none | nothing typed | `boot: trust request: applied, signed for enrolment by key id <R's root>: 1 anchors added, 0 removed, 0 key ids revoked` |
| `unanswered` | adds `F`'s root as `MACHINE_LOCAL`, unsigned | none | nothing typed | the request shown, the question, `boot: trust request: refused: no confirmation came within 60 seconds; this boot runs on the current trust store` |
| `confirmed` | the same | none | `yes` and Enter once the question appears | `boot: trust request: applied, confirmed at the console: 1 anchors added, 0 removed, 0 key ids revoked`, `F`'s root as the machine's local root |
| `commit-refused` | revokes `R`'s roots, unsigned | none | `yes` and Enter, never asked | `boot: trust request: refused: the boot set does not verify under the trust store it would give: signature verification refused: kernel: Failed(Revoked); ...` |
| `machine-local` | adds `H`'s root as `MACHINE_LOCAL`, signed by `R` | none | nothing typed | `boot: trust request: refused: the trust store would hold a second anchor marked as the machine's local root; ...` |
| `both-flags` | adds `H`'s root marked `LOCAL` and `MACHINE_LOCAL`, unsigned | none | nothing typed | `boot: trust request: refused: it does not parse (...` |
| `machine-local-usage` | adds `H`'s root as `MACHINE_LOCAL` with the service role in its usage beside the machine-local roles, unsigned | none | nothing typed | `boot: trust request: refused: it does not parse (Anchor(MachineLocalUsage))` |
| `not-alone` | sets `enrolment = signed` and adds `H`'s root, unsigned | none | `yes` and Enter, never asked | `boot: trust request: refused: nothing it carries, nor the console, authorizes each of its changes under the lock (NotAlone); ...` |
| `tightened` | sets `enrolment = signed` and `debug_knobs_refused`, unsigned | none | `yes` and Enter once the question appears | `boot: trust request: applied, confirmed at the console: 0 anchors added, 0 removed, 0 key ids revoked, lock tightened` |
| `knobs-refused` | adds `H`'s root, unsigned | the `nokaslr` knob | nothing typed | the lock's line, `boot: knob \EFI\seraph\nokaslr present; not applied: the lock sets debug_knobs_refused`, the refusal `(Signature)`, and the kernel's `kaslr: image randomized` line |
| `lock-root` | names `E`'s root as `lock_root`, signed by `R` | none | nothing typed | the request applied by `R`'s root |
| `closed` | sets `enrolment = closed`, signed by `R` | none | nothing typed | the lock's `lock_root` line, `boot: lock: lock_root key id <E's root>, machine_id <id>, generation 0`, and the request applied by `R`'s root |
| `closed-add` | adds `H`'s root, signed by `R` | `G`'s key file holding another key | nothing typed | `G`'s key file line, `... does not match its pin; the root is unusable this boot`, and the refusal `(Closed)` |
| `loosen-unrooted` | loosens the lock to the least, naming this machine's `machine_id` and `generation`, signed by `R` | none | nothing typed | the refusal `(LockRoot)` |
| `loosen-elsewhere` | the loosening naming another `machine_id`, signed by `E` | none | nothing typed | `boot: trust request: refused: its lock field cannot apply (Stale); ...` |
| `loosened` | the loosening naming this machine, signed by `E` | none | nothing typed | `boot: trust request: applied, signed under lock_root key id <E's root>: 0 anchors added, 0 removed, 0 key ids revoked, lock loosened` |
| `replayed` | the loosening again | none | nothing typed | the least lock, `generation 1`, and `boot: trust request: changes nothing (already applied); skipped` |
| `retightened` | the `lock-root` request again | none | nothing typed | the least lock, `generation 1`, and the request applied by `R`'s root |
| `replayed-stale` | the loosening again | none | nothing typed | the lock of `enrolment = signed`, `generation 1`, and the refusal `(Stale)` |
| `revoked` | revokes `R`'s roots, signed by `E` for enrolment | `F`'s key file deleted; the kernel and every bundle entry signed again by `E` | nothing typed | `F`'s key file line, the request applied by `E`'s root with `R`'s roots revoked, `R`'s roots as built in and revoked |
| `holds` | the same | `F`'s key file deleted | nothing typed | `boot: trust request: changes nothing (already applied); skipped`, `R`'s roots revoked, `SERAPH BOOT FATAL: signature verification refused: kernel: Failed(Revoked)` |

Every boot also owes each anchor's line with its source, the store's line with its anchor, enrolled
and revoked counts and floor, and every boot but `holds` the bundle's verification; a refusal
whose reason is named in parentheses is the line `boot: trust request: refused: nothing it
carries, nor the console, authorizes each of its changes under the lock (<reason>); this boot runs
on the current trust store`. A boot is judged as the `signing` case judges one, with a deadline of
three minutes, and the `unanswered` boot waits out the bootloader's 60 seconds within it; a boot
after a failed one is not made, since it would read a store its predecessor did not leave. The
case types at the console through QEMU's serial input, writing the answer once the question's line
appears. Every boot's serial log is saved as `target/xtask/test/enrolment/<arch>/<boot>.log`. The
staged request the case found, or its absence, the key files and the `nokaslr` knob are restored,
and the images are packed again from the sysroot in the layout they had, with the recorded
harness's bundle, whatever the outcome. A request past the enrolled store's bound, one whose write
the firmware refuses, a key file the firmware fails to write, a boot with no entropy, and a
malformed enrolled store are not reached by any QEMU firmware on demand; the bootloader's host
tests cover them (`core/boot/src/enrolment.rs`). The case compiles nothing, and requires a
populated sysroot and virt-firmware's `virt-fw-vars` on the host:

```sh
cargo xtask build [--arch x86_64|riscv64]
cargo xtask test enrolment [--arch x86_64|riscv64] [--cpus N] [--mem MIB]
```

#### The `secureboot` case

Check UEFI Secure Boot of the bootloader on either arch ([docs/signing.md](../docs/signing.md)
§ Secure Boot): the firmware boots the bootloader signed with an enrolled key and refuses it
tampered or unsigned, the bootloader logs the state, and a bootloader whose lock requires Secure
Boot refuses a boot without it. The case generates a development platform
key, key exchange key and db key (`openssl`, RSA-2048 with SHA-256) into
`target/xtask/test/secureboot/<arch>/keys/`; strips any signature from the installed bootloader
and signs it with the db key (`sbsign`, checked with `sbverify`); flips a byte of the signed
image's code section, a byte the signature covers, and checks that `sbverify` then refuses it;
builds a bootloader whose built-in lock requires Secure Boot (`secure_boot_required`), under the
build's trust store with that lock set; and boots the current sysroot five times, each on a
variable store of its own, an image in place of both ESP copies of the installed bootloader:

| Boot | Firmware and store | Bootloader | Owed line |
|---|---|---|---|
| `enrolled` | the Secure Boot firmware, the three keys enrolled (`virt-fw-vars`) | signed | the bootloader's `boot: Secure Boot: on` |
| `tampered` | as `enrolled` | signed, a code byte flipped | the firmware's `Access Denied -- rejected probably by Secure Boot` |
| `unsigned` | as `enrolled` | no signature | the firmware's refusal, as `tampered` |
| `default` | the default firmware, its template's store | the installed one | the bootloader's `boot: Secure Boot: off` |
| `required` | as `default` | the one whose lock requires Secure Boot | `boot: Secure Boot: off`, `boot: lock: secure_boot_required 1 (built in), enrolment console (unset), debug_knobs_refused 0 (unset)` and `SERAPH BOOT FATAL: the trust store's lock requires Secure Boot, and it is not on` |

The Secure Boot firmware is a pair of its own (`SERAPH_OVMF_SECURE_CODE` with
`SERAPH_OVMF_SECURE_VARS`, `SERAPH_RISCV_SECURE_CODE` with `SERAPH_RISCV_SECURE_VARS`, else the
default paths of [§ Environment variables](#environment-variables)): the default pair has no
Secure Boot on x86_64, and on riscv64 has it only on some distributions. On x86_64 it is OVMF's
SMM build, which QEMU runs with `-machine smm=on` and its variable store behind SMM
(`-global driver=cfi.pflash01,property=secure,value=on`). A host with no such pair fails the case
before any boot, naming the paths it tried; a pair built without Secure Boot boots every image, so
the first three boots fail, each naming the firmware and where to find one that enforces it
([docs/build-system.md](../docs/build-system.md) § QEMU and Firmware). The case never passes on a
firmware that does not refuse. A boot is judged as the `signing` case judges one, with a deadline
of three minutes; every boot is made whatever another's outcome. Every boot's serial log is saved
as `target/xtask/test/secureboot/<arch>/<boot>.log`, beside the keys and images. The images are
packed again from the sysroot in the layout they had, with the recorded harness's bundle, whatever
the outcome.

The case compiles the `required` boot's bootloader, as the `signing` case compiles its own, and is
admitted the same way. It needs sbsigntools (`sbsign`, `sbverify`), `openssl` and virt-firmware's
`virt-fw-vars` on the host, and a populated sysroot of the profile `--release` names:

```sh
cargo xtask build [--arch x86_64|riscv64] [--release]
cargo xtask test secureboot [--arch x86_64|riscv64] [--release] [--cpus N] [--mem MIB]
```

| Option | Default | Description |
|---|---|---|
| `--release` | `false` | Build the `required` boot's bootloader in release mode, as the sysroot's was built; a cell passes it on |

#### The `hotplug` case

Check devmgr's PCI Express hotplug add and removal paths, native and through acpid, and its bind of
a hot-added disk from the drivers directory, on either arch. Stages the `hotplug-check` fixture's
recipe ([services/fixtures/hotplug-check/README.md](../services/fixtures/hotplug-check/README.md))
from `system/config/svcmgr/tests/` into `system/config/svcmgr/services/` and the `test-dma` class
file from `system/config/devmgr/tests/` into `system/config/devmgr/classes/`, and repacks the disk
images in the layout they have. It boots the current sysroot headless, with two empty
`pcie-root-port`s (`-device pcie-root-port,id=hotplug-port,chassis=1,slot=1,addr=0x1c` and
`-device pcie-root-port,id=hotplug-disk-port,chassis=2,slot=2,addr=0x1d`) and a QMP socket:

1. on x86_64 only, under the machine's default, the firmware's ACPI PCI hotplug, whose `_OSC`
   withholds native hotplug control: devmgr must log the slot `left to firmware, osc_control=`,
   and the cycle of step 2 runs with the firmware's removal: devmgr's removal lines on its eject
   request, then acpid's `ejected, functions=1`;
2. under native control (on x86_64 with `-global
   ICH9-LPC.acpi-pci-hotplug-with-bridge-support=off`, so `_OSC` grants it; on riscv64 the
   `qemu-virt.platform` key grants it once devmgr has read the table): once devmgr logs the slot
   `managed, granted_by=` and the fixture logs `[hotplug-check] READY for the hot-added
   device`, it hot-adds QEMU's `edu` device behind the first port (QMP `device_add`,
   `dma_mask=0xffffffff` as the test devices' `edu` has). Once the fixture logs `[hotplug-check]
   READY for the removal`, it removes the device (QMP `device_del`) and waits up to a minute for
   QEMU's `DEVICE_DELETED` event, then for devmgr's removal lines in their order and the fixture's
   `WITHDRAWN at ordinal 0` line; it then hot-adds the device again and waits for the fixture's
   `[hotplug-check] PASS` line. It then adds a raw block node over a zero-filled 1 MiB image (QMP
   `blockdev-add`) and hot-adds a `virtio-blk-pci` on it behind the second port and the IOMMU
   (`iommu_platform=on`) with no MSI-X vectors (`vectors=0`), and passes once devmgr logs `[devmgr]
   virtio-blk: binds PCI`, `virtio-blk: boot tier not granted from the drivers directory` (the
   drivers directory's copy, at the auxiliary tier) and `[devmgr] virtio-blk: Wired interrupt, 1
   vector(s)` (the line of the disk's `INTx` pin) and the driver logs `ready` under a label of its
   name, `[virtio-blk#2]` as a later instance than the boot disk's driver
   ([services/logd/docs/sinks.md](../services/logd/docs/sinks.md) § Display names).

Then two storage boots on the split-data layout, under native control, with the disk-mode recipe
(`hotplug-check-disk.svc`) staged alone:

3. the data disk (`disk-data.img`) behind the first port from boot: the host removes it (QMP
   `device_del`), requires devmgr's removal lines and vfsd's `disk removed, ordinal=N`; it adds a
   raw block node over a copy of `disk-data.img` taken before the boot
   (`target/xtask/hotplug-copy-disk.img`, removed after the boot) and a `virtio-blk-pci` on it
   behind the second port, with the data disk's properties, and requires vfsd's `/data/owners: no
   partition named by the storage statement, bound=` line, which names the bound disk's location,
   then the copy's disk and location (`seen_disk=`, `seen_location=`, the second port's), with no
   mount before the data disk is back; it adds the data disk again (`device_add` of a
   `virtio-blk-pci` on the kept block node) and requires vfsd's line placing `/data/owners`'s named
   partition on the disk at the first port's location and the fixture's `MOUNTED /data/owners on the
   re-added disk beside the copy of it`; it then requires the fixture's `PASS`, vfsd's `FATAL: root
   filesystem lost`, svcmgr's `critical service unrecoverable: vfsd`, and QEMU's exit;
4. the boot disk behind the first port and the data disk at the second disk's slot, which the
   statement the images are repacked with for this boot names: the host removes
   the boot disk and requires the same last three.

It kills QEMU after each boot, then removes the staged files and repacks the images in that layout
again, whatever the outcome. [docs/testing.md](../docs/testing.md#pci-express-hotplug-hotplug-case)
§ PCI Express hotplug lists what the fixture checks.

It requires a populated sysroot in its default staging. A staged harness (`svctest` or `ubench`, its
recipe in `system/config/svcmgr/services/`, or `usertest`, its test profile
`system/config/profiles/usertest.profile`) would run beside the fixture in every boot: its phases
look up paths at `/` while a storage boot stops the root mount's driver, and its failure shuts the
system down before the host has read the loss it waits for. The case refuses such a sysroot before
it stages anything, naming the harness; `cargo xtask mkdisk --arch <a>` restores the default
staging.

```sh
cargo xtask build [--arch x86_64|riscv64]
cargo xtask test hotplug [--arch x86_64|riscv64] [--cpus N] [--mem MIB]
```

Each boot to its markers is bounded by five minutes, and the fixture's verdict and the disk's bind
by three minutes after their hot-add. The boots are the hotplug device cell of the local and release
host runs ([docs/testing.md](../docs/testing.md#coverage-tiers) § Coverage tiers).

#### The `storage-roles` case

Check that vfsd gives each storage role to the boot disk or to the partition the storage statement
names on the disk it binds it to, and none to another disk, on either arch. Boots the default boot
set headless six times, each with a second disk (`virtio-blk-pci`, drive `hd1`), to the terminal's
`terminal: READY for injection` line, sessiond's `of profile console started` line, or its `of
profile recovery started` line in a boot that takes no data partition, and swapd's `swap
partition:` line, or its `no swap partition` line in such a boot, and reads vfsd's `boot
controller:`, `boot disk found,` and role lines (`root:`, `/esp:`, `/data/owners:`, `swap:`, each
naming its disk's location):

1. the images repacked in the split-data layout, `disk-data.img` on the second slot: the root and
   `/esp` on the boot disk, `/data/owners` and swap named by the staged statement on the second
   disk;
2. the same images, `disk-data.img` at slot `0x11`, a location the statement does not name: the
   root and `/esp` on the boot disk, `/data/owners` and swap not taken, each with vfsd's `no
   partition named by the storage statement, bound=` line naming the disk it was seen on, and the
   terminal's session the recovery console, sessiond's `opened as the recovery console in place
   of console` line logged and no session of the console profile started;
3. the same images, and on the second slot, in place of `disk-data.img`, a copy of it
   (`target/xtask/storage-roles/overlap.img`, authored by `disk::create_overlapping_data_image`)
   whose GPT, in both copies, ends the data partition in the first block of the swap partition: the
   root and `/esp` on the boot disk, `/data/owners` and swap not taken, each with vfsd's `no
   partition named by the storage statement on` line ending `none found`, vfsd's `GPT parse failed:`
   line naming partitions 1 and 2 and that disk's location, and the terminal's session as in
   boot 2;
4. the single image, and a foreign disk (`target/xtask/storage-roles/foreign.img`, authored by
   `disk::create_foreign_image`) on the second slot whose four partitions carry priority `0xFFFF`
   under unique GUIDs of their own: every role on the boot disk;
5. the same at priority 0, the boot disk's: every role on the boot disk;
6. a copy of `disk.img` (`target/xtask/storage-roles/disk-copy.img`) on the second slot: the boot
   disk at the boot controller's location, and every role on it.

A `no boot disk:` line, a role on another disk than the boot says or taken where it says none is,
a recovery console in a boot that took the data partition, or a missing line fails the boot.
The scratch images are removed, and the images repacked in the layout they had, whatever the
outcome. Each boot to its markers is bounded by four minutes. It requires a populated sysroot:

```sh
cargo xtask build [--arch x86_64|riscv64]
cargo xtask test storage-roles [--arch x86_64|riscv64] [--cpus N] [--mem MIB]
```

See [docs/testing.md](../docs/testing.md#storage-roles-storage-roles-case) § Storage roles for what
each boot covers.

#### The `fs-persist` case

Check that files svctest writes in one boot are on the disk after it and are what the next boot
reads, on either arch. `cargo xtask test fs-persist [--arch A]`:

1. Copy `sysroot/` to `target/xtask/fs-persist/sysroot/`, stage svctest there with the `fs-persist`
   fixture set, which holds no logdisk, no crashd and no profile that starts its session at boot,
   and the trust request every svctest boot takes, and pack a single image,
   `target/xtask/fs-persist/disk.img`. The checkout's sysroot and images are not written.
2. Boot it headless to `[svctest] ALL TESTS PASSED` and on to QEMU's exit at the guest's power-off.
   The log must hold `fs_persist_write: every file written`.
3. Copy the image to `after-boot-1.img` beside it, and check the copy: the FAT volumes as [§ The
   image check](#the-image-check) does (`image_check::check_volumes`), then the files of
   `svctest_fixtures::persist`, which the two phases take their names and bytes from too.
4. Boot the image again with the same variable store. The log must hold `fs_persist_verify: every
   file of the previous boot verified`.

A boot has 4 minutes to reach svctest's terminal marker. Each boot's log must also lack the other's
line. The serial logs are `target/xtask/test/fs-persist/<arch>/boot-1.log` and `boot-2.log`;
`target/xtask/fs-persist/` is removed when the case passes and kept when it fails. See
[docs/testing.md](../docs/testing.md#filesystem-changes-across-a-reboot-fs-persist-case)
§ Filesystem changes across a reboot for what the case covers.

#### The `blk-stall` case

Check that the virtio-blk driver reports a request that stays in flight and finds a completion whose
interrupt never arrives, on either arch. Boots the default boot set once, headless, with the QMP
socket, QEMU's gdbstub on a unix socket and QEMU's stdin on the guest UART, with the images as the
last pack left them, and waits up to five minutes for the terminal's `terminal: READY for
injection` line and the shell's `$ ` prompt. Two rounds follow in the one boot; each types at the
shell the name of a program every image holds and no boot runs (`fb-charset`, then `hello`), so
procmgr's reads of its binary reach the disk: a binary spans many pages, and a small file could
share its one page with a file read before it, so that its read reached no disk:

1. a device that completes late: QMP `block_set_io_throttle` limits the boot disk (`hd0`) to one
   byte a second, so a read of the binary stalls in QEMU. The driver must log `request in flight: `
   within a minute. The host then lifts the limit, which restarts the held read, and the driver
   must log `slow request: ` with `cause=device` and `time=` of at least 5000 within 30 seconds,
   and the shell must show its prompt again. Before it lifts the limit, the host takes the stall
   record of [`cargo xtask run`](#cargo-xtask-run) (§ Stall record) over the case's QMP socket,
   which must read the request as `held`, the layer the throttle holds it in;
2. an interrupt that does not arrive: the host reads the virtio-blk function's BAR 1 address from
   QMP `query-pci` (QEMU's modern virtio-pci puts the MSI-X table at its start, one 16-byte entry
   per vector, and the driver uses vector 0), and sets the mask bit of vector 0 through the
   gdbstub (physical memory mode, a write to the entry's Vector Control word), so QEMU holds the
   completion's message pending. The driver must find the completed request by its check of the
   used ring and log `slow request: ` with `cause=interrupt` within a minute. The host then
   clears the mask bit, QEMU delivers the held message, and the shell must show its prompt again
   within 30 seconds.

A `request lost` line of the driver, QEMU's exit, or a missing line within its bound fails the
case, and the failure names what was awaited and its bound. The case needs the single-disk layout
(`cargo xtask mkdisk --arch A`): it refuses images in the split-data layout before it boots, and
fails when `query-pci` shows more than one virtio-blk function. It kills QEMU whatever the outcome.
It requires a populated sysroot:

```sh
cargo xtask build [--arch x86_64|riscv64]
cargo xtask test blk-stall [--arch x86_64|riscv64] [--cpus N] [--mem MIB]
```

See [docs/testing.md](../docs/testing.md#block-stall-blk-stall-case) § Block stall for what each
round covers.

#### The `launch-stall` case

Check that svcmgr retries a restart whose binary was not read while the root filesystem stalls, and
that the restart completes once the stall ends, on either arch. Stages the GDB stub service naming
`entropyd`, as `run --debug-target` stages it, and boots the default boot set once, headless, with
the QMP socket, the debug port and QEMU's stdin on the guest UART. Once the stub's
`[gdbstub] attached to entropyd` line comes, the host connects over the debug port and detaches,
releasing `entropyd`, then waits up to five minutes for the terminal's `terminal: READY for
injection` line, svcmgr's reconciliation line and the shell's `$ ` prompt. Then, in the one boot:

1. QMP `block_set_io_throttle` limits the boot disk (`hd0`) to one byte a second, and the shell runs
   `fb-charset`, a program every image holds and no boot runs, so procmgr's read of its binary
   stalls in QEMU. The virtio-blk driver must log `request in flight: ` within a minute;
2. the host holds `entropyd` again through the stub and moves its main thread to program counter 0,
   as the `shutdown` case's core-death boots do. svcmgr must log
   `entropyd: binary not read, retry=` within 40 seconds, while the walk to the binary waits behind
   the held read until vfsd's bound on it ends. The host then lifts the limit, whatever the outcome;
3. svcmgr must log `service restarted: entropyd` within a minute, and the shell must show its prompt
   again within 30 seconds.

A `binary not read after` line of svcmgr (a launch given up), a `request lost` line of the driver,
QEMU's exit, or a missing line within its bound fails the case, and the failure names what was
awaited and its bound. The case needs the single-disk layout (`cargo xtask mkdisk --arch A`) and
refuses images in the split-data layout before it boots. It kills QEMU whatever the outcome, removes
the stub's recipe and repacks the images in the layout they had. It requires a populated sysroot:

```sh
cargo xtask build [--arch x86_64|riscv64]
cargo xtask test launch-stall [--arch x86_64|riscv64] [--cpus N] [--mem MIB]
```

See [docs/testing.md](../docs/testing.md#launch-stall-launch-stall-case) § Launch stall for what
each step covers.

---

### `cargo xtask trust-request`

Write a trust request, which the bootloader applies to the trust store it keeps in firmware storage
([docs/signing.md](../docs/signing.md) § Trust Store): enrol roots and revoke key ids with no
rebuild of the bootloader. The request adds every anchor of each trust store file `--add` names,
with its roles, flags and label (an identity's `trust.store`, [§ Signing](#signing)), and revokes
each key id `--revoke` names, as the bootloader logs it. A request of version 2 carries the key of
each root it adds, for the key file the bootloader writes under `\EFI\seraph\keys\`, and `--key`
carries the keys of roots the store already pins, so a request of keys alone restores deleted key
files and needs no authorization. A lock option (`--secure-boot-required`, `--enrolment`,
`--debug-knobs-refused`, `--lock-root`) writes the request's lock field, each field it does not name
at the least; a lock no stricter than the variable's is a loosening, which names the variable's
`machine_id` and `generation` as the bootloader logs them (`--machine-id`, `--generation`) and is
applied only signed by the variable's `lock_root`. With `--sign`, the build's signing identity signs
it in the enrolment role under `trust-request`, and a bootloader whose store trusts that identity's
root applies it with no one present; without it, the request is unsigned, and the bootloader shows
it and applies it only when `yes` and Enter are typed at the console within 60 seconds.

The request is staged in the sysroot's ESP as `EFI/seraph/trust-request`, so every later pack's
image carries it (`mkdisk` keeps it, as it does not a knob) until `--clear` removes it, or, with
`--out`, written to a file to copy onto a machine's ESP as `\EFI\seraph\trust-request`. On a machine
whose variable store persists, a request left on the ESP once applied changes nothing on later
boots, which skip it. Every launch of `cargo xtask run`, `--runs` included, boots a fresh copy of
the firmware's variable template
([docs/build-system.md](../docs/build-system.md#qemu-and-firmware)), so each of its boots decides a
staged request again, and an unsigned one waits at the console prompt for 60 seconds on every boot.
The cases set a staged request aside while they run ([Cases](#cases)). The command refuses a request
that adds no anchor, revokes no key id, asks for no lock and carries no key, a store file that does
not parse, a `--lock-root` store that does not hold exactly one anchor, a key id or `machine_id`
that is not 32 hex digits, and a signed request to stage for an architecture other than the
sysroot's.

```sh
cargo xtask trust-request [--arch x86_64|riscv64] [--add FILE]... [--revoke HEX]...
    [--key FILE]... [--secure-boot-required] [--enrolment console|signed|closed]
    [--debug-knobs-refused] [--lock-root FILE] [--machine-id HEX] [--generation N] [--sign]
    [--out FILE]
cargo xtask trust-request --clear
```

| Option | Default | Description |
|---|---|---|
| `--arch` | `x86_64` | The architecture a signed request is signed for, the sysroot's, which a signed request staged in the sysroot must match (as `mkdisk` checks its own); an unsigned request names none |
| `--add FILE` | none | Enrol every anchor of the trust store `FILE`; repeatable |
| `--revoke HEX` | none | Revoke the key id `HEX`; repeatable |
| `--key FILE` | none | Carry the key of every anchor of the trust store `FILE`, for its key file; repeatable |
| `--secure-boot-required` | `false` | Ask for a lock that refuses a boot whose Secure Boot state is not on |
| `--enrolment RULE` | none | Ask for a lock with the enrolment rule `console`, `signed` or `closed` |
| `--debug-knobs-refused` | `false` | Ask for a lock under which the bootloader ignores its presence-only knobs |
| `--lock-root FILE` | none | Ask for a lock whose `lock_root` is the one anchor of the trust store `FILE`, whose key the request carries |
| `--machine-id HEX` | none | The `machine_id` a loosening names |
| `--generation N` | none | The `generation` a loosening names |
| `--sign` | `false` | Sign the request with the build's signing identity in the enrolment role |
| `--out FILE` | none | Write the request to `FILE` instead of staging it |
| `--clear` | `false` | Remove the staged request; takes no other option |

### `cargo xtask hash-tree`

Prints the values the line of an app's seal carries for a file, as the packer computes them
([docs/signing.md](../docs/signing.md) § Seals and Sets): its length, its SHA-512 and its hash
tree's root, each on a line of its own after its name, the length in decimal and the two digests in
hex. A seal's line carries the root only for a file over one block, 4,096 bytes; for a shorter
file the command prints the root with a note that a line carries none. It refuses an empty file,
which has no tree. The command writes no tree file; the packer writes each root's into the app's
store directory (§ Apps and sets).

```
cargo xtask hash-tree <file>
```

---

### `cargo xtask crypto-vectors`

Regenerate the reference vectors of `shared/crypto/testkit` with OpenSSL, or check that the
checked-in files regenerate byte-identically.

```
cargo xtask crypto-vectors [--check]
```

The command builds and runs the testkit's `crypto-reference-vectors` binary for the host, which
drives the `openssl` command found on `PATH`
([shared/crypto/testkit/README.md](../shared/crypto/testkit/README.md)). Without `--check` it
writes every file under `vectors/reference/` (`ed25519.json`, `sha512.json`, `shake.json` and
`ml_dsa_65.json`); with it, it writes nothing and fails, naming each file, unless every one
regenerates byte-identically. xtask does not depend on the testkit.

The command is admitted as a build under the [Host launch rules](#host-launch-rules), and takes
their `--wait-host`, `--host-override` and `--grant` options.

---

### `cargo xtask fuzz`

Build the fuzz targets with coverage instrumentation and run them under the in-tree engine
([docs/testing.md](../docs/testing.md#fuzzing) § Fuzzing gives the tier, its layout and its rules).

```
cargo xtask fuzz <TARGET>...|--all [--runs N [--cap SECS] | --time SECS] [--seed S] [--jobs N]
cargo xtask fuzz <TARGET> --replay FILE
cargo xtask fuzz <TARGET>|--all --minimize
cargo xtask fuzz --list
cargo xtask fuzz --self-test
```

| Option | Effect |
|---|---|
| `<TARGET>...` | The targets to run, each a binary of `fuzz/targets/src/bin/`, each whatever another's outcome; fails naming those that did not pass |
| `--all` | Every target, as `<TARGET>...` naming each |
| `--jobs N` | Run up to N targets side by side (default: the host's CPUs) |
| `--runs N` | Stop after N executions (default 200,000, the count of `kani-fuzz.yml`'s run) |
| `--time SECS` | Stop after SECS seconds instead |
| `--cap SECS` | Stop a target whose run of an execution count takes more than SECS seconds of wall-clock time and fail it as over the cap (default 960, `DEFAULT_CAP_SECS`, for a run of the default count; none for a run of `--runs`) |
| `--seed S` | The seed of the engine's random choices (default 0) |
| `--replay FILE` | Run the property once on FILE: 0 when it holds, non-zero when it fails |
| `--minimize` | Reduce the target's working corpus to a subset of its inputs with the same coverage, the shorter inputs kept first |
| `--list` | Print the targets' names, building nothing |
| `--self-test` | Check the engine on its planted defects (below) |

The command builds `fuzz-targets` for the host target in the `fuzz` profile
([docs/build-system.md](../docs/build-system.md#build-profiles)) with `--cfg fuzzing`, the
SanitizerCoverage flags (inline 8-bit edge counters, their PC table, and compare tracing) and,
where the host target's specification lists it, AddressSanitizer, all in `RUSTFLAGS`, so a change
to them rebuilds every unit. The wrapper shim, installed as `target/xtask/fuzz-shim/sancov-rustc`
and passed as `RUSTC_WORKSPACE_WRAPPER`, drops the coverage flags from the engine's own units,
whose functions are the callbacks the instrumentation calls. A build made any other way leaves
`fuzzing` unset, and each target then exits at once with status 2.

Each target's working directory is `target/xtask/fuzz/<target>/`: `corpus/`, the inputs a run
found novel, which the next run starts from after the checked-in inputs; and `crashes/`, each
failing input, minimized, beside its `.txt` report. A target binary runs the search in a child
of itself and catches the endings no panic catch can: a signal, an AddressSanitizer report (exit
73), the allocation cap of 2 GiB (exit 72), and an input that runs past 10 seconds (exit 71); it
reports each, and minimizes all but a timeout by replaying candidates in fresh processes.

Each target binary runs in a process group of its own. Several targets run side by side, up to
`--jobs` at a time in the order given (name order for `--all`), each with its output in
`target/xtask/fuzz/<target>/run.log`, which the command prints whole under the target's name when
the run ends, so the outputs do not interleave; a single target, or `--jobs 1`, prints its output as
it runs. A run's result does not depend on the runs beside it, apart from its time: each target's
search is one process, seeded alone, over its own working directory. A target's cap is timed from
its own start. At the cap the command kills the group, the search the binary supervises with it, and
prints `fuzz: <target>: over the <SECS> s cap`; Ctrl+C kills every group under way. Once every
target has ended, the command fails naming every target over the cap, every one that found a failing
input and every one whose run failed otherwise. The default count's cap is the per-target budget
of a run of the default count ([docs/testing.md](../docs/testing.md#fuzzing) § Fuzzing, Time).

`--self-test` runs the planted targets `planted-magic`, `planted-length` and `planted-nested`
from clean working directories, each from seed 0 within its budget in `src/commands/fuzz.rs`
(`PLANTED`), twice, and fails unless both runs find the planted panic, at its own source line,
at the same execution, with the same minimized input. `--list` and `--all` leave them out.

The command is admitted as a build under the [Host launch rules](#host-launch-rules), `--list`
aside, and takes their `--wait-host`, `--host-override` and `--grant` options.

---

### `cargo xtask kani`

Run the bounded proofs ([docs/testing.md](../docs/testing.md#bounded-verification) § Bounded
verification) with the pinned Kani release.

```
cargo xtask kani [--component <CRATE> [--harness <NAME> | --shard <K/N>]] [--list]
cargo xtask kani --component <CRATE> --shard <K/N> --pass-record <DIR> [--reuse-parts]
cargo xtask kani --since <COMMIT> [--list]
cargo xtask kani --plan [--since <COMMIT>] [--skip-passed] [--github-output <FILE>]
cargo xtask kani --pin
```

| Flag | Default | Description |
|---|---|---|
| `--component <CRATE>` | every crate that holds a harness | Verify the harnesses of this crate only, by its package name |
| `--harness <NAME>` | every harness | Verify this harness only, by its path in the crate (`cpu_mask::proofs::<name>`); needs `--component` |
| `--since <COMMIT>` | every crate that holds a harness | Verify the crates the change from the merge base of this commit and `HEAD` to the working tree can affect (below); takes no `--component` |
| `--shard <K/N>` | every harness | Verify the K-th of N parts of the crate's harnesses (below); needs `--component`, takes no `--harness` |
| `--list` | `false` | Print the package of each crate the run would verify, one a line, and exit, verifying nothing; needs no Kani |
| `--plan` | `false` | Print the jobs CI's matrix runs for the crates the run would verify (below), one `<package> <K/N>` a line, and exit, verifying nothing; needs no Kani; takes `--since` only |
| `--skip-passed` | `false` | With `--plan`, leave out each job whose pass a run of this repository stored (below), printing the run that proved it; reads GitHub with `gh` |
| `--pass-record <DIR>` | none | With `--shard`, write the record of each harness that passes, as its outcome becomes final, to `DIR/kani-part-<key>.txt`, and, when every harness of the shard passed or a stored part holds it, the record of the job's pass to `DIR/kani-pass-<key>.txt` (below) |
| `--reuse-parts` | `false` | With `--pass-record`, first read the stored parts of the job's key (below) and verify only the shard's harnesses none records as passed; reads GitHub with `gh` |
| `--github-output <FILE>` | none | With `--plan`, append the workflow's outputs to FILE (`$GITHUB_OUTPUT`): `matrix`, an `include` list of `package` and `shard`, and `owed`, whether it holds a job |
| `--pin` | `false` | Print the pinned release (`KANI_VERSION`) and exit, verifying nothing; takes no other option |

The command first finds the crates to verify, keeping no list of them: the crate of every tracked
Rust source declaring a `#[kani::proof]`, the crate being the nearest directory above the file
that holds a `Cargo.toml`, each run once by the package name that manifest gives. It fails
naming each such source that lies in no crate, or in one whose manifest names no package, so no
harness is left out of the run.

With `--since`, the command selects from those crates the ones the change from `<COMMIT>` to the
working tree (`git diff --name-only --no-renames` from their merge base, a rename as both its paths)
can affect, and prints each with the changed file that selects it, or a line saying that none is
affected and why. A crate is affected when a changed file other than Markdown lies in the directory
of its package or of a workspace package in its dependency closure, as `cargo metadata --no-deps`
gives the path dependencies (of every kind and target: a superset of what its test build compiles),
or is a file one of those packages names in an `include!`, `include_str!`, `include_bytes!` or
`#[path]` string literal, Markdown included: a document no source reads changes no build. Every
crate is affected when a changed file is an input of every proof, one that can change a harness's
verdict or what is stored as one: an input of every build that the command takes whole
(`rust-toolchain.toml`, `.cargo/config.toml`), the command's own source,
`xtask/src/commands/kani.rs`, which holds the Kani pin, the arguments and the memory limit it runs
`cargo kani` with, and the judge of Kani's output, or `.github/workflows/kani.yml`, whose `prove`
job runs the command and stores its pass. What decides only which crates are verified, or whether a
job runs them (the selection in `xtask/src/affected.rs`, the other workflows), is not one, and a
change to it alone selects no crate, save one: a change to `.github/workflows/kani-fuzz.yml`, which
calls CI's `kani` jobs, also selects the crate with the fewest harnesses (the first by directory
among equals), whose jobs `--skip-passed` keeps whatever passes are stored. CI's run passes no
`--since`, so there a change to it proves nothing again: its call is exercised by the next run that
owes a `prove` job, or at once by a dispatch with `kani-prove-all`. The workspace `Cargo.lock` and
`Cargo.toml` are inputs of every build that the command takes by each crate's share of them (below):
a change to one selects each crate whose share of it differs between the merge base and the working
tree, and each crate a source of whose closure reads it, which takes it whole. The change is taken
from the merge base of `<COMMIT>` and `HEAD`, so a branch behind `<COMMIT>` is charged its own
change alone. A package's build script, features and `cfg` settings lie in its directory or the
workspace manifest, so a change to them selects it. A commit the checkout does not hold fails the
command, so a shallow clone never narrows the run. With no crate affected the command verifies
nothing and does not check the installed release.

It then checks that `cargo kani --version` names `KANI_VERSION`, and
fails naming the install commands ([docs/build-system.md](../docs/build-system.md#toolchain)
§ Toolchain) on another release or none.

With `--shard K/N`, the command asks Kani for the crate's harnesses (`cargo kani --tests -p
<package> list --format json`, under the memory limit below) and verifies the ones a deal by weight
gives the K-th of N parts (`--exact` and one `--harness` a path): heaviest first, by path among
equal weights, each to the part whose weights sum least so far, the lowest-numbered among equals.
A harness weighs the seconds `WEIGHTS` in the command's source gives it, or `DEFAULT_WEIGHT_SECS`
(16) when it names none, so the N shards of a crate take each harness exactly once, and a harness
added to the crate joins a shard with no change elsewhere. With
`--plan`, it verifies nothing and prints the jobs of the crates the run would verify: one for each
crate, or one for each shard of a crate `SHARDS` in the command's source splits, never more shards
than the crate's harnesses; it fails on an entry of `SHARDS` that names no crate that holds a
harness.

A job's pass key ([docs/testing.md](../docs/testing.md#bounded-verification) § Bounded verification,
Stored passes) is the first 64 hex digits of the SHA-512 of `PASS_SCHEME`, the package, the shard,
the Kani release, the arguments of `cargo kani` for the crate, the memory limit, and the path and
content of each tracked file whose change `--since` counts as selecting the crate, the inputs of
every proof among them, the workspace `Cargo.lock` and `Cargo.toml` each by the crate's share of it
in place of its content, save a file that a source of the crate's closure reads (`include!`,
`include_str!`, `include_bytes!` or `#[path]`), which is an input of its build and enters whole.

A crate's share of `Cargo.lock` is what of the lock its build reads: the lines before the first
table, which hold the format `version`, since the format decides how Cargo reads the rest; the
`[metadata]` table, which older formats use for checksums; and the `[[package]]` entries the lock's
`dependencies` edges reach from the crate's own (the path package of its name), each whole, its
checksum included. The lock lists every edge of every kind (normal, build, dev) on every target, so
the entries reached are all that any build of the crate resolves; a test checks this against
`cargo metadata`'s resolve graph of the repository's own lock, every edge kind on every target, for
every harnessed crate, and a package it finds outside a share fails the test. `[[patch.unused]]`
entries are left out: they record patches that no package resolves to, which no build reads. A lock
the command cannot read that way (another table, an entry key other than `name`, `version`,
`source`, `checksum` and `dependencies`, a dependency that names no entry or more than one, or
no path package of the crate's name or more than one) has no share, and the whole file is the input.

A crate's share of `Cargo.toml` is the manifest without the `members` and `default-members`
arrays of its `[workspace]` table; every other line stays in, `[workspace.dependencies]`,
`[patch]`, the profiles, the lints and `exclude` among them. The strip assumes that a member's
build reads the member list only for which packages are members: a path dependency inside the
workspace is a member whatever the list says, what the list adds to a build's resolution lies in
the lock, whose share the key holds, and Cargo gives a member no setting through the list (a
setting for one package is a table of its own, `[profile.<p>.package.<name>]`, which stays in). A
manifest whose `[workspace]` table holds no `members` array, or whose arrays are not one quoted
path an item, has no share, and the whole file is the input.

With `--pass-record`, the command takes the key before Kani runs, and after a run in which every
harness of the shard passed, in the run or in a stored part (below), and no other harness ran,
writes `kani-pass-<key>.txt`: the key's fields, the run GitHub Actions names in its environment,
each harness the run proved with its time, and each harness a part held with the run that proved
it. It writes nothing when a harness did not pass, and fails, naming the harnesses, when the run
judged other harnesses than the shard's less those the parts hold. While Kani runs, it also writes
`kani-part-<key>.txt`, the key's fields, one `reused: <harness> run=<run>` line for each harness
it reused, and one `passed: <harness>` line for each harness that passed, added when the harness's
outcome is final: when the next harness starts or Kani's summary
comes, since a timeout or an out-of-memory line after a verdict still changes it. A line of that
kind that comes after the next harness started changes no outcome and fails the crate as a line no
harness takes. CI stores the part of a job that did not pass whole. With `--reuse-parts`, the
command first asks GitHub for the artifacts `kani-part-<key>` as `--skip-passed` asks for a pass
(below), reads the newest five (`gh run download`), each only when its first line names the
part, and verifies only the shard's harnesses that none records as passed, or runs no `cargo
kani` when none is left; a failed request or an unreadable part reuses nothing. With `--shard`, it
prints a line `Kani: shard harnesses` with the counts of the shard's harnesses listed, reused,
proved and failed. With `--skip-passed`, the plan asks
GitHub (`gh api`, `GET /repos/{owner}/{repo}/actions/artifacts` with the name) for each job's
`kani-pass-<key>`, and leaves the job out when the reply holds an artifact of exactly that name that
has not expired and whose run's head repository is the repository itself; a failed request leaves
the job in. It prints each job with its pass, and a job left out with the run that proved it. The
jobs of a crate selected for a change to `kani-fuzz.yml` (above) stay in whatever is stored.

For each selected crate it runs `cargo kani --tests -p <package>` (with `--harness` when given),
which builds the crate in its host test configuration, as `cargo xtask test` does, and verifies each
harness with Kani's unwinding assertions on. It runs `cargo kani` under `prlimit --as` (util-linux),
which holds each process of the run (`cargo`, the Kani compiler, and the CBMC of each harness, which
Kani runs one at a time) to 12 GiB of address space (`MEMORY_LIMIT_GIB`). It runs `cargo kani` with
`CARGO_INCREMENTAL=0` (`KANI_ENV`), as CI's job runs it: rustc's MIR inliner runs only in a build
that is not incremental, and the inlining shapes the program CBMC checks, so an incremental build,
Cargo's default on a development host, makes a smaller program than the runner's. It runs it with
`RUSTC_WRAPPER` and `RUSTC_WORKSPACE_WRAPPER` empty (`KANI_ENV`), so Cargo starts no compiler
wrapper whatever the caller's environment or Cargo configuration names, and no compiler cache server
outlives the run holding its host record ([Host launch rules](#host-launch-rules)). The limit
derives from the runner CI's `kani` jobs run on (`ubuntu-latest` for a public repository: 4 vCPUs,
16 GB), leaving 4 GB to the runner's own processes, so a harness whose CBMC needs more fails, named
as out of memory under the limit, where without it the runner would be shut down with no verdict. It
prints Kani's output as it comes and judges it as well as Kani's verdict: the crate fails when
`cargo kani` exits unsuccessfully, when a harness's verdict is not `SUCCESSFUL`, when a harness has
an `UNDETERMINED` check or a `FAILURE` check (a `#[kani::should_panic]` harness's expected panics
aside, which Kani's verdict names), and when Kani's closing summary is missing, counts a failure or
no harness, or counts other harnesses than reported a verdict; a harness that Kani starts and prints
no verdict for fails too. Kani stops each harness's CBMC after `HARNESS_TIME_LIMIT_SECS` (600 s) of
wall-clock time, given as its unstable `--harness-timeout` (with `-Z unstable-options`), and goes on
with the next harness; the command fails such a harness as over budget, naming it and the limit
([docs/testing.md](../docs/testing.md#bounded-verification) § Bounded verification). Every selected
crate runs, and the command then prints a table of every harness, by package and path, with its
verdict and verification time, then the same table of the ten slowest, slowest first, then each
crate's harness count and the sum of its harnesses' verification times, which size `SHARDS` (a
`--shard` run labels the crate with its shard, `<package> K/N`, the sum being that shard's), then
under `Kani: harnesses whose time calls for a change to WEIGHTS` each harness of a crate `SHARDS`
splits whose time lies past twice its weight or under half of it, by at least `WEIGHT_SLACK_SECS`
(30 s), or that reached `WEIGHT_THRESHOLD_SECS` (60 s) with no weight, when there is one, and fails
naming each crate that failed.

CI's `kani` jobs (`.github/workflows/kani.yml`) run the command. Their `plan` job runs `--plan` with
`--github-output`, and with `--skip-passed` unless a dispatch's `kani-prove-all` input asks for
every job, and with no `--since`: in `kani-fuzz.yml`, on every push to `master` and each manual
dispatch, a run that gates no merge (docs/conventions.md § CI Gating). No pull request's
run and no `build-test.yml` run calls them.
When the plan holds no job it says so in a notice on the run and no `prove` job runs; otherwise each
`prove` job installs the release `--pin` prints, runs `--component <package> --shard <K/N>
--pass-record`, with `--reuse-parts` when the plan ran with `--skip-passed`, writes the counts
line to the job's summary, and uploads the record as the artifact `kani-pass-<key>`, kept 90 days,
or, when the job failed or was cancelled, its part as the artifact `kani-part-<key>`, kept 90 days,
and `kani-result` judges them
([docs/build-system.md](../docs/build-system.md#continuous-integration) § Continuous Integration).

The development host carries the pinned release, which the maintainer installs, and an assistant
session runs `cargo xtask kani` there. A session installs nothing (`cargo install` is outside the
permissions `.claude/settings.json` grants) and does not run `cargo kani` itself, which the
`bash` hook refuses ([§ `cargo xtask hook`](#cargo-xtask-hook)). A new or changed harness is
sized there, under the limit the command sets, before CI runs it
([docs/testing.md](../docs/testing.md#bounded-verification) § Bounded verification).

A run that starts `cargo kani` is admitted as a kani run under the [Host launch
rules](#host-launch-rules), which bound the kani runs side by side by the host's RAM, and takes
their `--wait-host`, `--host-override` and `--grant` options. A run refused while another holds the
host fails at once naming it, or with `--wait-host` waits for it, printing what it waits for.

---

### `cargo xtask cells`

Print the CI cells a change owes ([docs/conventions.md](../docs/conventions.md#ci-gating) § CI
Gating), which `build-test.yml`'s `select` job runs to build its `validate`, `one-cpu`, `build`
and `bench` matrices, and the local fuzz and proof runs a pull request's change owes.

```
cargo xtask cells [--since <COMMIT> | --since-green <REV> | --since-covered <REV>]
                  [--github-output <FILE>]
```

| Flag | Default | Description |
|---|---|---|
| `--since <COMMIT>` | no base | The change from the merge base of this commit and `HEAD` to the working tree |
| `--since-green <REV>` | no base | The change from the newest commit of `REV`'s first-parent history, 200 commits at most, whose `build-test` run on a push to `master` passed (`gh run list`, the 200 newest runs); every cell, after a `WARNING:` line, when there is none or the runs cannot be read. A push to `master` takes this base, so `master`'s own runs prove every commit, and a cell a red or cancelled run left unproven stays owed |
| `--since-covered <REV>` | no base | As `--since-green`, but a commit whose run has not finished counts too, unless a newer commit of the history has a red or cancelled run, which took that change in and failed: a pull request takes this base, so it is not charged the change a running `master` run is proving; a red or cancelled run's change stays owed, and a merge on a running tip joins its batch under the merge gate's rule (`gate-base-green`) |
| `--github-output <FILE>` | none | Append the workflow's outputs to `FILE` (`$GITHUB_OUTPUT`): `validate`, `one-cpu`, `build` and `bench`, each a matrix's `include` list, `one-cpu` holding each architecture when the svctest cells are owed, `build` holding one tree per architecture and profile a `validate` cell is owed in and the release trees when the `bench` cell is owed, those with `bench` true; `validate-owed`, `one-cpu-owed`, `build-owed` and `bench-owed`, whether the list is not empty; `ktest-bench`, whether the `bench` cell's ktest boots are owed; `base`, the base commit the selection measured from, empty when there is none |

Without a base, every cell is owed. With one, the command places each changed file (`git diff
--name-only` from the merge base of the base and `HEAD` to the working tree, a rename as both its
paths) in a class of the layer record, `src/layers.rs`, and prints each with its class and why. The
first rule that holds places it:

1. Markdown is `docs`.
2. An input of every build (`WORKSPACE_WIDE` of `src/affected.rs`: the toolchain pin, the root
   manifest and lock file, `.cargo/config.toml`) is `build`.
3. The longest file row of the record that holds it: the instruction files and the Issue templates
   are `docs`; the workflows are `build`; the rootfs files take the layer that reads them; the
   modules of xtask that no cell runs, and the host tools' settings, are `host`.
4. A file of a workspace package takes the most demanding directory row among the package and every
   package whose dependencies reach it (`cargo metadata`), the std port counting as a package of
   `runtime/ruststd/` that links the crates std depends on. The directory rows: `core/` and
   `abi/` are `kernel`; `services/` and `runtime/` `services`; `apps/` `programs`;
   `xtask/fuzz/` and `xtask/path-account-plugin/` `host`; `xtask/` `build`.
5. Any other file takes its directory row.

A file a tracked source reads (`include!`, `include_str!`, `include_bytes!`, `#[path]`) takes
its reader's class too, when that is more demanding. A changed file no rule places fails the
command, naming it ("add its row"), so a crate moved to a directory no row holds is reported, not
misplaced; a deleted file no rule places is `build`.

The change owes the cells of its most demanding file, in the order `docs`, `host`, `programs`,
`services`, `kernel`, `build`: `kernel` and `build` owe every `validate` cell, the one-CPU cell and
the `bench` cell with its ktest boots; `services` owes the svctest, one-CPU and usertest cells and
the `bench` cell's ubench boots; `programs` owes the usertest cells alone, since no image but
usertest's holds a file of the programs layer; `docs` and `host` owe no boot. The host tests check
that every tracked file is placed, that every row holds a tracked file, that no module of xtask a
cell runs uses one the record calls `host`, and that each layer owes exactly the cells whose images
hold its files (`layers::Image`).

The local fuzz runs a change owes are listed apart from the cells: no CI run of a pull request
fuzzes, so its author runs each owed target at the default count (`cargo xtask fuzz <target>`), and
`pr-check` looks for the run's record (`pr-fuzz-runs`; docs/testing.md § Fuzzing). A target fuzzes
the crate its checked-in inputs lie in (`<crate>/fuzz/<target>/`) and each crate of the
`xtask/fuzz/targets` manifest its source names by path (`<crate>::`); a target placed in no crate is
owed by every change. A file the change alters in comment and blank lines alone owes none, unless a
source embeds its text. Every target is owed by a change to an input of every build, to a file of
`xtask/fuzz/targets` but its Markdown, to an input of the build of the engine or of the wrapper
shim, or to `src/commands/fuzz.rs`, `src/fuzz_targets.rs` or `src/rust_src.rs`, which list, build
and run them; and without a base. Otherwise each target is owed an input of whose crates' builds,
theirs or a crate's they depend on, the change changes, and no target for any other change. The
command prints `==> local fuzz runs owed:` with each target and the file that owes it, then the
`run:` line of the command.

The local proof runs a change owes (docs/testing.md § Bounded verification, Local sizing) are the
harnesses it adds and those whose body, bounds, `kani::any` sizes or property it changes, between
the merge base and the working tree. `src/proof_runs.rs` reads a harness as the tokens of its
attributes and body, with those of all it reaches: the proof code it names, which is what a source
compiles under `cfg(kani)`, alone or with `test` and `fuzzing` (the helpers of its `proofs` module,
the property functions, the macro that declares it), and each integer constant that code names,
which is a bound, all of its crate or of one the crate depends on by path, directly or through
another. The harness is owed when any of these differs, so a change to comments or layout owes none,
nor does a harness moved with nothing of it changed. A harness a macro declares takes its entry in
the macro's call as its body. A change to the code a harness verifies owes no run: `kani-fuzz.yml`
proves every crate on each push to `master` (§ `cargo xtask kani`), and no Kani job is selected
here. The sources are read without the compiler, so a name is not resolved, but matched: it stands
for each item so named, or renamed to it by an `as`, of the harness's own crate; for each such
integer constant and `type` of any crate read; for each such member of proof code of any crate, when
it is read as a method or by a path; and, where the name or its path can lead into another crate,
for each such item of the proof code there. The list is what this rule finds. It can hold a harness
the change leaves alone, for another item of the same name, and it is not complete:
`kani-fuzz.yml`'s run of `master` proves a harness it leaves out, and the merge gate prints that
run's failure (§ `cargo xtask pr-check`). The rule does not follow what a lower-case name means
where an item binds that name itself; the fields of a type of the code under proof, whose size a
`kani::any` can take; an item or a rename a macro defines, save the harnesses it declares; or what a
macro joins from its arguments, a method given to it by its bare name among them. The command prints
`==> local proof runs owed:`, then each harness with its package, its path and what the change did
to it, and the `run:` line of its command. Without a base it lists none, since a run is owed for a
change.

---

### `cargo xtask compare-images`

Build two commits for each architecture and profile, and compare every file the build installs in
the parts a loader reads: the evidence for the Identical images class of
[docs/testing.md](../docs/testing.md) § Coverage tiers, Inert changes.

```
cargo xtask compare-images [--base REV] [--head REV] [--arch x86_64|riscv64]... \
    [--profile debug|release]...
```

| Option | Default | Description |
|---|---|---|
| `--base` | `git merge-base <head> origin/master` | The base commit: by default the base of the PR's own diff |
| `--head` | `HEAD` | The head commit |
| `--arch` | both | The architectures to build; repeatable, or comma-separated |
| `--profile` | both | The profiles to build; repeatable, or comma-separated |

A repository has one scratch directory, `<cache>/seraph-compare-images/<name>/`, `<cache>` being
`XDG_CACHE_HOME`, else `~/.cache`, and `<name>` the path of the repository's git common directory
with each byte but an ASCII letter, digit, `.` or `_` written as `-` and two hex digits. Every
checkout of the repository shares it, and one run at a time holds it, by a lock on its `lock` file;
a second run waits, and Ctrl+C ends its wait. Both commits are built in its scratch worktree,
`tree/`, which the command adds with `git worktree add --detach` and reuses: it checks each commit
out there, removes every untracked file but `target/`, and runs that commit's own
`cargo xtask clean` and `cargo xtask build --skip-lints --arch <a> [--release]` once per cell,
moving each built sysroot to
`<base|head>/<arch>-<profile>/` beside it. One path serves both commits because a build embeds
absolute source paths (the panic locations of the `-Z build-std` crates under
`target/seraph-toolchain/`), so builds in two checkouts never compare equal. The cache
of builds is keyed by source tree: each commit's tree object id names a target directory,
`targets/<tree>/`, which the command moves into the scratch worktree as its `target/` for that
commit's builds, after writing the id to its `compare-images-tree` file, and moves back after them,
whether they pass or fail. A build therefore reuses only artifacts compiled from its own sources,
whatever the commit's own `cargo xtask build` judges current. One target shared by the builds of
two commits would hold the artifacts of either for each unit the later build does not judge by its
sources: Cargo records no source file for the `-Z build-std` units of crates outside `target/`,
the workspace crates std depends on among them, so a commit's build whose own `cargo xtask build`
does not make up for it would link std against the other commit's copy of such a crate. A
target left in the scratch worktree by an interrupted run is moved back under the id it names; one
whose file names none is removed. A comparison builds each tree whose target is not kept from
scratch, and one whose two commits share a tree builds it once. After both commits' builds, whether
they pass or fail, a run removes every target directory but the four most recently used, by the time
of their `compare-images-tree` files, the ones it built among them: each holds every cell's build of
one tree, about 1.5 GiB.

Each build is the commit's own. The scratch directory is outside the checkout, whose
`.cargo/config.toml` Cargo would merge into every build below it, and the command refuses to run
when a directory above the scratch worktree holds a Cargo configuration other than Cargo's home's.
Each nested `cargo xtask` runs
without the variables the outer `cargo run` and the rustup proxy set: `CARGO` and each `CARGO_*`
but `CARGO_HOME`, `RUSTUP_TOOLCHAIN` (which outranks the commit's `rust-toolchain.toml`),
`RUST_RECURSION_COUNT`, and each variable set by the `[env]` table of a Cargo configuration the
outer build read (the checkout's and those above it, and Cargo's home's), such as
`RUST_TARGET_PATH`, which names the commit's target specifications. Removing a checkout leaves
the shared scratch directory, with its kept targets; `git worktree remove --force <scratch>/tree`,
then removing `<scratch>`, reclaims it.

When a nested clean or build fails, the command ends on its own error after the nested one's, naming
the step, the side and its commit, and the cell, with those two reclaim steps; the target of the
commit's tree is moved back first, since it holds artifacts of that tree's sources alone.

Each file of a cell's two sysroots is compared by its format:

| File | Compared parts |
|---|---|
| ELF image | The type, machine, flags, and entry of the file header; each program header but its file offset, with the bytes of each `PT_LOAD` segment past the file header (whose section-table fields locate data no loader maps); each section that is allocated or is a note, its type, flags, address, size, and bytes, since the loaders read `.note.seraph.*` sections by name; the descriptor of each GNU build-id note masked first, since the linker computes the id over the symbol tables and debug information too and nothing reads it |
| PE image (`boot.efi`) | The headers, the COFF link time stamp and the checksum masked; each section, the debug directory and the data its entries point to masked: the linker writes the time of the link there, and no UEFI loader and no code of the image reads them; the descriptor of a GNU build-id note is masked as in an ELF image (the riscv64 bootloader's flat binary carries one) |
| The bootloader bundle | Its header, its entry names in order, and each entry's parts as an image, named `entry <name>: <part>`; an entry's offset and size move with bytes no loader maps and are not compared |
| Any other file, or an image whose headers do not parse | Its bytes, as the part `contents` |

A file in one sysroot only is reported as `added` or `removed`; `.built-from`, the record of the
build itself (§ `cargo xtask runs-report`), is left out. The symbol tables, the debug information,
`.comment`, and a file's size are not compared. The disk image is not compared either:
`xtask/src/disk.rs` packs it from the compared files, and a change to that code is under `xtask/`,
whose lines, and those of the crates xtask's build compiles in, the class leaves to the coverage
screens.

The command prints, for each cell, its file count and each difference as `<path>: <part>`, then
the verdict line, and writes the same text to
`target/xtask/compare-images/report-<base>-<head>.txt`, each commit by its first 12 hex digits:

```
compare-images: IDENTICAL base <sha> head <sha> cells <arch>-<profile>,...
```

The cells are listed in the order built:
`x86_64-debug,x86_64-release,riscv64-debug,riscv64-release` for a run of all four. The verdict is
`DIFFERENT (<count>)` when any part differs, and the command then fails. The command is admitted
as a build under the [Host launch rules](#host-launch-rules), and passes its `--wait-host` on to
each build and clean it runs, which are admitted on their own, and which a timing grant set after
the command was admitted does not hold (Host launch rules).

---

### `cargo xtask ktest-timing`

Read ktest boot logs saved by `run --runs --save-logs` and report their wall times: the
measurement of the boundary runs of [docs/testing.md](../docs/testing.md) § Coverage tiers
(Timing report). Report-only: a flagged row never fails the command.

```
cargo xtask ktest-timing LOG...
cargo xtask ktest-timing --base LOG --wide LOG [--threshold R] [--min-secs S]
cargo xtask ktest-timing --baseline FILE LOG [--threshold R] [--min-secs S]
cargo xtask ktest-timing --write-baseline FILE [--commit REV] LOG
```

| Option | Default | Description |
|---|---|---|
| `LOG...` | | Print each log's table: its tiers, its cells in log order with their outcome, then the whole-run rows |
| `--base`, `--wide` | | Cross-width comparison of two logs of one architecture: per row the base and wide times, their ratio `R`, and `R/F` with `F` = wide CPUs / base CPUs |
| `--baseline` | | Same-width comparison of the one `LOG` with a baseline file of its architecture and width (refused otherwise): per row the baseline and log times and their ratio. A `WARNING:` line heads the report for each of the baseline's `host-cpu`, `host-kernel`, `qemu`, `accel`, and `clocksource` values that differs from this host's, the clocksource from the one the `LOG`'s trailer records |
| `--write-baseline` | | Write the one `LOG`'s timing to `FILE` in the format below |
| `--commit` | `HEAD` | The commit the `LOG` ran at, recorded by `--write-baseline` |
| `--threshold` | `1.5` | Flag a row whose normalised ratio (`R/F`, or the ratio to the baseline) exceeds this |
| `--min-secs` | `1.0` | Flag a row only when its time exceeds the expected time (`F` times the base, or the baseline's) by at least this many seconds |

The times come from the stamps ktest prints ([core/ktest/README.md](../core/ktest/README.md)
§ Test infrastructure): every line ktest logs opens with the console prefix
`[    S.uuuuuu] INFO   [ktest] `, its stamp the microseconds since the kernel's timer started, as
the kernel console's is, and the texts named here follow it. A cell runs from its `RUN <name>`
(Tier 1) or `<name> starting` (Tier 2, Tier S) line to its `PASS <name>` or `FAIL <name>` line;
a cell whose log ends before its end line is `unfinished` and runs to the log's last stamp of any
kind (a watchdog dump included), which locates a HANG. Kernel output can share a serial line with
a ktest line, since ktest writes its prefix, its message, and the newline separately, and its UART
writes take no lock the kernel console shares, so kernel output can also land inside a message: a
ktest message ends where the next stamp begins, a message a kernel line split from its prefix, onto
the next line, takes the latest stamp before it, and a cell whose end line the output broke up is
`end-lost` when ktest goes on (a later cell, tier marker, or summary
follows; ktest runs its cells one at a time), its time running to that line, an upper bound. A tier
runs from its `--- Tier <id>: ... ---` marker to the next marker or the `passed=`
summary. A name logged twice is matched by occurrence (`<name> #2`). The width is read from the
kernel's `scheduler initialised, N CPUs` line and the architecture from its
`Seraph kernel v<version> (<arch>)` banner, each else from the trailer, which also gives the host
wall time.

A comparison table lists the tier rows first, then the cells sorted by their normalised ratio,
highest first (cells missing from one side last, with a note), then three whole-run rows: the boot
(kernel timer start to ktest's `starting` line), ktest's span (that line to the log's last
stamp), and the host wall time (from the trailer; it also covers the firmware and the
bootloader). The `FLAG` column comes first; the table ends with the count of flagged rows.

**Baseline format.** Baselines live under `xtask/baselines/ktest-timing/` as
`<arch>-<cpus>cpu.txt`, one per boundary width. A baseline is text: `#` comment lines, then
`key<TAB>value` lines, then one `tier<TAB><tier><TAB><secs>` line per tier and one
`cell<TAB><tier><TAB><name><TAB><secs><TAB><outcome>` line per cell, in log order. The keys:

| Key | Value |
|---|---|
| `format` | `1`, the format version; a file of another version is refused |
| `arch`, `cpus` | The log's architecture and width |
| `marker` | ktest's terminal marker (`ALL TESTS PASSED`, or `SELECTED TESTS PASSED` for a focused ktest), or `-` |
| `commit` | The full hash of `--commit` |
| `ktest-commit` | Present only when it is another commit: the newest commit at or before `commit` that changed anything outside Markdown, `.claude/`, `.github/`, and `xtask/baselines/` (conservatively: every change that could alter the boot image or its QEMU launch moves it, and so do some that cannot), so a baseline refreshed after a documentation-only change names the code it times |
| `date` | The UTC date the file was written |
| `host-cpu` | The host's CPU model and its count of host CPUs |
| `host-kernel` | `uname -sr` |
| `qemu` | The first line of `qemu-system-<arch> --version` |
| `accel` | The trailer's accelerator; for `kvm`, also the `kvm`, `kvm_intel`, and `kvm_amd` module parameters that move cross-CPU timing (`halt_poll_ns`, `enable_apicv`, `enable_ipiv`, `ept`, `ple_gap`, `ple_window`, `avic`, `npt`, `pause_filter_count`, `pause_filter_thresh`, those the host has) |
| `clocksource` | The clocksource the host kernel kept time on, as the trailer records it; `unknown` when it records none. A file written before the key existed has none, which the comparison warns of |
| `boot`, `ktest`, `wall` | The three whole-run times in seconds, or `-` |

The host values are read when the file is written, so a baseline is written on the host that ran
its log.

---

### `cargo xtask bench-check`

Compare the benchmark result lines of logs saved by `run --runs --save-logs` with the checked-in
baselines of their mode and architecture: CI's `bench` cell's gate
([docs/testing.md](../docs/testing.md#benchmarks-bench-cell) § Benchmarks).

```
cargo xtask bench-check --mode icount|host [--baselines DIR] [--write-env FILE]
    [--skip-suite SUITE]... LOG...
```

| Option | Default | Description |
|---|---|---|
| `--mode` | | `icount`: instruction counts, from boots under `run --icount`; `host`: time, from x86_64 boots under a native accelerator |
| `--baselines` | `xtask/baselines/bench` | The baselines root, which holds `<mode>/<arch>/` |
| `--write-env` | | Write this host's environment to `FILE`, in the `ENV` file's format below |
| `--skip-suite` | none | Leave out the baselines of this suite, whose boot did not run (`ktest` when the `bench` cell skips its ktest boots); repeatable; a log that measures the suite fails the command |
| `LOG...` | | The saved logs, one per run, all of one architecture, of any boot that logs result lines (ktest's bench-only image, the ubench suite's); each must carry the trailer of a passing run of the mode (`icount=on` for `icount`; `icount=off`, an accelerator other than `tcg` and `clocksource=tsc` for `host`) |

A measurement is a result line's `<suite>.<name>` and variant parameters
([shared/bench/README.md § Result line](../shared/bench/README.md#result-line)) at one CPU count.
A line's value is its p50, or in icount mode its `mean=` when it reports one: an amortized row's,
whose p50 can sit between two clusters of its samples ([shared/bench/README.md § Amortized
rows](../shared/bench/README.md#amortized-rows)). Host mode takes every line's p50. A measurement's
value over the logs is the lowest of its lines' values, so one slow run never moves it, and a
measurement that reports `mean=` in some logs only fails the command. Each is compared with its
baseline's value and given a verdict: `ok` within its band, `REGRESSED` or `IMPROVED` past it, `NEW`
with no baseline, `MISSING` with a baseline no log measured, `PARTIAL` when some of the logs at its
CPU count that report its suite lack it (a log of another boot, which reports other suites, is not
expected to carry it), `UNIT` when its unit is not its baseline's, `STAT` when its statistic (`p50`
or `mean`) is not its baseline's, `NO-BAND` in host mode when `BANDS` has no line for it. Each is
also given the halts of its measuring CPU over its measured loops, its lines' `idle_halts=` summed
over the logs, or none when a line lacks the extra ([shared/bench/README.md § Idle
halts](../shared/bench/README.md#idle-halts)). The report is a table of every measurement, its
verdict, whether it gates, its statistic, its baseline, its lowest value, the change, its band and
its halts (`idle`, `-` for none), then one `FAIL:` line per gating measurement whose verdict is not
`ok` and per icount measurement that does not gate and is `MISSING`, with its remedy, one per gating
measurement whose loops idled, naming the halts and the runs that saw them (each by its place among
the logs given), or whose lines lack the count, then in host mode a `WARNING:` line per measurement
whose highest p50 over the logs is more than twice its lowest, naming both values and the log of
each, then a `WARNING:` line per key of the stored `ENV` whose value differs here.

- **icount.** The band is the larger of 1% of the baseline (rounded up) and 8 instructions. A
  one-CPU measurement gates; a measurement at more CPUs is reported only, since the interleaving
  of its CPUs moves its count. So is a benchmark of `ICOUNT_IO_BOUND` (`src/benchmark.rs`), one
  whose timed samples idle, since the guest's clock follows the host's time while every vCPU
  idles (`--icount`): `fsbench.write`, whose count includes time blocked on a device
  completion, which arrives at host time, so the count follows the host's I/O latency.
  `fsbench.read` gates, since its untimed warm-up fills the filesystem's page cache and no timed
  read waits on the disk; a benchmark whose timed samples idle, on a device, a timer or any other
  event, joins the set. The command fails when a gating measurement's verdict is not `ok` (an
  `IMPROVED` count included: its stale baseline would pass a later regression of the same size),
  when any measurement is `MISSING`, gating or not (a case logs its line, or does not, whatever its
  count, so a line gone from every log is a case that failed, ended early, or counted too few of its
  windows to report, [shared/bench/README.md § Window rows](../shared/bench/README.md#window-rows)),
  when a gating measurement's CPU halted in its measured loop in any log, or a line of it lacks
  `idle_halts=`, whatever its verdict, since a window that idled counted host time, or when a
  benchmark logged a `FAIL` line: ktest's `[ktest] bench <name> FAIL`, or a userspace suite's
  `[<suite>] bench <name> FAIL`. The halts of a measurement that does not gate are reported
  only.
- **host.** Each measurement's band is its line in `BANDS`, a percentage of its baseline,
  calibrated on the reference host (`<suite>.<name> [<variant> ...] cpus=<k> band=<percent>`).
  Nothing gates, the spread warnings included: the command reports and succeeds. A log whose
  trailer records another clocksource than `tsc` (`REFERENCE_CLOCKSOURCE`, `src/host_lock.rs`),
  or none, fails the command, naming the run: its times read a host whose kernel had marked its
  TSC unstable ([docs/testing.md](../docs/testing.md#benchmarks-bench-cell) § Benchmarks).

**Baseline format.** `xtask/baselines/bench/<mode>/<arch>/<suite>.<name>`, one file per
benchmark: `#` comment lines, then one line per measurement,
`[<key>=<word> ...] cpus=<k> unit=<cycles|insns> p50|mean=<v>`, the variant parameters first in
their line's order, the last column the statistic the logs measured it by. Beside them, `ENV`
records the environment the counts were measured in as `key<TAB>value` lines: `rustc` (`rustc -V`)
and `qemu` (the first line of `qemu-system-<arch> --version`), and in host mode `host-cpu`,
`host-kernel` and `accel` as `ktest-timing`'s baseline records them, and `clocksource`, the one the
logs' trailers record. A baseline is never edited by hand: `cargo xtask bench-baseline` writes it.

---

### `cargo xtask bench-baseline`

Rewrite the benchmark baselines: the icount baselines of both architectures from the `bench`
cell's artifacts of a CI run, or the host-mode baselines, and with `--bands` their bands, from
saved logs of this host.

```
cargo xtask bench-baseline --from-run ID [--all] [--bench SUITE.NAME]... [--baselines DIR]
cargo xtask bench-baseline --host [--all] [--bands] [--bench SUITE.NAME]... [--baselines DIR] LOG...
```

| Option | Default | Description |
|---|---|---|
| `--from-run` | | Download the artifacts `bench-x86_64` and `bench-riscv64` of CI run `ID` (`gh run download`, into `target/xtask/bench-baseline/<ID>/`) and rewrite each architecture's icount baselines from its logs |
| `--host` | | Rewrite the host-mode baselines of the logs' architecture from `LOG...` |
| `--all` | off | Rewrite every baseline file of the mode and architecture, and its `ENV`; with `--bands`, every band of a measurement the logs made |
| `--bands` | off | With `--host`: calibrate `BANDS` from the same logs too (below) |
| `--bench` | none | Rewrite this benchmark's file (`<suite>.<name>`) from the logs whatever its measurements' verdicts: one the change moved on purpose, inside its band or past it; repeatable |
| `--baselines` | `xtask/baselines/bench` | The baselines root |

The logs are read as `bench-check` reads them, and must be complete: a benchmark's `FAIL` line, a
`PARTIAL` measurement, or a gating measurement whose loops idled or whose lines lack `idle_halts=`
refuses the rewrite, since a baseline records no host time. Without `--all`, a benchmark's file
is rewritten when one of its measurements has no baseline or is no longer measured, one of its
gating measurements (in host mode, any of them) is past its band, or `--bench` names it, and is
removed when none of its measurements remains; each rewritten file holds every measurement of its
benchmark at its lowest value, as the statistic the logs measured it by. `--bench` is how a change
that moved a benchmark on purpose rewrites its file when the move stayed inside its band
([docs/testing.md](../docs/testing.md#benchmarks-bench-cell) § Benchmarks); a name no log measures,
mistyped or of a suite the logs measure nothing of, refuses the rewrite before any file is written.
The files of a suite the logs measure nothing of are left as they are, with or without `--all`:
that suite's boot did not run, as in a `bench` cell whose change owed no ktest boot. The `ENV` file
is written when `--all` is given or it does not exist: the cell's own, from its artifact, with
`--from-run`; this host's with `--host`. The command prints each file it wrote or removed. An
artifact's logs are those at its top level and those one directory down, where the `bench` cell
saves its ubench boots'.

With `--bands` the command calibrates the host mode's `BANDS` from the same logs, before it
writes any file, so a refusal writes nothing. A measurement's band is three times its spread
(`BAND_SPREADS`, `src/benchmark.rs`): the range of its p50s over the logs, held to at least
one count, the counter's resolution, over their median (the nearest-rank p50), in hundredths of
a percent rounded up. A measurement fewer than `CALIBRATION_RUNS_MIN` (5) logs made, or whose
median is 0, refuses the calibration, as do a `FAIL` line and a `PARTIAL` measurement. Without
`--all` a band is written for each measurement that has none and every other is kept; with
`--all` every measurement the logs made is calibrated. Either way the band of a measured
suite's measurement that no log made goes, and the bands of a suite the logs measure nothing of
stay. The rule that says when host mode is calibrated and when a PR owes host-mode runs is
[docs/testing.md](../docs/testing.md#benchmarks-bench-cell) § Benchmarks.

---

### `cargo xtask path-account`

Account for every instruction of each gated benchmark's measured window by the function it
belongs to, on the architecture and profile of the sysroot, and write the accounts into the
hot-path documents: ktest's rows into
[core/kernel/docs/hot-path-account.md](../core/kernel/docs/hot-path-account.md), the ubench and
fsbench rows into
[core/kernel/docs/hot-path-account-userspace.md](../core/kernel/docs/hot-path-account-userspace.md).

```
cargo xtask path-account trace [--arch x86_64|riscv64] [--release] [--reuse] \
    [--timeout SECS] [--wait-host SECS] [--alone] [--grant HOLDER] --reference LOG...
cargo xtask path-account write
```

| Option | Default | Description |
|---|---|---|
| `--arch` | `x86_64` | The sysroot's architecture |
| `--release` | off | The sysroot was built with `--release` |
| `--reference` | | Saved logs of icount boots of the same tree, profile and image built without `--limited-debug` (`run --icount --save-logs`), whose lowest values, as `bench-check` compares them, are the reference counts each traced value must lie within the gate's band of |
| `--timeout` | `3600` | Seconds the whole boot may take |
| `--reuse` | off | Account the boot log and the record the configuration's last trace left, without booting, against the same images |

The host options are `run`'s ([Host launch rules](#host-launch-rules)); a trace is a build of the
plugin and then a boot of one vCPU, each admitted by those rules, and `--reuse` is neither.
`trace` accounts the harness the disk image records: ktest's bench-only image, or the init
image with ubench staged as a service, as the benchmark cell boots it. One configuration of
ktest is regenerated with:

```
cargo xtask build --arch <a> [--release] --ktest-bench-only
cargo xtask mkdisk --arch <a> --harness ktest
cargo xtask run --arch <a> --icount --cpus 1 --runs 1 --timeout 300 \
    --save-logs target/pa-ref/<a>-<profile>
cargo xtask build --arch <a> [--release] --ktest-bench-only --limited-debug kernel,ktest
cargo xtask mkdisk --arch <a> --harness ktest
cargo xtask path-account trace --arch <a> [--release] --reference target/pa-ref/<a>-<profile>/*.log
```

and one of the userspace rows with:

```
cargo xtask build --arch <a> [--release]
cargo xtask mkdisk --arch <a> --harness init --ubench
cargo xtask run --arch <a> --icount --cpus 1 --runs 1 --display framebuffer --timeout 1200 \
    --save-logs target/pa-ref/user-<a>-<profile>
cargo xtask build --arch <a> [--release] --limited-debug all
(the same mkdisk and staging)
cargo xtask path-account trace --arch <a> [--release] \
    --reference target/pa-ref/user-<a>-<profile>/*.log
```

which stage ubench and boot it as the benchmark cell does
([docs/testing.md](../docs/testing.md#benchmarks-bench-cell) § Benchmarks), and the documents
from every configuration traced with `cargo xtask path-account write` (`cargo xtask clean`
between architectures). A trace runs every instruction of the boot through the plugin and takes
several minutes. The userspace rows of both architectures take about 30 minutes of the host,
builds included: per architecture two builds, the reference boot and the trace, each boot of
one vCPU and so needing no grant. Which PRs regenerate an account is stated in
[hot-path-account.md](../core/kernel/docs/hot-path-account.md#regenerating-it)
§ Regenerating It.

**Method.** `trace` builds the path-account plugin
([path-account-plugin/](path-account-plugin/README.md)) for the host and boots the sysroot's
image at one CPU under icount, as `run --icount` does, with the plugin loaded (`-plugin`); the
host's QEMU must be built with TCG plugins and take the plugin's API version (7), and `trace`
says so when it does not. The plugin never stops the guest: a stop of the debug stub under
icount moves the virtual clock to the next timer deadline, which would corrupt every sample
taken across it. It writes a record, in the order the guest ran: every instruction executed
between two user-mode counter reads (`rdtsc`, `csrr cycle`), by address, in every privilege
mode and address space; each read's value; and each attempt a trap ended before it retired
that the counter did not count. `trace` reads the boot's serial log until the harness's last
line (`[ktest] ALL` or `SOME`, `[ubench] ALL TESTS PASSED` or `SOME TESTS FAILED`), then
accounts the record offline:

1. **Images.** The log places each image the boot ran: the kernel at its KASLR slide, init, memmgr
   and procmgr at the biases the kernel and init log, and each process procmgr spawns at the bias it
   logs (a spawn logged without a name takes the one svcmgr logged launching just before it, by the
   stamps). The texts of two placed images must not overlap at run time, so that an address names
   one image; process ASLR overlaps two of them in fewer than one boot in 400, and `trace` refuses
   such a boot, to be booted again.
2. **Windows.** A program's reads are those in its image's text, and pair in turn into windows,
   an opening read and a closing one, whose values' difference is the window's sample. ktest's reads
   end where its Tier I begins, whose cases read the counter for verdicts of their own after the
   last result line ([core/ktest/README.md § Tier I](../core/ktest/README.md#tier-i--srcicountrs)):
   the first read after the entry of `ktest::icount::run_all` ran, as the record's histograms show,
   and every later one make no window, and a trace that does not show that entry fails. A
   benchmark loop reads the counter at the same two addresses on every iteration, its warm-up
   iterations included, which it does not keep: the windows of one loop are divided among its
   result lines in order, each line taking an equal warm-up and then its `n` samples, and the
   division must give each line exactly its summary (`n`, `min`, `p50`, `p90`, `p99`,
   `max`). A benchmark that times the legs of one round trip reads the counter more than twice
   per iteration (`ktest.fault_round_trip placement=same`: the child, the handler twice, the
   child again), so its windows fall into rounds that open and close at the same two addresses,
   a chain, whatever path the reads between take (the first round trip's handler takes another):
   its lines are each leg between two consecutive reads of a round, then the total from the
   round's first read to its last, each taking the last `n` rounds' spans of its leg. Windows
   that read as a chain and divide no way as one are divided as loops of one window each. A
   benchmark that keeps only some of its loop's windows is accounted only when its line names
   the rule as a threshold: a threshold row
   ([shared/bench/README.md § Threshold rows](../shared/bench/README.md#threshold-rows)), whose
   extra `threshold=` is the value its kept windows exceed. Such a line takes a run of one site
   alone. Its samples are the last `n` windows of the run whose sample exceeds the threshold,
   and the run's other windows are untimed. Any other rule of keeping windows divides no way.
   A row whose windows are checked against the elapsed clock
   ([shared/bench/README.md § Window rate check](../shared/bench/README.md#window-rate-check)),
   which its line's extra `clock_stopped=` names, reads the counter four times per window, a
   read on either side of each clock read, so its windows are a chain of rounds of two. Its
   sample is the span between the inner two reads, and those spans are divided among the
   chain's lines as a loop's windows are. Every round must be the same four addresses: such a
   line takes no windows of another form, and no other line takes its.
3. **Checks.** Each window of a gated line (`bench-check`'s gating rows of the icount mode)
   must retire exactly its sample: its instructions, less the attempts the counter did not
   count. Its value, its p50 or an amortized row's mean as `bench-check` compares it, must lie
   within the gate's band of the reference count. The account takes the first window that ran the
   p50.

Each check is a failure of the command, listed with every other: a window that retired other
than its sample (the traced path is not the measured one); a line none of whose windows ran its
p50; a value outside the reference's band; a gated measurement of the reference logs left
untraced; a benchmark's `FAIL` line. The reference is a count of the image without debuginfo
because limited debuginfo changes the crates' hashes, and with them the order the linker lays
functions out in: the instructions are a plain build's, which the counts within the band
confirm.

**Attribution.** An address is the kernel's when, less the slide, it lies in the kernel's text,
and a process's when, less its bias, it lies in its image's (the symbols store's file of the
image, which keeps its DWARF); an address in no placed image (a page the kernel or firmware
mapped) counts against `<page …>`. Each instruction counts against the innermost function of
its DWARF frames, inlined ones included, that is not the standard library's (`core`, `alloc`,
`compiler_builtins`, or a primitive type's method), so an inlined helper counts against its
caller; an instruction no DWARF covers (assembly) counts against the nearest text symbol at or
before it.

**Output.** `target/xtask/path-account/<harness>-<arch>-<profile>.tsv` (`ktest` or
`userspace`), the result file: the configuration's head (`-dirty` when the tree differed from
it), date, QEMU version and reference, then per path a `path` record (measurement, p50,
reference, the window's index among the line's samples) and an `fn` record per function (image,
path, count). Beside it, `<harness>-<arch>-<profile>/` holds the plugin's record
(`record.txt`), the boot's provenance (`provenance.txt`: the head, date and QEMU version of the
trace and each placed image's build id, which `--reuse` takes, refusing a sysroot whose images
differ), the boot's serial log, and one `.trace` file per path, a line per address: the
instructions retired there, its image, and its frames from the outermost in. `write` reads the
result files of each harness and replaces the block between its document's `path-account`
markers with a provenance table, each path's totals by image, and per path its functions, a
column per configuration; a function below 3 instructions, or below half a percent of the path
when that is more, shares one closing row.

---

### `cargo xtask symbolize`

Resolve runtime addresses in a loaded ELF image to function, file, and line, without a debugger.
An address less the image's load bias is an address in the image's link-time address space; the
command resolves it from the image's DWARF, innermost inlined function first, each caller it is
inlined into on its own line, and, where no DWARF covers it (a build without `--debug` for that
component, or code compiled without debug information), from the image's symbol table, as the
nearest function symbol and the offset into it. An installed image other than the kernel and the
bootloader is stripped, so the command reads the image's own symbols when it has them (the
kernel), and otherwise the symbols store's file of the image's build id, refused unless that file's
build-id note matches the image's ([docs/build-system.md](../docs/build-system.md#symbols-store) §
Symbols Store). With `--log`, the addresses are those of the crash reports in a serial log. Use
cases are in [docs/testing.md](../docs/testing.md#troubleshooting) § Troubleshooting.

```
cargo xtask symbolize --binary PATH [--bias HEX] [--symbols DIR] ADDR...
cargo xtask symbolize --kernel [--bias HEX] ADDR...
cargo xtask symbolize --log FILE [--symbols DIR]
```

| Option | Default | Description |
|---|---|---|
| `--binary` | | The ELF image the addresses fall in: a sysroot binary, or its build output under `target/` |
| `--kernel` | | Resolve against the sysroot's kernel image, `sysroot/esp/EFI/seraph/kernel` |
| `--bias` | `0` | The image's load bias in hex: for a userspace process its creator's log line (procmgr `spawn image bias=0x… (<argv0>)`, init `[init] <svc> image bias=0x…`, and, for init itself, the kernel's `init: PIE bias=0x…`), for the kernel the KASLR slide from its serial-only `kaslr: slide=` line (`0` in a boot authored with `mkdisk --knob nokaslr`) |
| `ADDR...` | (required without `--log`) | Runtime addresses, in hex (`0x` optional) |
| `--log` | | A serial log: symbolize every crash-report block in it (below) instead of `ADDR...` |
| `--symbols` | the build's `symbols/` | The symbols store to read in place of the build's, such as a release's symbols archive unpacked. With `--log`, the images are the store's own files named by its manifest, and the sysroot is not read |

Each address's first line is `<address> (image <address less bias>): <resolution> [<source>]`
(the image address shown only when the bias is not `0`), where the source is the one used; a
`debug-info` resolution goes on to one line per inlined caller:

| Source | Resolution |
|---|---|
| `debug-info` | `<function> at <file>:<line>[:<column>]`, followed by one `    inlined into <function> at <file>:<line>[:<column>]` line per caller the frame is inlined into, each with the position of its call |
| `symbol-table` | `<symbol>+<offset>` |
| `unresolved` | `??`: neither source covers the address |

Names are demangled. A frame prints only what its DWARF gives: `??` for an unnamed function, and
`<function> at <file>` without a line, or a bare `<function>` without a file. An image with no DWARF
at all prints a note naming the symbol-table fallback first. With `--binary` on a stripped image,
the command first prints `<binary>: symbols from <store file> (by its build id)`. An address below
the bias, an unreadable file, or a file that is not an ELF image fails the command; a compressed
debug section is refused.

**Log form.** `--log` reads the crash-report blocks crashd logs
([services/crashd/docs/block-format.md](../services/crashd/docs/block-format.md)) with
`shared/crash-report`'s parser. A block names its process by badge; logd's
`reclaim: badge=<badge> … name=<log name>` line for that badge (or its resync form,
`reclaim (resync): badge=<badge> name=<log name>`) gives the log name, read with
`logd_codec::record::fields` (a quoted name is read whole and unescaped), and the image is the
sysroot binary named by the log name's first word, searched in `system/services/`,
`system/services/drivers/`, `system/services/fs/`, `programs/`, `system/tests/`,
`system/tests/drivers/`, `system/tests/fixtures/`, `system/tests/fixtures/programs/`, and
`system/tests/programs/`, in that order. The binary is used only when its executable segments span
exactly the block's `text` less its `load_bias`, the span procmgr records at spawn, so a binary
rebuilt since the boot is refused rather than resolved against. Each block prints as:

```
crash report <id> (format version <v>): process <log name>
  image: sysroot/<dir>/<log name>
  symbols: <the image's own | symbols/<build-id>.elf (by the image's build id)>
  <key>=<value>
  ip=<address>  <resolution> [<source>]
  frame.<n>=<address>  <resolution> [<source>]
  …
end <id>
```

The `symbols:` line reads `  symbols: the image's own` or
`  symbols: symbols/<build-id>.elf (by the image's build id)`. When the symbols cannot be found, a
`  not symbolized: <reason>` line takes its place: the image carries no symbols and no build-id
note; the image carries no symbols, and the symbols store has no `<id>.elf`; or the store's
`<id>.elf` has another build id, so it holds another image's symbols.

Every field line follows in the block's order, as logged. `ip`, and each `frame.<n>` inside the
block's `text`, carries its resolution in the address form's shape, the inlined-caller lines
indented below it; a frame past `frame.0` is a candidate return address, so it resolves at its
address less one, inside the call it returns from, and an `ip` outside `text` reads
`outside the image's text`.

A process that registered no log name with logd has a `reclaim:` line naming it `?` when it wrote to
the log, and none when it did not; either way its block's header reads
`process unnamed (badge <badge>: …)`. A block whose attach failed carries the fault message's badge,
which for a registered thread is its thread crash badge (a badge of procmgr's `THREAD_CRASH_BINDING`
kind); such a block names no process, and its header reads
`process unknown (thread crash badge <badge>: the attach failed, so the block names no process)`. An
unnamed process's image is then the one binary of those directories whose executable segments span
the block's text in the same way, labelled as found that way; when none or several match, the block
is not symbolized, and no name is guessed. In place of the `image:` line a block that is not
symbolized says why (the process is unnamed and its text matches no binary or several, no sysroot
binary has its name, the named binary's text differs from the block's, the block's `arch` is not the
sysroot's, it carries no `load_bias` and `text` because the report's attach failed, a sysroot file
cannot be read, or the image is not an ELF image) and, when it has a `load_bias`, gives the
address-form command that resolves its addresses once the binary is known; its fields then print as
logged. An incomplete or defective block is marked `defective block (<defect>)` and printed all the
same. A log without a block prints that it has none. `run --runs` writes the same report beside each
log it keeps.

---

### `cargo xtask lint-docs`

Check the mechanical documentation and source-header rules. Runs in CI's
`host-tests` job ([docs/build-system.md](../docs/build-system.md) § Continuous Integration).

```
cargo xtask lint-docs
```

Each violation prints as `<level> <rule>: <path>:<line>: <message>`; any
error-level diagnostic fails the command. The rules check what a script can
decide, including that every name the surface list of docs/testing.md
§ Coverage tiers states still names code, a file, or a directory in the tree, that every
`cargo xtask` command line names a command, case and option the command table has, and that the
documents stating the case registry state it as it is; whether a passage is a summary, or any other
statement matches the code, is the pre-merge review's.

| Rule | Level | Check |
|---|---|---|
| `md-columns` | error | Every line of a tracked `.md` fits the column limit in [docs/coding-standards.md](../docs/coding-standards.md) § Markdown, with the exemptions that section lists (table rows; single link, image, badge, or URL constructs; YAML front matter). |
| `src-header` | error | Every tracked `.rs`, `.ld`, `.S`, `.sh`, `.yml`: the SPDX line first (after a shebang in `.sh`; on line 2, after `/*`, in a block-comment `.ld`); exactly one blank line, then the path line; for Rust, exactly one blank line, then the `//!` block before any `#![` attribute, per [docs/coding-standards.md](../docs/coding-standards.md) § File Headers. |
| `md-summarized-by` | error | Every authoritative document ends with `---` and a `## Summarized By` section holding `None` or a non-empty list of links, each resolving to a path inside the repository (no external URL, in-page-only anchor, or `..` past the root), per [docs/documentation-standards.md](../docs/documentation-standards.md) § Backlinks and Change Propagation. |
| `md-backlink-forward` | error | Every `## Summarized By` entry names a tracked document that links this one. |
| `md-summarized-by-order` | error | The `## Summarized By` entries are sorted by the repository path each link resolves to, byte by byte, and none is listed twice. |
| `md-summarized-by-label` | error | Each `## Summarized By` entry for a `README.md` is labelled with its repository path, and each other entry with the linked document's `# Title`. |
| `md-reachable` | error | Every authoritative document is reachable by links from the root `README.md`; the root README links every `docs/*.md` and every other README links each document in its own `docs/`, per [docs/documentation-standards.md](../docs/documentation-standards.md) § Discoverability and Linking. |
| `md-coverage-symbols` | error | Every name the surface list of [docs/testing.md](../docs/testing.md) § Coverage tiers states resolves: from the paragraph starting `**Boundary surface.**` up to the one starting `**Repeat count.**`, each code span naming an item, field path, or `_*` family, and each alternative of the `S`, `M`, and `D` screen variables (groups expanded, character classes kept), matches as a whole word in the code of a tracked Rust source outside `xtask/` with `//` comments stripped, or, from the paragraph starting `**Device surfaces.**` on, in that of one inside `xtask/` other than the lint's own `src/commands/lint_docs/`; each listed `.rs` path (`*` within one component; a bare file name in any directory) names a tracked file; and each listed directory, written with a trailing `/` (`*` within one component), has a tracked file beneath it. |
| `md-test-cells` | error | The documents that state the case registry of `cargo xtask test` (`src/commands/test/cases.rs`) state it as it is: the Cases table of § `cargo xtask test` has one row per case, equal to its registry entry (architectures with their boots, bundle, cell, case options); each case has a ``#### The `<case>` case`` section here and a heading naming ``(`<case>` case)`` in [docs/testing.md](../docs/testing.md) § Gating; and the cell table of docs/testing.md § Coverage tiers (the table whose first column is `Cell`) lists each case once, a CI case in its tester's row and a host-run case in a row of its own, on the architectures the registry runs it on (a parenthesis after the case naming them when they are fewer than the row's). |
| `xtask-commands` | error | Every `cargo xtask` command line resolves against the command table (`src/cli.rs`): in every tracked `.md` but the per-tag release notes `docs/releases/v*.md`, in code spans and fenced blocks, and on every line of the `.yml`, `.sh`, `.js` and `.json` files under `.github/` and `.claude/`. Its literal words name a command and each sub-command level, a fixed-value first positional (the case of `test`) names one of its values, and each `--option` is one of the command it resolves to, up to a positional that takes the rest of the line (the commands of `orch grant set`), which the rule does not read; a placeholder where a sub-command stands checks the options after it against every command below. A command line ends at the end of its code span or line (a trailing `\` continues it), a shell separator, a redirection, or a `#` comment; in a `.js` or `.json` file, at a quote. |
| `src-restore-class` | error | Every `static` of the Rust sources under `runtime/ruststd/src/`, `shared/log/src/` and `shared/registry-client/src/` (a `thread_local!` one among them; a `#[cfg(test)]` module aside) carries a `// restore: <class>` line among the comment and attribute lines directly above it, the class `rebound` or `none`; each `rebound` static is named in the body of a function of its file marked `// restore: reset`, or of the one marked `// restore: entry` when that is in its file; each reset is named in the entry's body, and no two resets share a name ([runtime/ruststd/README.md](../runtime/ruststd/README.md#restore-classes) § Restore classes). |
| `md-bare-cite` | warning | A `(see <name>.md)` citation outside link syntax. |

The lint treats as authoritative every tracked `.md` except the root `README.md`, `.claude/`,
`.github/`, and the per-tag release notes and template under `docs/releases/`: the documents
[docs/documentation-standards.md](../docs/documentation-standards.md) § Document Hierarchy
defines, with the release-notes exception of § Backlinks and Change Propagation. Warning-level
rules are reported and counted but do not fail the command; `md-bare-cite` is one because its
pattern also matches legitimate prose.

---

### `cargo xtask commit-check`

Check the commits of a range against [docs/conventions.md](../docs/conventions.md)
§ Commit Messages and § Commit and PR cross-references. Runs in CI's `host-tests` job on a pull
request ([docs/build-system.md](../docs/build-system.md) § Continuous Integration).

```
cargo xtask commit-check [--base <ref>] [--head <ref>] [--strict]
```

The range is `<base>..<head>`, by default `origin/master..HEAD`. Each finding prints as
`<level> <rule>: <commit>: <message>`. An error fails the command; a warning fails it only under
`--strict`. The warnings are that section's SHOULD rules, a departure from which is accepted as
that section says (a small one the PR body names, a larger one the maintainer accepts), and one
rule a script cannot decide alone.

| Rule | Level | Check |
|---|---|---|
| `commit-subject-form` | error | The subject is `<scope>: <summary>`. |
| `commit-subject-ref` | error | The subject carries no Issue reference (`#N`, `<owner>/<repo>#N`, or the Issue's URL). |
| `commit-closing-keyword` | error | No closing keyword directly before an Issue reference, in the subject or the body. |
| `commit-attribution` | error | No tool attribution line and no link to an assistant session. |
| `commit-unsigned` | error | The commit object carries a signature (a `gpgsig` header), as § Branch protection requires. Whether it verifies is that rule's to decide; a clone without the signer's key cannot. |
| `commit-subject-columns` | warning | The subject is at most 72 columns. |
| `commit-body-columns` | warning | No body line that wrapping could shorten is over 72 columns (a line with no space, or indented four columns, is left alone). |
| `commit-planning-label` | warning | The subject carries no `step N`, `phase N`, `tier N`, `stage N`, or `round N`; the name of a step a document defines permanently is not a label, which is why this is a warning. |

A merge commit is exempt from the four subject rules, as § Commit Messages says; the other rules,
`commit-body-columns` among them, apply to it.

### `cargo xtask runs-report`

Print the report of the local runs made on a branch, as the block the pull request's body carries
in its `## Validation` section ([docs/conventions.md](../docs/conventions.md) § PR-body checklist
discipline), or write it into a file of the body.

```
cargo xtask runs-report [--head REV] [--body-file FILE]
```

| Option | Default | Description |
|---|---|---|
| `--head` | `HEAD` | The branch's head, whose own commits' runs the report holds |
| `--body-file` | | Write the block into this file of the body, in place of the one it holds or at the end of its `## Validation` section, instead of printing it |

**Records.** Each of these commands writes a record of its run: `run --runs`, `test <case>` and
`test --cell`, `fuzz` (`--list` and `--self-test` aside), `kani` (`--list` aside), `compare-images`,
and `bench-check --mode host`, which also keeps its whole report. The unit tests and `lint-docs`
write none, since CI runs both. A record is a JSON file in `seraph-runs/` of the git common
directory, which every worktree of the checkout shares and which outlives a worktree. It holds the
command line, the commit the run counts at, the image's own build and pack commands and harnesses,
the accelerator, the clocksource, whether another QEMU ran beside it, one of the command's own
included, the outcome, and each thing the command ran (a boot, a case, a target, a harness, a cell,
a measurement off its baseline) with its outcome, its time and what its kind adds: a target's
executions, a harness's unwind bound and the run's peak resident memory. The record is written when
the host admits the command, with the outcome `UNFINISHED`, and again when the command ends, so a
killed run shows. A command the host refuses leaves none, nor does a CI runner. A run that an
interrupt ended, or that failed before anything it runs had ended, stays `UNFINISHED`; one that an
interrupt ended after a run of the set had failed by its log or its timeout, a case or a fuzz target
had failed, or a harness was refuted, is a failure.

A command that writes a record first removes each one older than 30 days that no open pull request
can need: one that counts at no commit, or at a commit `origin/master` holds, or at one no branch
reaches, local or remote.

**The commit.** A run counts at a commit when what ran was built from that commit's tracked files.
For a fuzz or proof run that is `HEAD`, when no tracked file differs from it as the command starts
and as it ends. For a boot it is the commit the image was built from, which `build` and `mkdisk`
record in `sysroot/.built-from`: one commit for the whole image, each `--component` build and each
pack included, with no tracked file changed, and a checkout that still holds the same build inputs
when it boots. Both are read once the host admits the command, and a boot whose image was built or
packed again before it took its copy counts nowhere, as does a case whose sysroot was built again
while it ran, or that compiles a bootloader from a tree that changed. `compare-images` counts at its
`--head`, and `bench-check` at the commit every log's trailer names. Markdown that no build embeds
is no build input, so neither a commit nor an edit of it matters. A run that fails any of these
counts at no commit: the command says why as it ends, and `runs-report` names it on stderr and
leaves it out.

**The report.** It holds the runs that count at the branch's own commits, the first parents of the
head that `origin/master` does not hold, grouped by launch: one command line on one image, as its
build and pack commands made it. A launch lists every run at the newest commit it ran at, and counts
those at earlier ones by outcome. A listed run is marked replaced where
[docs/testing.md](../docs/testing.md) § Coverage tiers, When the runs are owed, has another's
outcome stand for it and the records show which: an `UNFINISHED` run and a `QEMU-CRASH` by any later
run of the launch, and a `HANG` beside another QEMU by a later `--alone` one. Every other failure
stands, one a later run passed included.

The last line, `Host runs digest:`, is a digest of the rows an audit judges, the boots, cases,
benchmark and image comparisons, and each fuzz or proof run that failed, one a later run passed
included and an `UNFINISHED` one left out, or `none`. The audit's record states it
(§ `cargo xtask review-ledger`), and the merge gate compares the two (`gate-host-runs-unaudited`).

---

### `cargo xtask pr-check`

Check a pull request against the rules of [docs/conventions.md](../docs/conventions.md) that a
script can decide. It reads GitHub through the `gh` CLI, which must be installed and
authenticated, and the PR's head must be in the clone (`git fetch origin`).

```
cargo xtask pr-check <N> [--gate] [--strict]
```

It runs every `commit-check` rule on the PR's commits (`origin/<base>..<head>`), then:

| Rule | Level | Check |
|---|---|---|
| `pr-unticked-box` | error | The body has no unticked task-list item (§ PR-body checklist discipline): `[ ]` after a `-`, `*`, `+`, or numbered list marker, the forms GitHub renders as a checkbox. |
| `pr-attribution` | error | The body carries no tool attribution line and no session link. |
| `pr-tool-output` | error | The body carries no line of tool output ([docs/conventions.md](../docs/conventions.md) § Style, whose rule covers a comment on a PR or an Issue too, which the command does not read), the text a command prints on stderr for its user, which no author wrote and which a read of the body with stderr merged into it writes back: a line that begins `hint:` at column 0 (the advice `gh` and `git` print, such as the block `gh` 2.105 prints after reading a pull request) a line whose text after its indentation begins `gh event listen` (the command that block suggests), each with every line of its block (each indented, non-blank line after it, up to a blank line or a line at column 0), and a cargo status line (one of cargo's status verbs, such as `Compiling`, `Finished` or `Running`, indented to end at column 12, then a space). Each such line is an error that names it, so one run names every line of a block. A line inside a fenced code block (backticks or tildes) is not read, so a body may quote tool output there; an indented code block is read as prose, since the second line of `gh`'s hint block is indented as one. |
| `pr-closes-and-refs` | warning | The body does not both close an Issue and reference it with `Refs #N`; a closing reference that names a repository (`<owner>/<repo>#N`, or the Issue's URL) is not compared. A drain PR that closes a follow-up Issue of the earlier pattern carries both (§ Follow-up Issues); in any other body the pair usually means a sentence closes an Issue the PR only references. |
| `pr-refs-unread` | warning | Every `#N` after the start of a `Refs` list on its body line is read as a referenced Issue (a line with the word but no list, such as a rule name or prose, is not checked): one the `Refs` list does not reach, because other text stands between it and the number before it, is named with its line, since its ticks and state go unchecked. A reference into another repository is not counted. |
| `pr-closing-in-prose` | warning | No closing reference stands inside a sentence: a closing keyword before an Issue reference closes that Issue when the PR merges, whatever the sentence says and even inside backticks. A line of closing references alone (`Fixes #N`), with or without a list or quote marker before it, is the intended form. |
| `pr-validation` | error | The body has a `## Validation` section that names a validated head: the first word of that section that is a commit hash in the clone, the words of a quoted `compare-images` verdict line or report path aside, since they name the base commit before the head (docs/conventions.md § PR-body checklist discipline). |
| `pr-validated-head` | error | The validated head is the PR head; or it is a commit of the branch (one the head holds and the base branch does not), the section says the delta since it is documentation or comments only (a phrase that pairs `only` with comments, Markdown, or documentation, such as `comment-only`, `Markdown only`, or `only in comments`, not after a `not` within three words and outside a template placeholder `<…>`; whether the phrase is about the delta stays with the auditor), and the PR's own change since it alters, Markdown (`*.md` in any letter case) aside, only comment lines and no file a build embeds (a path a tracked Rust source at the head names as the literal argument of an `include_str!` or `include_bytes!` call outside comments and literals, resolved against that source's directory; [docs/testing.md](../docs/testing.md) § Coverage tiers). A binary change, a mode change, and any non-blank line of a file type whose comment syntax the command does not know (it knows Rust, TOML, YAML, and shell) count as changes. The command reads that change along the branch's own line (first parents): each run of the PR's own commits by its net diff, and each sync, a merge of a commit the base branch holds, by what its merge commit changes beyond git's own merge of its parents (`git merge-tree --write-tree`), so what a sync brings in is not counted. A validated head that is not on that line is an error. |
| `pr-validated-sync` | error | No sync between the validated head and the PR head resolved a conflict in code: git's merge of its two parents reports a conflict in no file but Markdown that no build embeds (§ Syncing with `master`). The error names the sync and the files; the validation set is owed again at the synced head. |
| `pr-runs-report` | error | The body holds one runs report, equal to what `cargo xtask runs-report` makes now of the records of the PR head's own commits (§ `cargo xtask runs-report`). Line ends and trailing blanks are not compared. The records are those of the clone the command runs in. |
| `pr-runs-failed` | warning | No run the report lists failed, hung or stayed unfinished with no other run's outcome standing for it. The reader confirms that each one named blocks nothing the change owes ([docs/testing.md](../docs/testing.md) § Coverage tiers, Hangs at oversubscription). An image comparison that found differences is not one. |
| `pr-proof-runs` | error | Each harness whose local run the change from the merge base to the PR head owes, as `cargo xtask cells` lists them (§ `cargo xtask cells`; docs/conventions.md § PR-body checklist discipline), has a recorded passing run at a commit of the branch since which the harness, with all it is read with, has not changed, by the PR or by a sync. A harness is matched by its package and the end of its path, so one whose path can end another's of the package, owed or not, needs as many proved harnesses as share it. |
| `pr-fuzz-runs` | error | Each fuzz target the change from the merge base to the PR head owes, as `cargo xtask cells` lists them, has a recorded passing run of at least the default count at a commit of the branch since which the PR's own change, read as `pr-validated-head` reads it, does not reach the target. When its run failed there and a line of the `## Validation` prose names the target and an Issue, it is a warning: the reader confirms that the Issue records the failure and that the change did not make it ([docs/testing.md](../docs/testing.md) § Fuzzing, Predating defects). The selection reads a work tree, so the PR's head must be checked out in a worktree of the clone, and the rule fails when it is not. |
| `pr-milestone` | error | The pull request carries no milestone (§ Milestones). |
| `pr-closes-rolling` | error | The PR closes no rolling follow-up Issue (§ Follow-up Issues). |
| `pr-refs-rolling` | error | Every rolling follow-up Issue the body references with `Refs` is open and carries the current milestone: it is the rolling Issue of its scope in that milestone, not a rolling Issue of an earlier milestone with the same title, which step 7 of § Release Production closed after moving its open items on. |
| `issue-acceptance` | error | Every Issue the PR closes has no unticked box under its `## Acceptance` (§ Acceptance checklist discipline). |
| `issue-milestone` | error | Every Issue the PR closes carries the current milestone, the lowest-versioned open one. |
| `issue-marker-unticked` | error | On every Issue the PR closes or references with `Refs #N`, each item carrying `(fixed by PR #<N>)` is ticked. |
| `issue-tool-output` | error | The body of every Issue the PR closes or references with `Refs #N` carries no line of tool output, as `pr-tool-output` reads it; each one is an error that names its line. |

The command prints the Issues the body and the commits close and the ones the body references,
so that a keyword in prose that closes an Issue by accident is seen. A `Refs` keyword references
every `#N` of the list that follows it on its line (`Refs #N, #M`, `Refs #N and #M`), as
§ Commit and PR cross-references allows; the list ends at anything else, such as a remark or a
reference into another repository, and `pr-refs-unread` names a number of this repository that
it leaves after the list's start on the line. A closing reference into
another repository (`<owner>/<repo>#N`, or that Issue's URL, naming a repository other than this
one) is printed apart and not checked, since the Issue rules read this repository's Issues.

`--gate` adds the merge gate of § Branch and PR Workflow. It does not imply `--strict`: a
warning is for the reader, who may confirm it or hold an acceptance of it, and only an error
fails the gate.

| Rule | Level | Check |
|---|---|---|
| `gate-merge-state` | error | GitHub reports the merge state `CLEAN`. |
| `gate-checks` | error | Every check of the rollup has succeeded, or is neutral or skipped. |
| `gate-includes-master` | error | The base branch's tip is an ancestor of the PR head; or the two have one merge base, the base branch's change since it (`git diff --name-only --no-renames`, a rename naming both its paths) names no file the PR's own change from it names, apart from Markdown files that no build embeds at either side (an `include_str!` or `include_bytes!` of a tracked Rust source), and GitHub reports the PR `MERGEABLE` (docs/conventions.md § Syncing with `master`); `UNKNOWN`, before GitHub has computed it, asks for the gate to be run again. When the two share such Markdown, the base branch must have changed it only since its previous release tag (the newest `v<version>` tag the tip contains, from which the composition check reads), and a trial merge of the head into the tip (`git merge-tree --write-tree`, which touches neither the work tree nor the index) must be clean. Since the base branch's change is read up to its tip, it holds every merge of the batch (`gate-base-green`) that the head does not contain. The command prints which case held on a `master:` line: `contains`, `disjoint` with the number of commits the head lacks, `markdown overlap` with the shared Markdown files and a clean trial merge, `overlap` naming the shared files other than such Markdown, `markdown before <tag>` naming the Markdown changed before the release tag, `markdown conflict` naming the conflicting Markdown, or the number of merge bases. |
| `gate-base-green` | error | The base branch's tip admits the merge (docs/conventions.md § CI Gating). A commit's run is the newest `build-test.yml` run on the push of that commit (`gh run list --commit`), and the batch is the base branch's first-parent commits from the tip back to the newest one whose run finished green, of which the command reads at most four. An empty batch, a tip whose run finished green, admits the merge. While the tip's run is pending or has not started, the batch admits it, for a head that contains the tip as for a disjoint one, when it holds fewer than four commits, no run of one of them finished red or without a verdict (cancelled, skipped), and each run could be read; the error otherwise names the run to wait for, the tip's when a run of the batch failed and the oldest commit's when the batch is full. When the tip's run failed or ended without a verdict, only a head that contains the tip passes, when the newest `select` job of the head's newest `build-test.yml` run on the pull request, of any attempt (the one whose cells a re-run of the failed jobs alone keeps), started after the tip's run ended (its `started_at` against the tip run's `updatedAt`), so it proved the tip's change too. A state that cannot be read is an error. The command prints the batch on a `batch:` line: its case (`closed`, `open`, `full`, `red` or `unread`), then each commit with its pull request and its run's state. |
| `gate-base-fresh` | error | The clone's `origin/<base>` is the base branch's tip on GitHub (`gh api`), since the two rules above read that ref: a stale one is refused with the advice to `git fetch origin`. |
| `gate-proof-run` | warning | The newest run of `kani-fuzz.yml` on the base branch that has a verdict passed; the warning names the run, its commit and its failed jobs, and refuses no merge, since the proofs and the fuzz tier hold none (docs/conventions.md § CI Gating). A cancelled or skipped run has no verdict, nor has one that has not finished, but a re-run in progress keeps the failure of the attempt before it, whose failed jobs the warning then names. The 200 newest runs are read, those of a dispatch on the base branch among them. The command prints the verdict on a `proofs:` line, passed or failed: the run, its commit, how many merges of the base branch follow that commit, which the run does not cover, and each newer run that has not finished, since one can wait while another runs; or that no run has a verdict. Runs that cannot be read are a warning too. |
| `gate-audit-not-run` | error | The last run record for the PR head is not a run of the reviewer alone (`audit_verdict` `NOT RUN`) whose audit is still owed. None is owed when the PR's latest audit passed at an earlier head, with no section of another run kind (`record-run-kind`), and nothing but syncs without a conflict in code (`pr-validated-sync`) lies between that head and this one, read as `pr-validated-head` reads it: that audit stands. Every record of the PR must then be well-formed. Otherwise the audit is owed as an `audit` record at the head with a greater `stats.run`. |
| `gate-sync-unreviewed` | error | When the last run at the PR head is an `audit` record, a run with the reviewer precedes it, whose head is on the branch's own line, and no sync lies between that head and the PR head: a sync owes a `delta` run with the reviewer. |
| `record-run-kind` | error | The last run record for the PR head, when it is a `full` or `delta` record of the defect form, has no audit section of another run kind (§ `cargo xtask review-ledger`). |
| `gate-review-record` | error | The last run record for the PR head in `target/xtask/review/pr<N>/` is well-formed and has `AUDIT PASS` (its own, or that of the audit that stands, `gate-audit-not-run`), no failed agent, and the reviewer verdict `READY TO MERGE` (or, in a record of the earlier form, `NON-BLOCKING ISSUES ONLY`). The last run at a head is the record there with the greatest `stats.run`; an earlier passing run does not count. When that record is an `audit` record that completes a run of the reviewer alone (the latest `NOT RUN` record at the head with only `audit` records after it), that run must have no failed agent and a passing verdict too. Every record at the head must be well-formed, since a malformed one cannot be placed, and two with one `stats.run` are refused. A record is at the head when its name states the head's first digits; one whose `stats.head` names another commit is refused. |
| `gate-added-files` | error | The files the PR adds can be read from the clone, which the next rule needs. |
| `gate-release-approval` | warning | The PR adds no `docs/releases/v<X>.<Y>.<Z>.md`. One that does is the release PR of § Release Production, whose merge is the maintainer's approval of the release (step 6 there); the command cannot read an approval, so it names the PR for its reader. |
| `gate-findings-recorded` | warning | A record of the earlier form with the verdict `NON-BLOCKING ISSUES ONLY` leaves no finding on the surface that needs a reader: one an Issue had to record (a class other than `style`, or a MUST violation), or one of any class whose `status` is `contested`. When the last record is an `audit` record that completes a run of the reviewer alone, that run's verdict and findings count too. The reader confirms each counted finding is recorded and none is contested; the command cannot. |
| `gate-defects-recorded` | warning | No defect-form record of the PR lists a defect off the surface (`recorded`). The reader confirms that each one it counts is recorded on its Issue before the merge (§ Findings); the command cannot. |
| `gate-host-runs-unaudited` | error | The audit the gate relies on judged the host runs the runs report holds now: its record's `audit.host_runs` is the report's digest (§ `cargo xtask runs-report`). A host run recorded since, or a run that failed, owes the audit again; a passing proof or fuzz run does not change the digest. Checked once the review records pass the other rules. |
| `gate-body-wording` | warning | The audit the gate relies on lists no wording finding: no section whose name contains `body wording`, in any letter case, holds an item. The auditor, not the command, tells a correction of the body's words from a change of its facts (docs/conventions.md § Pre-merge review), and lists the first kind there without failing the audit. The reader confirms that each is corrected and that no edit since the audit changed a fact; the command cannot. |

The command does not judge what needs a reader: whether the body's claims match the diff, whether
an acceptance item is delivered, and which local host runs the change owes, save the proof and fuzz
runs `pr-proof-runs` and `pr-fuzz-runs` read. Those stay with the pre-merge review's audit.

### `cargo xtask review-ledger`

Validate the saved run records of a review and build its ledger: the findings a later run must
not re-raise ([docs/conventions.md](../docs/conventions.md) § Ledger).

```
cargo xtask review-ledger <N> [--check]
cargo xtask review-ledger --release <X.Y.Z> --from <previous tag> [--file <path>]...
```

With a pull request's number it checks every run record of `target/xtask/review/pr<N>/` against
the record shape below, then writes `ledger.json` beside them. A record that departs from the
shape fails the command, which then writes nothing, so the ledger and the merge gate read only
what they expect. With `--check` it validates alone and writes nothing.

A run record is `target/xtask/review/pr<N>/<mode>-<head>.json`, where `<mode>` is `full`, `delta`,
or `audit` and `<head>` is the head the run reviewed, at least its first 8 hexadecimal digits. A
further run at a head that already has a record of that kind (a second run with the reviewer, a
second audit) is `<mode>-<head>-<n>.json`, `<n>` counting from 2. The suffix only keeps the names
apart: `stats.run` orders the runs. It is one JSON object:

| Key | Value |
|---|---|
| `verdict` | The reviewer verdict: `READY TO MERGE` or `BLOCKING ISSUES`. In an `audit` record, the reviewer verdict the audit states; in one that completes a run of the reviewer alone, that run's. |
| `audit_verdict` | `AUDIT PASS` or `AUDIT FAIL`; in a `full` or `delta` record of the reviewer alone, `NOT RUN`. |
| `audit` | `verdict` (as `audit_verdict`), `sections`, a list of objects with `name`, `verdict`, and `items`, and `host_runs`, the digest of the runs report's host runs the audit states it judged (§ `cargo xtask runs-report`), which the gate compares with the report's (`gate-host-runs-unaudited`); `null` in a record of the reviewer alone. |
| `findings` | The defects on the review surface. In an `audit` record, those of the last run with the reviewer that the delta leaves unfixed; in one that completes a run of the reviewer alone, that run's. |
| `recorded` | The defects off the surface. |
| `ledgered` | The findings the reviewer listed as held by the ledger. |
| `dropped` | Findings dropped as false. |
| `stats` | `form` (`defects`), `mode` (as in the file name), `head` (the full hash), `since` (the head the previous run with the reviewer reviewed, or null), `failed` (the agents that returned no result), and `run` (the run's number in the PR's sequence of runs, of either kind, counting from 1). |

Each finding is an object with `file`, `line`, `status` (`unverified` or `contested`), `issue`,
`claim`, and `fix` ([docs/conventions.md](../docs/conventions.md) § Findings).

A record without `stats.form` is of the earlier form, which records written before the defect
form use, and is checked as it was written: its reviewer verdict may also be
`NON-BLOCKING ISSUES ONLY`, and each finding also carries `class` (`correctness`, `safety`,
`contract`, `standards`, `doc-drift`, `coverage`, or `style`), `bucket` (`critical`, `should`, or
`nit`), and `must_violation` (a boolean), with the `status` `nit` allowed. Such a record still
meets the gate as it did. The command cannot tell a new record that omits `stats.form` from an
earlier one, so the `pr-review` skill writes it on every new record. A defect-form finding that
carries `class`, `bucket`, or `must_violation` is a shape error.

The command reports each departure as `error record-shape` or, for a file name that
does not state its record's mode and head, `error record-name`. A record with `audit_verdict`
`NOT RUN` and a non-null `audit`, a null `audit` with any other `audit_verdict`, or an `audit`
record with `NOT RUN` is `error record-audit-shape`; a record without an `audit` key is
`error record-shape`, since the reviewer-alone form states the `null`.

The gate, not `review-ledger`, judges an audit's run kind, since only the last run at the
head can still be audited again: when that run is a `full` or `delta` record of the defect
form whose `audit.sections` holds a section whose name contains `auditor-only` or
`completing-audit`, in any letter case, the gate reports `error record-run-kind`. Those are the
checks of the auditor-only run and of the audit that completes a run of the reviewer alone,
which only an `audit` record's run kind selects (`.claude/agents/pr-auditor.md` steps 2a, 11
and 12), so the audit of that run with the reviewer is run again with the run-kind line
`Run kind: with-reviewer` (`.claude/skills/pr-review/SKILL.md` § The record). A record of the
earlier form is read as it was written, since its audit ran before the run-kind line existed. A
record at an older head is not reported, since its audit cannot be run again, but an audit there
with such a section does not stand at the head, which then owes one (`gate-audit-not-run`).

The ledger is a sorted list without duplicates of each record's `recorded` and `dropped`
findings, its `contested` findings, and, in an earlier-form record whose verdict is
`NON-BLOCKING ISSUES ONLY`, all its `findings`. Each entry carries the finding's fields and
`run`, the first eight digits of the head of the run that reported it.

With `--release` it prints the release review's ledger as JSON on stdout: the entries of every
pull request a first-parent merge `Merge pull request #N` of `<previous tag>..HEAD` names, and
those of the release's own records in `target/xtask/review/release-v<X.Y.Z>/`, sorted and
without duplicates, limited to the files `--file` names when it is given. A release record's
finding the workflow left undecided (one in its `undecided` list, or a `contested` one, whose
refuters split, in its `findings`) enters only once the decision on it is saved as its `ruling`.
Only run records are read (`<mode>-<head>[-<n>].json`); a pull request without records adds
nothing. A record that is not a JSON object fails the command, which then prints no ledger; the
record shape above is not applied, since a release record has its own and an older pull request's
record has the form of its time. The count goes to stderr, so stdout holds the JSON alone.

### `cargo xtask release-scope`

Write the scope of a release review as workflow data scripts, for the `release-review` workflow
(`.claude/workflows/release-review.js`), which has no file or process access of its own and loads
them itself with the runtime's `workflow({scriptPath})` (§ Workflow data scripts).

```
cargo xtask release-scope --from <previous tag> [--head <rev>]
```

The range runs from `--from` to `--head` (`HEAD` by default). The scope holds `from` (`--from` as
given), `head` and `from_sha` (full SHAs), `repo_root`, `tree_at_head` (the working tree is clean
and checked out at the head), `from_ancestor`, `version_at_head` and `version_at_from`
(`[workspace.package] version` of the root `Cargo.toml`), `milestones` (the open milestones'
titles), for each of its three lists the count and the digest of the whole list (`range_file_count`,
`range_files_digest`; `unit_count`, `units_digest`; `open_issue_count`, `open_issues_digest`),
`unit_file_entries` (the files of all units together), `digest`, and the three lists whole:
`range_files`, `units` and `open_issues`.

The three lists:

- `range_files`: one entry per path `git diff --numstat --no-renames <from> <head>` prints, with
  `changed` (added plus deleted lines, 0 for a binary file), `at_head`, and `kind`: `rules` under
  `.claude/` or `.github/`, `markdown` for any other `.md` file, `other` for the repository
  metadata files (`LICENSE`, `.gitignore`, `.gitattributes`, `.gitkeep`, `.editorconfig`,
  `.clang-format`), and `code` for every other file.
- `units`: one per commit `git log --first-parent <from>..<base>` lists, in its order, `<base>`
  being the merge base of the head and `origin/master`, and before them, when the head is not on
  `master`, one for the branch's own change (`sha` the head, `pr` 0, its files those of
  `<base>..<head>`), so a branch that merged `master` still shows each pull request. Each has `sha`,
  `pr` (N when the subject is `Merge pull request #N ...`, else 0), `title` (a merge's first
  non-empty body line, else the subject), and `files`, every path
  `git diff --name-status -M -l0 <sha>^1 <sha>` names, as its path at the head: a path a later unit
  renames, once or several times, is written as the last rename leaves it, so a file renamed during
  the range counts every unit that touched it under any of its names. A path a later unit deletes
  keeps its own name, a rename names its destination only, a copy its destination only, and each
  unit's list is sorted and holds a path once; and `own_paths`, for each of those files whose path
  in the unit's own diff differs, the pair `[path at the head, path in the unit]`, sorted by the
  path at the head, which the shard prompt shows beside the PR.
- `open_issues`: every open Issue by `number` and `title`, in ascending number. The command
  refuses a list of 1000 or more, which `gh` may have truncated.

Each `digest` is FNV-1a 64 over a sequence of fields, each field's UTF-8 bytes followed by a NUL
byte, printed as 16 hexadecimal digits; a boolean is `true` or `false` and a number is in decimal.
The fields:

| Digest | Fields, in order |
|---|---|
| a whole list | the list's name (`files`, `units` or `issues`), then each entry's fields |
| the scope | `summary`, `from`, `head`, `from_sha`, `repo_root`, `tree_at_head`, `from_ancestor`, `version_at_head`, `version_at_from`, the count and digest of `files`, `units` and `issues` in that order, `unit_file_entries`, the number of milestones, then each milestone |
| a range file | `path`, `changed`, `at_head`, `kind` |
| a unit | `sha`, `pr`, `title`, the number of files, then each file, the number of `own_paths` pairs, then each pair's two paths |
| an open Issue | `number`, `title` |

The workflow recomputes every digest: an altered scope file fails the scope's digest or the name it
was loaded by, a scope read for another `--from` fails the check of `from`, and each list must
match its count and digest, so a short, empty, or altered unit list ends the run with an error
instead of a plan. The command removes every other scope's files when it writes one (§ Workflow
data scripts), so the directory holds no index an earlier call left. The command's
test `the_digest_of_the_shared_vector_is_pinned` and the workflow's self-test pin the digest of
the same fields to the same value.

### `cargo xtask threat-scope`

Write the scope of a threat audit of one section of `docs/threat-model.md` as workflow data
scripts, for the `threat-audit` workflow (`.claude/workflows/threat-audit.js`), which, like the
release review, has no file or process access of its own
([conventions.md](../docs/conventions.md) § Threat audit) and loads them itself (§ Workflow data
scripts).

```
cargo xtask threat-scope --section <name> [--head <rev>] [--allow-incomplete]
```

The command reads the document and the files at `--head` (`HEAD` by default) through git. The
section is the one whose `## <name>` heading `--section` names; it is refused unless it holds the
blocks `**Attacker.**`, `**Assets.**`, `**Assumptions.**`, `**Mitigations.**`,
`**Fuzz targets and proof harnesses.**` and `**Gaps.**`, in that order, and the error lists the
sections that do. A block's items are its bullets, each with its indented continuation lines, and
the paragraph before its first bullet, when there is one, as its first item; a block with no bullet
is one item.

In each item, a backticked span holding a `/` and no whitespace, and not beginning with `/` (a path
of the running system's namespace), is a path: a tracked file, or a tracked directory, which
stands for the files under it. Only text files count (git's test: no NUL
byte in the first 8000 bytes), so binary fuzz seeds drop out. A path that names nothing tracked,
a link to a document that does not exist, and, in a Mitigations or Fuzz targets and proof
harnesses block, a bare file name (a span with no `/` and no whitespace whose extension is one of
`FILE_EXTENSIONS`, a source, linker script, build or document file) are `unresolved`. A backticked
identifier, or the last segment of a `::` path, found as a word in none of its item's files is
`unlocated`: a hint for the document lens, not an error. The audit's scope is the files of the
Mitigations and Fuzz targets and proof harnesses items, in order of first reference. A Mitigations
item that names no file is `unanchored`. A section with an unanchored or unresolved item is
incomplete, and the command refuses to print its summary without `--allow-incomplete`.

The files are packed into shards in that order, never split: a shard holds at most 6 files
(`MAX_SHARD_FILES`) and 2500 lines (`MAX_SHARD_LINES`), a file that does not fit opens the next
shard, and a file longer than the line bound takes a shard of its own. Each shard lists the scoped
items (`<label>#<n>`, 1-based) that name one of its files.

The scope holds `head`, `repo_root`, `tree_at_head` (the working tree is clean and checked out at
the head), `document`, `section`, `slug` (the name's ASCII letters and digits in lower case, each
other run one hyphen), `system_assumptions` (the document's `### System-wide assumptions`,
verbatim), `blocks` (each `label`, its raw `text`, and its `items` with `text`, `files`,
`unresolved` and `unlocated`), `documents` (the existing documents the section links),
`unanchored`, `unresolved` (item ids), `complete`, `shards` (each `lines`, `files` with `path` and
`lines`, and `items`), `open_issue_count`, `open_issues_digest`, `issues_as_of` (when the list
was read from GitHub, UTC to the minute), `digest`, and `open_issues`, every open Issue by
`number` and `title`. The command refuses to write the scope of an incomplete section without
`--allow-incomplete`.

Each `digest` is the FNV-1a 64 of `cargo xtask release-scope`, over these fields:

| Digest | Fields, in order |
|---|---|
| the scope | `threat-summary`, `head`, `repo_root`, `tree_at_head`, `document`, `section`, `slug`, `system_assumptions`, the number of blocks, then each block's `label`, `text` and number of items, then each item's `text` and its `files`, `unresolved` and `unlocated` lists; the `documents`, `unanchored` and `unresolved` lists; `complete`, the number of shards, then each shard's `lines`, number of files, each file's `path` and `lines`, and its `items` list; `open_issue_count`, `open_issues_digest`, `issues_as_of` |
| a list in the scope | its length, then each entry |
| the whole open-Issue list | `issues`, then each Issue's `number` and `title` (the release scope's digest of the list) |

The workflow recomputes each digest and checks that `section` is the section it was called for, so
an altered scope, or one of another section, ends the run with an error before any reviewer runs,
and the reviewers read the attacker model as the document states it. The command removes every
other scope's files when it writes one (§ Workflow data scripts).

### Workflow data scripts

A workflow script has no file or process access; its one read of a file is the runtime's
`workflow({scriptPath})`, which runs a script file of at most 524288 bytes and returns the value it
returns. `release-scope` and `threat-scope` write their scope as such data scripts under
`<repo_root>/target/xtask/release-scope/` and `<repo_root>/target/xtask/threat-scope/`, so the
scope reaches the workflow without passing through a model. Each file is an `export const meta`
line followed by `return (<JSON>)`, and each stays under the limit however large the scope: the
scope's JSON text is cut into parts `scope-<digest>.<k>.js` (1-based), each returning
`{ part, text }`, and the index `scope-<digest>.js`, written last, returns `{ digest, parts }`.
Every file is written beside its name and renamed onto it, so no reader sees part of one. Once
the index is written, the command removes from its directory every file of another scope (a
`scope-<digest>.js` or `scope-<digest>.<k>.js` another digest names). It prints one JSON object
on standard output: `path` (the index), `digest` and `parts`. The workflow's one scope agent
runs the command and returns `path`; the workflow loads the index and each part, joins the
parts' texts, parses them, checks the digest, and accepts the scope only when it was read for the
call's own arguments: `release-review`'s `from` (the release scope's `from` field, `--from` as
given) and `threat-audit`'s `section`.

### `cargo xtask issue-edit`

Replace a GitHub Issue's body from a file, with the checks that keep a wrong file from
destroying it.

```
cargo xtask issue-edit <N> --body-file <path> [--allow-removal]
```

The command refuses an empty body, and a body that carries a line of tool output, as
`pr-tool-output` of [`cargo xtask pr-check`](#cargo-xtask-pr-check) reads it, naming every such
line. Unless `--allow-removal` is given (an edit that drops,
rewords, or reopens items on purpose, as
[docs/conventions.md](../docs/conventions.md) § Acceptance checklist discipline allows), it also
refuses a body that lacks a task-list item the Issue holds, or that reopens one the Issue has
ticked: what a copy fetched before another edit produces. An item is matched by its text, box
aside, to one of the new body whose text starts with it, so a tick that appends
`(fixed by PR #M)` keeps it. It
writes the previous body to `target/xtask/issue-backup/<N>-<time>.md`, edits the Issue, reads
it back, and restores the previous body when what GitHub holds is not what the file holds.

### `cargo xtask issue-file`

File a GitHub Issue with the labels and milestone
[docs/conventions.md](../docs/conventions.md) § Labels and § Milestones require.

```
cargo xtask issue-file --title <title> --body-file <path> --label <label>... \
    (--milestone <title> | --unscheduled --reason <hardware|not-possible|undecided>)
```

The command refuses a filing without a class label, without a subsystem label, or without a
milestone decision, and one whose body carries a line of tool output, as `pr-tool-output` of
[`cargo xtask pr-check`](#cargo-xtask-pr-check) reads it. `--unscheduled` files an Issue without
a milestone, which [docs/conventions.md](../docs/conventions.md) § Milestones allows only for an
Issue that cannot be worked on now, and needs `--reason`: `hardware` (it needs hardware the
project does not have), `not-possible` (it is not possible yet) or `undecided` (whether it
belongs in the project is itself undecided). The body states the same reason in a line that begins
`No milestone: <reason>`, the reason as `--reason` names it and the rest of the line saying why;
the command refuses an `--unscheduled` filing whose body has no such line or one naming another
reason, and a filing under a milestone whose body has one. It refuses a rolling follow-up Issue
(a title ending `: defects found by review`) under anything but the current milestone, the
lowest-versioned open one, which it reads from GitHub, and one whose title an open Issue of the
current milestone already carries: the scope has its rolling Issue there (§ Follow-up Issues).
A rolling Issue of an earlier milestone carries the same title and does not count. After filing
it reads the Issue back and fails when a label or the milestone was not applied, naming what is
missing.

### `cargo xtask orch`

Keep the state of an orchestration batch on disk, so that a session that starts with an empty
context can take the batch over (`.claude/agents/orchestrator.md` § Hand-over).

```
cargo xtask orch start --goal <text>
cargo xtask orch state [--json]
cargo xtask orch log <text>...
cargo xtask orch orchestrator [<agent-id>]
cargo xtask orch worker <name> [--id <agent-id>] [--model <m>] [--effort <e>] [--scope <s>] \
    [--branch <b>] [--worktree <path>] [--pr <N>] [--phase <phase>] [--status <text>]
cargo xtask orch worker <name> --remove
cargo xtask orch grant set [--timing [--wait <SECS>]] <holder> <commands>...
cargo xtask orch grant clear
cargo xtask orch grant queue <holder> <commands>...
cargo xtask orch grant unqueue <holder>
cargo xtask orch order [<pr>...]
cargo xtask orch question add [--file <path>] <id> <text>...
cargo xtask orch question close <id>
cargo xtask orch ruling add <text>...
cargo xtask orch ruling drop <number>
cargo xtask orch end
```

The state is `target/xtask/orchestration/state.json`, and the batch's log is `<date>.md`
beside it, named for the UTC date of `orch start`; a second batch started on the same UTC day
appends to the same log. Both are the main checkout's: the command finds that checkout through
the git common directory, as the [host lock](#host-launch-rules) does, so run in a linked
worktree it reads and writes the same files, and a worker records its status there from its own
worktree (`.claude/agents/worker.md` § Reporting). Outside a git checkout, and in one whose git
common directory is not a `.git` directory, it uses the checkout's own `target/`. Nothing else
writes either file. A change is made under a lock file (`state.lock`), written through a
temporary file, and followed by one line in the log, `- <UTC time> <what changed>`, so the log
needs no separate upkeep; `orch log` appends a line for an event that changes no state.

| Subcommand | Effect |
|---|---|
| `start` | Creates the state and the log's first line. Refuses while a state exists. |
| `state` | Prints the state as text: goal, log, orchestrator, grant and queue, each worker, merge order, open questions, rulings. It warns on stderr when the text passes 10,000 bytes, which keeps it within the 10,000 characters a hook may add to a session's context; `worker --remove`, `question close` and `ruling drop` shorten it. `--json` prints the stored file. |
| `orchestrator` | Records the agent id workers report to. Without an id, prints the recorded one and changes nothing. |
| `worker` | Sets the named fields of a worker, creating the worker when it is new, and with `--status` the time of that report, which `state` prints beside it; fields it does not name keep their value. A phase is one of `planning`, `coding`, `review`, `gate`, `merged`, `retired`, `dead`. `--remove` drops the worker. |
| `grant set` | Records the exclusive grant and takes its holder out of the queue, and writes the grant to the host lock, where every boot not under it is refused ([Host launch rules](#host-launch-rules)). Refuses while a grant is outstanding. With `--timing` the grant is a timing grant, which holds every build not under it too, and the command returns only once the host is quiet: no live holder record that does not name the grant's holder (`--grant`), and no QEMU no record names. It prints what still holds the host each time that changes, and after `--wait` seconds (default 1800), or on Ctrl+C, fails naming it, the grant left set. Its options come before the holder. |
| `grant clear` | Ends the grant, in the host lock first, even one the state does not record, and then in the state. |
| `grant queue`, `grant unqueue` | Add or drop a request for the grant; a holder has at most one. |
| `order` | Replaces the merge order; no argument clears it. |
| `question add`, `question close` | Record a question the maintainer has open, with the file that holds its detail, or close it. An id is open at most once. |
| `ruling add`, `ruling drop` | Record a ruling in force, or drop one by the number `state` prints. |
| `end` | Logs the end, removes any grant from the host lock, and renames the state to `<date>.state.json` (`<date>-<n>.state.json` when that name is taken), so the next `start` begins clean. |

Every stored field is one line of at most 300 characters; longer detail belongs in a file the
field names. Text arguments take the rest of the command line, flags included, so a grant's
command list needs no quoting.

### `cargo xtask host`

Print the shared host's state as the launch rules read it ([Host launch rules](#host-launch-rules)).

```
cargo xtask host status
```

It prints the lock directory, the 1-minute load average beside each limit, the exclusive grant's
holder and whether it is a timing grant, the host's RAM and the memory limits the kani runs hold,
each live holder (its pid; a build, a kani run and its limit, or a boot's QEMU
count and vCPUs and whether it runs alone or measures timing; the grant it passed; its checkout
and command line), and the vCPU count of each QEMU running. It changes
nothing and removes no record.

### `cargo xtask hook`

Answer a hook of the assistant's harness. A hook is a command the harness runs at a fixed point
of a session: it writes the event as JSON to the command's stdin and reads the answer from its
stdout. `.claude/settings.json` names these commands; nothing else runs them.

```
cargo xtask hook bash
cargo xtask hook subagent-stop
cargo xtask hook compact-start
cargo xtask hook pre-compact
```

| Subcommand | Event | Answer |
|---|---|---|
| `bash` | `PreToolUse` of the Bash tool | Refuses, asks the maintainer, or prints nothing, per the table below. |
| `subagent-stop` | `SubagentStop` of a `worker` agent | Blocks the stop, once, when the directory the event names is a linked worktree on a detached HEAD, or one with no commit ahead of `origin/master` and no edit to a tracked file: the harness removes such a worktree, and the worker cannot be resumed (`.claude/agents/worker.md` § Reporting). The reason becomes the worker's next instruction. |
| `compact-start` | `SessionStart` after a session's compaction | Adds to the session's context what to read again from disk. `SessionStart` is an event of a session, not of a subagent: the [hooks reference](https://code.claude.com/docs/en/hooks.md) sets its `agent_type` only for a session started with `--agent`, and names only the tool events, `SubagentStart` and `SubagentStop` inside a subagent. The reminder reaches a top session, the supervisor of a batch or a session working alone; an orchestrator or a worker spawned as a subagent reads again as its agent file says, the orchestrator its state with `cargo xtask orch state`. |
| `pre-compact` | `PreCompact` | Prints the instructions for the compaction summary: keep what no file holds, leave out what the files hold. |

`bash` splits the command line into its simple commands (at `;`, `&`, `|`, a newline,
parentheses, and command substitutions), skipping the body of a here document, and reads each
behind the shell's reserved words (`if`, `then`, `do`, `!`, and the like), variable
assignments, and the wrappers `nice`, `timeout`, `env`, `ionice`, `stdbuf`, `nohup`, `time`,
`command`, and `exec`.

| Simple command | Answer |
|---|---|
| `cargo <subcommand>` other than `xtask`, `fmt`, `metadata`, `tree`, `version`, `help`, `locate-project`, and `pkgid` | Refused (`.claude/CLAUDE.md` § Tooling constraints). A toolchain selector, cargo's own options, and a path to `cargo` do not hide the subcommand. |
| `gh pr merge`, `gh issue create`, or `cargo xtask issue-file`, inside a subagent that is not the `orchestrator` | Refused: a worker neither merges nor files an Issue. A subagent is an event that carries `agent_id`. |
| `gh pr merge` that names no pull request number | Refused, since the gate cannot be checked. |
| `gh pr merge <N>` (not `gh pr merge --help`) | Runs `cargo xtask pr-check <N> --gate`. An error refuses the merge and gives the error lines. The `gate-release-approval` warning asks the maintainer to approve the release, and so does a gate that could not be checked (no network, a `gh` failure). Otherwise nothing is printed. |

The split is a scan without a shell grammar: the command guards against a mistake, not against a
command line written to pass it. A hook must not stop a session, so the command always exits
with success: an event it cannot read, and a check it cannot make, is let through with a note
on stderr. The harness reads a hook's exit code 2 as a refusal, and a checkout whose `xtask`
has no `hook` command exits with that code, so `.claude/settings.json` writes each command as
`cargo xtask hook <event> || true`.

### `cargo xtask capture-acpi`

Capture the ACPI tables of one QEMU configuration into the `shared/aml` fixtures
([shared/aml/README.md](../shared/aml/README.md) § Fixtures). Boots the firmware alone, headless,
on a blank 1 MiB disk, in the tree's launch of the configuration's architecture with the test
devices attached, 4 vCPUs and 512 MiB, plus the devices the configuration adds, and on x86_64 with
S3 offered, as `run --suspend` offers it, so the DSDT holds `\_S3_`. Once the firmware prints its
first boot-option line (`BdsDxe: ` from OVMF, `[Bds]Booting ` from the riscv64 firmware), by which
point it has installed the tables QEMU generated, the command stops the guest and saves its RAM
over QMP (`stop`, then `pmemsave`), and QEMU quits.

It then finds every RSDP in the RAM image (the signature on a 16-byte boundary, the checksum
valid, and from revision 2 the extended checksum too), walks its XSDT, or its RSDT when it has
no XSDT, checking every table's checksum, and takes the DSDT from the FADT's `X_DSDT`, or its
32-bit `DSDT` when the FADT is too short for `X_DSDT` or it is zero. Every RSDP whose walk
succeeds must give the same tables. It replaces the `.aml` files of the output directory with
`DSDT.aml` and the SSDTs in XSDT order (`SSDT1.aml`, `SSDT2.aml`, ...), and writes
`capture.txt`: the command, the QEMU version, the firmware image's file name, the QEMU
arguments with host paths replaced by placeholders, and the signatures of the root table's
entries.

```sh
cargo xtask capture-acpi --config <configuration> [--out DIR] [--timeout SECS]
```

| Option | Default | Description |
|---|---|---|
| `--config` | (required) | The configuration (below) |
| `--out` | `shared/aml/fixtures/<config>` | The directory the tables are written to |
| `--timeout` | `600` | Seconds to wait for the firmware's boot-option line |

| Configuration | Added to the launch |
|---|---|
| `x86-default` | Nothing |
| `x86-rootport` | `-device pcie-root-port,id=rp0,chassis=1,addr=0x1c` |
| `x86-rootport-native` | The `x86-rootport` root port and `-global ICH9-LPC.acpi-pci-hotplug-with-bridge-support=off` |
| `riscv64-rootport` | `-device pcie-root-port,id=rp0,chassis=1` |
| `riscv64-numa2` | Nothing, at two NUMA nodes and 1024 MiB (`run --numa-nodes 2 --mem 1024`) |

Needs no sysroot. The boot is a small one of the host launch rules (below). The command fails
when no RSDP's walk succeeds, when two give different tables, and on a QMP error or a timeout:
the boot-option wait, 120 s for `pmemsave`, and 30 s for QEMU to quit.

---

## Host launch rules

The worktrees of one checkout share one host. The commands that load it apply its launch rules
themselves, from `src/host_lock.rs`, before they start: `build`, `clean`, `crypto-vectors`, `fuzz`
(but `--list`), `compare-images` and `test` without a case or a cell (the unit tests) as builds
(`CliCommand::build_host` in `src/cli.rs` names them); `run`, `capture-acpi`, `path-account trace`
(but `--reuse`), and `test` with a case or a cell as boots, each boot admitted as above (the
`shutdown` case admits once for its boots, which it runs one at a time). The `signing` case, which
compiles its revoking, role-scoped and chain bootloaders before it boots, and `path-account trace`,
which compiles its plugin, are admitted as a build for each compile and then each boot as a boot. A
cell's lanes (`test --cell T --lanes N`) start up to N cases side by side, each admitting its own
boots, so each is a small boot counted with the others, and `--wait-host` lets a lane's boot wait
for another lane's to end rather than fail. `kani` is admitted as a kani run before it starts `cargo
kani` (`--pin`, `--plan`, `--list` and an empty selection start none, and are not admitted).

A kani run is a build that holds memory: each of its processes is held to `MEMORY_LIMIT_GIB` (12
GiB) of address space (§ `cargo xtask kani`). Beside the build rules, it is admitted only while the
limits of the kani runs that hold the host, with its own, are at most the host's RAM, as the
`MemTotal` line of `/proc/meminfo` states it; swap is not counted. One kani run is admitted when
none holds the host, whatever its RAM, and a host that reports no RAM runs one at a time. The bound
counts each run's limit once, not what the run uses: the limit holds each process of the run apart,
and the one that holds the most is the CBMC of the harness being verified, which Kani runs one at a
time, while the run's other processes (`cargo`, the Kani compilers of its build) have limits of
their own that the sum does not count. It bounds kani runs against each other only: a boot or a
build beside them is neither counted nor refused by them. On a host of 23 GiB of RAM that is one run
at a time; on one of 48 GiB, four.

A boot is small when each QEMU it starts has at most 4 vCPUs and it starts at most 3 side by
side (`run --runs` starts `min(--parallel, --runs)` per wave). Any other boot needs the host
to itself, and so does a boot started with `--alone` or `--timing`.

| Command | Admitted when | Load limit (1-minute average, below) |
|---|---|---|
| Build | No `--timing` boot runs, and no timing grant is outstanding that it is not under (below) | 32 (`BUILD_LOAD_MAX`) |
| Kani run | As a build, and the kani runs' `MEMORY_LIMIT_GIB` with its own fit the host's RAM (above) | 32 (`BUILD_LOAD_MAX`) |
| Small boot | No boot that needs the host to itself runs, no QEMU of more than 4 vCPUs runs, and the QEMUs running plus its own are at most 3 (`SMALL_BOOTS_MAX`) | 16 (`SMALL_BOOT_LOAD_MAX`) |
| Small boot, `--alone` | No QEMU runs | 16 (`SMALL_BOOT_LOAD_MAX`) |
| More than 4 vCPUs (`SMALL_BOOT_VCPUS_MAX`), more than 3 QEMUs, or `--timing` | No QEMU runs; for `--timing`, the host keeps time on `tsc` (below) | 10 (`LARGE_BOOT_LOAD_MAX`) |

While a boot that needs the host to itself runs, every other boot is refused, and while a
`--timing` boot runs, every build is too. The QEMUs running are counted two ways, and the
larger count holds: from the holder records below, and on Linux from `/proc`, by the whole
program name `qemu-system-*` and its `-smp` value, so a QEMU no `xtask` command started counts
too. A `--timing` boot is refused, too, when the host kernel keeps time on another clocksource than
`tsc` (`REFERENCE_CLOCKSOURCE`), as
`/sys/devices/system/clocksource/clocksource0/current_clocksource` reports it: its clocksource
watchdog has marked the TSC unstable, KVM then keeps no stable guest TSC, and the state lasts until
the host reboots (`tsc=reliable` on the host kernel's command line would exempt the TSC from the
watchdog); a host that reports none is not refused on it. A refusal names
what is in the way: the holder, the count, the load read and its limit, or the clocksource read.

The lock lives in `seraph-host/` in the checkout's git common directory, which every worktree
shares (in `target/xtask/host/` outside a git checkout):

- `admission.lock`: held for the length of one admission. Two commands started at the same
  moment decide one after the other, and the second sees the first's record.
- `holders/<pid>-<nanos>.json`: one record per admitted command, held under a file lock: a build's
  by the command for as long as it runs, a boot's by the command and by every QEMU it starts, which
  inherits the descriptor, and a kani run's by the command and by every process it starts, whose
  CBMC holds memory while it runs (it starts `cargo kani` with no compiler wrapper, so no compiler
  cache server outlives it holding the record). A build's record counts no QEMU, and a kani run's is
  a build's that states its limit (`kani`). A record whose lock can be taken belongs to no live
  process, and the next admission removes it, so a killed command leaves nothing to clean up, and
  its QEMUs, or a kani run's CBMC, keep the host held while they run.
- `grant.json`: the exclusive grant. `cargo xtask orch grant set` writes it, `orch grant clear`
  (whatever the batch state records) and `orch end` remove it. While it exists, a boot is refused
  unless it passes `--grant <holder>` naming its holder, and the holder's boots still meet the rules
  above. A timing grant (`orch grant set --timing`) refuses a build the same way, unless the build
  was started by a command the host already admitted (one whose process, or an ancestor of it as
  `/proc` reports them, holds a live record), as `compare-images` starts its nested builds, so a
  command admitted before the grant finishes. Any other grant leaves builds alone. With
  `--wait-host` a refused command waits for the grant to end; without it, it fails at once naming
  the holder. The lock holds only what the host admits: cargo's compile of xtask itself, which any
  `cargo xtask` command runs first when the checkout's build of xtask is not current (a file it is
  built from changed: `xtask/`, a crate xtask's build reaches, directly or through another (`cargo
  tree -p xtask -e normal,build`), the root `Cargo.toml` or `Cargo.lock`, `.cargo/` or the
  toolchain; or a worktree that has not built it yet), comes before any admission, and an xtask
  built from a branch without the timing grant neither registers its builds nor refuses them.

The options:

| Option | Commands | Effect |
|---|---|---|
| `--wait-host <SECS>` | Builds and boots | On a refusal, ask again every 10 s until admitted, for at most SECS; at the bound, fail with the last refusal. Ctrl+C ends the wait at once, with the same failure. Without it a refusal fails at once. |
| `--host-override` | Builds and boots | Start even when the rules refuse, printing the refusal: for the maintainer's interactive use. The command still registers its record, so other commands see it. |
| `--alone` | Boots | Run beside no other QEMU, and keep every other boot off the host: the re-run of a boot whose timeout or timing failure came beside another QEMU, before that failure counts (`.claude/agents/worker.md` § Host runs). |
| `--timing` | Boots | A timing-sensitive measurement: beside no other QEMU, under the load limit of 10 of a boot that needs the host to itself, with builds refused while it runs. |
| `--grant <HOLDER>` | Builds and boots | Run under the exclusive grant of HOLDER. |

The load is the host's `getloadavg` (`/proc/loadavg` on Linux); a host that reports none is not
refused on it. On a GitHub Actions runner (`GITHUB_ACTIONS=true`) the checks are skipped with one
printed line: each CI job is its own host.

---

## Pattern syntax

Every regular expression xtask matches, those `run` takes (`--pass`, `--fail`,
`--fail-also`, `--require`) and those its checks compile (`commit-check`, `pr-check`, `lint-docs`,
`ktest-timing`), runs on xtask's own engine in `src/regex/`: a
Pike VM over the syntax below. The match reported is the leftmost-first one: the earliest start,
and at that start the alternative and the repetition count a backtracking engine would try
first. A search does at most a constant amount of work per instruction of the compiled pattern
per character of the text, whatever the two hold, so no text makes a match run long; a pattern
compiles to at most 10000 instructions (`MAX_INSTS`).

| Construct | Matches |
|---|---|
| `x` | The character, for any character but `\ . + * ? ( ) \| [ { ^ $` |
| `\x` | `x`, for any ASCII punctuation character `x` but `<` and `>` |
| `\n`, `\r`, `\t` | Newline, carriage return, tab |
| `.` | Any character but newline |
| `[...]`, `[^...]` | One character of the set, or one outside it with `^`: characters, ranges (`a-z`), escapes, and the classes below; `]` first and `-` first or last are members |
| `\d`, `\w`, `\s` | An ASCII digit; an ASCII letter, digit or `_`; a Unicode `White_Space` character |
| `\D`, `\W`, `\S` | Any character the lower-case class does not match |
| `^`, `$` | The start, the end of the text (not of a line) |
| `\b`, `\B` | A position with a `\w` character on exactly one side; any other position |
| `a\|b` | `a`, or else `b` |
| `(...)` | A capture group, numbered from 1 by its `(` |
| `(?:...)` | A group that captures nothing |
| `(?i)`, `(?-i)` | From here to the end of the enclosing group, ASCII letters match either case, or only their own |
| `(?i:...)`, `(?-i:...)` | The same, within the group |
| `*`, `+`, `?` | 0 or more, 1 or more, 0 or 1 of the preceding item, as many as lead to a match |
| `{n}`, `{n,}`, `{n,m}` | n, at least n, n to m of the preceding item (n and m at most 1000), as many as lead to a match |
| `*?`, `+?`, `??`, `{n,}?`, `{n,m}?` | The same, as few as lead to a match |

Anything else is refused with its reason and its byte offset in the pattern: a back-reference, a
look-around, a named group, a Unicode class (`\p{..}`), the word-start and word-end assertions
(`\<`, `\>`), a nested class, a class set operation (a doubled `&`, `-` or `~` in a class), a
flag other than `i`, a repetition of a repetition (`a**`), and groups nested more than 64 deep.
Where the syntax overlaps that of the Rust `regex` crate it means the same, except that `\d`,
`\w` and `\b` are ASCII only and `(?i)` folds ASCII letters only.

---

## Command-line parsing

xtask parses its command line with its own parser in `src/argparse/`. The command table is
`src/cli.rs`: each command's arguments are a struct declared with `args!`, each command with
subcommands an enum declared with `subcommands!`, and each closed set of values an enum declared
with `value_enum!`. A field's name, type, `#[arg(..)]` options and doc comment state the
argument once: the macro builds the struct, its argument specifications, and the code that types
the parsed values into it.

| Field | Argument |
|---|---|
| `bool` | A flag |
| `T` | One value; required unless it has a default |
| `Option<T>` | One value, optional |
| `Vec<T>` | Any number of values, each occurrence adding to them |
| `#[command(flatten)] S` | The arguments of the `args!` struct `S` |
| `#[command(subcommand)] E` | One of the commands of the `subcommands!` enum `E` |

A field without `long` is a positional. The options are `long`, `value_name`, `default_value`,
`default_value_t`, `value_delimiter`, `value_parser` (a `fn(&str) -> Result<T, String>`),
`required`, `requires`, `conflicts_with`, `conflicts_with_all`, `required_unless_present`,
`required_unless_present_any`, `trailing_var_arg`, `allow_hyphen_values` and `hide`, with the
meaning clap 4's derive gives them; a `value_enum!` variant takes `#[value(name = ..)]`. A
command's name is its variant's name in kebab case, and the first paragraph of a doc comment is
the short help, the whole comment the long help (`--help`).

The parser reads a command line as clap 4.6 read it, and prints its help and its errors as clap
printed them without styling: the same subcommands, arguments, values, defaults, conflicts and
requirements; the same help screens, byte for byte; the same error kinds, with the same message
up to its first blank line; and exit status 0 for help and 2 for an error. An error's `Usage:`
line is the command's own usage line, without the arguments given or a suggested one, and an
error prints no `tip:` lines. An argument that is not valid UTF-8 is refused with clap's
`InvalidUtf8` error wherever it stands, a path value among them, which clap passed on as its
bytes.

`src/argparse/reference/` holds the evidence: every help screen of the table (115), and 7352 command
lines with their outcome (the command and the values parsed, or the error's kind and message),
recorded from clap 4.6 before the parser replaced it. `cargo xtask test` parses each command line
and prints each screen through the table, and fails on any difference. A change to the table that
changes a recorded outcome on purpose, a new command or argument among them, adds the command lines
that exercise it to `cases.txt` and runs `XTASK_BLESS_REFERENCE=1 cargo xtask test`, which rewrites
every screen and outcome from the current table; the diff of `reference/` is the change to the
command line, for the review to read.

---

## Sub-crates

| Sub-crate | Purpose |
|---|---|
| `fuzz/engine/` (`fuzz-engine`) | The coverage-guided fuzzing engine: the SanitizerCoverage callbacks, the queue, the mutator, the minimizer, the supervisor and the reports. A host library the fuzz targets link; built without coverage instrumentation. Its unit tests run under `cargo xtask test`. See § `cargo xtask fuzz`. |
| `fuzz/targets/` (`fuzz-targets`) | One binary per fuzz target, each handing a parser crate's property function to the engine, and the self-test's planted targets. Built only by `cargo xtask fuzz`. |
| [path-account-plugin/](path-account-plugin/README.md) (`seraph-path-account-plugin`) | The QEMU TCG plugin `cargo xtask path-account trace` loads into the guest's QEMU, which records every instruction between user-mode counter reads, and the record's format, which xtask links. A host artifact, built by `trace` when it boots and never part of an image. Its unit tests run under `cargo xtask test`. See § `cargo xtask path-account`. |
| [wrapper-shim/](wrapper-shim/README.md) | Tiny native binary installed into the seraph toolchain mirror as both `rustc` and `ws-clippy`, for `cargo xtask fuzz` as `sancov-rustc`, and for the riscv64 kernel build as `shadow-stack-rustc`. Dispatches by argv[0] basename to exec the real rustc / clippy-driver with overlay-aware `--sysroot` flags, or the real rustc without the coverage flags for the fuzzing engine's units, or to compile a kernel unit with every function's return address protected. Built by `cargo xtask build` as part of StdUser builds and of the riscv64 kernel build, and by `cargo xtask fuzz`; never invoked directly. |

---

## Relevant Design Documents

| Document | Content |
|---|---|
| [docs/build-system.md](../docs/build-system.md) | Toolchain, workspace layout, custom targets, sysroot, CI workflows |
| [docs/memory-model.md](../docs/memory-model.md) | Randomized kernel layout the `kaslr` case checks; RISC-V paging-mode ceiling behind `--riscv-mmu`; x86-64 paging depth behind `--x86-paging` |
| [docs/userspace-memory-model.md](../docs/userspace-memory-model.md) | PIE image placement and the per-spawn ASLR bias used with `--gdb` and `symbolize --bias` |
| [docs/storage.md](../docs/storage.md) | GPT role-GUID discovery of the data partition the disk image carries |
| [docs/testing.md](../docs/testing.md) | Harnesses, markers, and the host-driven boot tests the `test` cases run; the Coverage tiers surface list `lint-docs` checks; the Troubleshooting guide `symbolize` serves; the fuzzing tier `fuzz` runs |
| [services/drivers/virtio/console/README.md](../services/drivers/virtio/console/README.md) | The debug port `--debug-port` attaches and the `debug-port` case drives |
| [services/gdbstub/README.md](../services/gdbstub/README.md) | The GDB stub `--debug-target` stages and the `debug-port` case's GDB stub boot drives |
| [services/devmgr/docs/hotplug.md](../services/devmgr/docs/hotplug.md) | The PCI Express hotplug the `hotplug` case drives, native and through acpid |
| [docs/coding-standards.md](../docs/coding-standards.md) | Lints `build` and `test` enforce; the Markdown and file-header rules `lint-docs` checks |
| [docs/documentation-standards.md](../docs/documentation-standards.md) | Document hierarchy and backlink rules `lint-docs` checks |
| [targets/README.md](targets/README.md) | Custom target specs |

---

## Adding a new command

1. Add a variant to `CliCommand` in `src/cli.rs` with a corresponding `args!` struct, and name
   it in `CliCommand::build_host`: a command that compiles takes `HostArgs` and is admitted there
   as a build. Add its command lines to the reference corpus (§ Command-line parsing).
2. Create `src/commands/<name>.rs` with `pub fn run(ctx: &Context, args: &NameArgs) -> Result<()>`,
   or add a `pub fn run_<name>` to the module that holds its sibling commands (`pr_check`,
   `review`, and `issue` each hold two).
3. Add a match arm in `src/main.rs`.
4. Re-export the module in `src/commands/mod.rs`.

A new host-driven QEMU test is a registry case (`src/commands/test/cases.rs`), not a command.

---

## Summarized By

[README.md](../README.md), [RISC-V UEFI Boot](../core/boot/docs/riscv-uefi-boot.md),
[Kernel Entropy Subsystem](../core/kernel/docs/entropy.md),
[core/ktest/README.md](../core/ktest/README.md), [Architecture Overview](../docs/architecture.md),
[Build System](../docs/build-system.md), [Coding Standards](../docs/coding-standards.md),
[Memory Model](../docs/memory-model.md), [Testing](../docs/testing.md),
[rootfs/README.md](../rootfs/README.md),
[services/gdbstub/README.md](../services/gdbstub/README.md),
[services/terminal/README.md](../services/terminal/README.md),
[shared/aml/README.md](../shared/aml/README.md)
