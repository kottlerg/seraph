# Testing

System-wide standard for the in-tree test harnesses, the per-program tester
protocol, the sysroot layout for test binaries, the gating mechanism
that determines which harnesses run in a given boot, and the tools that
diagnose a failing boot.

This document covers booted functional testing, the fuzzing tier of the parsers of hostile input (§
Fuzzing), and the bounded proofs of pure, sequential code (§ Bounded verification). Host-side
`#[cfg(test)]` unit tests — their quality rules and the boundary between host-unit and booted
testing — are governed by [coding-standards.md](coding-standards.md#d-testing-invariants). `cargo
xtask test` runs them on the host and again built for riscv64 under QEMU's user-mode emulator, which
needs the packages [build-system.md](build-system.md#toolchain) § Toolchain lists. The ACPI tables
the [`shared/aml`](../shared/aml/README.md) host tests load are QEMU's, captured by `cargo xtask
capture-acpi`. Firmware tables captured from real hardware are not tracked; a defect found on one is
reduced to a hand-written test case.

---

## Harnesses

The tree is three layers, and each has one harness. A layer depends only on itself and the layers
below it; each harness tests its own layer, through the layers below it, on an image that holds its
layer and the layers below and nothing above.

| Layer | Harness | What the layer holds | The harness's image |
|---|---|---|---|
| Kernel | `ktest` | the bootloader, the kernel, the ABI crates, and ktest | the ESP alone: the bootloader, the kernel, and the ktest bundle (`/system/tests/ktest` in the `init` slot and the boot-time policy); the root and data partitions hold no file |
| Services | `svctest` | init, every core service, driver and filesystem driver, the terminal, the runtime (`runtime/`), and the services' test features: svctest, its fixtures, the test-only drivers, and `ubench` | the kernel layer's, and the default service set less the terminal's recipe (crashd included, except in the `crash-endpoint` set, which stages none), the test recipe of each service svctest configures for its checks, svctest, the fixtures of its set, and the test class files; no file of the programs layer: nothing under `/system/tests/programs/`, and no recipe that names a file of the programs layer |
| Programs | `usertest` | the apps a user runs for their own purpose, their testers, and usertest | the whole system |

- **A component is in exactly one layer.** The record is
  [`xtask/src/layers.rs`](../xtask/src/layers.rs), and the CI selection reads it
  (§ Coverage tiers). Its source rows place every tracked file: a crate by its directory, a crate
  under `shared/` at the lowest layer of the crates that link it, and a recipe by the highest
  layer of the install paths it names. Its install rows place every file an image holds, by its
  install path: the layer it serves, and whether it is a test feature. A host test fails when a
  tracked file or an installed file is in no row, or when the two rows of a file disagree.
- **A dependency on a higher layer is forbidden**, in every form: a crate dependency, a path a
  component's code spawns, creates, opens or reads, a path a recipe names, a file a harness's
  staging puts in its image, and a crate feature. Cargo turns on, for a crate, every feature any
  package of one invocation asks of it, so `cargo xtask build` builds each layer's components in
  cargo invocations of their own, and no higher layer's manifest changes a lower layer's
  binaries. A process a phase needs is a fixture of the phase's own layer, never a component of a
  higher one. Host tests fail on a crate that depends on a crate of a higher layer, on a source
  below the programs layer whose code names an install path of the programs layer, on a bundle
  list that names a file above its harness's layer, and on a build invocation that builds the
  components of two layers.
- **A harness asserts on its own layer.** ktest on the kernel; svctest on the services, the runtime
  and the kernel objects they hand out; usertest on each app's real I/O surface, consuming the
  services as any program does. A tester asserts nothing about a service's internals.
- **A change in a layer can affect that layer's harness and those above it, never one below.** A
  component's checks live in its own layer's harness, so a change runs them wherever it can affect
  them.
- **A case** (`cargo xtask test`) belongs to the layer of the cell that runs it, and boots an image
  no higher than that layer's.
- **A test feature** (a harness, a tester, a fixture, a test-only driver, or a recipe, class file or
  data file only a test reads) installs under `/system/tests/` and reaches an image only through its
  harness's staging. A fixture that the component under test finds by its install path installs
  where that component looks, and is still a test feature: `test-dma`, which devmgr binds from
  `/system/services/drivers/`, and the test recipes, class files and data files under
  `/system/config/` and `/data/` that the services read from their own directories. Nothing but a
  program installs in the sysroot's `programs/`, which no image holds: the pack seals each into a
  base app.
- **The default image holds no test feature.** The pack composes four kinds of image from the record
  ([`xtask/src/disk.rs`](../xtask/src/disk.rs)): the kernel layer's for the ktest bundle, a
  services-layer image when svctest or ubench is staged, a test image, the whole system with its
  test features, when a staged recipe names a test feature (sessiond's usertest-image recipe, a
  case's fixture's) or publishes a negative-test twin (a `provides` name of the form
  `<provider>.deny`, which is there to be refused: pwrmgr's test recipe publishes
  `pwrmgr.deny` and `pwrmgr.shutdown.test`, acpid's `acpid.deny` and `acpid.power.test`,
  sessiond's `sessiond.deny`, and crashd's `crashd.deny`), and the
  default image, the whole system without any test feature, otherwise. Every pack reads its images
  back and fails when they hold a file their kind does not
  ([xtask/README.md](../xtask/README.md#the-image-check) § The image check).
- The layers have directories: `core/` is the kernel layer, `services/` the services layer, and
  `apps/` the programs layer; `abi/` is the kernel layer, `runtime/` the services layer,
  and `shared/` as the first rule says.

Each harness is launched as follows:

| Harness | Crate | Launch mechanism |
|---|---|---|
| `ktest` | [`core/ktest/`](../core/ktest/README.md) | Bootloader-loaded init replacement (`cargo xtask mkdisk --harness ktest`) |
| `svctest` | [`services/svctest/`](../services/svctest/README.md) | `svcmgr` spawns from `/system/config/svcmgr/services/` recipe (`cargo xtask mkdisk --svctest <set>`) |
| `usertest` | [`apps/usertest/`](../apps/usertest/README.md) | sessiond starts it as the leader of the test profile's session (`mkdisk --usertest` stages the profile); drives binaries under `apps/` through their real I/O surfaces. The terminal interactive test (the `terminal` case, `cargo xtask test terminal`) runs as a separate boot in the `usertest` CI cell; it drives the autostarted terminal through both input sources — keys over QMP through the live virtio-input driver, then the same sequence over the guest serial RX — and then keys again after a restart of the virtio-input driver |

`ktest` and `svctest` are authoritative for their own surface; the harness
itself owns its phases. `usertest` is an orchestrator that runs the per-program
testers the `TESTERS` key of its plan file (`/system/tests/usertest.conf`) names, each a hidden
entry of its app `test.seraph.usertest` whose binary the build installs at
`/system/tests/programs/<name>`.

[`ubench`](../services/ubench/README.md), the userspace benchmark suite, is launched as
`svctest` is, from a recipe staged into `/system/config/svcmgr/services/`, and measures rather than
tests: it logs result lines, and passes when every benchmark ran
([Benchmarks](#benchmarks-bench-cell)).

### Harnesses in sessions

A harness reaches an app the way the system runs one: created from a set through
`CREATE_FROM_APP`, in a session a profile names, in a view the session's view service composes. A
path the system no longer uses to start a program is never a harness's path to it. The layers, their
images and the layer rules above are unchanged.

- **Test apps and test sets.** A test app is packed by the pack and signed in the app role, in a
  test set the pack signs in the configuration role under its install path
  ([xtask/README.md](../xtask/README.md#apps-and-sets) § Apps and sets). Each layer with test apps
  has test sets of its own, as the layer rules above require: the services layer's,
  `/system/tests/apps/fixtures.set` and `/system/tests/apps/composition.set`, hold its fixture apps
  (the apps svctest's phases launch, the refusal fixtures and the composition fixtures, the
  `leader` fixture and the `crashme` job), and the programs layer's,
  `/system/tests/apps/programs/usertest.set`, the test apps usertest launches, the app
  marked `library` and its broken copies, each with one file broken as a store could break it,
  usertest's own app, `test.seraph.usertest`, whose hidden entries are usertest and its testers,
  and the apps the shell's tester has the shell launch, `test.seraph.stdiotest` and
  `test.seraph.shell.targets`. The test sets and their stores are
  test features, so only an image that holds test features (a services-layer image or a test image)
  holds them, each only in images of its layer and above, and the image set,
  `/system/config/apps.set`, names no test app. A refusal fixture, a seal or a set entry broken as
  the refusal it shows needs, is written into the fixtures set and its store by a test-only path
  past the packer's own refusals. Its catalogue, `svctest_fixtures::apps::APP_FIXTURES`, names each
  by identifier with the refusal it shows; the image check finds each in the set and checks that
  the ones it can judge are broken as listed, so no other broken entry passes it
  ([xtask/README.md](../xtask/README.md#the-image-check) § The image check). The prefix refusal
  fixtures are signed with the fixture keys a generated identity holds
  ([signing.md](signing.md) § Signing, Keys): a pack under an identity without them says so and
  writes the fixtures set without them, and the image check then does not require them; svctest's
  `procmgr_app_read` and `procmgr_app_create` phases then report each read and launch they skip
  for the keys' absence by name.
- **Refusals shown by a boot.** Every refusal the app and session model adds at a verifier is shown
  by a boot of an image that holds test features, as § Signature refusals holds for signatures:
  procmgr's at `READ_APP_FILE` and `CREATE_FROM_APP`, by svctest's procmgr phases on the refusal
  fixtures ([services/svctest/README.md](../services/svctest/README.md) § Fixtures);
  sessiond's at profile validation and at an open, by svctest's `sessiond_profiles` and
  `sessiond_operator` phases on the services layer's profiles, and its refusals of a provisioning
  statement and of a machine profile, by svctest's `machine_config` phase; the view service's
  composition and launch refusals, by svctest on a second test set and
  by usertest on the test apps. A refusal no boot can reach is a host test, and the
  PR that adds it says so ([coding-standards.md](coding-standards.md#d-testing-invariants) § D).
- **Parsers.** The image inputs the model stages, the services layer's profiles, image grants and
  image policy and the test profile with its image grants, are decoded by sessiond's image-profile,
  image-policy and image-grants decoders, `services/sessiond/config`, which meet the parser rule (§
  Fuzzing) with the `sessiond-config` fuzz target; the fixed-form records of a statement's machine
  profiles, which sessiond decodes from the configuration reader's output, meet it with the
  `sessiond-records` fuzz target, and the record of the highest statement `sequence` applied
  (`services/sessiond/owners`) with the `sessiond-owners` fuzz target. The test profile's `seeds`
  and `on_exit` keys (§ Test-image exception below) are part of the image-profile grammar, covered
  by that decoder's property, seeds, replay test, fuzz target and proof harnesses. The model adds
  no parser of its own.
- **The services layer.** svctest and ubench stay services svcmgr launches from their recipes, never
  in a session. svctest's procmgr phases launch the services layer's fixture apps from its test sets
  through `CREATE_FROM_APP`, from their store directories, and from the view service's trees of a
  session's view for the creates whose seal procmgr reads from such a tree. The svctest and ubench
  images' sessions are started by sessiond from the services layer's profiles and image policy,
  which their staging puts over the image's, and are led by the `leader` fixture, but for those
  [services/sessiond/README.md](../services/sessiond/README.md) § Role lists; the ubench staging and
  the `fs-persist` set's drop each profile that starts its session at boot, with its image grants.
  The job-leader fixture app, the fixtures set's hidden entry, leads a session of the services
  layer's `job-leader` profile, and svctest's phases that start an app child start it through it:
  the leader binds a socket in its view's `/runtime`, which svctest reaches through the session's
  view root (sessiond's `HOLD_ROOTS`), makes the procmgr requests svctest sends there as its own,
  and has the session's view service launch each child it creates (`JOB_BADGE`, `LAUNCH_VIEW`), or a
  job's first process it launched does so as a member of its job
  ([services/svctest/README.md](../services/svctest/README.md) § Fixtures). svctest shows a
  program-role `CREATE_PROCESS` relayed through the job leader refused `SIGNATURE_REFUSED`. No
  fixture holds a session creator: sessiond is the kind's one holder, which the image check holds
  every image to ([xtask/README.md](../xtask/README.md#the-image-check) § The image check), and what
  only a second holder would reach, procmgr's refusals on the kind, is a host test of procmgr's
  deciding logic. svctest's server-session phases run a server fixture app of the services layer's
  test sets, `test.seraph.server`, whose hidden entry `server` leads a server session. Every file
  these sessions use is a test feature of the services layer.
- **The programs layer.** usertest leads a session of the test profile, a profile only test
  images carry: sessiond starts the session at boot and launches usertest, the hidden entry
  `usertest` of the app `test.seraph.usertest`, as its leader (`leader = app test.seraph.usertest
  usertest`), in place of svcmgr's `usertest.svc`. The test profile is a test feature, so the image
  check refuses a default image that holds it, and xtask recognises the usertest image by sessiond's
  usertest-image recipe and the test profile. As the leader, usertest reads its plan file through
  its bundle, runs each tester, a hidden entry of its own app, in a job of its own, and launches
  test apps through its job badge, `CREATE_FROM_APP` and `LAUNCH_VIEW`, and checks the refusals a
  boot reaches ([apps/usertest/README.md](../apps/usertest/README.md) § Launch views). The
  test profile's image grants grant the test apps whose checks name an ask the default rules leave
  to consent, so those launches are granted, not referred. The test profile sets `unsealed = yes`,
  as svctest's `job-leader` profile does and no profile the default image ships, so the runner's
  tester, the shell's tester and usertest's spawn cases run files no seal names as agents
  ([signing.md](signing.md) § Code with no signer).
  Before its testers, usertest checks the session view: `/apps` lists exactly the `APPS` of its plan
  file, the apps of the test profile's sets, the library app's files read under `/apps` as sealed,
  and each broken copy's broken file refused or absent (`APP_FILES`), `/settings` lists `common` and
  one entry per app, and a file is created, renamed, read and removed in `/files/usertest-view`,
  which crosses into the owner's storage; `/temp` and `/scratch` keep their files apart, `/runtime`
  is no part of `/temp`, a socket bound in `/runtime` takes a connection by its path and reaches
  nobody once removed, and a FIFO made there carries bytes from its write end to its read end. Its
  view holds no `/system` and no `/programs`, and `/self/bundle` is the tree of its own app. No
  tester names `/data`, which the session's view does not hold, or `/system`, which no view of the
  session holds: each tester runs in the launch view the view service composes for it, with what its
  entry asks and the test profile's image grants allow, writes its fixtures in its job's
  `/scratch`, and launches its subject through `/commands`. usertest keeps the reporting marker,
  and each tester the contract of § Per-program tester protocol.

#### Test-image exception

A session receives no capability that svcmgr publishes seed-only
([Session Supervision](session-supervision.md#sessiond) § sessiond). The test-profile session is the
one exception, and only a test image carries it:

- **The seeds.** sessiond's usertest-image recipe, a test feature, is seeded `pwrmgr.shutdown`,
  `pwrmgr.deny`, `logd.query` and `logd.control` (`sessiond_labels::TEST_SEEDS`), and takes the
  argument `test-seeds`. No other recipe of sessiond's carries any of them, the services layer's
  included. `pwrmgr.deny`, `pwrmgr.shutdown.test`, `acpid.deny` and `acpid.power.test` are published
  only in images that hold test features, by pwrmgr's and acpid's test recipes, which the svctest
  and usertest stagings stage.
- **The shutdown key.** The test profile's `on_exit = shutdown` has sessiond invoke
  `pwrmgr.shutdown` when the session's leader exits: after usertest prints its marker, and on any
  other end of usertest, so a usertest that dies before its marker still ends the boot, without the
  pass marker. sessiond cannot
  tell a test image from another by itself, so the seed is the signal: sessiond honours the field
  only while it holds the `pwrmgr.shutdown` seed, which only the usertest-image recipe carries, and
  otherwise refuses the profile at load and logs the refusal
  ([Session Supervision](session-supervision.md#profiles) § Profiles). The test profile never
  restarts its leader.
- **The named capabilities.** `logd.control` and `pwrmgr.deny` reach the session's
  view service by name, as the named capabilities the test profile's `seeds` key lists, which
  sessiond takes from its own seeds. The session's own read capability `logd.read` is no test seed:
  every session's view service holds it
  ([services/logd/docs/ipc-interface.md](../services/logd/docs/ipc-interface.md) § Session
  readers). usertest, an app leader, receives none. The view service grants each to a launch whose
  entry asks it and whose line of the test profile's image grants grants it: the hello tester's
  `pwrmgr.deny`, the log tester's and `log`'s `logd.read` and `logd.control`, and the test apps'
  that usertest's checks launch (§ Per-program tester protocol, Named capabilities).

---

## Reporting marker

Every harness MUST emit exactly one of these lines to the boot log on
completion:

```
[<harness>] ALL TESTS PASSED
[<harness>] SOME TESTS FAILED
```

`<harness>` is the harness name (`ktest`, `svctest`, `usertest`, `ubench`). usertest, which leads
the test profile's session (§ Harnesses in sessions), logs with its session's origin, which logd
renders with the profile name first, so its lines read `[<profile>:usertest] ALL TESTS PASSED` and
`[<profile>:usertest] SOME TESTS FAILED`
([services/logd/docs/sinks.md](../services/logd/docs/sinks.md) § Session origin).

A focused ktest, which runs only the tests a build's selection names
([core/ktest/README.md](../core/ktest/README.md#test-selection) § Test selection), ends a passing
run with `[ktest] SELECTED TESTS PASSED` in place of `[ktest] ALL TESTS PASSED`, so a focused
boot can never print the full run's pass marker; a failing one ends `[ktest] SOME TESTS FAILED`.

- For harnesses launched as a userspace service, `std::os::seraph::log!`
  with a name registered via `std::os::seraph::log::register_name(b"<name>")`
  produces the `[<name>]` prefix automatically; the harness payload is just
  `"ALL TESTS PASSED"` or `"SOME TESTS FAILED"`.
- For harnesses launched as the init replacement (`ktest`), logd is not
  available; the harness writes its lines directly to the serial port, each
  after the prefix the sinks give a line (`[<t>] INFO   [ktest] `,
  `console_prefix::Prefix`), so its payload is the same bare text.

`cargo xtask run --runs`, which every CI boot uses, passes a run on the pass marker of the harness
the image boots, with that harness's name, never on the bare substring `ALL TESTS PASSED`, so a line
of another process holding it is not a pass. A harness launched as a service that dies before its
marker, as a fault in its own process does, or whose launch svcmgr gives up, fails the run: svcmgr
logs `service died: <harness>` or `launch failed: <harness>`, and `run` reads either line, before
the harness's pass marker, as a failure within its fail grace window. usertest, as the test
profile's leader (§ Harnesses in sessions), is observed
by sessiond, not svcmgr: `run` reads sessiond's line for the leader's end before usertest's marker,
and svcmgr's `service died: sessiond`, which ends the session and would start it again, as failures
in the same way. ktest has no supervisor to log its death: a fault of its own thread logs no marker,
and its boot stays a HANG at its budget ([xtask/README.md](../xtask/README.md#cargo-xtask-run) gives
the verdicts). Per-tier breakdown and counter lines (`PASS <name>`, `passed=`, `failed=`) are
harness-specific and MUST NOT include the bracketed summary substring.

---

## Per-program tester protocol

A crate under `apps/<name>/` MAY ship a tester. Its author opts in or skips; absence is the
default. A test fixture under `services/fixtures/` ships none: svctest's phases drive the fixtures.

### Layout

- The tester crate lives at `apps/<name>/tester/`.
- The tester crate is a workspace member listed in the root `Cargo.toml`.
- The tester uses the standard userspace build profile (same as the
  program or fixture itself).

### Install

- The tester binary lands at `/system/tests/programs/<name>` in the sysroot, regardless of the
  tester crate's `[[bin]]` name. The pack makes each tester installed there a hidden entry of
  usertest's app, `test.seraph.usertest`, in the programs layer's test set: the entry `<name>`,
  which only the leader may launch, whose executable `testers/<name>` is the installed binary's
  body, and which asks `commands` and what its subject's entry asks, so the rules folded along the
  tester's job pass the subject its grant (`xtask/src/apps/test_sets.rs`). usertest finds the
  testers under `/self/bundle/testers/` and launches each through the view service in a job of its
  own.
- The install path is controlled by `xtask`'s `SPECS` entry for the tester
  crate; the tester crate MUST NOT rely on its own binary name to land at
  the correct sysroot path.
- The tester MUST be named in the `TESTERS` key of usertest's plan file
  (`rootfs/system/tests/usertest.conf`), the testers the image holds. usertest fails the run for
  each tester named and absent from `/self/bundle/testers/`, for each one there that the list
  does not name, and for an empty list
  ([apps/usertest/README.md](../apps/usertest/README.md) § Testers). The plan file also
  holds `TESTER_BOUND_MS`, `TESTER_RUN_BOUND_MS`, `APPS` and `APP_FILES`; it is the data file
  `usertest.conf` of usertest's app, which usertest reads at `/self/bundle/usertest.conf`.

### Contract

- The tester binary MUST exit `0` on pass and non-zero on fail.
- The tester MUST exit, and its stdout and stderr MUST close, within the
  bound usertest's plan file sets in `TESTER_BOUND_MS`, cut to the time the whole
  run has left of `TESTER_RUN_BOUND_MS`. usertest kills a tester still running
  at the bound, reports it as FAIL, runs the testers after it, and fails each
  tester not started when the whole run's bound passes
  ([apps/usertest/README.md](../apps/usertest/README.md) § Testers).
- The tester binary's exit code is the authoritative verdict. Seraph propagates
  it natively, without POSIX 8-bit truncation (see
  [syscalls.md § `SYS_ASPACE_EXIT`](../core/kernel/docs/syscalls.md#sys_aspace_exit-54));
  the orchestrator reads it through `ExitStatus::success()`/`code()`.
- The tester SHOULD emit a final stdout line `[<name>-tester] PASS` or
  `[<name>-tester] FAIL` for log readability. The orchestrator does not
  rely on this line for the verdict.
- The tester drives the program under test, `/commands/<name>`, launched in the tester's job,
  through its real I/O surface — stdio (via `std::process::Command` with `Stdio::piped()`), argv,
  environment, filesystem — and asserts whatever invariant fits that program. A tester writes its
  fixtures in its job's `/scratch`, which every process of the job holds, names no `/data` and no
  `/system`, and starts its subject through `/commands` or an app's path, never by a file's path.
  A subject a tester launches takes the stricter of its own rules and those folded along the job's
  path, under which a granted ask grants the asks it covers, `namespace` a reader's
  `namespace:read` ([services/viewd/docs/launch.md](../services/viewd/docs/launch.md#the-rules)
  § The rules).

### Named capabilities

- A tester that needs an authority no lookup gives (a seed-only name, or a cap with `GRANT`) asks
  it in its entry, as a named capability of the test profile
  (`rootfs/system/config/sessiond/usertest/usertest.profile`): the profile's `seeds` key names it,
  the test profile's image grants grant it to the tester's entry, in test images only, and the view
  service grants it to the tester's launch. The tester finds it by name, with
  `std::os::seraph::bootstrap_cap`. usertest holds none, and no capability reaches a tester through
  usertest.
- A tester whose entry asks for no named capability holds only the floor's `timed`, which every
  launch's install carries ([services/viewd/docs/launch.md](../services/viewd/docs/launch.md)
  § Named capabilities), and the testers of the command-line tools fail when they hold one of the
  named capabilities `pwrmgr.deny`, `logd.read` or `logd.control` (`apps/cli-tester`).

---

## Sysroot layout

```
sysroot/
├── system/                   # everything one image release defines
│   ├── kernel/               # the kernel and the bootloader
│   ├── services/             # long-running userspace services
│   │   ├── …
│   │   ├── drivers/          # device drivers (virtio-blk, virtio-input,
│   │   │                     # virtio-console, virtio-rng, serial, framebuffer,
│   │   │                     # cmos-rtc | goldfish-rtc, iommu-vtd |
│   │   │                     # iommu-riscv, and the test-only test-dma)
│   │   └── fs/               # filesystem drivers (fatfs)
│   ├── apps/                 # the image store, apps by seal hash
│   ├── config/               # system configuration (from rootfs/system/config/),
│   │                         # and the image set apps.set
│   └── tests/                # test harnesses, per-program testers, and
│       │                     # test fixtures
│       ├── ktest             # kernel-surface harness (bootloader-loaded)
│       ├── svctest           # services-surface harness
│       ├── usertest          # programs-surface orchestrator
│       ├── ubench            # userspace benchmark suite
│       ├── apps/             # the test sets and their stores
│       │   ├── fixtures.set  # svctest's fixture apps, the refusal fixtures
│       │   ├── fixtures/
│       │   ├── composition.set # the composition fixtures
│       │   ├── composition/
│       │   └── programs/
│       │       ├── usertest.set  # the test apps usertest launches
│       │       └── usertest/
│       ├── statements/       # the provisioning statements procmgr refuses
│       ├── drivers/          # test-only drivers bound only on demand
│       │   └── test-fault    # fault-injection driver, bound by BIND_DRIVERS
│       ├── fixtures/         # fixtures started as services
│       │   ├── service-modes # the service-role modes (crasher, initflood, memhog, …)
│       │   ├── debug-echo    # debug-port fixture (`debug-port` case)
│       │   ├── hotplug-check # PCI Express hotplug fixture (`hotplug` case)
│       │   ├── …
│       │   └── programs/     # fixtures spawned as programs
│       │       ├── crashme
│       │       ├── leader
│       │       ├── program-modes
│       │       ├── release-absent  # spawn-target with its release note broken,
│       │       ├── release-…       # one per defect the release check refuses
│       │       ├── spawn-target
│       │       ├── stdiotest
│       │       └── …
│       └── programs/
│           ├── hello         # per-program tester for /commands/hello
│           ├── log           # per-program tester for /commands/log
│           ├── shell         # per-program tester for /commands/shell
│           ├── ls            # one per command-line tool, each the tester
│           │                 # of /commands/<tool>
│           └── …
└── programs/                 # program binaries, the base apps' input, which
                              # no image holds
    ├── hello
    ├── log
    ├── shell
    ├── ls                    # one per command-line tool: cat, cp, date,
    │                         # echo, free, grep, head, ls, mkdir, mv,
    │                         # nproc, pwd, rm, stat, tail, touch, uptime, wc
    └── …
```

`/system/services/` and the sysroot's `programs/` MUST NOT contain test harnesses, per-program
testers or test fixtures; those live under `/system/tests/`. Test features also install under
`/system/services/drivers/`, `/system/config/svcmgr/tests/`, `/system/config/devmgr/tests/`,
`/system/config/bundle/` (the ktest bundle's list) and `/data/`, where the components under test
look for them; the default image holds none of them, nor anything under `/system/tests/`
([Harnesses](#harnesses)), and the install rows of [`xtask/src/layers.rs`](../xtask/src/layers.rs)
name each. Under `/data/machine/config/` and `/data/machine/apps/` a test image holds the test
statement and its machine store, which svctest's `procmgr_trust` phase opens and its
`machine_config` phase has sessiond's configuration reader read
([xtask/README.md](../xtask/README.md) § Apps and sets). Under `/system/services/drivers/` is
[`test-dma`](../services/drivers/test-dma/README.md), the test-only driver of the `edu` DMA test
device. Under `/system/tests/drivers/` is [`test-fault`](../services/drivers/test-fault/README.md),
a test-only fault-injection driver that no drivers-directory pass at boot reads: devmgr binds it
only through `BIND_DRIVERS`, from the signed index the pack of a services-layer image or a test
image writes in that directory.
Under `/system/tests/fixtures/` are the test fixtures the harnesses spawn, sourced from
[`services/fixtures/`](../services/fixtures/README.md): under `/system/tests/fixtures/programs/` the
ones spawned as programs, `crashme`, `debugger`, `fsbench`, `leader`, `program-modes`,
`spawn-target`, and `stdiotest`, each an image of the program role, which the `programs` component
keeps in the program signing role, and none of which installs in the sysroot's `programs/`, and the
four release fixtures the build derives from `spawn-target` (`release-absent`, `release-malformed`,
`release-newer` and `release-older`); directly under `/system/tests/fixtures/` the ones a harness
recipe starts as services, `debug-echo`, `hotplug-check`, and `service-modes`. `program-modes` is
one image whose first argument names the mode, `capexhaust`, `deadline`, `demandpaged`,
`faultstorm`, `narrow`, `pipefault`, `pipestress`, `relrofault`, `stackoverflow`, `threadchurn` or
`threadstack`; `service-modes` likewise, `crasher`, `fault`, `hang`, `initflood`, `memhog` or
`stopsrc`. Which consumer spawns or drives each one is owned by [services/svctest/README.md §
Fixtures](../services/svctest/README.md#fixtures) for `svctest` phases and by each fixture's README
(`services/fixtures/<name>/README.md`, the modes of `program-modes` and `service-modes` each a
section of theirs). Under `/system/config/svcmgr/tests/` are the harness recipes, and under
`/system/config/devmgr/tests/` the test device class files the svctest recipe stages (see
[Gating](#gating)). Under `/system/tests/data/` are `test.txt`, a read-only fixture shared by
`svctest` and the `shell` tester, and the build-synthesised `bench.bin`; on the data partition,
under `/data/owners/svctest/`, are the `svctest`-only fixtures `large.bin` and
`signed/verified.dat`, the data-role fixture of procmgr's verified read, and `signed/root.pin`, the
pin of the root the build's signing key chains to, which svctest compares with the pin each read
reports, both of which every pack signs ([signing.md](signing.md) § Signing). The root partition of
the services-layer and harness images also carries a decoy copy of the data partition's tree under
`/data/owners/`, which svctest's unmount phases show no walk reaches
([xtask/README.md](../xtask/README.md#cargo-xtask-mkdisk)), and
`/data/machine/state/crasher-boot/die-early`, the token of the `crasher` boot-fault fixture.

Under `/system/tests/apps/` are the test sets and their stores, each store a directory beside its
set named as the set without `.set`: the services layer's `fixtures.set` and `composition.set`,
and under `/system/tests/apps/programs/` the programs layer's `usertest.set`
(§ Harnesses in sessions). usertest's plan file is installed at
`/system/tests/usertest.conf`, and the pack makes it, usertest and the testers under
`/system/tests/programs/` the files of usertest's app in the programs layer's test set, which
usertest and its testers reach as that app's bundle. The services layer's profiles, image grants
and image policy, kept under `system/config/sessiond/tests/` and staged over the image's, are test
features, present only in the image their harness stages. The test profile
(`system/config/sessiond/usertest/usertest.profile`, staged into `/system/config/profiles/`), its
image grants (`usertest.grants` beside it, staged into `/system/config/grants/`) and sessiond's
usertest-image recipe (`tests/usertest/sessiond.svc`) are test features too, each present only in
the image its harness stages. `test.txt`, svctest's fixture, is `/system/tests/data/test.txt`. No
tester names `/data` or `/system`: the testers make their fixtures in their jobs' `/scratch`. The
`leader` fixture and the job the `leader` fixture starts for svctest's session phases are test apps
of the services layer's test sets, and the program-role fixtures svctest itself creates stay under
`/system/tests/fixtures/programs/`.

---

## Gating

The default boot is interactive: no harness runs. It brings up the system
services and the `terminal` service, which autostarts from
`/system/config/svcmgr/services/terminal.svc` and is the keyboard consumer (see
[services/terminal/README.md](../services/terminal/README.md)).

`svcmgr` reads the recipes `/system/config/svcmgr/services/`'s signed index names and launches each
(see [services/svcmgr/README.md](../services/svcmgr/README.md)).
Test-harness recipes are not shipped there by default. Instead they live
in a sibling directory that `svcmgr` does not read:

```
rootfs/system/config/svcmgr/
├── services/                 # always loaded by svcmgr
│   ├── procmgr.svc
│   └── …
├── tests/                    # NOT loaded by svcmgr
│   ├── svctest.svc
│   ├── usertest/sessiond.svc # sessiond's usertest-image recipe; staged by `mkdisk --usertest`
│   ├── ubench.svc            # userspace benchmark suite; staged by the `bench` cell
│   ├── sessiond.svc          # sessiond: hold, sessiond.deny; staged with svctest, ubench
│   ├── crasher.svc           # restart-path fixture; co-staged with svctest
│   ├── crasher-worker.svc    # worker-fault restart fixture; co-staged with svctest
│   ├── crasher-boot.svc      # death-before-bootstrap fixture; co-staged with svctest
│   ├── crasher-once.svc      # one-shot death fixture; co-staged with svctest
│   ├── initflood.svc          # init-logd flood fixture; co-staged with svctest
│   ├── memhog.svc            # out-of-memory policy fixture; co-staged with svctest
│   ├── reserve-creator.svc   # reserve-creator fixture; co-staged with svctest
│   ├── stopsrc.svc           # stop-source fixture; co-staged with svctest
│   ├── crashd.svc            # crashd naming crashme, crashd.deny; co-staged with svctest
│   ├── oomd.svc              # oomd with a 1000 ms cooldown; co-staged with svctest
│   ├── logdisk.svc           # logdisk with 32 KiB files; co-staged with svctest
│   ├── pwrmgr.svc            # pwrmgr publishing pwrmgr.deny, pwrmgr.shutdown.test; co-staged
│   │                         #   with svctest, usertest
│   ├── timed.svc             # timed publishing timed.test; co-staged with svctest
│   ├── acpid.svc             # acpid publishing acpid.deny, acpid.power.test; co-staged
│   ├── debug-echo.svc        # debug-port fixture; staged by `debug-port` case
│   ├── device-sleep.svc      # svctest's `device-sleep` role; staged by `tpm` case
│   ├── hotplug-check.svc     # hotplug fixture; staged by `hotplug` case
│   ├── hotplug-check-disk.svc # hotplug fixture's disk mode; staged by `hotplug` case
│   ├── pstore-writer.svc     # pstore-writer fixture; staged by `pstore-logd` case
│   ├── reboot.svc            # reboot fixture; staged by `shutdown` case
│   ├── suspend-press.svc     # svctest's `suspend` role, two sleeps; staged by `shutdown` case
│   ├── suspend-alarm.svc     # the same role, one timed sleep; staged by `shutdown` case
│   └── gdb-target.svc        # GDB stub's target; staged by `debug-port` case
└── debug/                    # NOT loaded by svcmgr
    └── gdbstub.svc           # GDB stub template; staged, naming its target,
                              # by run --debug-target, and
                              # by `debug-port` case

rootfs/system/config/devmgr/
├── classes/                  # device class files, scanned
└── tests/                    # NOT scanned
    ├── test-dma.class
    ├── test-fault.class
    ├── serial-deny.class
    ├── input-deny.class
    ├── hwrng-deny.class
    └── framebuffer-deny.class
```

To enable a harness for a boot, copy its recipe from
`sysroot/system/config/svcmgr/tests/` into `sysroot/system/config/svcmgr/services/` after
`cargo xtask build`, then repack with `cargo xtask mkdisk --repack-only` before
`cargo xtask run` (`run` boots the existing `disk.img`, and a normal `mkdisk`
re-mirror prunes the hand-staged recipe). A staged recipe that names a test feature, sessiond's
usertest-image recipe among them, or publishes a negative-test twin, as pwrmgr's and acpid's test
recipes do, makes the pack write a test image, the whole system with its test features; a sysroot
that stages none packs the default image, which holds no test feature
([Harnesses](#harnesses)). svctest, ubench and usertest are staged by `mkdisk` itself: svctest with
a fixture set (`--svctest ci|burn-in|none|crash-endpoint`, below), ubench with `--ubench`, usertest
with `--usertest` (below):

```sh
cargo xtask build
cargo xtask mkdisk --repack-only --svctest none
cargo xtask run --test-devices --suspend
```

`mkdisk --svctest` and `mkdisk --ubench` (the two conflict) stage a services-layer image: they
remove from `/system/config/svcmgr/services/` every recipe that names a file of the programs layer
and the autostarted terminal's `terminal.svc` by name, and stage sessiond's test recipe
(`tests/sessiond.svc`) over the default one, and the services layer's profiles and image policy,
from `/system/config/sessiond/tests/`, over the image's. The profiles are led by test apps, most of
them by the entry `leader` of the fixtures set's app `test.seraph.leader`
(`xtask/src/svctest_stage.rs` names the others). The pack then writes a
services-layer image, which holds no file of the programs layer (`/system/tests/programs/`,
`/system/tests/usertest`, and every recipe that names one,
`/system/config/svcmgr/tests/usertest/sessiond.svc` among them), whenever the staged services hold
`svctest.svc` or `ubench.svc`, so a later `--repack-only` keeps the omission and the boot runs no
program.

`mkdisk --svctest` also stages the test class files of `sysroot/system/config/devmgr/tests/` into
`sysroot/system/config/devmgr/classes/`, the directory svcmgr reads class files from, and the
svctest boot runs with `--test-devices`, which attaches `edu` and five QEMU `pci-testdev` functions
that no other launch attaches and no production driver binds. svctest fails, naming the flag, when
they are missing. The boot also runs with `--suspend`: svctest's `system_sleep_abort` and
`system_sleep` phases ask for a sleep ([System sleep](#system-sleep-svctest-cells)), and fail,
naming the flag, without it.

**svctest fixture sets.** A fixture is a test recipe that svctest's phases drive when it is staged
beside svctest (`services/svctest/fixtures`). `cargo xtask mkdisk --svctest <set>` stages svctest's
recipe with the fixtures of one named set, removes every other fixture's recipe from
`/system/config/svcmgr/services/`, and writes the set into the staged recipe's `env` line as
`SVCTEST_FIXTURES=<fixture>,...` (`none` for the empty set) before the pack signs it:

| Set | Fixtures | Checks it skips | Used by |
|---|---|---|---|
| `ci` | `crasher`, `crasher-worker`, `crasher-boot`, `crasher-once`, `initflood`, `memhog`, `reserve-creator`, `stopsrc` | none | the canonical svctest cells, CI's one-CPU svctest boot, and the local host runs that stage svctest as they do |
| `burn-in` | `memhog`, `reserve-creator`, `stopsrc` | those the four `crasher` fixtures and `initflood` drive | the burn-in svctest cell |
| `none` | none | those any fixture drives | a boot of svctest alone |
| `crash-endpoint` | none | every phase it does not select | the crash-endpoint boot: no crashd, and svctest runs only its startup phases, `svctest_fixtures` and `crash_endpoint` |
| `fs-persist` | none | every phase it does not select | the two boots of the `fs-persist` case, which alone stages it (`mkdisk --svctest` does not take it): no crashd, no logdisk and no session started at boot, and svctest runs only its startup phases, `svctest_fixtures`, `fs_persist_verify` and `fs_persist_write` ([Filesystem changes across a reboot](#filesystem-changes-across-a-reboot-fs-persist-case)) |

svctest's `svctest_fixtures` phase, right after its startup phases, fails the run unless the image
stages exactly the fixtures the record declares, naming each recipe that disagrees: a declared
fixture whose recipe is missing, or a fixture recipe the record does not declare. It fails the same
way without the record, so a hand-copied svctest recipe does not boot, and when the recipes of
oomd or sessiond, the default services its phases drive, are missing. A phase whose fixture the
set does not declare skips, or skips the part the fixture drives, and logs
`phase=<phase> skipped: <recipe> not staged`, or `phase=<phase> skipped: <check>: <recipe> not
staged` for one check of the phase.

Every set stages oomd's test recipe, `tests/oomd.svc`, over the default one: the same service with
`OOMD_COOLDOWN_MS=1000` in place of the default's 5000, the grace (2000 ms) and `OOMD_STOP=yes`
unchanged. Every set but `fs-persist` also stages logdisk's test recipe, `tests/logdisk.svc`, over
the default one: the same service with `LOGDISK_FILE_BYTES=32768` and `LOGDISK_FILES=64` in place of
the default's 1048576 and 4, so svctest's `logdisk` phase sees a rotation within the lines it logs
and its restart of logdisk leaves the earlier file in place. The ubench staging removes logdisk's
recipe, whose writes would run beside the measurements, and each profile that starts its session at
boot, whose view service and leader would too. The `ci`, `burn-in` and `none` sets stage crashd's
test recipe, `tests/crashd.svc`, over the default one: the same service with `CORE_DUMP=crashme`, so
crashd writes a core of each `crashme` death, `CORE_DIR_BYTES=4194304`, a core directory svctest's
`crash_origin` phase fills past one owner's share, and `CRASHD_OOM_STALL_MS=5000`, which svctest's
`crashd_oom_hold` phase reads as the least time a fault memmgr has no memory for is held before the
hold times out, still longer than oomd's grace and cooldown together (3000 ms); svctest's `crashd_*`
phases check them ([Crash reports](#crash-reports)), and its `crashd.core` seed is the authority for
the live cores. The `crash-endpoint` set stages no crashd, so procmgr's crash endpoint is free for
svctest's `crash_endpoint` phase; the set records `SVCTEST_PHASES=crash_endpoint` in svctest's
recipe. The `fs-persist` set, whose phases drive no crash, stages no crashd either and records its
own two phases; it stages no logdisk, which writes the log to the root partition until the
power-off, and no profile that starts its session at boot, whose owner's directories vfsd makes on
the data partition. `svctest_fixtures` fails an image with crashd staged when that record is set,
and one without crashd when it is not.

The usertest boot stages no crashd test recipe and runs no faulting fixture. Its testers are the 21
under `/system/tests/programs/`, `hello`, `shell`, `log` and one per command-line tool
([apps/README.md](../apps/README.md)); `mkdisk --usertest` stages it (sessiond's
usertest-image recipe over `services/sessiond.svc`, pwrmgr's and acpid's test recipes, the
terminal's recipe removed, the test profile into `/system/config/profiles/` and its image grants
into `/system/config/grants/`), and it is booted
with `--crash-reports none`:

```sh
cargo xtask build
cargo xtask mkdisk --usertest
cargo xtask run --crash-reports none
```

`ktest` is gated separately: it lives in the bootloader-loaded bundle,
not in `svcmgr`'s recipe set. To run `ktest`, swap which binary backs
the bundle's `init` entry:

```sh
cargo xtask build
cargo xtask mkdisk --harness ktest
cargo xtask run
```

Reset to the default-init bundle by re-running `cargo xtask build` or
`mkdisk --harness init`. ktest's runtime options bake in as
compile-time defaults in `core/ktest/src/cmdline.rs::KtestConfig::DEFAULT`, or
`KtestConfig::BENCH` in a `cargo xtask build --ktest-bench-only` build, or
`KtestConfig::SELECTED` in a focused `cargo xtask build --ktest-only` build, which CI makes once,
for the x86_64 debug `ktest` cell's boot of its idle-wait selection
([Idle wait](#idle-wait-ktest-cell); see
[xtask/README.md](../xtask/README.md#cargo-xtask-mkdisk)).

CI's ktest boots, the `ktest` cells' own boot and the burn-in's ktest boots, run at the fixed 4 CPUs
on the fixed device set ([Coverage tiers](#coverage-tiers)), where no test's skip condition holds:
every CPU minimum in ktest is 4 or less, and the launch hands ktest every device and capability a
test gates on. They pass `--suspend`, since a machine offers a sleep only when launched so, and
`integration::system_sleep_wakes` sleeps. The svctest boots pass it too, for svctest's
`system_sleep_abort` and `system_sleep` phases. Each ktest boot carries `--fail-also ' SKIP '`, so a
test that logs its SKIP line ([core/ktest/README.md](../core/ktest/README.md)) fails the boot, as
does a test whose CPU minimum is above 4. The `bench` cell's boots carry no such check: its one-CPU
boots skip what needs more CPUs, a functional ktest boot runs every benchmark at 4 CPUs, and
`bench-check` judges the cell's counts ([Benchmarks](#benchmarks-bench-cell)). A local boot at fewer
CPUs keeps its skips.

### Interactive input (`terminal` case)

Interactive input cannot be exercised by an autonomous recipe: keysyms must come
from real `EV_KEY` events on the virtio-input device, and serial bytes from a
real UART receive, neither of which the guest can synthesise for itself. Input
is also not tested by a second device reader — the `terminal` service is the
system's input consumer (it autostarts from
`/system/config/svcmgr/services/terminal.svc`), and each device delivers a given event
to one reader. So input is tested *through* the terminal.

`cargo xtask test terminal` boots QEMU with a QMP control socket, waits for the
terminal's `terminal: READY for injection` marker, then drives both input
sources and a restart of the input and of the serial driver in one boot (command reference:
[xtask/README.md § The `terminal` case](../xtask/README.md#the-terminal-case)):

1. **Keyboard round** — inject a known key sequence via QMP `input-send-event`
   (through the live `virtio-keyboard-pci`), assert the terminal's local echo
   and the relayed child output appear on the serial stream.
2. **Serial RX round** — on a cleared transcript, write the same sequence to the
   guest UART receive path via QEMU's bidirectional `-serial stdio` (host stdin
   reaches the guest serial RX), assert the same echo + child round-trip.
3. **App round** — on the serial line, one line at a time: `hello`, which the shell launches as
   the command of the base app `seraph.hello` through the session's view service; `absent`,
   which `/commands` does not hold; and `commands`, whose listing names `hello`'s app under the
   system root. Each line is written once the one before has shown its output, and after
   `hello`, which starts a child, once the shell's prompt has come after it too, so the line
   reaches the shell and not the child.
4. **Input restart round** — the host kills the virtio-input driver through the
   GDB stub, which the test stages on that driver and attaches over the debug
   port; devmgr restarts it at the class's next ordinal
   ([Driver Restart](../services/devmgr/docs/responsibilities.md#driver-restart)).
   The terminal must log that it holds the instance at ordinal
   1, and, on a cleared transcript, the keyboard sequence injected again must give
   the same echo and child output, which a terminal still holding the dead
   driver never shows.
5. **Serial restart round** — the host kills the serial driver through QEMU's gdbstub, at a hardware
   breakpoint in its code, and devmgr restarts it. The terminal must log that it holds the instance
   at ordinal 1, and, on a cleared transcript, the sequence written to the guest UART again must
   give the same echo and child output, which a terminal that has not opened the new instance's
   receive side never shows.

Once the rounds pass, the host checks the boot's serial log: init-logd's
window, up to its `handover complete` line, holds whole console lines only,
and svcmgr launched the terminal on logd's signal that its console writers are
open, not on the wait's bound
([svcmgr service definitions](../services/svcmgr/docs/service-definitions.md#serial-clients)
§ Serial clients).

Unlike the other harnesses the verdict is computed by the host (the terminal
cannot know the expected sequence), and the host kills QEMU on success. The
driver carries no test hooks — injection happens at the hardware boundary, so
the whole stack (device → decode/IRQ → IPC → terminal → child → output) is
exercised as in production. All five rounds run on both arches.

The terminal autostarts on a normal boot, and the test stages the GDB stub itself
and removes it again, so no recipe staging is needed; just build, repack, and run
the host driver (not `run --runs`, which cannot inject):

```sh
cargo xtask build
cargo xtask mkdisk --harness init
cargo xtask test terminal
```

This is the reusable foundation for interactive tests of the terminal, the
shell (#112), and future consumers — they reuse the runner by swapping the
terminal's session leader and the expected strings. It subsumes the keysym-decode
coverage of the former standalone input smoke test: the echoed `help` proves
lowercase keysym decode, and Return/Backspace prove the named-key decodes. In
CI the `usertest` cell runs it as a case of `cargo xtask test --cell usertest`, after the cell's own
boot, rather than as a separate matrix dimension that would multiply with each arch.

### Snapshot resume (`vmgenid` case)

Whole-VM-snapshot reseed (#395) cannot be exercised by an in-guest recipe: the
generation change only happens when the hypervisor restores saved state, and
QEMU deliberately exposes no QMP/HMP way to change the GUID at runtime.
`cargo xtask test vmgenid` (x86_64 only — QEMU's riscv64 `virt` machine has no
VMGENID) drives QEMU's save/restore recipe host-side:

1. Boot with a fixed generation GUID; wait for the kernel's
   `entropy: vmgenid armed` marker (bootloader VGIA discovery + kernel
   consumer wired) and the terminal's READY marker.
2. Save the guest via QMP `migrate` to a state file; `quit` the source
   (releasing the raw disk image's write lock).
3. Boot again with a different GUID and `-incoming exec:cat <state>`; assert
   the kernel's `entropy: VM generation change detected` marker — printed by the
   first timer interrupt's poll of the same live GUID to see it, at most 500 ms after the resume on
   an idle guest (the per-draw reseed compare is
   separate; see [core/kernel/docs/entropy.md](../core/kernel/docs/entropy.md)).
4. Inject the terminal `help` sequence over QMP and assert the shell's output:
   the resumed guest still draws randomness and schedules normally after the
   forced reseed.

See [xtask/README.md § The `vmgenid` case](../xtask/README.md#the-vmgenid-case)
for the command and [core/kernel/docs/entropy.md](../core/kernel/docs/entropy.md)
for the snapshot-detection design.

Same boot requirements as the `terminal` case (default boot set, terminal
autostarted); the host computes the verdict and kills QEMU. In CI the x86_64 `usertest` cell's
`cargo xtask test --cell usertest` runs it.

### KASLR randomization (`kaslr` case)

KASLR (#252) cannot be verified from inside the guest: it must observe that the
layout *differs* across separate boots. `cargo xtask test kaslr [--arch]` (both
arches) drives this host-side against the ktest bundle:

1. Boot twice with KASLR enabled; scrape the kernel's serial-only
   `kaslr: slide=… image_base=… dm_base=…` line (emitted in Phase 1) and assert
   the joint `(slide, dm_base)` differs between the two boots. A single-dimension
   collision is ~1/1000, so the compare is joint and retries boot B once — a
   false failure is ~1e-8.
2. Stage the `\EFI\seraph\nokaslr` override knob, repack the disk images in the
   layout they have, boot once, and assert the deterministic layout (slide 0,
   image at its link base, direct map at the mode floor); the KASLR-enabled
   images are always restored in that layout afterward.

See [xtask/README.md § The `kaslr` case](../xtask/README.md#the-kaslr-case) for
the command and [memory-model.md](memory-model.md) for the randomized layout.

Requires a populated sysroot with the ktest bundle composed
(`cargo xtask mkdisk --harness ktest`). The `kaslr:` line is emitted only
through the kernel's serial-only console class (see
[cross-boundary-disclosure.md § Kernel console diagnostics](../core/kernel/docs/cross-boundary-disclosure.md#kernel-console-diagnostics)).
In CI the `ktest` cell's `cargo xtask test --cell ktest` runs it (both arches, both profiles),
after the cell's own boot and a plain `cargo xtask mkdisk`, which drops the `mapredo` knob of the
cell's staging.

### Persistent store (`pstore` case)

The 64 KiB persistent-store region of RAM must keep its bytes across a warm reset at the same base.
`cargo xtask test pstore [--arch]` (both arches, on the ktest bundle) boots one QEMU without
`-no-reboot` on a fresh variable store: boot 1 must show the region placed fresh and ktest's boot
count 0 with no previous record, and after a QMP `system_reset` boot 2 must show it kept, boot
count 1, and the record boot 1 wrote. A second QEMU with the `\EFI\seraph\nopstore` knob staged
must show the bootloader's knob line and no region in the kernel and in ktest. See
[xtask/README.md § The `pstore` case](../xtask/README.md#the-pstore-case) for the command. In CI
the `ktest` cell's `cargo xtask test --cell ktest` runs it (both arches, both profiles), after
the `kaslr` case.

### Variable-store isolation (`varstore` case)

Whether the running system can change and delete a firmware variable written with the boot-chain
lock's attributes decides whether the lock is in force on a firmware ([boot-media.md](boot-media.md)
§ Firmware Variable Store). ktest's case `integration::varstore_isolation` (Tier 2, in every ktest
boot on both architectures) looks for a boot `Mmio` aperture over the variable store's flash, at
each base the architecture's `varstore` module names, and where one covers a base maps the flash
through it, finds the one valid
`SecurityFloor` record, and from child threads changes its data and deletes it as the firmware's
flash driver does (one 32-bit command on riscv64's two 16-bit devices, byte by byte on x86_64's
8-bit one), then, when both reached the flash, writes it anew in the erased space after the last
record. It logs each attempt as reached, unchanged, other or faulted with its cause, and ends with
one verdict line: `writable` when the three reached the flash, `refused` when the change and the
delete each left it unchanged or faulted and the record reads back intact, `unreachable` when no
aperture reaches into the window at any base. It fails on any other result: an aperture that
reaches into a window without covering it, no firmware volume at any covered base, no healthy store
or no valid record behind one, mixed outcomes, or a restore that did not reach the flash. The
bootloader hands on no aperture over the store
([core/boot/docs/firmware-parsing.md](../core/boot/docs/firmware-parsing.md) § Firmware
exclusion), so on a launch with no test-only window the case asserts that exclusion. The verdict is
judged by `cargo xtask test varstore` (on the ktest bundle), which boots each firmware of its run
table, each on a fresh store seeded with `SecurityFloor` at the build's floor,
to the case's verdict, requires the verdict measured on that firmware and the bootloader's line that
the lock is not in force where that firmware logs it, and compares the store file with its state
before the boot. The runs are riscv64's EDK2 (`unreachable`), and on x86_64 OVMF without SMM
(`unreachable`), OVMF with SMM (`unreachable`), and each OVMF build again with an ACPI `MCFG`
that names a window at the store's flash, so the bootloader hands the flash on as a named window and
the case's write reaches the device as the kernel's would: without SMM (`writable`), with SMM
(`refused`). riscv64 has no such run: QEMU refuses `-acpitable` there, and the EDK2 publishes no
device tree to name a window in. After `writable` the seeded record must be changed and
deleted, and the one valid `SecurityFloor` the record the case restored, holding the same floor, and
a second boot of the same store must read that floor; after `refused` or `unreachable` the seeded
record must be the one valid `SecurityFloor`, unchanged. A firmware whose result changes changes its
row, and the checks follow. See [xtask/README.md § The `varstore`
case](../xtask/README.md#the-varstore-case) for the command. In CI the `ktest` cell's `cargo xtask
test --cell ktest` runs it (both architectures, both profiles), after the `pstore` case.

### Persistent store across a kernel fault (`pstore-logd` case)

Lines logd retained before a kernel fault must be shown after the warm reset that follows it, and
an orderly end must leave none for the next boot
([services/logd/docs/sinks.md § Persistent store](../services/logd/docs/sinks.md#persistent-store)).
`cargo xtask test pstore-logd [--arch]` (both arches, on the default boot set) stages svctest's
`pstore-writer` fixture and boots one QEMU without `-no-reboot`: in boot 1 the fixture logs its
marked lines, the host moves the boot CPU to an unmapped address over the GDB stub, a kernel
instruction fault, and resets the guest over QMP; boot 2 must show the marks between logd's
previous-boot notices, and the fixture's `REBOOT`, an orderly end, must leave boot 3 with no
previous-boot line. See
[xtask/README.md § The `pstore-logd` case](../xtask/README.md#the-pstore-logd-case) for the
command. In CI each `usertest` cell runs it (both arches, both profiles), after the `terminal`
case.

### Steps 6 and 7 redo (ktest cell)

The bootloader redoes its steps 6 and 7 (frees every allocation of both and
runs them again with twice the slack) only when the final memory map's buffer
outgrows the entry array step 6 sized, which QEMU's firmware never makes it do (see
[memory-map.md § Sizing the Entry Array](../core/boot/docs/memory-map.md#sizing-the-entry-array)).
CI's `ktest` cell stages the `\EFI\seraph\mapredo` test knob
(`cargo xtask mkdisk --harness ktest --knob mapredo`), which makes the first attempt redo whatever
its map's size, and its own boot, on the ktest bundle and under the cell's boot budget, requires the
bootloader's `mapredo knob present; redoing steps 6 and 7` line. The boot host test
`the_mapredo_knob_redoes_the_first_attempt_alone` (`core/boot`) holds the redo to one. Locally:

```sh
cargo xtask build --arch <arch>
cargo xtask mkdisk --arch <arch> --harness ktest --knob mapredo
cargo xtask run --arch <arch> --runs 1 --timeout <seconds> \
    --require 'mapredo knob present; redoing steps 6 and 7'
```

A plain `cargo xtask mkdisk` removes the knob.

### Idle wait (ktest cell)

The kernel's idle loop takes a monitored wait where every CPU has one, and a wake of a thread onto
an idle CPU then sends no IPI ([core/kernel/docs/scheduler.md](../core/kernel/docs/scheduler.md)
§ Idle Thread). QEMU offers the wait only to a boot with `cargo xtask run --idle-wait on`, since
under TCG an idle vCPU on it spins on its host thread, so every other boot runs the halting idle
([xtask/README.md](../xtask/README.md#cargo-xtask-run) § `cargo xtask run`). Two debug ktest
boots run the wait, and each requires the kernel's line naming it:

- The riscv64 debug ktest cell's own boot passes `--idle-wait on` and requires
  `idle: wait wrs.nto`. Zawrs costs a riscv64 TCG boot no host time.
- The x86_64 debug ktest cell, after its cases, boots a focused ktest
  ([core/ktest/README.md](../core/ktest/README.md#test-selection) § Test selection) with
  `--idle-wait on` and requires `idle: wait mwait`. Its tests wake threads onto idle CPUs:
  `stress::idle_wake_race`, `stress::load_balance_handoff_steal`,
  `integration::idle_pull_starved_ready`, `integration::idle_past_watchdog_threshold`,
  `integration::rt_push_waiting`, `integration::rt_wake_placement`,
  `integration::rt_wake_preempt`, `integration::async_wake_placement` and
  `integration::idle_tick_stops`. The x86_64 debug build job builds it
  (`build --ktest-only <selection> --skip-lints`) when the cell is owed and ships it as
  `tree-x86_64-idlewait`. A whole x86_64 ktest on the wait takes over three times its halting
  boot's host time under TCG, which the cell's budget does not hold.

Every other ktest boot, the x86_64 cell's own and both release cells', runs the halting idle, so
CI boots both idle paths on both architectures. Locally:

```sh
cargo xtask build --arch riscv64
cargo xtask mkdisk --arch riscv64 --harness ktest
cargo xtask run --arch riscv64 --idle-wait on --runs 1 --timeout <seconds> \
    --require 'idle: wait wrs\.nto'
```

### KVM boot (ktest cell)

The x86_64 debug ktest cell boots its ktest image a second time under KVM, on the runner's own CPU,
right after its TCG boot and with the same checks. It runs the kernel on what TCG does not model: a
vendor's instruction rules, a real TLB, and a real memory order. TCG's `SYSRET`, for one, follows
Intel's selector rule whatever vendor its CPU model names, so a kernel that breaks on AMD's rule
passes every TCG boot.

- KVM is required. The step fails when the runner has no `/dev/kvm`, and it never falls back to
  TCG. It opens the device's mode for its own boot and restores it, so the cell's other boots stay
  under TCG.
- A pass covers only the vendor its log names. A job cannot request the runner's CPU, so one run
  boots on an Intel part and the next on an AMD one. The step's log gives `vendor_id` and the
  model name, and the kernel's log its `x86 cpu: vendor=` line. A failure on one vendor alone can
  therefore be a defect the change did not make.
- riscv64 has no such boot, by decision: the hosted runners have no riscv64 hardware. Tests on
  riscv64 machines are to run outside CI.

Locally, on an x86_64 host with KVM, every x86_64 boot is one, on the host's vendor.

### Benchmarks (`bench` cell)

Each kernel benchmark of ktest's Tier 3 ([core/ktest/README.md](../core/ktest/README.md)) logs one
result line, its samples' summary in the form
[shared/bench/README.md § Result line](../shared/bench/README.md#result-line) gives. A functional
ktest boot runs every benchmark 8 times, a smoke run whose lines no check compares; the bench-only
image (`cargo xtask build --ktest-bench-only`) runs Tier 3, 4096 iterations each, for the lines
that are compared, then Tier I, whose cases judge instruction counts under icount, a count held
exact or a step's cost compared at two sizes, and fail the boot when one misses
([core/ktest/README.md § Tier I](../core/ktest/README.md#tier-i--srcicountrs)).
The userspace paths are measured by the
[`ubench`](../services/ubench/README.md) suite, in a boot of the regular init image with its
recipe (`/system/config/svcmgr/tests/ubench.svc`) staged by `cargo xtask mkdisk --ubench`, which
leaves no program and no logdisk in the image; it logs its own lines and fsbench's.

CI's `bench` cell, one per architecture, takes both in the release profile from its architecture's
release build job (`cargo xtask build --release --ktest-bench-only`) and boots them under QEMU's
icount (`cargo xtask run --icount`): one guest clock tick per retired instruction while a vCPU runs.
At one CPU the count of a window that does not idle, and that no interrupt or other thread enters,
is therefore the same in every run of one build, whatever the runner's load, unless the path's cost
depends on the order in which earlier host-timed events (a device completion, the end of an idle)
left the system's state, such as the order of a page cache's slots. The timer tick's phase follows
the end of each earlier idle, which is at host time, so the ticks a long window takes, and any
switch they cause, can differ from run to run. A thread an earlier step woke that still waits in the
CPU's run queue as a window opens is one such switch: until a tick lets it run, each direct switch
of an IPC call or reply tests the queue at a cost of its own, so ubench and fsbench open each
measured loop on a settled CPU. The settle does not see a thread woken by the tick that ends its own
sleep, nor one a device wakes later, so a row is stable only when no periodic sleeper and no
start-up work of the boot runs beside it, and ubench waits before its first for the end of the
start-up work that goes on after it starts, init's reap and sessiond's start
([services/ubench/README.md § Settled CPU](../services/ubench/README.md#settled-cpu)). At more than
one CPU the vCPUs share the clock, so a window also counts the other vCPUs' instructions. While
every vCPU idles, the guest's clock follows the host's time up to its next timer deadline (QEMU's
`sleep=on`), so a device completion ends the idle as it would on hardware, and a window that idles
counts host time. It boots each three times at one CPU and once at four, the ubench boots with a
framebuffer (`--display framebuffer`) and their logs saved in `ubench/` beside the ktest boots', and
one `cargo xtask bench-check --mode icount` over both sets compares each measurement's lowest value
over the runs that reported its suite, its p50 or an amortized row's mean (below), with its baseline
under `xtask/baselines/bench/icount/` ([xtask/README.md § `cargo xtask
bench-check`](../xtask/README.md#cargo-xtask-bench-check)).

The one-CPU counts gate: a count further from its baseline than the larger of 1% of it and 8
instructions, in either direction, fails the cell, as does a measurement whose measured loop idled
(below), a measurement with no baseline, a
baseline no run measured, and a benchmark's `FAIL` line. A run whose change owes no ktest cell
skips the ktest boots and does not check the ktest suite's baselines (`bench-check --skip-suite
ktest`), and a rewrite from that run leaves the ktest suite's files as they are. A count that fell
past its band fails too, since the stale baseline would let a later regression of the same size
through. A PR that moves a count on purpose rewrites the baselines of the benchmarks it moved from
its own CI run (`cargo xtask bench-baseline --from-run <run id> --bench <suite>.<name>`, which names
each one, so that a count moved inside its band is rewritten as well as one moved past it) and
states the change and its reason in its body. The four-CPU counts are reported, not gated: the
interleaving of the CPUs moves them. A four-CPU measurement, or one of a benchmark whose window
idles (below), that has a baseline and that no run measured fails the cell all the same: a case logs
its line, or does not, whatever its count, so a line gone from every run is a case that failed,
ended early, or counted too few of its windows to report ([shared/bench/README.md § Window
rows](../shared/bench/README.md#window-rows)), which no count of it shows.

A row whose operation's cost is amortized over consecutive operations, by a structure it updates,
takes samples in clusters whose shares that structure fixes, so its p50 can sit at the boundary of
two of them, where one sample moved across it, by a tick in its window or by a shift of the
structure's phase that the history before the row sets, moves the p50 by the gap between the
clusters. Such a row reports its samples' mean as well, and gates on its lowest mean over the runs
in the same band ([shared/bench/README.md § Amortized
rows](../shared/bench/README.md#amortized-rows)). A row declares itself amortized only when its
cost is amortized by design and its window is long against a tick: the mean does not shed a tick as
the p50 does, since every tick in a window is in it, and moves by the tick's cost over the sample
count. `ubench.fault_fill path=grant` is the one such row, whose grants link ascending ids into a
balanced tree in memmgr
([services/ubench/README.md § Benchmarks](../services/ubench/README.md#benchmarks)).
Host mode compares every line's p50, against bands calibrated from the p50s' spread over the boots.

The cell measures the release profile because hardware runs it, and a count is worth what it
says about hardware. The debug profile adds debug assertions and overflow checks, and leaves out
of line the calls the release build's fat LTO inlines, in proportions that differ from path to
path, so a count moved in the debug profile does not predict the count moved in release. A
regression that exists only in the debug profile, such as a debug assertion added to a hot path,
is therefore not gated: it costs nothing on hardware, and the functional cells still boot both
profiles. [core/kernel/docs/hot-path-account.md](../core/kernel/docs/hot-path-account.md)
§ Profile gives the counts of both profiles per path, as of the head its account names.

A one-CPU count gates only when its timed window does not idle. While every vCPU idles, the
guest's clock follows the host's time, so a window that idles counts host time, which no band
bounds: one blocked on a device completion, which arrives at host time, counts the host's I/O
latency, and one waiting on a timer counts the host time its idle took. Every launch has QEMU drop
the guest's flushes of its disks ([xtask/README.md](../xtask/README.md#attached-devices)
§ Attached devices), so in either mode a write's latency is QEMU's emulation of the request and its
copy into the host's page cache, and holds none of the host disk's flush latency, which moves with
the host's storage and not with the system's code. `fsbench.write`, which
writes through the filesystem's page cache to the disk, is such a benchmark at every size, and is
reported, not gated; a regression of the write path's instructions shows in the cell's report and
in host mode, not as a failure. `fsbench.read` gates: its untimed open, fixture check and warm-up
reads fill the filesystem's page cache with the file, so no timed read waits on the disk. A
benchmark is classified by the same test: one whose timed samples idle, on a device, a timer or
any other event, joins the set (`ICOUNT_IO_BOUND` in `xtask/src/benchmark.rs`). The cell checks
the test: each result line reports, as `idle_halts=`, the halts of its measuring CPU over the
measured loop
([shared/bench/README.md § Idle halts](../shared/bench/README.md#idle-halts)), and `bench-check`
fails a gating measurement whose line reports a halt or no count, naming the measurement and its
halts.

A counter read ([shared/bench/README.md § Counters](../shared/bench/README.md#counters)) bounds
the region between two reads, the benchmark's measured operation, as follows:

- **Compiler.** On both architectures the read's inline assembly declares that it may read and
  write memory. The compiler therefore keeps every load and store of the region between the two
  reads, and every one the program puts outside them outside, for memory that code it cannot see
  could reach. It does not keep register-only work there, nor work whose result nothing uses, nor
  accesses to memory it can prove the region alone touches. A benchmark therefore makes its region's
  result observable after the closing read, as `ubench.shmem_ring` does by comparing the bytes it
  read with those it wrote.
- **Under icount.** QEMU retires a vCPU's instructions one at a time in program order, and the
  counter advances one per instruction, an x86-64 `rep` string instruction counting once per
  iteration. In a window on one CPU that does not idle, a sample is therefore every instruction
  the CPU retires between the two reads: the region as compiled, the reads' own instructions on
  the region's side (on x86-64 the `lfence` after the opening `rdtsc`, and the `mfence; lfence`
  before the closing one), and any interrupt handler or other thread the CPU runs inside the
  window, such as the kernel's periodic timer tick in a long window. A window at more than one
  CPU, and one that idles, count as the paragraphs above say.
- **On hardware, x86-64.** The read is `mfence; lfence; rdtsc; lfence`. `mfence; lfence` holds
  `rdtsc` until every earlier instruction has completed and every earlier load and store is
  globally visible. The last `lfence` holds every later instruction until `rdtsc` has read the
  counter. A window therefore covers all of its region's execution, its stores' drain included,
  and none of what precedes or follows it, plus the cost of the fences, as the Intel SDM's `RDTSC`
  entry gives. AMD's processors give it where `lfence` is dispatch-serializing, which AMD's
  guidance on `lfence` documents per processor family, with the `DE_CFG` bit that makes it so
  where it is not by default.
- **On hardware, riscv64.** `csrr cycle` returns the hart's cycle count at the point where the hart
  executes it, and two reads on one hart are ordered with each other. RISC-V defines no fence that
  orders a counter read with the execution of other instructions. An in-order hart reads in program
  order. An out-of-order hart may overlap a small window's edges with the work around it, so a
  window shorter than its pipeline's depth measures the region only to within that overlap.

A window whose thread may run on another CPU between its two reads, as in a window row
([shared/bench/README.md § Window rows](../shared/bench/README.md#window-rows)), takes
both reads on the CPU it measures on, since riscv64 keeps no two harts' counters in step. Their
difference then measures the window only while that CPU's counter advanced throughout, whatever
ran where:

- **Under icount**, on both architectures, the counter follows the clock the vCPUs share, so the
  difference counts what every vCPU retired in the window, as at more than one CPU above, and
  the host's time while every vCPU idled.
- **On hardware, x86-64**, the invariant TSC advances at a constant rate in every C-state, so the
  difference is the window's reference cycles.
- **On hardware, riscv64**, `cycle` counts the hart's own cycles, whatever thread it runs, and
  whether it advances while the hart waits in `wfi` is the implementation's choice.

Such a window therefore counts only when both reads ran on the measuring CPU and that CPU did not
halt between them, or its counter ran through the halt: a row whose pinned reader blocks in the
window (`ubench.pipeline`) checks each window in which that CPU halted against the kernel's elapsed
microseconds and leaves out one whose counter did not count them ([shared/bench/README.md § Window
rate check](../shared/bench/README.md#window-rate-check)). A row whose reads a thread pinned to that
CPU takes has the first by its pin. A row whose measured thread takes them, with no affinity between
them, takes the opening read while still pinned and closes its idle-halt span right after the
closing read: the close fails on another CPU than the span's open, and otherwise returns the halts
between them. The one move the span does not see is a move onto the measuring CPU in the few
instructions between the closing read and the close, which takes a preemption and a pull there.
fsbench's window rows run at more than one CPU, so their counts are reported, not gated (below);
`ubench.pipeline`'s line at one CPU, whose threads share the CPU so that its window does not idle,
gates as any other.

Every sample therefore includes the cost of the reads themselves: their instructions on the
region's side under icount, and on hardware the cycles of those instructions and of the fences.
The `empty_window` benchmark of each suite, `ktest.empty_window` and `ubench.empty_window`,
measures that offset as two reads with nothing between them, in both modes. A line's p50 includes
the offset its suite's `empty_window` line reports in the same mode. No tool subtracts it: a
reader who wants the region's cost alone subtracts it, which under icount leaves exactly the
region's instructions only for a window on one CPU that does not idle and that no interrupt or
other thread enters.

Icount counts instructions, not time: a change that costs cycles without instructions (a cache miss,
a TLB flush, a contended line) does not move them. A demand fault's time also follows the frames it
draws: its zero costs two to four times the cycles on frames the cache no longer holds as on frames
memmgr has just freed, so ubench's fault rows each start from a stated frame state
([ubench § Benchmarks](../services/ubench/README.md#benchmarks)). Time is measured in host mode,
on the reference host: the release build's bench-only ktest image and its ubench boot, each booted
under KVM at 4
CPUs with `--timing` under the exclusive grant (`cargo xtask run --arch x86_64 --cpus 4 --runs 5
--timing --save-logs <dir>/ktest`, the ubench boot with `--display framebuffer` and `--save-logs
<dir>/ubench`, since both name their logs by architecture, CPU count and run), and `cargo xtask
bench-check --mode host <dir>/ktest/*.log <dir>/ubench/*.log`, which reports each measurement's
lowest p50 against its baseline under `xtask/baselines/bench/host/x86_64/` and its band in `BANDS`
there. A host-mode time is taken only while the reference host's kernel keeps time on the TSC
(`REFERENCE_CLOCKSOURCE`, `xtask/src/host_lock.rs`): once its clocksource watchdog marks the TSC
unstable and moves to another clocksource, KVM keeps no stable guest TSC, and until the host
reboots the cross-CPU wake and demand-fault times read that state, by 25% to 25 times. So a
`--timing` boot is refused on another clocksource, each saved log's trailer records the host's
clocksource, and `bench-check --mode host` and `bench-baseline --host` refuse a log that records
another or none. The watchdog can mark the TSC again in any boot of the host, since its kernel
command line does not exempt the TSC from it. Host mode gates nothing: no CI runner is the
reference host, and the time one session reads bounds no other host's, so its report is evidence
that a PR's body accounts for, not a check its CI run makes. riscv64 has no host mode: the
reference host has no riscv64 KVM and no riscv64 hardware.

The reference host is itself a KVM guest, so its CPUs cannot be pinned to cores from inside it, and
they run slower as more of them are busy, whatever the guest runs: on demand-fault stages that touch
no data another CPU writes, with the guest unchanged, 8 busy host CPUs slowed them by 7 to 8%
against 4, and 12 by 11% (#2081). A vCPU that does not halt keeps one host CPU busy, so a host-mode
comparison of lines measured with different numbers of busy vCPUs, such as a row's variants at
different thread or process counts (`ubench.fault_scaling threads=`, `ubench.fault_rate procs=`) or
one row at different CPU counts, includes that slowdown beside what the measured threads cost each
other in the guest. The slowdown is a property of the reference host, not of the system's code.

A host-mode line can also read several times high in one boot for causes below the reference host:
in one set of boots (#2301), `ubench.tlb_reach mib=256` read a p50 of 1562301 cycles in one boot
against about 196000 in the boots beside it, and `mib=4` 1.9 times high in the same boot, with the
guest's mappings and the host's huge-page backing the same in every boot. Such a cause adds time and
never takes it away, so the report's figure for a measurement is its lowest p50 over the boots, and
a slow boot does not move it. `bench-check --mode host` prints a `WARNING:` line for each
measurement whose highest p50 over the runs is more than twice its lowest, naming the measurement,
both values and the run of each. It tells the reader that a boot read the line high, which neither
that boot's log nor the report's lowest p50 shows; in a set most of whose boots read high, the
lowest may come from the one boot that did not. The warning gates nothing and asks nothing of a PR,
as host mode gates nothing.

A PR states a performance purpose when its body states that its purpose is to make a benchmarked
path faster, or rests a claim on the time a benchmark measures. Such a PR, unless its changes
outside Markdown are all inert, owes the host-mode runs above, 5 of each boot, at a head that covers
the merge head (Coverage tiers, When the runs are owed), and a `bench-check --mode host` of their
logs, which records it for the body's runs report. Each measurement whose verdict is not `ok` is
accounted for in the body: one with no baseline or no band (`NEW`, `NO-BAND`), or one the PR moved
on purpose, has its baseline, and its band if it had none, written from those logs (`cargo xtask
bench-baseline --host --bands`), with the reason. For a measurement the PR did not mean to move, the
PR boots its merge base the same way under the same grant and reports both sets, so that a drift of
the stored baseline since it was taken is told apart from the PR's own change. The command rewrites
a baseline file whole, so every file it rewrites stands as written, and the body names each
measurement in it that the PR did not mean to move, with both sets. The bands and the baselines are
calibrated together, from 10 runs of each boot (`cargo xtask bench-baseline --host --all --bands`),
and again when the reference host, its kernel or its QEMU changes, as `bench-check`'s `WARNING:`
lines on the baselines' `ENV` show.

Any other PR owes no host-mode run before it merges. When one changes code on a benchmarked kernel
or IPC path in a way that can cost time (a lock, a fence, a TLB or page-table-root operation, a
context switch, a fault, an allocation), whoever coordinates the work makes the host-mode runs, 5 of
each boot, on `master` after the merge, when the host is free: one set for the merges since the last
set. A measurement slower than its band is recorded as an Issue that names the set and those
merges. The set and that Issue hold no merge and no release, and when the host's clocksource is not
`tsc` the set waits for the host's next reboot, which nobody is asked for.

The bound on the cost confinement adds to a block transfer
([device-management.md](device-management.md#dma-authorisation) § DMA Authorisation) is measured
on the release build with the bench tier and ubench staged, as the `bench` cell boots them, in two
sets of 5 ubench boots per mode at one head, back to back under one exclusive timing grant: one set
with the IOMMU attached and one with `--iommu absent`, on x86_64 in host mode at 4 CPUs and on
both architectures under icount at one CPU, each with `--timing`, since `fsbench.write` counts
host time under icount too. `bench-check` on each set gives each measurement's lowest p50, and
the bound compares the two sets' `fsbench.write` lines at 4 KiB and 64 KiB. An icount set's report
also fails on the four-CPU baselines no run of it measured; its table still gives the one-CPU
values. The frame-path reads of 4 KiB and 64 KiB, which reach no device, are the control: under
icount their lowest p50s differ by at most 0.05% between the sets. The count of a smaller
frame-path read can move by tens of instructions from boot to boot, with the order of earlier
host-timed events (above), so the control is those two rows alone.

```sh
# Confined transfer bound, per architecture (clean between architectures):
cargo xtask build --arch <arch> --release --ktest-bench-only
cargo xtask mkdisk --arch <arch> --harness init --ubench
# x86_64 only, host mode; once as below and once with --iommu absent:
cargo xtask run --arch x86_64 --cpus 4 --runs 5 --parallel 1 --timing \
    --display framebuffer --timeout 900 --save-logs <dir>/host-attached
# Both architectures, icount; once as below and once with --iommu absent:
cargo xtask run --arch <arch> --icount --cpus 1 --runs 5 --parallel 1 --timing \
    --display framebuffer --timeout 900 --save-logs <dir>/icount-attached
# Each set:
cargo xtask bench-check --mode host|icount --skip-suite ktest <dir>/<set>/*.log
```

### Crash reports

The crash service, crashd, is in the default service set
(`rootfs/system/config/svcmgr/services/crashd.svc`) and logs a report block for each process that
dies on a fault ([services/crashd/README.md](../services/crashd/README.md)). No harness reads the
system log from inside the guest, so `cargo xtask run --runs N --crash-reports reports|none` checks
the blocks in each boot's serial log, with the parser of the format crashd emits
([services/crashd/docs/block-format.md](../services/crashd/docs/block-format.md)): every block must
be complete and hold the fields its kind, thread, and status require. That includes a block whose
logd died with it: crashd logs nothing after a decline until procmgr has torn the declined process
down, so no line of it reaches a dying logd ([crashd Operation § Per
Fault](../services/crashd/docs/operation.md#per-fault)), and sends a block again whole when the logd
instance that took it has ended ([crashd Block Format §
Delivery](../services/crashd/docs/block-format.md#delivery)), which svctest's `logd_reserve`,
`logd_restart` and `logd_crash_block` phases make happen. Copies of a block read as one. A line
inside a stall span of the kernel's log reader, where the kernel's own output can tear it, is read
when it still ends in a marker or value, and its value is held against nothing. Otherwise it counts
as torn, and a block may lack as many lines as are torn in such spans between its markers ([crashd
Block Format § Delivery](../services/crashd/docs/block-format.md#delivery) says which lines count).
A line that is absent beyond those, or torn elsewhere, fails the check.

A block may be incomplete when a line of svctest's names its id as not checked. On a host so slow
that logd's restart outlasts crashd's bounds, or that a logd which serves takes a report's lines
more slowly than they allow, crashd gives a report up, perhaps partway. `logd_reserve`,
`logd_restart` and `logd_crash_block` log that, with the id and the times they measured
([services/svctest/README.md](../services/svctest/README.md)). Each names one
report at the most, and a log with a further such line fails. crashd sends a block's lines in order
and stops at the first the log does not take, so the block is excused its last lines alone. It fails
when it has an end marker, when a required field is absent before the last field it holds, beyond
the lines torn as above, when a value is malformed, and when its copies differ. The run's report
names each such report, whether the log holds lines of it or none.

- `--crash-reports reports` reads an svctest boot of a set that stages crashd, whose `crashd_faults`
  phase runs the `crashme` fixture
  ([services/fixtures/crashme/README.md](../services/fixtures/crashme/README.md)): the log must also
  hold one `vm` and one `exception` block of `crashme`'s main thread and one `exception` block of a
  `spawned` thread, whose fault the fixture takes while a sibling is held blocked on a fault at the
  same instruction, each tied to `crashme` through the badge logd's `reclaim:` line names, complete,
  its walk starting at its instruction pointer, matched by the kernel's `handler declined` line
  carrying the block's id, and carrying the stack pointer the kernel's register dump of that line's
  thread prints, so the block read the thread that faulted. The `vm` block's `addr`, the fault
  message's address, must also be the faulting address that dump prints (`cr2` on x86_64, `stval` on
  riscv64), so the dump names the access that faulted. Of those kernel lines, a value read inside a
  stall span, or missing where a line torn in one may have held it, is held against nothing.
- `--crash-reports none` reads a boot in which no crash service reports: the usertest boot, which
  runs no faulting fixture, and the `crash-endpoint` svctest boot, which stages no crashd. The log
  must hold no block, the check that the absent service changes nothing a fault does.

The svctest boot's crashd names `crashme` in its `CORE_DUMP` ([Gating](#gating)), so each of the
fixture's faulting deaths also leaves an ELF core in `/data/machine/crash`, which svctest's
`crashd_cores` phase checks in the guest: its machine, the faulting thread's signal, instruction
pointer and stack pointer against the page runs it holds, the illegal instruction's bytes, and the
`worker` core's threads
([services/fixtures/crashme/README.md](../services/fixtures/crashme/README.md)). Its
`crashd_live_core` phase asks crashd, through the `crashd.core` seed, for a live core of the running
fixture and checks that the fixture ran on unchanged and that the core records its threads, their
stacks and a page it marked, and none of the binary's text; asks for one of a fixture on the core
path, on an account that cannot fund a snapshot, and checks the refusal asked for none; and asks for
one that procmgr refuses after it took frames, one that procmgr refuses while it holds the fixture,
which must run again before the frames are returned, and one that crashd refuses after the capture,
for a declaration made during the request, and checks that each left svctest's charge as it was; and
asks for one on an account whose server never answers the release of the snapshot, and checks that
crashd answers ([crashd Operation § Live Core](../services/crashd/docs/operation.md#live-core)). The
phase also checks that a spawn returns with its death bridge's pages charged. A core is checked in
the boot, not in the log; `gdb` reading one is checked by hand
([services/crashd/docs/core-format.md](../services/crashd/docs/core-format.md) § Reading a Core).

The svctest boot's crashd also holds a page fault memmgr has no memory for, for up to 5000 ms
([crashd Operation § Hold](../services/crashd/docs/operation.md#hold)). The `crashd_oom_hold` phase,
which runs after `swap_commit`, fills memory down to memmgr's growth floor and has the fixture write
a page it has not touched, reading the stall from the staged crashd recipe: once the filler gives
the memory back within the stall, and the write completes after the hold; then the filler keeps it
until the holds have timed out, at least the stall after each fixture reached its page: one, in a
fill of its own, dies of the fault, reported, with no core written; and in another, one receives the
fault on a handler of its own with memmgr's code, and one has its syscall fail with
`InvalidAddress` and lives. The `crashd_hold_share` phase
has one process hold a fault in every slot and checks that another's is held and resumed all the
same. The `crashd_hold_forged` phase has a process forward a fault of its own to the crash endpoint
with each of memmgr's codes for want of memory, and checks that it is reported and not held.

The `crash_origin` phase checks blocks and cores by their process's origin: a line on a log `SEND`
past the call deadline is not sent (`std::os::seraph::log::emit_line_on`, the call crashd writes a
block's lines with); a fault of a job of an operator session leaves its block in one new slot logd
flags as a crash report's, under the session's origin, read whole from the history from
`CRASH-BEGIN` to `CRASH-END`, and a core whose name carries the session's owner; a complete block a
job writes on its own log cap (`crashme forge`) is that job's lines, in no flagged slot; once faults
of the system's have filled the 4 MiB directory, faults of the session past its share of it delete,
at each dump, what `core_file::store::evict` chooses from the names and sizes alone, the system's
cores first and then the session owner's, the system keeping a core throughout; and a process ended
by `INTERRUPT` leaves no core and no flagged slot
([services/crashd/docs/core-format.md](../services/crashd/docs/core-format.md) § Eviction).

In CI the svctest cell's `ci` boot passes `--crash-reports reports` to `cargo xtask run --runs 1`,
its `crash-endpoint` boot and the usertest cell's boot pass `--crash-reports none`. Each makes the
first or the second check on its boot's own log
([xtask/README.md](../xtask/README.md#classified-boots---runs)).

### Console whole lines

svctest's `console_whole_lines` phase, before the `logd_sinks` phases (whose stopped serial driver
leaves logd's serial sink dropping lines until it writes again), has four threads log numbered lines
between `whole-lines begin` and `whole-lines end senders=4 lines=N` for up to 3 s, while the
`program-modes relrofault` fixture faults in a loop and `capexhaust` wedges its CSpace. The guest
cannot read its own serial output, so `cargo xtask run --whole-lines <TAG>` checks a passing run's
log: between `<TAG> begin` and `<TAG> end ...` every line is one console line and each sender's
numbered lines arrive whole, in order, none missing. One span is exempt: on a loaded host the
kernel's log reader can stall, and from the kernel's report of the stall to its record of the
reader's next attach the kernel writes its lines directly, where they can tear a userspace line
([core/kernel/docs/kernel-log.md](../core/kernel/docs/kernel-log.md) § Readers). A line inside that
span that is not one console line is torn and accepted, and a numbered line torn there counts as not
seen: a sender's numbers may skip, and the end line's counts may exceed the lines seen, by no more
than the span's torn lines hold, one each. A tear, a skip or a reorder anywhere else fails, as does
a tear after a stall report with no record of the next attach. A passing run whose window a span
reached says so in a `note:` line naming the span's log lines. A run whose check fails is `FAIL`; a
`QEMU-CRASH` run is not checked. svctest's `serial_transmit` phase, right after it, writes numbered
lines to the serial driver itself between `serial-burst begin` and `serial-burst end senders=1
lines=N` while the driver's transmitter is stopped, so their bytes wait in the driver's transmit
ring until it is started again, and the same check reads them. It also requires a read to be
answered while more `SERIAL_WRITE_SENT` writes wait than the driver has service threads. svctest's
`logd_flood` phase, before the `logd_sinks` phases, logs probe lines `log-flood t=0 n=<n> len=<len>
<payload>` between `log-flood begin` and `log-flood end` while two processes flood logd, and the
same check reads them. The svctest cell's CI boot passes `--whole-lines whole-lines --whole-lines
serial-burst --whole-lines log-flood` ([docs/console-model.md](console-model.md);
[xtask/README.md](../xtask/README.md#classified-boots---runs)). It also passes `--fail-also
'logd_sinks: a debug line no default sink shows'`: svctest's `logd_sinks` phase logs that line at
debug and requires it in logd's history, and the serial sink, at its default level of info, must not
write it ([services/logd/docs/sinks.md](../services/logd/docs/sinks.md) § Settings).

The crash service cannot cover every process. init, memmgr, and procmgr are not created by procmgr,
and the debug port's virtio-console driver and crashd declare themselves undebuggable, as svctest
and the GDB stub, debug-authority holders, do in a boot that stages them; their faults leave only
the kernel's `fault unhandled` and `USERSPACE FAULT` lines. A thread that never registered with
procmgr is reported without registers or a stack walk ([crashd Operation §
Limits](../services/crashd/docs/operation.md#limits)).

### Log levels (usertest cell)

The log level of each service init spawns comes from the boot bundle's log-level configuration,
and a driver devmgr spawns and a fatfs instance vfsd spawns inherit their spawner's
([services/init/docs/bootstrap.md](../services/init/docs/bootstrap.md) § Log levels). The
committed configuration sets no level, so no default boot shows whether a level reaches its
service. CI's `usertest` cell packs a configuration setting vfsd to debug
(`services/init/log-levels-vfsd-debug.conf`, `vfsd = debug`) with its staging, sets logd's serial
sink to debug in logd's recipe, whose default of info would hide the debug lines logd writes
([services/logd/docs/sinks.md](../services/logd/docs/sinks.md) § Settings), and its own boot
requires vfsd's and fatfs's debug lines and fails on devmgr's or procmgr's. The line is appended
to the source copy of logd's recipe: the sysroot's ends in its signature trailer, after which an
appended line is signed as body and svcmgr refuses the recipe. Locally, with the usertest staging
of [Gating](#gating):

```sh
cp rootfs/system/config/svcmgr/services/logd.svc sysroot/system/config/svcmgr/services/
echo 'env = LOGD_SINK_SERIAL=level=debug' >> sysroot/system/config/svcmgr/services/logd.svc
cargo xtask mkdisk --arch <arch> --repack-only --usertest \
    --log-levels services/init/log-levels-vfsd-debug.conf
cargo xtask run --arch <arch> --runs 1 --require 'DEBUG  \[vfsd\] ' \
    --require 'DEBUG  \[fatfs\] ' --fail-also 'DEBUG  \[(devmgr|procmgr)\] '
```

### Reboot (`shutdown` case)

A reboot ends the boot that makes it, so no in-guest harness can check it, and every harness boot
ends in a power-off instead. `cargo xtask test shutdown --cause reboot [--arch]` (both arches), the
`shutdown` case's reboot boot, checks it host-side:

1. Stage the `reboot` fixture's recipe (svctest's `reboot` role, seeded with
   `pwrmgr.shutdown`) from `/system/config/svcmgr/tests/` into `/system/config/svcmgr/services/`,
   and repack the disk images in the layout they have.
2. Boot the current sysroot once with a QMP socket. The fixture logs
   `reboot fixture: requesting REBOOT` and sends pwrmgr `REBOOT`. On x86_64 pwrmgr has acpid write
   the FADT's `RESET_VALUE` to its `RESET_REG` (acpid logs `resetting, RESET_REG=`); on riscv64 it
   makes the SBI system reset call (cold reboot). Before the reset pwrmgr ends every session
   through sessiond's `END_SESSIONS`.
3. QEMU runs with `-no-reboot`, so the reset ends it. The test passes on the fixture's line,
   sessiond's `every session ended for shutdown` line and then pwrmgr's `sessions ended: ` line
   before the reset (on x86_64 before acpid's `resetting, RESET_REG=` line, which it requires too),
   a QMP `SHUTDOWN` event whose reason is `guest-reset` (a power-off gives `guest-shutdown`), and
   QEMU's own exit.
4. Remove the recipe and repack the images in that layout again, whatever the outcome.

See [xtask/README.md § The `shutdown` case](../xtask/README.md#the-shutdown-case) for the command.
In CI it is the first boot of the `shutdown` case, which each `usertest` cell runs (both arches,
both profiles), on the default boot the cell's `cargo xtask mkdisk` restored.

### Power button (`shutdown` case)

A press of the power button comes from outside the guest, so no in-guest harness can make one.
`cargo xtask test shutdown --cause power-button` checks one before a sleep, one that ends a sleep
and one on a running machine host-side, in one boot. It is x86_64 only: QEMU's riscv64 `virt`
machine has a hardware-reduced ACPI with no fixed power button and takes no wake request from the
host. There the rules for a press are covered by the host tests of pwrmgr's and acpid's libraries,
which `cargo xtask test` runs for both architectures. The boot:

1. Stage the `suspend-press` recipe (svctest's `suspend` role, seeded with `pwrmgr.suspend`) and
   boot the current sysroot as a machine that can sleep, with a QMP socket and QEMU's gdbstub. The
   role asks pwrmgr for two sleeps without a delay, one after another, and logs each answer. The
   recipe is removed again and the images repacked, whatever the outcome.
2. **A press before the sleep.** The host sets a hardware breakpoint on the devmgr function of the
   last step before a sleep, at the image bias procmgr logs for devmgr, once the role has logged
   `suspend fixture: the first request follows`. While the machine is stopped there the host sends
   QMP `system_powerdown`, which on q35 sets `PWRBTN_STS` in the PM1 event block and raises the SCI.
   The role must be answered `INTERRUPTED`.
3. **A press that wakes.** Once QEMU reports the machine asleep in the second request, the host
   sends QMP `system_wakeup`, which wakes it with the button's status set, as a press does. The role
   must be answered `SUCCESS`, which pwrmgr sends once a press shuts the machine down again, and no
   `power button: shutting down` line may have come.
4. **A press on the running machine.** `system_powerdown` again. acpid's event thread finds the
   press, which acpid logs as `power button pressed`; pwrmgr, waiting in acpid's `WAIT_EVENT`, logs
   `power button: shutting down`, ends every session through sessiond's `END_SESSIONS` (sessiond
   logs `every session ended for shutdown`, pwrmgr `sessions ended: `) and powers off through
   acpid's `SLEEP(5)` (acpid logs `sleep: entering S5, PM1a_CNT=`).
5. The test passes on those lines, a QMP `SHUTDOWN` event whose reason is `guest-shutdown`, and
   QEMU's own exit. pwrmgr's `power button: shutting down`, sessiond's line, pwrmgr's `sessions
   ended: ` and acpid's sleep line must come in that order; acpid's press line may come anywhere
   before its sleep line, since acpid logs it while pwrmgr already runs the shutdown.

See [xtask/README.md § The `shutdown` case](../xtask/README.md#the-shutdown-case) for the
command and [services/acpid/README.md](../services/acpid/README.md) § Events for the event path.
Same boot requirements as the `terminal` case (default boot set, terminal autostarted). In CI it is
the `shutdown` case's second boot in the x86_64 `usertest` cells, after the reboot boot.

### Failed wake (`shutdown` case)

A machine whose devices do not come back after a sleep powers off
([power-management.md](power-management.md) § Failure after the wake). `cargo xtask test shutdown
--cause wake-devmgr [--arch]` (both arches) makes that happen from outside the guest:

1. Stage the `suspend-alarm` recipe (svctest's `suspend` role, asking for one sleep of 5 s) and boot
   the current sysroot as a machine that can sleep, with a QMP socket and QEMU's gdbstub.
2. Set a hardware breakpoint on the devmgr function of the first step after a wake, before the
   machine sleeps; QEMU keeps it across the sleep. The clock's alarm wakes the machine, and at the
   stop the host wedges devmgr in a loop with no exit, as the `memmgr-loop` boot wedges memmgr
   (below). devmgr lives and answers nothing, and no driver is resumed, so the disk and the serial
   console stay down.
3. The test passes on a QMP `SHUTDOWN` event whose reason is `guest-shutdown`, 175 to 240 s after
   the wedge, and QEMU's own exit. It asks for no line of the guest's, since none can reach the
   console.

pwrmgr waits 180 s for one step (`STEP_BOUND_MS`), so a power-off before 175 s is another's and
fails the boot. devmgr is not killed, since the death of a critical service powers the machine off
by itself (Core death below), whatever pwrmgr makes of the step. A devmgr that answers
`NO_INTERRUPT_ROUTE` takes the same path in pwrmgr at once, which its library's host tests cover. In
CI it is the `shutdown` case's boot after the power-button one, or after the reboot one on riscv64.

### System sleep (svctest cells)

svctest's `system_sleep` phase puts the machine to sleep through pwrmgr's `SUSPEND` and has the
real-time clock's alarm wake it. Every driver must serve again, no file may lose a byte, and pages
of a process that were on the swap disk before the sleep must be there after it and read back
intact ([services/svctest/README.md](../services/svctest/README.md), its paragraph on
`system_sleep`). CI's svctest cells boot it on both architectures, with `--suspend`, on the default
OVMF on x86_64. What a pass proves differs
([power-management.md](power-management.md) § What the Tests Prove):

- **x86_64.** QEMU resets every CPU and every device, so the pass proves that each was restored. The
  phase requires the VT-d driver's lines that it set its units and their interrupt remapping table
  up anew, and no interrupt refused for want of a remapping entry.
- **riscv64.** The pass proves the kernel's path, the wake by the clock's interrupt and the order of
  the device phase alone: OpenSBI's test device powers nothing down, so no device had lost its
  state. The phase requires the IOMMU driver's line that it set its units up anew, as that driver
  does after every sleep, so the line shows the path taken and not that the units had lost
  anything.

The phase cannot be run by itself: `cargo xtask test` has no case for it, and its failure ends the
svctest boot it is in.

### Refused sleep (svctest cells)

svctest's `system_sleep_abort` phase has a sleep refused at its last step, by the same cause on both
architectures, and checks that every device resumed. It suspends acpid, which pwrmgr asks last
before the kernel's sleep call, asks pwrmgr for a sleep of 1 s, and lets acpid go on once the
clock's alarm has passed. The alarm's line then owes an acknowledgement, so the kernel refuses the
call ([power-management.md](power-management.md) § An event that arrives before the sleep) and
pwrmgr must answer `INTERRUPTED`. Every driver withdrawn must serve again, the block and clock
drivers must answer on the capabilities from before, no file may lose a byte, and the IOMMU driver
must be the one from before, which the way back leaves alone. No machine sleeps, so the pass proves
the same on both architectures: the way back from the last moment before the sleep.

It runs in the same boots as `system_sleep`, right before it, and cannot be run by itself either.
The refusal a press of the power button causes is x86_64's alone
([Power button](#power-button-shutdown-case)).

### Core death (`shutdown` case)

The death of a core service, or the permanent death of a critical one, powers the system off
([supervision.md § Core Set and System Death](supervision.md#core-set-and-system-death)). No
service carries a hook that could make it die, so `cargo xtask test shutdown --cause
<cause>[,<cause>...] [--arch]` (both arches; the causes memmgr, procmgr, procmgr-reaper, svcmgr,
devmgr, vfsd and logd) kills each one from outside the guest, one boot per cause, by moving one of
its threads to program counter 0, which no process maps; the thread's instruction fetch faults, and
the fault is terminal. Two more causes, memmgr-loop and memmgr-deadlock, wedge memmgr instead
(below). Two routes reach the thread:

- **The GDB stub service**, for the services procmgr creates: svcmgr, devmgr, vfsd and logd. The
  command stages the stub naming the target, as `run --debug-target` stages it, and boots with the
  debug port. Once the stub logs its attach, the host connects over the port, moves the target's
  main thread and detaches, which gives the target its crash bindings back, and the thread runs
  into the fault. A main thread blocked in an IPC call takes the stub's stop only at the call's
  return, so the host reads its program counter again until the stub holds it. svcmgr is killed
  at the attach, while the boot waits on it. devmgr and vfsd are released at the attach and held
  again once the terminal's READY line and svcmgr's reconciliation line have appeared, as
  supervised services. logd is killed at the attach, as svcmgr is, which can fall before logd asks
  svcmgr for its bootstrap round, a death svcmgr routes as any other ([Restart Protocol § Death
  detection](../services/svcmgr/docs/restart-protocol.md#death-detection)). When init-logd's
  `handover complete; init-logd thread exiting` line has not appeared before the first kill,
  whether the first instance died before its bootstrap request or after it (before its release),
  the check requires it after the first restart, since no instance released init-logd and the
  restarted one must. logd restarts, so it
  is killed again after each `service restarted: logd` line, through the stub's attach to the new
  instance, four times in all: the fourth death finds svcmgr's restart budget (three per 60 s
  window) spent and is permanent. The stub's
  lines reach the serial line through logd once logd has taken the log over from init, so a stub
  holding logd cannot log its attach: for logd the host connects once svcmgr's
  `launching logd` line has appeared, and the stub answers its first request once it
  holds logd.
- **QEMU's own gdbstub**, for memmgr and procmgr, which init creates with raw syscalls, so no
  debugger can attach to them. Once the terminal's READY line and pwrmgr's `core-death power-off
  armed` line have appeared, the host sets a hardware breakpoint on a function of the target's
  binary, at the image bias init logs for it plus the function's address in the binary's symbol
  table, read from the symbols store's file of its build id
  ([docs/build-system.md](build-system.md#symbols-store) § Symbols Store), and types `hello` at the
  shell over the serial line, whose spawn and reap run it: `memmgr::admit` (a memmgr receive thread
  other than the main one, in an allocation's admission; the kill takes only a stop whose stack
  pointer lies in memmgr's receive-thread zone, which holds every receive thread's stack but the
  main one's, so the boot has at least 2 CPUs, and the shell runs `hello` up to 8 times until such
  a stop), `procmgr::app_create::handle_create_from_app` (a procmgr request worker, in the create
  from the command's app), and `procmgr::endings::reap_dead` (procmgr's reaper, a thread other than
  its main thread, in the reap). On each stop it checks that the program counter is the function's
  and the code there is the binary's, since another process can run code at the same address, moves
  that CPU's program counter, removes the breakpoint, and resumes the VM.

A memmgr that is alive and serves nothing is system death too, which the run limit on each of its
threads detects ([supervision.md § Core Set and System
Death](supervision.md#core-set-and-system-death)). The causes `memmgr-loop` and `memmgr-deadlock`
wedge memmgr through QEMU's gdbstub, at the breakpoint on `memmgr::admit` that memmgr's kill uses,
which runs under memmgr's ledger lock, but taking a stop on any memmgr thread, the main one
included, so a boot of 1 CPU has one. `memmgr-loop` writes a jump to itself (`jmp .` on x86-64, `j
.` on riscv64) at the stopped program counter, so that thread runs in place for ever holding the
lock. `memmgr-deadlock` adds one to the ticket dispenser of the lock's exclusive side, at the
address of `memmgr::LEDGER` in the binary's symbol table, so every later exclusive taker spins in
the lock's own code for ever, waiting for a ticket no thread holds; a shared taker still passes, but
the first request or fault that takes the lock exclusively wedges its thread. Either way a memmgr
thread runs without blocking or yielding until its run limit faults it, and its end is memmgr's
death. The image carries nothing of either: the wedge is a write the host makes.

A boot passes when, after the kill, QMP's `SHUTDOWN` event gives reason `guest-shutdown` and QEMU
exits on its own within two minutes; a wedge boot passes only when the event comes at least 4 s
after the wedge, a second under memmgr's 5 s run limit for what the wedged thread had counted
before it and for the guest's clock running apart from the host's, so a fault the wedge itself
made at once does not pass for the run limit. The paths it covers are pwrmgr's core-death power-off
for memmgr, procmgr and svcmgr (the core-death queue, and the address-space observer for a procmgr
thread other than the main one; [supervision.md § Observing the Core
Set](supervision.md#observing-the-core-set)), and svcmgr's `critical service unrecoverable` shutdown
through the actuator for devmgr, vfsd and logd. See [xtask/README.md § The `shutdown`
case](../xtask/README.md#the-shutdown-case) for the command. Same boot requirements as the
`terminal` case (default boot set, terminal autostarted). In CI they run as the `shutdown` case's
boots after the reboot boot (after the power-button boot on x86_64) inside each `usertest` cell
(both arches, both profiles).

### Hardware-reduced power-off

On a hardware-reduced x86-64 platform, whose FADT sets `HW_REDUCED_ACPI` and has no `PM1a_CNT`,
acpid's `SLEEP(5)` and pwrmgr's core-death power-off write the FADT's `SLEEP_CONTROL_REG`
([acpid § Power requests](../services/acpid/README.md#power-requests);
[supervision.md § Core Set and System Death](supervision.md#core-set-and-system-death)). No QEMU
machine boots the system on such a platform. QEMU's one hardware-reduced x86-64 machine,
`microvm` with `acpi=on`, decodes no port 0x61, so the 8254 gate the kernel measures its clock
through, where CPUID leaf 0x15 gives no TSC rate, reads all-ones and the 8254 gives no rate; it
publishes no MCFG, so devmgr finds no ECAM window; and the boot loader's `Mmio` apertures do not
cover the ECAM window its DSDT names. So the platform is tested by this procedure, on a machine
that meets the system's requirements, a TSC rate source among them (CPUID leaf 0x15, or else the
8254 PIT; [platform-requirements.md § Required](platform-requirements.md#required)), and
publishes an MCFG ([services/devmgr/docs/pci-enumeration.md § ECAM Configuration
Space](../services/devmgr/docs/pci-enumeration.md#ecam-configuration-space)):

1. Build the x86-64 sysroot, stage the svctest recipe as § Gating describes (the test class files
   too), repack `disk.img`, write it to a boot device of the machine, and read the log on its
   serial line.
2. Boot it. The log shows acpid's `SLEEP_CONTROL_REG: port ...` or `SLEEP_CONTROL_REG: memory ...`
   line, its `sleep: S5 query answered, register=SLEEP_CONTROL_REG.io ...` line, and pwrmgr's
   `core-death power-off armed`.
3. svctest ends with `ALL TESTS PASSED` or, without the QEMU test devices, which no machine has,
   `SOME TESTS FAILED`; either way it sends `SHUTDOWN`. The log shows acpid's
   `sleep: entering S5, SLEEP_CONTROL_REG=...` line, and the machine powers off.

The procedure passes when all three hold. The core-death write itself, pwrmgr's store to
`SLEEP_CONTROL_REG`, is not run: no route kills a core member on real hardware, since no core
service carries a hook that could make it die (§ Core death), and the `shutdown` case's death boots
run on q35. Host tests cover what the write depends on: devmgr's sleep registers read from a
hardware-reduced FADT (`shared/firmware-tables`), the value written
(`ipc::acpid_labels::sleep_control_value`), acpid's writes (`acpid::power`) and pwrmgr's reading of
the `QUERY_SLEEP` answer (`pwrmgr::power_off`).

### Debug port (`debug-port` case)

The debug port, the byte transport a debugger stub speaks to a host debugger over, is a
`virtio-console` device that a launch attaches only with `--debug-port`, and whose host end QEMU
serves as a TCP port
([services/drivers/virtio/console/README.md](../services/drivers/virtio/console/README.md)).
No guest-side check can show that bytes cross it, since its far end is the host.
`cargo xtask test debug-port [--arch] [--port]` (both arches) checks the transport host-side in
the case's first boot:

1. Stage the [`debug-echo`](../services/fixtures/debug-echo/README.md) fixture's recipe from
   `/system/config/svcmgr/tests/` into `/system/config/svcmgr/services/`, and repack the disk images
   in the layout they have.
2. Boot the current sysroot once with the debug port, and wait for the fixture's
   `READY on the debug port` line on the serial stream.
3. Connect to the port and drive one GDB remote serial protocol exchange, framed at both ends by
   `shared/gdb-rsp`: `qSupported` and `?` in acknowledged mode, a packet with a bad checksum, which
   must be refused with `-`, the interrupt byte, `QStartNoAckMode`, then in no-ack mode a binary
   echo of every byte value through the escapes and a packet past the fixture's buffer, which must
   be refused with `E02`.
4. On the same connection, restart the port's driver under the fixture: kill the
   `virtio-console` driver through QEMU's gdbstub, which the boot attaches, at a hardware
   breakpoint in the function it runs on each of the fixture's reads, its bias taken from
   procmgr's `spawn image bias=0x… (/system/services/drivers/virtio-console)` line (the driver
   declares itself undebuggable, so no guest debugger reaches it); wait for the fixture's
   `debug port driver at ordinal 1` line once devmgr has restarted the driver at the class's next
   ordinal ([services/devmgr/docs/responsibilities.md](../services/devmgr/docs/responsibilities.md)
   § Driver Restart); then echo through the restarted driver.
5. Kill QEMU, remove the recipe, and repack the images in that layout again, whatever the
   outcome.

The host computes the verdict and kills QEMU, as for the `terminal` case; the fixture invokes no
shutdown. See [xtask/README.md § The `debug-port` case](../xtask/README.md#the-debug-port-case)
for the command. No canonical CI cell attaches the debug port, so the boot is the `debug-port`
device cell of the local and release host runs (Coverage tiers below).

### Signature refusals (`signing` case)

Every verifier of [signing.md](signing.md) § Which Stage Verifies What refuses an object that
does not verify, and a refusal path no boot takes is not shown to work. `cargo xtask test signing
[--arch] [--release]` (both arches) boots the current sysroot sixteen times from disk images that
carry objects no build makes, written in place of the sysroot's files at pack time, so the
sysroot itself is never changed:

1. `kernel`: the kernel with a body byte flipped. The bootloader refuses it,
   `Failed(BodyHash)`.
2. `bundle`: the bundle's `/system/services/drivers/virtio-blk` entry with a body byte flipped. The
   bootloader refuses it, `Failed(BodyHash)`.
3. `bundle-added`: the bundle with `/system/services/drivers/serial` added, validly signed under its
   install path in the driver and boot-module roles as a boot-bundle driver is, the bundle's index
   as it was, which does not name it. The bootloader refuses the bundle before it verifies that
   entry.
4. `bundle-mixed`: the bundle's `/system/services/drivers/virtio-blk` entry validly signed, in the
   same roles and under the same name, over its body with one byte appended, the bundle's index as
   it was. The bootloader refuses the entry, whose body is not the one the index names.
5. `policy-missing`: the bundle without its boot-time policy entry,
   `/system/config/boot/policy.conf`. The bundle's index is signed again without that line. The
   bootloader refuses the bundle, naming the entry it lacks.
6. `revoked`: a bootloader built under the build's trust store with the intermediate of the
   signing key's chain revoked, or the signing key when an identity a deployer provides has no
   intermediate. It refuses the kernel, `Failed(Revoked)`.
7. `rootfs`: `/system/services/timed` with a body byte flipped, `/system/services/pwrmgr` signed
   with the data role alone, and `/system/services/crashd` signed by a key no anchor holds. procmgr
   refuses each (`Failed(BodyHash)`, `Failed(Role)`, `Untrusted`) and svcmgr reports each refused
   launch. The kernel and `/system/services/terminal` each carry a record of that key before their
   own, which the bootloader and procmgr skip, and the boot reaches the terminal's READY line. Two
   drivers of `/system/services/drivers/` that devmgr creates from no file of the directory are
   replaced too: `virtio-console`, whose device the launch does not attach, with a byte of its
   declaration note flipped, and the directory's copy of `virtio-blk`, whose one device, the boot
   disk, the boot pass binds from its boot module, unsigned. procmgr refuses each at devmgr's
   verified read (`Failed(BodyHash)`, `Parse(Magic)`). The directory's index, validly signed, does
   not name one driver whose device the launch does not attach (`tpm` on x86-64, `framebuffer` on
   riscv64) and names a `removed` driver the directory lacks, and the directory's copy of the IOMMU
   driver (`iommu-vtd`, `iommu-riscv`), which the boot pass binds from its boot module, is validly
   signed over another body than the index's: devmgr reports the driver it does not read, the one
   the directory lacks, and the body it refuses. On riscv64 the platform description table
   `/system/config/devmgr/platform/qemu-virt.platform` also has a body byte flipped: procmgr refuses
   devmgr's verified read of it, `Failed(BodyHash)`, and devmgr passes it over and adds no
   platform-table record.
8. `configuration`: a bootloader built under the build's trust store with two more anchors, one
   trusted for every role but configuration and one for configuration alone, and, in
   `/system/config/svcmgr/services/`, `timed.svc` with a body byte flipped, `pwrmgr.svc` unsigned,
   `crashd.svc` signed by the first anchor's key, and `oomd.svc` by the second's, which signs
   `/system/services/oomd` as a service too; `logdisk.svc` signed by the build's key in
   machine-configuration and `acpid.svc` in boot-configuration; `entropyd.svc` validly signed over a
   body other than the one the index holds, as an older signed copy is; the directory's index,
   validly signed, names a `removed.svc` the directory lacks and omits the `swapd.svc` it holds; and
   `/system/config/devmgr/classes/rtc.class` has a body byte flipped. procmgr refuses each
   configuration file at svcmgr's verified read (`Failed(BodyHash)`, `Parse(Magic)`,
   `Failed(KeyUsage)`, `Failed(Role)`) and svcmgr reports it passed over; svcmgr refuses
   `entropyd.svc`, whose body does not match its index line; procmgr refuses the service
   `oomd.svc`'s anchor signs (`Failed(KeyUsage)`); svcmgr reports the file the index names but the
   directory lacks, and the file it does not name; the boot reaches the terminal's READY line.
9. `policy-key`: the `configuration` boot's bootloader, and the bundle's policy entry signed in
   the configuration role by the key its store trusts for every role but configuration. The
   bootloader refuses the entry, `Failed(KeyUsage)`.
10. `policy-role`: the bundle's policy entry signed by the build's key in machine-configuration
    alone, and the bundle's index signed again. The bootloader refuses the entry, `Failed(Role)`.
11. `floor-roles`: the bundle's policy entry signed by the build's key in boot-configuration alone,
    at security version 1, below the build's floor, and the bundle's index signed again; and
    `/system/services/timed` signed in its roles at that version. The floor binds the release-line
    roles alone ([signing.md](signing.md) § Rollback Floor), so the bootloader takes the policy, and
    procmgr refuses the service (`Failed(SecurityFloor)`), svcmgr reports the refused launch, and
    the boot reaches the terminal's READY line.
12. `index`: the indexes of `/system/config/svcmgr/services/`, `/system/config/devmgr/classes/` and
   `/system/services/drivers/` each with a body byte flipped. procmgr refuses each
   (`Failed(BodyHash)`), svcmgr reports that it read no recipe and configured no class, devmgr that
   it read no driver of the directory, and svcmgr reports every service init registered as one
   without a definition.
13. `chain`: a bootloader built under the build's trust store with a chain root added, an anchor of
   every role that may certify, and one of the two intermediates it certifies revoked. The kernel
   and `/system/services/terminal` each carry one record alone, of a signing key the root certifies
   through the other intermediate, a three-key chain of a version-3 and a version-2 certificate,
   which the bootloader and procmgr accept, and the boot reaches the terminal's READY line. procmgr
   refuses `/system/services/timed` signed through the revoked intermediate (`Failed(Revoked)`),
   `/system/services/pwrmgr` signed by the root with no certificate (`Failed(SignerCertifies)`),
   `/system/services/crashd` signed by the intermediate under its own certificate
   (`Parse(CertificateCertify)`), `/system/services/oomd` under a certificate another key issued
   (`Failed(IssuerMismatch)`), and `/system/services/swapd` under a certificate with an identifier
   prefix and roles other than app (`Failed(Prefix)`), and svcmgr reports each refused launch.
14. `prefix-module`: the `chain` boot's bootloader, and the bundle's
    `/system/services/drivers/virtio-blk` entry signed in its roles under the certificate with a
    prefix. The bootloader refuses the entry, `Failed(Prefix)`.
15. `policy-boot-role`: sessiond's image policy, `/system/config/sessiond/policy.conf`, signed by
    the build's key in boot-configuration alone, not the configuration role sessiond reads it in.
    procmgr refuses it at sessiond's verified read (`Failed(Role)`), sessiond reports that no
    interface opens a profile, the terminal reports its open of the console profile refused, and the
    boot reaches the terminal's READY line.
16. `policy-machine-role`: as `policy-boot-role`, the image policy signed in
    machine-configuration alone.

A boot passes when every line it owes appears, and fails on any other refusal or fatal line, or at
its deadline. The images are packed again from the sysroot afterwards, whatever the outcome. See
[xtask/README.md § The `signing` case](../xtask/README.md#the-signing-case) for the lines, the
deadlines and the logs. CI runs it in each usertest cell, in the cell's profile.

The case boots no app. procmgr's refusals of an app's seal and of the files it names, at
`READ_APP_FILE` and `CREATE_FROM_APP`, are shown by svctest's `procmgr_app_read` and
`procmgr_app_create` phases, which read and create each refusal fixture of the fixtures test set
and check the code procmgr answers; `procmgr_app_create` also creates an agent through
`CREATE_UNSEALED` from an entry whose seal carries `runs-unsealed`
([services/svctest/README.md](../services/svctest/README.md) § Fixtures; § Harnesses in sessions
above).

### Required DMA confinement (`dma-confinement` case)

With the boot policy's `dma-confinement = required`, devmgr gives no driver to a DMA-capable
device no IOMMU unit confines ([device-management.md](device-management.md) § Required DMA
Confinement), which only a boot whose bundle carries that policy shows. `cargo xtask test
dma-confinement [--arch]` (both arches) boots the current sysroot twice, its bundle carrying in
place of the sysroot's policy one that sets `dma-confinement = required`, signed in the
configuration role by the build's key:

1. `absent`: a machine with no IOMMU (`--iommu absent`). devmgr logs that no DMA-capable device
   is given a driver, and refuses each such device's driver, naming the device and the setting;
   with no block device, vfsd mounts no root and the boot stops.
2. `attached`: the default machine, every `virtio-pci` device behind the IOMMU. devmgr refuses no
   device, and the boot reaches the terminal's READY line.

A boot passes when every line it owes appears, and fails on a refusal it does not owe, a DMA
refusal among them, a fatal line, or its deadline. A device that no unit translates beside one that
a unit does, and an IOMMU driver not ready within the settle bound or dead, take the same refusal,
which devmgr's host tests show (`firmware::dma::admits`), since no QEMU machine presents them.
See [xtask/README.md § The `dma-confinement` case](../xtask/README.md#the-dma-confinement-case)
for the lines and the logs. CI runs it in each usertest cell.

### Rollback floor (`rollback` case)

The bootloader keeps the machine's security floor in a boot-services-only UEFI variable
([signing.md](signing.md) § Rollback Floor), which only a boot after another on the same variable
store can show. `cargo xtask test rollback [--arch] [--release]` (both arches) boots the current
sysroot three times on one store, a copy of the firmware's template kept across the three boots,
with the build's trust store floor `F`:

1. `first`: the sysroot's images. The bootloader finds no floor and writes `F`.
2. `raised`: a bootloader built under the build's trust store with the floor `F + 1`, with the
   kernel and every bundle entry signed again at security version `F + 1`. It finds `F` and
   raises the floor to `F + 1`.
3. `older`: the sysroot's images again. The bootloader finds `F + 1` above its store's `F` and
   refuses itself.

A boot passes when every line it owes appears; a boot after a failed one is not made. A firmware
that refuses the write is covered by the bootloader's host tests, since no QEMU firmware refuses
it on demand. See [xtask/README.md § The `rollback` case](../xtask/README.md#the-rollback-case)
for the lines and the logs. CI runs it in each usertest cell, in the cell's profile.

### Root enrolment (`enrolment` case)

The bootloader keeps an enrolled trust store in a boot-services-only UEFI variable, holding the
boot chain's lock and the pins of its roots, whose keys it keeps in key files on the ESP, and
changes it by the trust requests it finds there ([signing.md](signing.md) § Trust Store), which
only boots after one another on the same variable store can show. `cargo xtask test enrolment
[--arch]` (both arches) boots the current sysroot twenty-three times on one store, a copy of the
firmware's template given an enrolled store of version 1 holding `G`'s root and kept across the
twenty-three boots, with four local identities `G`, `E`, `F` and `H` whose roots the build's store
does not trust:

1. `migrated`: no request. The bootloader migrates the store to version 2 once every object has
   verified, writing `G`'s key file.
2. `restored`: `G`'s key file missing, so `G` is unusable, and an unsigned request carrying `G`'s
   key alone, which restores the key file with no one asked.
3. `signed`: a request adding `E`'s root, signed for enrolment by the build's identity. The
   bootloader applies it with no one present and boots with `E`'s root enrolled.
4. `unanswered`: an unsigned request adding `F`'s root as the machine's local root. The
   bootloader shows it and asks the console; no answer comes, and it refuses the request after 60
   seconds and boots.
5. `confirmed`: the same request, answered `yes` at the console. The bootloader applies it.
6. `commit-refused`: an unsigned request revoking the build's roots, with the sysroot's images. The
   kernel would not verify under the store it gives, so the bootloader refuses it before asking.
7. `machine-local`: a signed request adding `H`'s root as a second machine's local root; refused.
8. `both-flags`: an unsigned request adding `H`'s root marked both `LOCAL` and `MACHINE_LOCAL`;
   refused as malformed.
9. `machine-local-usage`: an unsigned request adding `H`'s root marked `MACHINE_LOCAL` with the
   service role in its usage beside the machine-local roles; refused as malformed.
10. `not-alone`: an unsigned request tightening the lock and adding `H`'s root. The console may
    tighten the lock only alone, so it is refused before asking.
11. `tightened`: an unsigned request setting `enrolment = signed` and `debug_knobs_refused`, alone,
    confirmed at the console and applied.
12. `knobs-refused`: the `nokaslr` knob staged, which the lock refuses, so the kernel still logs
    its image randomized; and an unsigned request adding `H`'s root, which `enrolment = signed`
    refuses unasked.
13. `lock-root`: a signed request naming `E`'s root as `lock_root`; applied.
14. `closed`: a signed request setting `enrolment = closed`; applied.
15. `closed-add`: a signed request adding `H`'s root, refused under `closed`; and `G`'s key file
    holding another key, so `G` is unusable.
16. `loosen-unrooted`: a loosening naming this machine's `machine_id` and `generation`, signed by
    the build's identity, not `lock_root`; refused.
17. `loosen-elsewhere`: the loosening signed by `E` naming another `machine_id`; refused.
18. `loosened`: the loosening signed by `E` naming this machine; applied, and `generation` rises.
19. `replayed`: the loosening again, on the boot after it applied. It changes nothing and is
    skipped ([signing.md](signing.md) § Trust Store), and the lock and `generation` stay as it left
    them.
20. `retightened`: the `lock-root` request again, setting `enrolment = signed`; applied, and
    `generation` stays.
21. `replayed-stale`: the loosening again, naming the old `generation`; refused.
22. `revoked`: `F`'s key file deleted, and a revocation of the build's roots signed for enrolment
    by `E`, with the kernel and every bundle entry signed again by `E`. The bootloader applies it,
    and boots with the build's roots revoked.
23. `holds`: the same request again, with the sysroot's images. The request changes nothing and is
    skipped, and the bootloader refuses the build's kernel.

A boot passes when every line it owes appears; a boot after a failed one is not made. A request past
the enrolled store's bound, a refused write of the store or a key file, a boot with no entropy, and
a malformed store are covered by the bootloader's host tests, since no QEMU firmware gives them on
demand. See [xtask/README.md § The `enrolment` case](../xtask/README.md#the-enrolment-case) for
the lines and the logs. CI runs it in each usertest cell.

### Secure Boot (`secureboot` case)

UEFI Secure Boot of the bootloader ([signing.md](signing.md) § Secure Boot) is the firmware's check,
which only a boot can show. `cargo xtask test secureboot [--arch] [--release]` (both arches)
generates a development PK, KEK and db, signs the installed bootloader with the db key, builds a
bootloader whose built-in lock requires Secure Boot, and boots the current sysroot five times, each
on a variable store of its own:

1. `enrolled`: the signed bootloader, on the Secure Boot firmware with the three keys enrolled.
   The firmware boots it, and the bootloader logs `boot: Secure Boot: on`.
2. `tampered`: the signed bootloader with a byte of its code flipped, on the same firmware and
   keys. The firmware refuses it.
3. `unsigned`: the bootloader with no signature, likewise refused.
4. `default`: the installed bootloader on the default firmware. The bootloader logs
   `boot: Secure Boot: off`.
5. `required`: the bootloader whose lock requires Secure Boot, on the default firmware. It logs
   `boot: Secure Boot: off` and the lock, and refuses the boot.

The Secure Boot boots run on a firmware pair of their own, since the default pair has no Secure
Boot on x86_64, and on riscv64 has it only on some distributions; CI takes Arch's `edk2-riscv64`
for riscv64 ([build-system.md](build-system.md) § QEMU and Firmware). A firmware that does not
enforce Secure Boot fails the case, naming the firmware, so the case never passes on one that boots
what it should refuse. See
[xtask/README.md § The `secureboot` case](../xtask/README.md#the-secureboot-case) for the lines,
the firmware search and the logs. CI runs it in each usertest cell, in the cell's profile.

### GDB stub (`debug-port` case)

The GDB stub ([services/gdbstub/README.md](../services/gdbstub/README.md)) debugs a guest process
from a host GDB over the debug port, so its check is a host GDB session.
`cargo xtask test debug-port [--arch] [--port] [--gdb]` (both arches) runs it as the case's second
boot, whatever the first boot's outcome:

1. Stage the `gdb-target` recipe (`services/fixtures/debugger --gdb-target`, a process of two
   threads with an exported counter and tick function;
   [services/fixtures/debugger/README.md](../services/fixtures/debugger/README.md)) from
   `/system/config/svcmgr/tests/`, and the stub's template from `/system/config/svcmgr/debug/`
   naming it, into `/system/config/svcmgr/services/`, and repack the disk images in the layout they
   have.
2. Boot the current sysroot once with the debug port, and wait for the stub's
   `[gdbstub] attached to gdb-target` line on the serial stream.
3. Run `gdb -batch` against the port with the target's binary for symbols: list the threads,
   single-step from where the attach stopped the main thread, on text the target attaches shared
   from its binary's image object, break on the tick function and continue to it, read the pointer,
   rewrite the counter and read it back, rewrite a caller-saved register, read it back from the stub
   past GDB's register cache, and restore it, single-step, delete the breakpoint, select the second
   thread and read its registers, and detach. The output must show two threads, a pointer printed
   after the first step, the breakpoint's stop, the rewritten counter and register, a step that
   moved the pointer, the second thread's registers, and GDB's `[Inferior 1 (Remote target)
   detached]`.
4. Wait up to 30 s for the stub's `[gdbstub] detached from gdb-target, crash_bindings_restored=true`
   line: procmgr took the target's crash bindings back.
5. Connect again after connections that vanish without a detach. The first enters no-ack mode,
   continues the target, and is refused a register read while it runs (`E01`); the second must have
   its `qSupported` acknowledged and `?` answered with a stop; the third plants a breakpoint at the
   current thread's pointer and continues to its hit; the last must find the breakpoint's bytes
   written back and the thread at them, and detaches, which logs the line of step 4 again.
6. Restart the port's driver under the stub: connect again, `qSupported` (the stub attaches to
   the target anew), and kill the `virtio-console` driver through QEMU's gdbstub as
   the case's transport boot does, at the function the stub's reads reach; wait for the stub's
   `[gdbstub] debug port driver at ordinal 1` line once devmgr has restarted the driver, and
   require the session to go on through the restarted driver on the same connection: `?` a stop,
   `Hg1`, the pointer read, and `D`.
7. Kill QEMU, remove both recipes, and repack the images in that layout again, whatever the
   outcome.

It needs a host GDB that debugs the guest architecture (`gdb` built with every target, or
`gdb-multiarch` through `--gdb`). The host computes the verdict and kills QEMU, as for
the case's transport boot, and this boot is part of the same `debug-port` device cell (Coverage
tiers below). See [xtask/README.md § The `debug-port` case](../xtask/README.md#the-debug-port-case)
for the command.

### Interrupts-off wedge (`wedge` case)

The softlockup watchdog's heartbeat cross-checks report a CPU wedged in the kernel with interrupts
masked while another CPU still ticks, its hardlockup detector reports every CPU so wedged at once
where it is armed, and on x86_64 the wedged CPU prints its own frame from the NMI the observer sends
it (see [scheduling-internals.md § Softlockup
Watchdog](../core/kernel/docs/scheduling-internals.md#softlockup-watchdog)). No harness can make
that state: ktest and the other harnesses run in user mode, which cannot mask interrupts, and the
kernel carries no test hooks. `cargo xtask test wedge [--arch]` (both arches) makes it at the
hardware boundary instead, as the `terminal` case injects input, so the production kernel is what
runs:

1. Boot the current sysroot's default boot with QEMU's gdbstub on a unix socket, wait for the
   terminal's `terminal: READY for injection` marker, and read the KASLR slide (`kaslr: slide=`)
   and the hardware id of each logical CPU (the kernel's `smp:` lines) from the serial stream.
2. Stop the VM over the GDB remote serial protocol and read the chosen CPU's program counter. Only
   a CPU whose program counter follows the idle loop's halt instruction (`hlt` on x86_64, `wfi`
   on riscv64), inside the idle loop, is moved: there the idle thread holds no lock. Any other
   state resumes the VM and tries again, up to 100 times.
3. Move the CPU's program counter to the kernel's `halt_loop`, which masks interrupts and halts
   for good, and resume the VM.
4. Wait for the watchdog's report and check it: the detector's line naming the wedged CPU, its
   `=== WATCHDOG:` header, and `=== END WATCHDOG ===`. On x86_64 the wedged CPU's
   `NMI BACKTRACE` frame must come before the observer's line, with its `rip` inside `halt_loop`,
   and the observer's line must end with `own_frame=true`; on riscv64 no frame is printed and the
   line ends with `own_frame=false`.

The halt boots are two: the first wedges the highest-numbered AP, which the BSP reports, and the
second wedges the BSP, which an AP reports.

Two spin boots follow, which check the hardlockup detector (detector 4 of [scheduling-internals.md §
Softlockup Watchdog](../core/kernel/docs/scheduling-internals.md#softlockup-watchdog)): the all-CPU
wedge, which no heartbeat check can see. Each boot reads the detector's boot line
(`hardlockup: armed` or `hardlockup: not armed reason=`) and, in a stop that finds every CPU in
the idle halt, writes a jump to itself over `halt_loop`'s halt instruction (`j .` over riscv64's
`wfi`, `jmp .` over x86_64's `hlt`), so a CPU moved there spins in the kernel with interrupts
masked, counting cycles, and moves every CPU to `halt_loop`. It reads and writes `halt_loop`
through one of those CPUs, selected: QEMU translates a debug access through the selected CPU's
current mode, and a CPU stopped in user mode, or on riscv64 in the firmware's M-mode, does not
translate the kernel's addresses. It checks each CPU's own frame line
(`SSE FRAME` on riscv64, `NMI BACKTRACE` on x86_64), with its pc inside `halt_loop`, before that
CPU's `watchdog: cpuN hardlocked` line, and one dump. One boot runs at the case's CPU count and one
at a single CPU. A boot whose detector did not arm for a reason of the platform (`no-sscofpmf`,
`no-sbi-pmu`, `no-sse`, `no-counter`) skips its spin check, and the second spin boot is then skipped
unmade; any other reason, an AP's `not armed` line, or no line at all fails it. The x86_64 spin
boots run on the host's accelerator: QEMU's TCG emulates no PMU, so they arm only under KVM with a
virtual PMU and otherwise skip with `no-counter`.

The riscv64 spin boots run under icount, at `-icount shift=3,sleep=on,align=off` (eight nanoseconds
of the guest's clock per retired instruction, where `cargo xtask run --icount` runs at `shift=0`),
because of a property of the emulator. QEMU (the lines are 11.1.4's, CI's) counts the riscv64 cycle
event in host time-stamp-counter ticks (`target/riscv/tcg/csr.c:1281-1307`,
`riscv_pmu_ctr_get_fixed_counters_val`, which reads `cpu_get_host_ticks()`) but schedules its
overflow as if the counter ran at the 10 MHz timebase (`target/riscv/tcg/pmu.c:284-295`,
`pmu_icount_ticks_to_ns`, called from `riscv_pmu_setup_timer` at 429-477). By that reading, a period
the kernel measured at a few GHz of host ticks overflows some 600 s after it is armed, not 2 s, on
the spinning harts these boots check. Under icount the counter reads the guest's clock in
nanoseconds (`icount_get()`, at `target/riscv/tcg/csr.c:1300-1301`) and the overflow is scheduled at
its count of ticks converted to nanoseconds by the shift (`icount_to_ns`, at
`target/riscv/tcg/pmu.c:289` and 459), so at `shift=0` both count instructions and agree, and at
`shift=3` a period lasts eight times its count: the kernel's 2 s period lasts 16 s of guest time.
The detector reports at the first check after the CPU's heartbeat is more than 16 s old (twice
`heartbeat_stall_ticks`), so the longer period only places the report between 16 and 32 s of the
heartbeat's age, 2 to 4 billion instructions at `shift=3`, where `shift=0` takes at least 16
billion. On hardware the counter and
its overflow are one. A hart halted in `wfi` does not follow that reading: the halt boots' wedged
hart takes its checks within about a period in CI. On a plain TCG boot, the halt boots' and every
other cell's, the detector arms and fires no earlier than on hardware: a fire needs the interrupted
context in kernel mode with interrupts masked and the CPU's own heartbeat older than twice
`heartbeat_stall_ticks`, read when the check runs, and the overflow's timing decides only when that
is. So the halt boots' wedged hart is reported by its detector too, after the heartbeat check's
report, which the case requires: the second grace, not the overflow's timing, puts the observer's
report first (detector 4 of [scheduling-internals.md § Softlockup
Watchdog](../core/kernel/docs/scheduling-internals.md#softlockup-watchdog)). A CPU that is not
wedged, unmasked or with a fresh heartbeat, is not reported whenever the check runs. The boot log
names whether the detector armed.

A gdbstub that cannot be reached, a CPU never found in the idle halt, or a missing report line fails
the case. The host computes the verdict and kills QEMU, as for the `terminal` case. See
[xtask/README.md § The `wedge` case](../xtask/README.md#the-wedge-case) for the command.

In CI it runs inside each `usertest` cell (both arches, both profiles), on the default boot the
cell's `cargo xtask mkdisk` restored: the halt boots and the spin boots on both arches, the x86_64
spin boots skipping where the runner's guest has no PMU. The spin boots take about 80 s of each
riscv64 cell in CI, about 40 s each, in both profiles; at `shift=0` they took 284 s of the riscv64
debug cell. On a 16-core host the whole wedge case took 109 s at `shift=3` and 204 s at `shift=0`
in the release profile.

### Machine checks (`machine-check` case)

A machine check is an error the hardware raises, and no harness can cause one. On x86_64 QEMU's
monitor can (`mce`), and it answers as a CPU does: it raises `#MC` only when the bank's control
register and `IA32_MCG_CTL` turn the error's reporting on, and resets the machine when `CR4.MCE` is
clear. `cargo xtask test machine-check` (x86_64 only: riscv64 has no machine check,
[fault-handling.md](fault-handling.md) § Mechanism Overview) runs the production kernel:

1. Boot the current sysroot's default boot with a QMP socket and, while the firmware runs, leave a
   corrected error in bank 1 of the last application processor and of the boot CPU, as a machine
   check before a warm reset leaves its own. Wait for the terminal's
   `terminal: READY for injection` marker, and check that each of the two CPUs logged the error it
   found (`machine check: from before`).
2. Raise an uncorrected error in bank 1 of the last application processor, and wait for the
   kernel's report: the `MACHINE CHECK:` line naming that CPU, the bank's line with the status,
   address and miscellaneous words the host gave, and the `KERNEL EXCEPTION:` line of `#MC`.
3. Do the same on the boot CPU, which still runs: a machine check halts only the CPU it arrives on.

The host computes the verdict and kills QEMU, as for the `wedge` case. See [xtask/README.md § The
`machine-check` case](../xtask/README.md#the-machine-check-case) for the command.

### CET shadow stacks (`cet` case)

On x86_64 the kernel runs on CET supervisor shadow stacks when the CPU reports them and its
transient-execution selection rewrites no return (it does on a CPU that takes the retpoline
sequence, one without enhanced IBRS, Automatic IBRS or IBRS on entry), so a corrupted return
address faults instead of being followed
([return-address-integrity.md](../core/kernel/docs/return-address-integrity.md)). CI boots only the
kernel without them: TCG has no CET, and no CI runner tried gives a guest both the feature and
enhanced or Automatic IBRS (the same document, § Verification Record, check 7). Every launcher pins
the guest CPU's `cet-ss` property off unless the run asks for it (`--x86-shadow-stack on`), so no
boot runs on shadow stacks because its host offers them, and these boots are where they are tested.
No harness can corrupt a kernel return address either, and the kernel carries no test hooks. `cargo
xtask test cet` (x86_64) runs both checks under KVM with the guest CPU
`-cpu host,cet-ss=on,enforce`, on a sysroot holding the composed ktest bundle:

1. Boot once and run ktest to its pass marker, with the kernel's `shadow stacks: on` line before
   it.
2. Boot again with QEMU's gdbstub on a unix socket. Once ktest has started, set a hardware
   breakpoint at `syscall::dispatch`, overwrite the return address at the stopped CPU's stack
   pointer at the first hit, which the shadow stack also holds, and resume. The `ret` of that
   `dispatch` must raise `#CP` (vector 21) with error code 1 (`NEAR-RET`) at an address inside
   `dispatch`. A call that does not return leaves no fault, so the host tries again, up to five
   times.

On a host without KVM, or whose CPU or KVM cannot give the guest CET shadow stacks (QEMU then
refuses to start under `enforce`), the command fails, naming what is missing: it never passes
without running the shadow stacks. The host computes the verdict and kills QEMU, as for
the `wedge` case. It is the cet device cell of the local and release host runs (Coverage tiers
below), not a CI boot. See [xtask/README.md § The `cet` case](../xtask/README.md#the-cet-case) for
the command.

A boot whose kernel exception report shows `CR4.CET` set, `SH_STK_EN` clear and a zero interrupt
SSP table address ran on a host that lost the guest's CET state: the kernel writes those registers
once per CPU and never with 0
([return-address-integrity.md](../core/kernel/docs/return-address-integrity.md) § x86-64
Mechanism). On a host that is itself a guest of another hypervisor that state can be lost at run
time (§ Verification Record there). On such a host, by the CPUID hypervisor bit, the run is
inconclusive: the command boots again, up to four runs of each boot, and the boot passes only on
a run without it; four such runs fail the command as inconclusive. On a host that is not a guest
the same report fails the command, as does every other fault.

### Zicfiss shadow stacks (`zicfiss` case)

On riscv64 the kernel runs on Zicfiss supervisor shadow stacks when every hart has the extension and
the firmware grants them, so a corrupted return address faults instead of being followed
([return-address-integrity.md](../core/kernel/docs/return-address-integrity.md) § riscv64
Mechanism). TCG implements Zicfiss, and every launcher gives the guest CPU the extension unless the
run asks otherwise (`--riscv-zicfiss off`), so every riscv64 cell runs the kernel on shadow stacks;
that covers threads, traps, the context switch and the exit of a thread on them. What no such boot
shows is that a changed return address is caught, and that the same kernel runs without the
extension. `cargo xtask test zicfiss` (riscv64) shows both, on a sysroot holding the composed ktest
bundle:

1. Boot with QEMU's gdbstub on a unix socket. Once ktest has started, stop where
   `syscall::dispatch` reloads its saved return address, overwrite that address in memory, and
   resume. The `sspopchk` that follows must raise the software-check exception with the
   shadow-stack code, inside `dispatch`. The host then reads the kernel's page tables and
   requires that the reported `ssp` lies in a shadow-stack page, since TCG lets a shadow-stack
   instruction write an ordinary page (the same document, § Verification Record, check 3).
2. Boot on a CPU without Zicfiss and run ktest to its pass marker, without shadow stacks.

It runs in the riscv64 ktest cells, after the cell's own boot. The host computes the verdict and
kills QEMU, as for the `wedge` case. See
[xtask/README.md § The `zicfiss` case](../xtask/README.md#the-zicfiss-case) for the command.

### Storage roles (`storage-roles` case)

vfsd gives the root and `/esp` to the boot disk alone, and a role on another disk only to the
partition the signed storage statement names ([storage.md](storage.md) § GPT Role-GUID Discovery);
no boot set without a second disk shows either. `cargo xtask test storage-roles [--arch]` (both
arches) boots the default boot set six times with a second disk, each to the terminal's
`terminal: READY for injection` line, the start of the terminal's session and swapd's
`swap partition:` line, and reads vfsd's lines: the boot disk it found must be at the location of
the boot controller it was told of, and each of the root, `/esp`, `/data/owners` and swap must be on
the disk the boot says:

1. Repack the images in the split-data layout, which stages the statement naming the data and
   swap partitions on `disk-data.img` at the second slot's PCI location, and boot with that image
   on the second slot: the root and `/esp` are on the boot disk, `/data/owners` and swap named by
   the statement on the second disk.
2. Boot the same images with `disk-data.img` at another slot: the root and `/esp` are on the
   boot disk, and `/data/owners` and swap are not taken, vfsd logging that each named partition is
   not on its disk and naming the disk it saw it on, and swapd logging that it has no swap
   partition. With no mount at `/data/owners`, sessiond opens the recovery console in place of
   the terminal's console profile and logs it, and no session of the console profile starts
   ([session-supervision.md](session-supervision.md) § Session end).
3. Boot the same images with, at the slot the statement names, a copy of `disk-data.img` whose
   partition table, in both copies, ends the data partition in the first block of the swap
   partition: vfsd refuses the table, logging the disk's location and the two partition numbers, so
   `/data/owners` and swap are not taken, and swapd's line and the terminal's session are as in
   boot 2.
4. Repack the single image, and boot with a foreign disk on the second slot whose ESP, root, data
   and swap partitions carry priority `0xFFFF`, above the boot disk's, under GUIDs of their own:
   every role is on the boot disk.
5. The same with the foreign disk at the boot disk's priority, where the every-disk search made
   the root lookup a fatal tie: every role is on the boot disk.
6. Boot with a copy of `disk.img` on the second slot, which carries the boot ESP too: the boot
   disk is the one at the boot controller, and every role is on it.

A `no boot disk:` line, a role on another disk than the boot says or taken where the boot says none
is, the recovery console in a boot that took the data partition, or a missing line fails the case;
the images are repacked in the layout they had, whatever the outcome. See
[xtask/README.md § The `storage-roles` case](../xtask/README.md#the-storage-roles-case) for the
command.

### Filesystem changes across a reboot (`fs-persist` case)

A phase that reads back what it wrote in the same boot can be answered from memory. `cargo xtask
test fs-persist [--arch]` (both arches) boots one disk image twice and requires what the first boot
wrote to be on the disk, and to be what the second reads. The image is svctest's with the
`fs-persist` fixture set, so after its startup svctest runs two phases alone, `fs_persist_verify`
and then `fs_persist_write`. Whether the marker file, the last file written, exists tells the boots
apart:

1. **Boot 1** finds no marker. `fs_persist_write` makes one directory on the root partition and one
   on the data partition and, in each, through `std::fs`: creates a file short enough for the inline
   `FS_WRITE` and one that goes through `FS_WRITE_MEMORY`, creates a file and renames it to a longer
   name, and creates a file and removes it. It then creates the marker, svctest ends with its pass
   marker, and the guest powers off.
2. **On the host**, a copy of the image is checked. `fsck.fat -n` and xtask's FAT reader, as in the
   check every pack makes of its images, must pass the ESP, the root and the data partition, and
   each directory must hold exactly the files the boot left there, byte for byte: the renamed file
   under its new name only, and the removed file gone.
3. **Boot 2** starts from the image as boot 1 left it, on the same variable store, and finds the
   marker. `fs_persist_verify` reads every file back, the short ones through `FS_READ` and the
   others through `FS_READ_MEMORY`, and requires the same bytes and the same directory listings.

Each boot must log the line of its own phase's work and not the other's, so a second boot that lost
the marker, and would write the files again, fails. A power-off waits for no write in flight, so the
case leaves none: svctest asks for it once each of its writes has been answered, and the image
stages neither logdisk nor crashd, which write to the root partition whenever a line or a fault
comes, nor a profile that starts its session at boot, for whose owner vfsd makes directories on the
data partition. The case therefore does not show what a write cut short leaves, and the host's cache
of the image file is never dropped between the boots. See [xtask/README.md § The `fs-persist`
case](../xtask/README.md#the-fs-persist-case) for the command.

### Block stall (`blk-stall` case)

The virtio-blk driver logs a request that is still in flight 5 s after its submission, and a request
that took a second or more with the cause it found, and checks the used ring once a second while a
request is in flight, so a completion whose interrupt never arrives is found
([services/drivers/virtio/blk/README.md](../services/drivers/virtio/blk/README.md) § Slow requests
names the lines). `cargo xtask test blk-stall [--arch]` (both arches) boots the default boot set
once and, in each of two rounds, types at the shell the name of a command every image holds and no
boot runs, so procmgr's reads of its executable reach the disk:

1. Limit the boot disk to one byte a second (QMP `block_set_io_throttle`), a device that completes
   late: the driver logs `request in flight: `, and the stall record the host takes then reads
   the request as `held` in QEMU's block layer. Lifting the limit restarts the read, and the
   driver logs `slow request: ` with `cause=device` and a time of at least 5000 ms.
2. Mask vector 0 of the disk's MSI-X table through QEMU's gdbstub, an interrupt that does not
   arrive: the driver finds the completion by its check of the used ring and logs `slow request: `
   with `cause=interrupt`. Unmasking the vector lets the shell show its prompt again.

A `request lost` line, QEMU's exit, or a missing line within its bound fails the case. See
[xtask/README.md § The `blk-stall` case](../xtask/README.md#the-blk-stall-case) for the command.

### Launch stall (`launch-stall` case)

svcmgr makes again, within a bound, a launch whose create failed because the service's binary was
not read, a restart included, and charges the retries to no restart budget
([services/svcmgr/docs/restart-protocol.md](../services/svcmgr/docs/restart-protocol.md) § Launch
retry). `cargo xtask test launch-stall [--arch]` (both arches) stages the GDB stub service naming
`entropyd`, boots the default boot set once, and in that boot:

1. Limits the boot disk to one byte a second (QMP `block_set_io_throttle`) and types at the shell
   the name of a program no boot runs (`fb-charset`): the virtio-blk driver logs
   `request in flight: `, and fatfs, which answers on one dispatch thread, holds every later request
   of the root filesystem behind the read.
2. Kills `entropyd` through the stub: the walk to the binary of its restart ends at vfsd's bound on
   a call that falls through to the root filesystem, and svcmgr logs
   `entropyd: binary not read, retry=`.
3. Lifts the limit: svcmgr's retry restarts `entropyd` (`service restarted: entropyd`), and the
   shell shows its prompt again.

svcmgr's `binary not read after` line, a `request lost` line, QEMU's exit, or a missing line within
its bound fails the case. The stub's recipe is removed and the images repacked in the layout they
had, whatever the outcome. See
[xtask/README.md § The `launch-stall` case](../xtask/README.md#the-launch-stall-case) for the
command.

### PCI Express hotplug (`hotplug` case)

devmgr's PCI Express hotplug
([services/devmgr/docs/hotplug.md](../services/devmgr/docs/hotplug.md)), native and through acpid
from the firmware's, runs only when a device arrives in or leaves a hotplug slot, which no boot of
a fixed device set makes, and vfsd's handling of a disk's loss and of its root filesystem's ([vfsd
namespace composition](../services/vfsd/docs/namespace-composition.md#driver-death-and-device-loss)
§ Driver death and device loss) runs only when a disk leaves. `cargo xtask test hotplug [--arch]`
(both arches) makes a device arrive, leave, and arrive again, then makes a disk arrive, in one boot
per hotplug control, and then makes a disk leave and arrive again and a second disk arrive:

1. Stage the [`hotplug-check`](../services/fixtures/hotplug-check/README.md) fixture's recipe from
   `/system/config/svcmgr/tests/` into `/system/config/svcmgr/services/`, and the `test-dma` class
   file from `/system/config/devmgr/tests/` into `/system/config/devmgr/classes/`, and repack the
   disk images in the layout they have.
2. Boot the current sysroot with two empty `pcie-root-port`s and a QMP control socket, on x86_64
   first under the machine's default, the firmware's ACPI PCI hotplug, whose `_OSC` withholds
   native hotplug control, then under native control (QEMU's ACPI PCI hotplug off, so `_OSC`
   grants it); on riscv64 under native control alone, which the `qemu-virt.platform` key grants once
   devmgr has read the table from the root filesystem. Steps 3 to 7 run in each of these boots.
3. Wait for devmgr's grant line for a slot, `left to firmware, osc_control=` under the
   firmware's control and `managed, granted_by=` under native control (the other one fails
   the boot), and the fixture's `READY for the hot-added device` line.
4. Hot-add QEMU's `edu` device behind the first port (QMP `device_add`), and wait for the fixture's
   `READY for the removal` line: it waits on the `test-dma` class's watch for the `test-dma` driver
   devmgr binds to the added function, then requires the driver's DMA probe to pass and its
   interrupt probe to report an MSI vector delivered.
5. Remove the device (QMP `device_del`) and wait for QEMU's `DEVICE_DELETED` event; then require
   devmgr's removal lines in their order and the fixture's line that devmgr answers `WITHDRAWN` at
   ordinal 0. Under native control `device_del` presses the slot's attention button and QEMU deletes
   the device once devmgr powers the slot off: the lines are the removal started at the end of the
   abort window, the driver's held memory released, one function removed and one driver withdrawn,
   and the slot powered off empty. Under the firmware's, `device_del` makes the firmware's GPE
   method notify an eject request, and QEMU deletes the device once acpid runs the slot's `_EJ0`,
   which it runs only after devmgr's removal job has replied: the lines are the removal started on
   the firmware's eject request, the driver's held memory released, and one function removed and
   one driver withdrawn, and acpid's line that it ran `_EJ0` once devmgr removed one function.
6. Hot-add the device again and wait for the fixture's verdict: the new driver is served at
   ordinal 1, its probes pass, and its IOMMU fault count equals the first device's, so no fault is
   carried across the removal.
7. Hot-add a `virtio-blk-pci` disk over a zero-filled 1 MiB raw image behind the second port (QMP
   `blockdev-add`, then `device_add` with `disable-legacy=on`, `iommu_platform=on` and `vectors=0`,
   behind the IOMMU as a boot disk is, and with no MSI-X vectors), and require, in any order,
   devmgr's `virtio-blk: binds PCI` line, its `virtio-blk: boot tier not granted from the drivers
   directory` line, its `virtio-blk: Wired interrupt, 1 vector(s)` line (the line of the disk's
   `INTx` pin: on x86_64 the one acpid's PIC-model `_PRT` routes, on riscv64 the one the
   firmware's static routes give, as
   [services/devmgr/docs/pci-enumeration.md](../services/devmgr/docs/pci-enumeration.md)
   § Per-Device Capability Creation says), and the driver's `ready`
   line: the disk is bound from the drivers directory's virtio-blk at the auxiliary tier, as every
   device unbound after the boot pass is, on the wired line the firmware never programmed into it
   ([services/devmgr/docs/hotplug.md](../services/devmgr/docs/hotplug.md#binding) § Binding).
   Kill QEMU.
8. For the storage boots, stage the fixture's disk-mode recipe (`hotplug-check-disk.svc`) alone and
   repack the images in the split-data layout at the block size they have, so the data and swap
   partitions are on `disk-data.img`, named by the storage statement the layout stages on the disk
   at the first port's location, and swapd takes its partition from that disk. Boot under native
   control with that image's `virtio-blk-pci` behind the first port, and wait for devmgr's `managed`
   line and the fixture's `HOLDING a file open on /data/owners` line: vfsd mounted `/data/owners` on
   the disk at startup, and the fixture holds a file open there and knows the root mount's driver by
   its name, `fatfs:/`.
9. Remove the disk with its driver idle, and require devmgr's removal lines, vfsd's
   `disk removed, ordinal=N` line, and the fixture's `TORN DOWN /data/owners` line: the
   mount is gone, the disk marked removed, the open file stale. Hot-add a copy of
   `disk-data.img`, taken before the boot, behind the second port, and require vfsd's line that
   `/data/owners`'s named partition is not on its disk and is seen on the disk at the second port's
   location: the copy carries the partition the statement names, at a location the statement
   does not name, and takes nothing; a fixture's mount before the data disk is back fails the
   case. Add the disk again on the same block node, and require vfsd's line placing `/data/owners`'s
   named partition on the disk at the first port's location and the fixture's `MOUNTED /data/owners
   on the re-added disk beside the copy of it` line: a fresh `MOUNT` mounts `/data/owners` on it, a
   disk added after start, which the copy beside it does not deny, and the fixture's file, which the
   copy does not hold, reads back ([docs/storage.md](storage.md#gpt-role-guid-discovery) § GPT
   Role-GUID Discovery). Wait for the fixture's verdict: with the root mount's driver stopped a
   lookup at `/` ends in an error within vfsd's bound while `/data/owners` still reads. The fixture
   then kills the root mount's driver; require vfsd's `FATAL: root filesystem lost` line,
   svcmgr's `critical service unrecoverable: vfsd` line, and QEMU's exit.
10. Boot with the boot disk itself behind the first port and the data disk at the second disk's
    slot, which the statement the images are repacked with names, wait for the slot managed and
    the fixture ready, remove the boot disk, and require the same three.
11. Kill QEMU, remove the staged files, and repack the images in their layout again, whatever the
    outcome.

The host computes the verdict and kills QEMU, as for the `terminal` case; the fixture invokes no
shutdown, and the storage boots end in the shutdown svcmgr makes at vfsd's exit. See
[xtask/README.md § The `hotplug` case](../xtask/README.md#the-hotplug-case) for the
command. No canonical CI cell attaches a hotplug port, so the boots are the `hotplug` device cell
of the local and release host runs (Coverage tiers below).

### TPM (`tpm` case)

The TPM 2.0 driver ([services/drivers/docs/tpm.md](../services/drivers/docs/tpm.md)) binds only on a
machine whose firmware reports a TPM, and the reference boot set has none: the CI runners have no
TPM emulator, and a TPM in every boot would make `swtpm` a requirement of every launch.
`cargo xtask test tpm` (x86_64; QEMU's TPM devices sit in the PC Client TPM range, which the riscv64
`virt` machine does not decode) boots the default boot set twice, each time with a TPM 2.0 backed by
an `swtpm` emulator the command starts on a fresh state directory, with the `device-sleep` recipe
staged. Its fixture, a role of svctest, waits for the `hwrng` driver, takes the device phase of a
system sleep to its last step before the sleep, and aborts it
([power-management.md](power-management.md#devices) § Devices):

1. Boot with QEMU's `tpm-tis` device, the FIFO interface, and wait for the TPM driver's
   `FIFO interface found` line, its `first READ answered` line, and entropyd's
   `entropy contribution accepted:` line naming `hwrng ordinal 0`, the TPM driver's `resumed` line,
   which it logs only when the TPM took `TPM2_Shutdown(STATE)` before, and the fixture's
   `hwrng read=16` line, a read the TPM answered after the abort.
2. Boot again with `tpm-crb`, the CRB interface, and wait for the same lines with
   `CRB interface found` in place of the first.

A TPM launch leaves `virtio-rng-pci` out, so the TPM driver is the `hwrng` class's only member, and
the contribution entropyd names can only be the TPM's. Each boot exercises the bootloader's `TPM2`
table seed, devmgr's bind of the `MSFT0101` record, and `TPM2_GetRandom` over the interface, on a
TPM the firmware or, failing it, the driver started. The host computes the verdict and kills QEMU
and the emulator, as for the `terminal` case. See [xtask/README.md § The `tpm`
case](../xtask/README.md#the-tpm-case) for the command. No canonical CI cell attaches a
TPM, so the boots are the `tpm` device cell of the local and release host runs (Coverage tiers
below).

### One shutdown-invoking harness per boot

`svctest` invokes `pwrmgr` shutdown on completion, and so does sessiond on usertest's exit. Two such
harnesses staged together race on shutdown — the slower one may not finish.
Per boot, at most one *shutdown-invoking* harness recipe MUST be staged in
`/system/config/svcmgr/services/`.

sessiond invokes usertest's shutdown on usertest's exit, under the test profile's
`on_exit = shutdown`, and the usertest image's shutdown-invoking recipe is sessiond's usertest-image
recipe, staged with the test profile (§ Harnesses in sessions, Test-image exception).

Non-shutdown fixtures may co-stage alongside one harness; svctest's are staged by the fixture sets
above, and each phase below skips, logging the skip line, when the staged set does not declare its
fixture. `crasher` (`restart = always`, never shuts down) and its worker-fault role
(`crasher-worker.svc`, `restart = on_failure`) are in the `ci` set, so their restart paths are
exercised in the services-surface CI cell (svctest's `svcmgr_worker_fault_restart` phase drives the
worker fault, and its `svcmgr_stop_service` phase stops and restarts the fixture through svcmgr's
stop authority), as is its boot-fault role (`crasher-boot.svc`, `restart = on_failure`), whose
instance that finds the token `/data/machine/state/crasher-boot/die-early`, which the root partition
ships, removes it and dies before its bootstrap request (svctest's `svcmgr_boot_death` phase), and
its one-shot role (`crasher-once.svc`, `restart = never`), whose death svcmgr logs and does not
restart (svctest's `svcmgr_one_shot_death` phase); svctest's `oomd_stop_in_restart` phase also has
the boot-fault role hold svcmgr's main thread in a bootstrap round while memory is critical. The
fixture's bounded faults complete long before `svctest`'s terminal marker, so the kernel fault dump
never clobbers it. The `initflood` fixture (`initflood.svc`, `restart = never`) is in the `ci` set
alone: svcmgr launches it before logd, and it floods init-logd until logd has taken the log service
over, which svctest's `logd_handover` phase checks; the handover comes once a boot, so a second set
would add no check. The `memhog` fixture (`memhog.svc`, `restart = on_failure`, `oom_stop = yes`) is
in the `ci` and `burn-in` sets: svctest's `oom_policy` phase has it fill memory until oomd stops it,
and its `logd_reserve` phase has it fill memory while logd is killed and restarted. The `ci`,
`burn-in` and `none` sets stage crashd, so the held-write path of that phase (a child's page fault
crashd holds until oomd's stop frees memory), and the write part of the `memmgr_swap_commit` phase
(a child's commitment past the draw room, served by memmgr's direct reclaim or held by crashd until
write-out to swap opens memmgr's draw room, neither required), and the `memmgr_commit_lend` phase
(the same commitment written with none of it resident at the floor, served by uncommitted chunks
lent to the committed draws), run in each of them. The `stopsrc` fixture (`stopsrc.svc`, `restart =
always`, `stop_source = program`) is in both sets: svctest's `svcmgr_stop_service` phase reads that
svcmgr lists it, beside sessiond, as a stop source of the program class and that a job it started
ends with it, and its `oom_policy` phase has it start a job that oomd stops before memhog. The
`oom_policy` phase also opens an operator session whose leader, the `leader` fixture, runs
`/apps/test.seraph.crashme/bin/crashme oom-hold 512`, the `crashme` entry of the fixtures set's app
`test.seraph.crashme`, a job oomd stops before `stopsrc`'s, and svctest's `sessiond_operator` phase
checks sessiond's operator interface, its gates' refusals of a label its endpoint does not serve and
of a missing right, its stop endpoint answering `LIST_CANDIDATES` while a held `REGISTER_INTERFACE`
waits, and 20 sessions at once, and its `sessiond_shutdown` phase that `END_SESSIONS` and
`RESUME_SESSIONS` are answered while every service thread is held; oomd is a default service, which
every svctest boot stages, and every svctest boot stages sessiond's test recipe in place of its
default one, and the services layer's profiles and image policy over the image's, whose profiles
name the `leader` fixture, the entry `leader` of `test.seraph.leader`, as the session leader, but
for those [services/sessiond/README.md](../services/sessiond/README.md) § Role lists. The
`reserve-creator` fixture (`reserve-creator.svc`, `reserve = yes`) is in both sets: svctest's
`logd_reserve` phase has it make a `CREATE_FROM_FILE | CREATE_RESERVE` of
`/system/tests/fixtures/programs/spawn-target` while memhog holds memory critical, which must
succeed, and of a copy of it renamed into place on `/data/owners`. The build installs 192 empty
files under `/system/tests/fixtures/cold-names/` on the root volume of every image that holds the
test features (`svctest_fixtures::COLD_NAMES`), which the same phase walks while memory is critical
to show that the root filesystem's driver takes the pages of its node table outside the system
reserve ([services/svctest/README.md](../services/svctest/README.md)).

**Test isolation.** The functional harness boots run a controlled substrate:
they drop the autostarted `terminal` (a service no harness phase tests).
Because `terminal.svc` lives in the default service set, the harness staging
removes it and repacks with `cargo xtask mkdisk --repack-only` (a normal
repack re-mirrors `rootfs/`, which would restore it); `mkdisk --svctest` and
`mkdisk --ubench` remove it by name, beside every recipe that starts a program.
The terminal is exercised in its own boot (the `terminal` case) and runs in the
real default boot. The `crash-endpoint` svctest boot stages no crashd, so it
runs the image without the crash service (see Crash reports above).

CI matrix cells follow these rules per boot. The `usertest` cell boots `usertest` first (via `run
--runs`, terminal dropped), then, after `cargo xtask mkdisk` restores the default boot (terminal
present), `cargo xtask test --cell usertest --lanes 3` runs the cell's cases in three lanes side by
side, each lane on its own copy of the checkout and its cases one after another in the registry's
order ([xtask/README.md § Cells](../xtask/README.md#cells)): the `terminal` case's boot, the
`pstore-logd` case's three boots, the `signing` case's sixteen boots, the `dma-confinement` case's
two boots, the `rollback` case's three boots, the `enrolment` case's twenty-three boots, the
`secureboot` case's five boots, the `wedge` case's boots (two on x86_64, four on riscv64), on x86_64
the `machine-check` case's boot and the `vmgenid` case's save/restore boot pair, the `storage-roles`
case's six boots, the `blk-stall` case's boot, the `launch-stall` case's boot, and the `shutdown`
case's boots, twelve on x86_64 (the reboot, the power button, the failed wake, the seven core deaths
and the two memmgr wedges) and eleven on riscv64. The `ktest` cell's cases are the `kaslr` case's
three boots, the `pstore` case's three, the `varstore` case's, five on x86_64 and one on riscv64,
and on riscv64 the `zicfiss` case's two; the `svctest` cell's is the `fs-persist` case's two boots,
which svctest powers off. The terminal, wedge and
machine-check boots have *no* shutdown-invoking harness: the `terminal`, `wedge` and `machine-check`
cases compute the verdict host-side and kill QEMU themselves. The reboot boot's fixture invokes
`REBOOT`, the host reads the reset over QMP, and QEMU exits on its own. Each core-death boot is
powered off by the death it makes, read over QMP, and QEMU exits on its own. The power-button boot
is powered off by its last press: the host presses the button over QMP, reads the power-off there,
and QEMU exits on its own. The failed-wake boot is powered off by pwrmgr once devmgr has left a step
unanswered for 180 s.

A local run of a cell takes `--lanes` as CI does when the host allows it: each lane's boots are
small boots of the host launch rules
([xtask/README.md § Host launch rules](../xtask/README.md#host-launch-rules)), so `--lanes 3` takes
all three of the host's small-boot places and runs beside no other QEMU, and with `--wait-host` a
lane's boot waits for a place rather than failing. A run that must be alone or timed (`--alone`,
`--timing`), such as the re-run alone of Coverage tiers, takes no lanes and runs its cases one after
another.

---

## Coverage tiers

The matrix CI exercises is exhaustive in three dimensions, over the cells a change owes, and
fixed in the rest. Coverage is tiered so the fixed dimensions still get exercised — just
not on every push.

**What a PR runs locally.** A PR owes locally only the runs CI does not make. CI makes every launch
that a job of `build-test.yml` makes, for the cells its `select` job picks for the change
(`cargo xtask cells`, [conventions.md § CI Gating](conventions.md#ci-gating)). No such launch is
owed locally, nor is a build that only serves one: the build and the 4-CPU boots of each
architecture are CI's alone, and a cell the change does not owe in CI is not owed locally either.
The accelerator a host would boot with is not a difference that owes a run. The workflow decides,
not a list here: a launch that a job of it gains is no longer owed locally from then on. What stays
local is what no job of it makes: the local host runs below, for a change to the surface that owes
each, and the runs [Benchmarks](#benchmarks-bench-cell), [Fuzzing](#fuzzing) and
[Bounded verification](#bounded-verification) owe. A PR's validation set is those runs with `cargo
xtask test` and `cargo xtask lint-docs`; a documentation-only or comment-only PR's is `cargo xtask
lint-docs` alone.

What this gives up: a failure that only a developer's host shows, such as one of a boot under KVM
where CI boots under TCG, is found at the release host runs and not at the PR.

**Dimension inventory.** Exhaustive per CI run, over the cells its change owes
([conventions.md § CI Gating](conventions.md#ci-gating)): architecture (x86_64,
riscv64) × profile (debug, release) × harness (ktest, svctest, usertest), and beside them the
one-CPU svctest boot (debug; One-CPU cell below) and the `bench` cell (release, one CPU and four,
under icount; [Benchmarks](#benchmarks-bench-cell)). Fixed per CI run: vCPU count (4, but for those
two), guest memory (512 MiB), device set
(virtio-blk + virtio-keyboard + virtio-rng + serial + the machine's RTC, the machine's IOMMU
with the virtio-blk, virtio-keyboard, and virtio-rng devices behind it — `intel-iommu` on x86_64,
offering interrupt remapping to the svctest and usertest cells and remapping DMA alone in the ktest
cell, which never turns remapping on; QEMU emulates the I/O APIC in every cell under TCG, and only a
KVM launch splits the irqchip for the offer
([xtask/README.md](../xtask/README.md#attached-devices) § Attached devices), and
`riscv-iommu-pci` at 00:01.0 on riscv64 — and, on x86_64, `vmgenid,guid=auto`; the svctest cells
also attach the test devices (`--test-devices`): QEMU's `edu` DMA test device, which svctest's DMA
confinement and MSI forge phases drive, and five `pci-testdev` functions, which its
on-demand-bind phase drives through the test-only test-fault driver; the ktest, svctest and
usertest cells boot headless, so no framebuffer, but for the release svctest cells, which keep QEMU
std VGA with no window (`--display framebuffer`; Framebuffer cell below), and the `bench` cell's
ubench boots, which attach one the same way; this is the main set of Driver coverage below; the
no-IOMMU boot, `--iommu absent`, the framebuffer boot, `--display framebuffer`, and the
debug-port boots, the `debug-port` case's two, are device cells (CI's `terminal` case boots, and
the `shutdown` case's boots of the targets it kills through the GDB stub, attach the debug port
too, to reach the stub over it), see Device surfaces, Framebuffer cell, Debug-port cell, and Release
host runs below), filesystem (FAT), riscv64
paging mode (sv48 — per-mode runs via `cargo xtask run --riscv-mmu sv39|sv57` are manual, same
posture as CPU-count variations), riscv64 Zkr entropy source (on — runs without it via `cargo xtask
run --riscv-zkr off` are manual, same posture), riscv64 Zicfiss shadow stacks (on — the `zicfiss`
case's second boot runs without them, and other boots without them, via `cargo xtask run
--riscv-zicfiss off`, are manual, same posture), the idle wait (the halting idle, but for the
debug ktest cells' boots on the monitored wait, see Idle wait above), x86_64 paging depth
(4-level — 5-level runs via `cargo xtask run --x86-paging 5`, under TCG (`SERAPH_ACCEL=tcg`) on a
host whose CPU lacks LA57, are manual, same posture), x86_64 CET shadow stacks (off: the
launchers pin `cet-ss=off`, and neither a CI runner nor TCG runs the kernel on them; the boots on
them, the `cet` case, are the cet device cell, see CET cell below, and other boots on them, via
`cargo xtask run --x86-shadow-stack on` under KVM, are manual, same
posture), disk logical block size (512 bytes —
the 4Kn boot, a 4096-byte-block image on a 4096-byte-block device, is a storage cell, see Device
surfaces and Disk variations below), and disk count (one — the second-disk boots are storage cells
too). The `virtio-rng` device is a boot-entropy source for the pool seed and KASLR: the firmware's
RNG driver binds it and exposes `EFI_RNG_PROTOCOL`, which the bootloader draws from (OVMF also backs
the protocol with RDRAND on x86_64; on riscv64 the device is the only firmware source under the EDK2
firmware CI boots, and the pool mixes the Zkr `seed` CSR and jitter besides; see
[core/kernel/docs/entropy.md](../core/kernel/docs/entropy.md)). A driver or filesystem joins the
default boot set, and with it the canonical cells, only by replacing the main device of its type
(Driver coverage below); any other driver adds cells to its own device surface, and variants belong
to the tiers below. Of CI's boots, the ktest and svctest cells' and the one-CPU svctest boot offer a
sleep (`--suspend`): svctest's `system_sleep` phase sleeps the machine and wakes it by the clock's
alarm. No launch on the Secure Boot firmware offers a sleep (xtask refuses `--suspend` there), and
svctest is booted on it by none: the cases `secureboot` and `varstore` alone boot that firmware.

| Tier | Where | When | Coverage |
|---|---|---|---|
| Canonical | `build-test.yml` | every push / PR: the cells its change owes ([conventions.md § CI Gating](conventions.md#ci-gating)) | full arch × profile × harness at the fixed defaults, the one-CPU cell's svctest boot, and the `bench` cell (Cells below) |
| Burn-in | `burnin.yml` | manual dispatch on any ref, one on `master` for each release | each canonical arch × profile × harness `run --runs` boot × 20 iterations, 2-way parallel (no `crasher` co-staging, `memhog`, `reserve-creator` and `stopsrc` co-staged in the svctest cell, the svctest boots headless in both profiles, no `cargo xtask test` case or cell boots) |
| Proofs and fuzz | `kani-fuzz.yml` | every push to `master` (one run at a time; a newer push replaces a waiting run, never one that started), manual dispatch; no schedule; gates no merge ([conventions.md § CI Gating](conventions.md#ci-gating)) | every bounded proof whose pass no run of the repository stored at the same inputs (the `kani` jobs, [Bounded verification](#bounded-verification)), and every fuzz target ([Fuzzing](#fuzzing)) |
| Local host runs | developer host, commands below | REQUIRED for a PR whose own diff changes the CPU-count surface, the memory surface, or a device surface, or that states a concurrency-fix purpose as Repeat count defines it and makes a non-inert change (see Boundary surface, Memory surface, Device surfaces, and Repeat count below; a stated concurrency-fix purpose owes the boundary set on its own), once per PR (see When the runs are owed below) | CPU-count and memory variations CI runners cannot reach, and the device cells CI does not boot |
| Release host runs | local host, commands below | once for each release, on `master` | every boundary below (riscv64 16 and 128 harts; x86_64 16 and 128 vCPUs) in the debug and the release profile, the userspace boundary boots, the memory variation, the large-memory cell, the one-CPU cell, and every device cell, whatever the release's PRs touched (see Release host runs below) |

**Cells.** A cell is one launch configuration and the boots made on it; each differs from every
other cell in that configuration, which is why it stands alone. The table states every cell, its
tier, and what it alone covers; the paragraphs below and [Gating](#gating) give each one's
commands, staging, and budget. Its Cases column lists the `cargo xtask test` cases the cell runs, as
the case registry assigns them ([xtask/README.md](../xtask/README.md#cases)), a case on fewer
architectures than its row's carrying them after its name: `cargo xtask lint-docs` fails when a
registered case is missing, listed in another cell, or listed on other architectures than the
registry runs it on (its `md-test-cells` rule).

| Cell | Tier | Architectures | Launch | Cases | Covers |
|---|---|---|---|---|---|
| `svctest` | Canonical | x86_64, riscv64; debug, release | the main set with the test devices (`--test-devices`), with `--suspend`; svctest staged with its fixtures (`crasher`, `crasher-worker`, `crasher-boot`, `crasher-once`, `initflood`, `memhog`, `reserve-creator`, `stopsrc`), crashd's test recipe, oomd's test recipe and logdisk's test recipe; in release, QEMU std VGA with no window (`--display framebuffer`), failing on `framebuffer case skipped` | `fs-persist` | the services harness: the main set's drivers and the test devices, in release the framebuffer driver and the framebuffer cases of svctest's drivers and `logd_sinks` phases (Framebuffer cell below), in debug the boot with no display, DMA confinement and MSI delivery, the filesystem, the restart, out-of-memory, and stop-source paths its fixtures drive, the crash reports of its boot ([Crash reports](#crash-reports)), the console's whole lines ([Console whole lines](#console-whole-lines)), and in the case files written in one boot and read in the next ([Filesystem changes across a reboot](#filesystem-changes-across-a-reboot-fs-persist-case)) |
| `usertest` | Canonical | x86_64, riscv64; debug, release | the main set; usertest staged; vfsd at debug (`mkdisk --log-levels`) | `terminal`, `pstore-logd`, `signing`, `dma-confinement`, `rollback`, `enrolment`, `secureboot`, `wedge`, `machine-check` (x86_64), `vmgenid` (x86_64), `storage-roles`, `blk-stall`, `launch-stall`, `shutdown` | the programs surface, a boot with no crash report ([Crash reports](#crash-reports)), the delivery of log levels ([Log levels](#log-levels-usertest-cell)), and what each case covers (Gating) |
| `ktest` | Canonical | x86_64, riscv64; debug, release | the composed ktest bundle with the `mapredo` knob, with `--suspend`; on riscv64 debug with `--idle-wait on`; and on x86_64 debug a second boot of the same image under KVM and a third, of a focused ktest with `--idle-wait on` | `kaslr`, `pstore`, `varstore`, `zicfiss` (riscv64) | the kernel tests, on riscv64 on the kernel's shadow stacks and, in the case, a changed return address and the kernel without them ([Zicfiss shadow stacks](#zicfiss-shadow-stacks-zicfiss-case)), the bootloader's redo of steps 6 and 7 ([Steps 6 and 7 redo](#steps-6-and-7-redo-ktest-cell)), KASLR, the persistent-store region across a warm reset ([Persistent store](#persistent-store-pstore-case)), the monitored idle wait ([Idle wait](#idle-wait-ktest-cell)), and on x86_64 debug the kernel on the runner's own CPU ([KVM boot](#kvm-boot-ktest-cell)) |
| `bench` | Canonical | x86_64, riscv64; release | the bench-only ktest bundle, then the init image with ubench staged and a framebuffer, each under icount (`--icount`), at 1 CPU (three runs) and 4 CPUs (one) | none | each kernel and userspace benchmark's instruction count against its baseline ([Benchmarks](#benchmarks-bench-cell)), and ktest's Tier I counts, judged at 1 CPU ([core/ktest/README.md § Tier I](../core/ktest/README.md#tier-i--srcicountrs)) |
| boundary | Local and release host runs | x86_64, riscv64; debug, and release at release runs | the ktest bundle at 16 and at 128 CPUs | none | the CPU-count surface in the crates the ktest bundle builds (Boundary surface below) |
| userspace-boundary | Local and release host runs | x86_64, riscv64; debug | svctest staged as the canonical svctest cell stages it, with the test devices and `--suspend`, usertest staged as Gating stages it, or the launch of the cell that runs the changed code, each at riscv64 16 harts and at x86_64 16 and 128 vCPUs on the architectures its cell boots (the TPM cell's on x86_64 alone) | none | the CPU-count surface in the code the userspace images run (Userspace boundary boots below) |
| memory | Local and release host runs | x86_64 or riscv64; debug | the current sysroot at 4 CPUs and 1024 MiB | none | the memory surface (Memory surface below) |
| large-memory | Release host runs | x86_64, riscv64; debug | svctest staged as the canonical svctest cell stages it, at 4 CPUs and 8192 MiB | none | svctest's phases past the RAM sizes at which a RAM-proportional cost overtakes a fixed margin, and RAM-sized byte counts past 2^32 (Large-memory cell below) |
| one-cpu | Canonical (the svctest boot) and release host runs (both boots) | x86_64, riscv64; debug | svctest staged as the canonical svctest cell stages it, with the test devices and `--suspend`, then usertest staged as Gating stages it, each at 1 CPU (`--cpus 1`) | none | a wait of a thread at an RT level that ends only while another CPU runs the threads below its level (One-CPU cell below) |
| 4kn | Local and release host runs | x86_64, riscv64; debug | svctest from a 4Kn disk (`mkdisk --block-size 4096`) | none | 4096-byte logical blocks (Disk variations below) |
| second-disk | Local and release host runs | x86_64, riscv64; debug | svctest with `/data/owners` and swap on a second disk (`mkdisk --split-data`, `--second-disk`) | none | the data and swap partitions on their own disk, named by the storage statement |
| shared-line | Local and release host runs | x86_64, riscv64; debug | as second-disk, both disks on one `INTx` line (`--second-disk-shared-line`), requiring virtio-blk's first wired delivery; on riscv64 a second boot at two NUMA nodes (`--cpus 4 --numa-nodes 2 --mem 1024`) | none | two virtio-blk devices served on one interrupt line, and its delivery; on riscv64 a wired line of an APLIC domain past the first, and svctest's `memmgr_numa_refill` phase (Disk variations below) |
| oversize-block | Local and release host runs | x86_64, riscv64; debug | svctest with a second disk at 8192-byte blocks (`--second-disk-block-size 8192`) | none | the refusal of a disk above virtio-blk's largest block size |
| no-iommu | Local and release host runs | x86_64, riscv64; debug | svctest with the IOMMU detached (`--iommu absent`) | none | devmgr's unconfined path (Release host runs below) |
| framebuffer | Local and release host runs | x86_64, riscv64; debug | svctest with QEMU std VGA and no window (`--display framebuffer`) | none | the framebuffer driver in the debug profile (Framebuffer cell below) |
| debug-port | Local and release host runs | x86_64, riscv64; debug | the debug port's `virtio-console` device | `debug-port` | the virtio-console driver, the debug port, and the GDB stub (Debug-port cell below) |
| hotplug | Local and release host runs | x86_64, riscv64; debug | two empty PCI Express root ports | `hotplug` | PCI Express hotplug (Hotplug cell below) |
| cet | Local and release host runs | x86_64; debug | KVM on CET shadow stacks, the ktest bundle | `cet` | CET shadow stacks (CET cell below) |
| tpm | Local and release host runs | x86_64; debug | a TPM 2.0 backed by `swtpm`, behind `tpm-tis` then `tpm-crb` | `tpm` | the TPM driver (TPM cell below) |

**Why local-only.** Hosted CI runners are ~4-vCPU machines whose boots run
under TCG, but for the ktest cell's one KVM boot at 4 vCPUs
([KVM boot](#kvm-boot-ktest-cell)); a 16-vCPU guest is a ~4× thread
oversubscription and a 128-vCPU guest a ~32×. High `-smp` coverage is local
by design, not an oversight. The local host runs below are procedurally
REQUIRED for the PRs that owe them, and the release host runs for each
release — binding the same way the
[pre-merge review](conventions.md#branch-and-pr-workflow) is, with no CI
surface.

**Driver coverage.** Every driver is covered in one of three tiers.

- **Main set.** The devices of the QEMU machine the canonical and boundary boots use (`q35` on
  x86_64, `virt` on riscv64, with AIA and the ACLINT's MTIMER in place of the SiFive CLINT, so the
  IMSIC is the firmware's only IPI device: [build-system.md](build-system.md) § QEMU and Firmware
  gives the firmware race a second IPI device opens), one per device type a boot needs, each the
  device of that type with the broadest QEMU support on both machines that the system or its
  firmware drives (a VirtIO PCI device where the system has a VirtIO driver of the type, or, for a
  type only the firmware drives, where the firmware has one; else the machine's built-in device),
  and the filesystem the boots mount. Each entry names the cells that exercise
  it, all of them canonical:
  - block: `virtio-blk-pci`, through the virtio-blk driver, which every svctest and usertest cell
    reads its disk through. Every launch has QEMU drop the guest's flushes of its disks
    ([xtask/README.md](../xtask/README.md#attached-devices) § Attached devices), so a write the
    device completes is in the host's page cache: no cell tests that a completed write survives a
    crash of the host, nor what a write costs on storage whose flush is slow;
  - console: the machine's 16550-compatible UART (COM1 on `q35`, the NS16550 on `virt`), through
    the serial driver: the output of every svctest and usertest boot, and the serial receive and
    serial restart rounds of the `terminal` case;
  - input: `virtio-keyboard-pci`, through the virtio-input driver: the keyboard and input
    restart rounds of the `terminal` case, and svctest's input checks (the drivers phase's input
    case and the devmgr phase's input ordinal);
  - entropy: `virtio-rng-pci`, which the firmware's RNG driver drives first, and from which the
    bootloader draws the pool seed and the KASLR words through its `EFI_RNG_PROTOCOL`: the
    `kaslr` case's boots of the ktest cells, and svctest's random phase; and at run time through the
    virtio-rng driver: svctest's hwrng checks (the drivers phases' hwrng read, restart, deny, and
    request-gate cases);
  - DMA confinement: the machine's IOMMU (`intel-iommu` on `q35`, `riscv-iommu-pci` on `virt`),
    through the iommu-vtd and iommu-riscv drivers: svctest's DMA confinement phase, and, for the
    message writes the riscv-iommu translates, its MSI delivery and MSI forge phases;
  - clock: the machine's RTC (the CMOS RTC on `q35`, the Goldfish RTC on `virt`), through the
    cmos-rtc and goldfish-rtc drivers: svctest's timed phases (the wall clock, timed's
    resolve of the RTC driver restarted, and its read after a sleep);
  - filesystem: FAT16, through the fatfs driver, on the partitions `mkdisk` formats (the ESP, root
    and data partitions, each FAT16 at its size; the swap partition is raw and no fatfs serves
    it): svctest's filesystem phases;
  - and the devices the harnesses drive, which only the svctest launches attach
    (`--test-devices`): QEMU's `edu`, which the test-only test-dma driver drives in svctest's DMA
    confinement and MSI delivery, forge, churn, and release phases, five `pci-testdev` functions,
    which the test-only test-fault driver serves in svctest's on-demand-bind phase, and, on x86_64,
    `vmgenid`, the generation source the kernel's snapshot detection reads: the `vmgenid` case.

  The main set holds no framebuffer: a system with no display is a supported configuration, which
  the debug svctest cells and the ktest and usertest cells boot headless; the release svctest cells
  boot QEMU std VGA beside it (Framebuffer cell below). Every code PR's CI cells
  boot the main set. A driver joins it only by replacing the main device of its type; any other
  driver adds cells to its own device surface (Device surfaces below), not to the main set.
- **Release set.** The main set and every driver with a QEMU-testable device, filesystem drivers
  included, each through its cells: the release host runs boot every device cell for each release
  (Release host runs below), and burn-in repeats the canonical cells' boots, its svctest boots
  headless in both profiles. The framebuffer driver's device, QEMU std VGA, is outside the main set
  because the boot with no display is the one every canonical harness makes; the release svctest
  cells boot it on every change that owes them, and the framebuffer cell (Framebuffer cell below)
  boots it in the debug profile. The virtio-console driver's device, the debug port, is outside it
  because only a launch that asks for a debug port attaches it: the debug-port cell (Debug-port cell
  below) boots it, and in CI the `terminal` case's boots and the `shutdown` case's GDB-stub boots
  attach it to reach the stub over it. The TPM driver's device, a TPM 2.0 behind QEMU's `tpm-tis` or
  `tpm-crb` and backed by `swtpm`, is outside it because only the `tpm` case attaches it; the tpm
  cell (TPM cell below) boots it.
- **Hardware only.** A driver whose device QEMU cannot present has no QEMU cell in either set; its
  README documents a hardware test procedure, and it is exercised on real hardware by that
  procedure. No in-tree driver is in this tier.

**Inert changes.** A change that alters only the following cannot change behaviour at any CPU count,
memory size, or device set, and owes no local host run of this section, whatever file it is in (a
new or changed proof harness still owes its local sizing, § Bounded verification):

- Markdown, and comment lines in source files, build scripts, and linker scripts;
- lint attributes: `#[allow(...)]`, `#[expect(...)]`, `#[warn(...)]`, `#[deny(...)]`, their inner
  `#![...]` forms, and a `#[cfg_attr(<predicate>, <lint attribute>)]`;
- code compiled only for host tests, proofs, or fuzzing: a module or item under `#[cfg(test)]`,
  `#[cfg(kani)]`, `#[cfg(fuzzing)]`, or a `#[cfg(any(...))]` of no predicate but `test`, `kani`,
  and `fuzzing` (§ Fuzzing), a `#[test]` function, or an attribute applied only under `cfg(kani)`
  (`#[cfg_attr(kani, ...)]`, § Bounded verification);
- checked-in fuzz inputs: the files under a crate's `fuzz/` directory (§ Fuzzing), which only its
  replay test and its fuzz target read;
- the deletion of a named function, constant, static, or type (not an `impl` block or a
  trait-method implementation; a module is the next item) that nothing names at the PR head
  outside comments and Markdown (`git grep -w <name> <head>` finds no other use) and that carries
  no attribute making it reachable without its name (`no_mangle`, `export_name`, `used`,
  `link_section`, `global_allocator`, or `panic_handler`, in any form: plain, `unsafe(...)`, or
  under `cfg_attr`);
- the deletion of a whole module, its source file or its inline `mod` block, that nothing names
  at the PR head outside comments and Markdown (`git grep -w <module> <head>` finds no other use),
  when its lines name an item the surfaces below list only to use it (pass, match, or construct
  its value) and define none of them, no surface below lists its file or a directory that holds
  it, none of its items carries one of the attributes the item above lists, it defines every type
  an `impl` block in it implements for, and it holds no `global_asm!` or `naked_asm!` invocation.
  A crate root and a build script, which Cargo reaches without a name, are not such a module, and
  any other changed line in a file that remains, the declaration that named the module included,
  is judged on its own.

**Identical images.** A PR whose own diff (When the runs are owed below) leaves every file
`cargo xtask build` installs identical, in every part a loader reads, on both architectures and in
both profiles, changes nothing a boot runs: every line of its own diff outside the host side named
below is inert.
The evidence is `cargo xtask compare-images`
([xtask/README.md](../xtask/README.md#cargo-xtask-compare-images)), never a comparison made by
hand. It builds the PR's merge base and its head in one scratch worktree and compares each
installed file: an ELF image by its loader-relevant header fields, its program headers and the
bytes of its `PT_LOAD` segments, and its allocated sections and note sections (the loaders read a
`.note.seraph.*` section by name); a PE image by its headers and sections, its link time stamps and
its debug directory aside; in both, the descriptor of a GNU build-id note aside, since the linker
computes the id over the symbol tables and debug information too; the bootloader bundle by its
entries; and any other file by its bytes.
Its verdict line names both commits and the four cells (x86_64 and riscv64, each debug and
release), and only `IDENTICAL` over all four makes the lines inert. The host side is judged as the
rest of this section judges it, verdict or not: every line under `xtask/`, and every line of a crate
xtask's build compiles in (each in-tree crate of the `[dependencies]` of `xtask/Cargo.toml`, and
each in-tree crate those depend on, such as `shared/gdb-rsp/`). The launchers, the disk tooling, and
the host-driven tests run on the host, outside every image, and the device surfaces below list items
of them, so identical images are no evidence about them. The verdict does not cover:

- a build that is not reproducible: two builds of one commit that differ make the command report a
  difference, so a PR loses the class but never claims it wrongly;
- a later head whose changes alter an image: a verdict at head H covers a later head M only when
  the PR's own diff makes the same changes at H and at M apart from changes the list above makes
  inert, and otherwise the command is run again at M, or the PR owes what its non-inert lines owe;
- what no loader reads: the symbol tables, the debug information, and the size of a file, which
  can move where the bootloader and procmgr place later data but no byte a loaded image holds.

A PR whose changes outside Markdown are all inert owes no local host run of this section, whatever
purpose it states. The surfaces below, and Repeat count, are judged on the non-inert lines only.

**Boundary surface.** The boundary boots below are owed when, and only when, the PR's own diff (see
When the runs are owed below) makes a non-inert change to the CPU-count surface, and the images that
run the changed line decide which: a line in a crate the ktest bundle builds (the kernel, the
bootloader, ktest, and every in-tree crate their builds reach) owes the boundary set, the ktest
bundle's boots; a line in a crate a userspace image builds owes the userspace boundary boots of the
code that runs it (Userspace boundary boots below); and a line in a crate both build, such as
`shared/ipc/`, owes both. A stated concurrency-fix purpose owes the whole boundary set on its own
(see Repeat count below). The CPU-count surface is the code that fixes the CPU-count width,
enumerates and brings up CPUs, sizes per-CPU storage, or signals across CPUs, and it is exactly what
this paragraph lists. Code that only reads `CPU_COUNT` or a `cpu_count` argument to iterate over
CPUs is not on it unless it lies in a whole-surface file, names a listed item, lies within one's
definition, or is a test case whose work grows with the CPU count (below); the rules of
[coding-standards.md](coding-standards.md) § CPU-Count Width and the release host runs cover it. The
surface is these files as a whole:

- `core/kernel/src/cpu_mask.rs` (the CPU mask type and its width);
- `core/kernel/src/percpu.rs` (per-CPU data and its slabs);
- `core/kernel/src/arch/x86_64/ap_trampoline.rs` and `core/kernel/src/arch/riscv64/ap_trampoline.rs`
  (AP and hart bringup);
- `core/kernel/src/ap_start.rs`, `core/kernel/src/cpu_stop.rs`, `core/kernel/src/cpu_online.rs` and
  `core/kernel/src/system_sleep.rs` (the start of an AP, its stop and restart, the set of CPUs that
  are online, and the sleep's stop and restart of the other CPUs);
- `core/kernel/src/mm/tlb_shootdown.rs` (the TLB-shootdown broadcast);
- `core/kernel/src/mm/tag_allocator.rs` (the per-CPU address-space tags, whose count it fits to
  the CPU count);

and, in any other file, a line that adds a structure with one entry or one bit per CPU, a line
that adds or changes a test case whose work grows with the CPU count (a ktest or svctest case
that runs a step, or spawns a thread, for each CPU), and a changed line that names one of these
items as a whole identifier or lies within one's definition (its attributes, signature, fields,
or body):

- CPU-count width: `MAX_CPUS`, `AtomicCpuMask`, `MaskSource`, `mask_words`, `set_boot_cpu_count`;
- per-CPU storage: `alloc_zeroed_slab` and the page count it takes (`slab_pages`); the per-CPU
  slab descriptor `PerCpuSlab`, whose `bytes` gives each per-CPU slab's byte count, every constant
  of that type (each slab's descriptor, which names the type), and `alloc_per_cpu_slab`, which
  allocates a slab from its descriptor; the definition of every function that calls
  `alloc_per_cpu_slab` or `alloc_zeroed_slab` (the per-CPU storage initialisers; a call to one is
  on the surface only when it names another listed item, as a call to an `init_ap_*` initialiser
  does), except `frame_map::init` and `init_cspace_registry`, which size RAM tables through
  `alloc_zeroed_slab` and are on the memory surface instead; every `init_storage` and
  `init_per_cpu_storage`, which take the boot CPU count and size per-CPU storage from it (a call to
  one names it, so a change to the count it passes is on the surface); `kernel_reserve_pages` (the
  CPU-scaled kernel reserve); and the element types of the per-CPU arrays and slabs, today
  `PerCpuData`, `PerCpuScheduler`, `ThreadControlBlock` (through `MaybeUninit`), `TssWithIopb`,
  `TagState`, `CpuRng`, `Acc`, `Sample`, `CpuDiag`, `SseHart`, `HardlockupWatch`, `IdleWake`,
  `SleepList`, `CpuList` (the thread registry's list per CPU),
  `TlbShootdownRequest`, `VectorRow`, `SlotEntry` (the riscv64 IMSIC identity rows, and each
  `VectorRow`'s entries), `DeliveryGate`,
  `CoreSlot` (the per-CPU core key and index of the SMT topology), and `SyscallScratch` (the
  per-CPU syscall scratch buffer)
  (`git grep -n -E 'alloc_(zeroed|per_cpu)_slab::<|; MAX_CPUS\]' <head>` lists the arrays and
  slabs, and also the slabs that are not per-CPU: the single-slot entropy pool, the tag pool, and
  the RAM-sized chunk tables of `frame_map::init` and `init_cspace_registry`). A change that
  alters an element type's size is on the surface whether it edits the type's own fields or a type
  or constant the element holds by value (for example `RunQueue` and `NUM_RUN_QUEUES` inside
  `PerCpuScheduler`, or `Prng` inside `CpuRng`), and so is a change to a constant that sizes a
  per-CPU allocation (`KERNEL_STACK_PAGES` for the idle stacks, and `TAG_STATE_BYTES`, the tag-state
  slab's element size);
- CPU enumeration and bringup: in the bootloader, the MADT walk (`madt_cpu_ids`, and `madt_cpu_id`,
  which reads each structure's CPU id, with the structure types and lengths it tests,
  `madt_type::LAPIC`, `madt_type::LOCAL_X2APIC`, `madt_type::RINTC`, `madt_len::LAPIC`,
  `madt_len::LOCAL_X2APIC`, and `madt_len::RINTC_ID`), the device tree's (`for_each_cpu`,
  `cpu_count` and `place_hart_ids`, and the CPU-node walk they run, `CpuWalk`, its node state
  `CpuState`, and `record_cpu_prop`), the placement both feed (`place_cpu_ids` and the per-CPU
  `record_cpu_id`), the sizing of the CPU-id array (`cpu_id_capacity` and `allocate_cpu_ids`),
  `step5_discover_cpu_topology`, `CpuTopology`, `discover_boot_hart_id` and `bsp_hardware_id`
  (the source of the BSP id that becomes `cpu_ids[0]`), and the handoff of the count and the CPU
  ids into `BootInfo` (`cpus.count` and `cpus.ids_phys`); in the kernel, the boot CPU count and
  ids (`info.cpu_count`,
  `boot_cpu_count`, and `boot_cpu_ids`, which reads the ids in place), `start_ap`,
  `sbi_hart_start`, `kernel_entry_ap`, every `init_ap`, and the `init_ap_*` per-CPU storage
  initialisers;
- IPI send and receive: `send_wakeup_ipi`, `send_tlb_shootdown_ipi`, `send_init_ipi`, `send_sipi`,
  `send_nmi_to`, the riscv64 message, its send and its claim (`IPI_EID`, `ipi_message`,
  `send_ipi`, `imsic_claim`, and `claimed`), `wait_for_ack`, `IpiWaitCtx`, the
  NMI backtrace request and the watchdog's wait for it (`nmi_backtrace_request`,
  `request_nmi_backtrace`, `dump_remote_frame`, `NMI_BACKTRACES_PRINTED`, and
  `REMOTE_FRAME_BUDGET_US`), the
  `IPI_VECTOR_*` constants, the x86_64 `ipi_*` stubs and handlers in `idt.rs`, the x86_64 NMI
  entry and the decision of its sources (`nmi_stub` and `nmi_handler` in `idt.rs`, and
  `nmi_sources` and `nmi_plan` in `pmu.rs`), the x86_64 ICR and
  x2APIC primitives and the mode they set (`apic_send_icr`, `wait_icr_idle`,
  `enable_x2apic_this_cpu`, `X2APIC_ENABLED`, `x2apic_supported`, `x2apic_enabled`,
  and `x2apic_wrmsr_fence`), `ICR_IDLE_BUDGET_US`, the bounded-wait helpers the ack and ICR
  waits run on (`WaitTimer`, `PassClock`, `AckLadder`, `spin_until`, and `MAX_SPINS_PER_UNIT`),
  the ack ladder's steps (the `ACK_*_US` constants), the riscv64 `handle_ipi`,
  and `sync_instruction_fetch`, which on riscv64 asks every hart for a `fence.i` through SBI
  RFENCE;
- the TLB-shootdown broadcast: `shootdown`, `shootdown_range`, `service_shootdowns`,
  `invalidate` (an edit's, in `address_space.rs`), and `needs_remote_shootdown`.

A changed line that only uses a listed type is not on the surface: an import of it, a signature
or type annotation that names it, a read or write of one of its fields, or a call of one of its
methods, where the line changes neither the type's fields or size, nor a structure with one
entry or one bit per CPU, nor how such a structure is sized or indexed. The listed types are
`AtomicCpuMask`, `MaskSource`, `PerCpuSlab`, `CpuTopology`, `IpiWaitCtx`, `WaitTimer`, and the
element types of the per-CPU arrays and slabs. A line that names any other listed item, or that
lies within a listed item's definition, stays on the surface.

A change anywhere else, however close to the scheduler or the SMP paths, is off the surface. The
release host runs (Release host runs below) boot every boundary for each release and are the
backstop for a scaling defect this surface misses. A boundary set MAY also be run for a PR that
does not owe it, when whoever coordinates the work (the orchestrator of a batch, or the
maintainer) judges that the change warrants it; nothing schedules such a run, and the PR body
reports it as a run the PR does not owe (Hangs at oversubscription below). A PR that adds an
item of the kinds above that names none of the listed items MUST add it to this list.
`cargo xtask lint-docs` fails when a name this list, the memory and device surfaces' lists, or
their screens state no longer names code, a tracked file, or a tracked directory (its
`md-coverage-symbols` rule, [xtask/README.md](../xtask/README.md#cargo-xtask-lint-docs)), so a
PR that renames or deletes a listed item updates the list in the same change. The commands below
screen a diff for the surface. The first lists the whole-surface files the diff changes. The
second prints every file header of the diff and every line, changed or context, that names a
listed item; `-W` widens each hunk to its whole enclosing item, so a change inside a listed
item's definition prints that item's name. Each printed name is a candidate: the PR owes the set
when a non-inert changed line names the item or lies within its definition, read in that file's
hunk, unless the line only uses a listed type as the paragraph above defines it. A printed
`alloc_per_cpu_slab` or `alloc_zeroed_slab` call is a candidate for the initialiser that
encloses it (except `frame_map::init` and `init_cspace_registry`, which the memory surface
covers): the set is owed when a non-inert changed line lies within that function, read in the
widened hunk. The screen finds named items and changes inside their definitions; it does not
follow a size change through a nested type or a sizing constant, so a diff that changes a
struct's fields or a constant's value is also read against the per-CPU storage bullet
(`git grep -n -w <name> <head>` shows where the type or constant is held). The screen does not
find a test case whose work grows with the CPU count either: a diff that adds or changes a ktest
or svctest case is read for one. A diff for which neither command prints a candidate, that adds
no per-CPU structure and no such test case, and whose type and constant changes reach no per-CPU
element or allocation is off the surface.

```sh
B=$(git merge-base <head> origin/master)
git diff --stat "$B" <head> -- core/kernel/src/cpu_mask.rs core/kernel/src/percpu.rs \
    core/kernel/src/ap_start.rs core/kernel/src/cpu_stop.rs core/kernel/src/cpu_online.rs \
    core/kernel/src/system_sleep.rs core/kernel/src/mm/tlb_shootdown.rs \
    core/kernel/src/mm/tag_allocator.rs 'core/kernel/src/arch/*/ap_trampoline.rs'
S='MAX_CPUS|AtomicCpuMask|MaskSource|mask_words|set_boot_cpu_count|alloc_zeroed_slab|slab_pages'
S="$S|init_storage|init_per_cpu_storage"
S="$S|PerCpuSlab|alloc_per_cpu_slab"
S="$S|kernel_reserve_pages|boot_cpu_count|PerCpuData|PerCpuScheduler|ThreadControlBlock"
S="$S|TssWithIopb|TagState|CpuRng|Acc|Sample|CpuDiag|SseHart|HardlockupWatch"
S="$S|TlbShootdownRequest|VectorRow"
S="$S|CpuTopology"
S="$S|SlotEntry|DeliveryGate|SyscallScratch|CoreSlot|IdleWake|SleepList|CpuList"
S="$S|madt_cpu_ids|for_each_cpu|cpu_count|record_cpu_id|place_cpu_ids|place_hart_ids"
S="$S|cpu_id_capacity|madt_cpu_id|CpuWalk|CpuState|record_cpu_prop"
S="$S|madt_type::(LAPIC|LOCAL_X2APIC|RINTC)|madt_len::(LAPIC|LOCAL_X2APIC|RINTC_ID)"
S="$S|const (LAPIC|LOCAL_X2APIC|RINTC): u8|const (LAPIC|LOCAL_X2APIC|RINTC_ID): usize"
S="$S|allocate_cpu_ids|cpus\.count|cpus\.ids_phys|info\.cpu_count|boot_cpu_ids"
S="$S|step5_discover_cpu_topology|start_ap|discover_boot_hart_id|bsp_hardware_id"
S="$S|sbi_hart_start|kernel_entry_ap|init_ap(_[a-z_]+)?|send_(wakeup|tlb_shootdown|init)_ipi"
S="$S|send_sipi|send_nmi_to|wait_for_ack|IpiWaitCtx"
S="$S|IPI_EID|ipi_message|send_ipi|imsic_claim|claimed"
S="$S|nmi_backtrace_request|request_nmi_backtrace|dump_remote_frame|NMI_BACKTRACES_PRINTED"
S="$S|REMOTE_FRAME_BUDGET_US|nmi_stub|nmi_handler|nmi_sources|nmi_plan"
S="$S|IPI_VECTOR_[A-Z_]+|ipi_[a-z_]+_(stub|handler)|apic_send_icr|wait_icr_idle"
S="$S|enable_x2apic_this_cpu|X2APIC_ENABLED|x2apic_supported|x2apic_enabled"
S="$S|x2apic_wrmsr_fence|ICR_IDLE_BUDGET_US|WaitTimer|PassClock|AckLadder|spin_until"
S="$S|MAX_SPINS_PER_UNIT|ACK_[A-Z_]+_US"
S="$S|handle_ipi|sync_instruction_fetch"
S="$S|shootdown(_range)?|invalidate|service_shootdowns|needs_remote_shootdown"
git diff -W "$B" <head> -- . ':(exclude)*.md' | grep -E "^\+\+\+ |\b($S)\b"
```

The boundary set is every boundary CPU count below, each once (`--runs 1`, as Repeat count
says): 16 and 128 CPUs on both architectures, riscv64 16 and 128 harts and x86_64 16 and 128
vCPUs. No run is wider than 128 CPUs, on either architecture: the 256- and 512-vCPU runs are removed
from every set by the maintainer's decision on
[#694](https://github.com/kottlerg/seraph/issues/694), since the 512-vCPU run (the old
`MAX_CPUS`) took most of an hour and saturated the host, and today's `MAX_CPUS` (8192) is past
any local host's reach; Known
boundaries below states what covers the widths past 128. Every run saves its log for the timing
report below (`--save-logs`).

```sh
# Boundary CPU counts, riscv64 (TCG on the 16-core reference host: the 16-hart
# run, at 1x, takes ~89 s; the 128-hart run ~125 s at 8x hart
# oversubscription; each budget is for HANG classification, see below):
T=target/xtask/ktest-timing
cargo xtask build --arch riscv64
cargo xtask mkdisk --harness ktest --arch riscv64
cargo xtask run --arch riscv64 --cpus 16 --suspend --runs 1 --timeout 300 \
    --save-logs $T
cargo xtask run --arch riscv64 --cpus 128 --suspend --runs 1 --timeout 660 \
    --save-logs $T

# Release-profile boundary boots, riscv64 (release host runs only, once each;
# the same-architecture rebuild needs no clean, only an architecture switch
# does; no timing logs are saved because the baselines below are debug-profile;
# the memory variation below runs on whatever sysroot is current, so it
# follows a debug-profile build, never the release boots above it):
cargo xtask build --arch riscv64 --release
cargo xtask mkdisk --harness ktest --arch riscv64
cargo xtask run --arch riscv64 --cpus 16 --suspend --runs 1 --timeout 300
cargo xtask run --arch riscv64 --cpus 128 --suspend --runs 1 --timeout 660

# Boundary CPU counts, x86_64 (KVM on the 16-core reference host: the 16-vCPU
# run, at 1x, takes ~79 s; the 128-vCPU run, at 8x vCPU oversubscription,
# ~117 s, since idle vCPUs halt; each budget is for HANG classification, see
# below):
cargo xtask clean
cargo xtask build
cargo xtask mkdisk --harness ktest
cargo xtask run --arch x86_64 --cpus 16 --suspend --runs 1 --timeout 240 \
    --save-logs $T
cargo xtask run --arch x86_64 --cpus 128 --suspend --runs 1 --timeout 600 \
    --save-logs $T

# Release-profile boundary boots, x86_64 (release host runs only, as above):
cargo xtask build --release
cargo xtask mkdisk --harness ktest
cargo xtask run --arch x86_64 --cpus 16 --suspend --runs 1 --timeout 240
cargo xtask run --arch x86_64 --cpus 128 --suspend --runs 1 --timeout 600

# Timing report (report only; see below):
B=xtask/baselines/ktest-timing
for a in riscv64 x86_64; do
    cargo xtask ktest-timing --base $T/$a-16cpu-1.log --wide $T/$a-128cpu-1.log
done
for w in riscv64-16 riscv64-128 x86_64-16 x86_64-128; do
    cargo xtask ktest-timing --baseline $B/${w}cpu.txt $T/${w}cpu-1.log
done
```

The release-profile boots, which only the release host runs make, reuse the debug budgets
provisionally, since no release boot time has been measured at these widths; a release run that
outlives one is a HANG to be examined, and its measured time re-derives the budget. Each debug
budget is the larger of three times the measured run and the measured run plus the longest failing
bound ktest stretches at that width
(60 s, `lifecycle_storm`'s `WAIT_POLLS` among others: 60 s at 16 CPUs, 480 s at 128),
rounded up to a minute, so a stuck cell reaches its own FAIL line before `run --runs` classifies
the run as a HANG. A change to the measured runs or to the longest stretched bound re-derives the
budgets.

The two 16-CPU runs are the 1x width the scaling below starts past (`UNSCALED_CPUS`, the reference
host's core count) and each architecture's base for the timing report's cross-width comparison.
The two 128-CPU runs are the widest, two full mask words at 8x oversubscription; 128 harts is also
the count at which hart-scaled firmware allocations once collided with the kernel image's load
address ([#377](https://github.com/kottlerg/seraph/issues/377)). The partial-word mask paths, a
count past one 64-bit word that does not fill the next, are host-tested rather than booted (Known
boundaries below).

Past 16 CPUs ktest stretches the wall-clock bounds
[core/ktest/README.md § Tier S](../core/ktest/README.md#tier-s--srcstress) lists by the
oversubscription factor the width implies, so a slow step at a boundary run is not taken for a
stuck one while the CI widths keep the tight budgets; its stress cells make their full attempt
counts at every width.

**Timing report.** The stretched bounds assume that a cell's cost grows at most linearly with the
width; the boundary runs measure it. `cargo xtask ktest-timing`
([xtask/README.md](../xtask/README.md#cargo-xtask-ktest-timing)) reads the saved logs and reports,
per tier and per cell, the wall time between the stamps ktest prints (a cell's start line and its
`PASS` or `FAIL` line), with the boot to ktest's start, ktest's span, and the host's wall time for
the run below them. Across widths it reports, per architecture, the 16- and 128-CPU times, their
ratio `R`, and `R/F`, the ratio over the width factor `F` (8). Within a width it compares each log
with the baseline of its architecture and width under `xtask/baselines/ktest-timing/`, whose header
records the commit and the reference host's CPU, kernel, QEMU, accelerator settings (KVM's module
parameters on x86_64), and clocksource, and warns when one differs in the comparison. A row is
flagged when `R/F`, or its ratio to the baseline, exceeds 1.5 and its time exceeds the expected one
(`F` times the base, or the baseline's) by at least 1 s; the cells are listed by that ratio, highest
first. Every cell makes the same attempts at both widths, so `R` is the growth of the cell's whole
cost. The report is a report, not a gate: a PR that owes the boundary set carries it in its body,
and no flag blocks a PR or a tag until the threshold is calibrated against the baselines and made a
gate. A baseline is rewritten on the reference host: from runs at a `master` commit when the host's
QEMU, kernel, or accelerator settings change, and by the PR that changes a cell's cost on purpose,
from runs at a commit of that PR whose boot-image code (the `ktest-commit` of
[xtask/README.md](../xtask/README.md#cargo-xtask-ktest-timing)) is the code its merge brings to
`master`, taken again when `master` changes that code before the merge.

**Userspace boundary boots.** A per-CPU structure, or a test case whose work grows with the CPU
count, in a service, in svctest, in a program, or in a runtime runs in no ktest boot, so a line of
it on the CPU-count surface owes a boot of the code that runs it, once each (`--runs 1`) on a
debug-profile sysroot at riscv64 16 harts, x86_64 16 vCPUs, and x86_64 128 vCPUs: svctest staged as
the canonical svctest cell stages it, with the test devices, `--suspend`, and its crash reports
read, for the services, drivers, and runtimes its boot starts and for svctest itself; usertest,
staged as Gating stages it, for a program only usertest runs (under `apps/`); and, for code neither
boot starts,
the launch of the cell that runs it with `--cpus` at each count, on the architectures that cell
boots: ubench, on a debug-profile sysroot staged with `mkdisk --harness init --ubench`, booted with
a framebuffer and without `--icount`, so under KVM on x86_64 as every other boot here; or the device
cell of a driver the svctest boot does not start (the framebuffer, TPM, and virtio-console drivers
and the GDB stub; Device surfaces above), so the TPM driver's at x86_64 16 and 128 vCPUs alone. The
commands below give each launch. A device cell's launch keeps that cell's own bounds, or its budget
for a `run` boot; the ubench boot's budget is provisional at the `bench` cell's 900 s, unmeasured;
and a run that outlives a bound or budget at these counts is a HANG to be examined. Userspace reads
the CPU count from `SYS_SYSTEM_INFO` and holds no CPU set of its own, so its per-CPU work does not
depend on the architecture: the 128-vCPU boot, under KVM, runs it at the widest count the boundary
set boots, and the 16-hart boot runs it past the canonical 4 CPUs on riscv64. No boot runs svctest
or usertest at 128 harts on riscv64: svctest's timed checks are not stretched by the
oversubscription factor as ktest's are, and a 128-hart svctest boot under TCG, at 8x
oversubscription, runs for about half an hour (Known boundaries below). Each budget is
the larger of three times the measured run on the reference host and that run plus 100 s, rounded up
to a minute, the rule the disk variations' budget follows; a change to these boots' times re-derives
them. The measured runs of svctest, at b43c89747 with no other QEMU on the host, are 910 s at
riscv64 16 harts, 428 s at x86_64 16 vCPUs, and 439 s at x86_64 128 vCPUs. Each budget counts up to
42 s on top of its run, for what those runs left out: the up to 41 s of svctest's
`system_sleep_abort` and `system_sleep` phases, and the 1 s more that its `timed_rtc_answer` phase
takes. Those of usertest are 20 s at riscv64 16 harts, at f74636161, and, at 595875201, 4.5 s at
x86_64 16 vCPUs and 6.9 s at x86_64 128 vCPUs. The first measured ubench run re-derives that boot's
provisional budget. The svctest times and the x86_64 usertest times were taken on a host keeping
time on the acpi_pm clocksource.

```sh
# Userspace boundary boots, svctest (clean between architectures):
cargo xtask build --arch riscv64
cargo xtask mkdisk --arch riscv64 --repack-only --svctest ci
cargo xtask run --arch riscv64 --cpus 16 --runs 1 --timeout 2880 --test-devices --suspend \
    --crash-reports reports
cargo xtask clean
cargo xtask build
cargo xtask mkdisk --repack-only --svctest ci
cargo xtask run --arch x86_64 --cpus 16 --runs 1 --timeout 1440 --test-devices --suspend \
    --crash-reports reports
cargo xtask run --arch x86_64 --cpus 128 --runs 1 --timeout 1500 --test-devices --suspend \
    --crash-reports reports

# Userspace boundary boots, usertest (for a line under apps/; per architecture, at the
# counts above, usertest staged as the One-CPU cell's commands below stage it):
cargo xtask run --arch <arch> --cpus <n> --runs 1 --timeout 120 --crash-reports none

# Userspace boundary boots of code neither boot above starts (per architecture, at the
# counts above; clean between architectures):
# ubench (provisional budget, see above):
cargo xtask build --arch <arch>
cargo xtask mkdisk --arch <arch> --harness init --ubench
cargo xtask run --arch <arch> --cpus <n> --runs 1 --timeout 900 --display framebuffer
# the framebuffer driver: the framebuffer cell's boot (Framebuffer cell below)
cargo xtask mkdisk --arch <arch> --harness init
cargo xtask mkdisk --arch <arch> --repack-only --svctest ci
cargo xtask run --arch <arch> --cpus <n> --runs 1 --timeout 2700 \
    --display framebuffer --test-devices --suspend --fail-also 'framebuffer case skipped'
# the virtio-console driver and the GDB stub: the debug-port cell
cargo xtask mkdisk --arch <arch> --harness init
cargo xtask test debug-port --arch <arch> --cpus <n>
# the TPM driver, x86_64 only: the TPM cell
cargo xtask mkdisk --arch x86_64 --harness init
cargo xtask test tpm --cpus <n>
```

**Memory surface.** The memory variation below is owed when, and only when, the PR's own diff makes
a non-inert change to the memory surface: the code that sizes or maps physical memory by the guest's
RAM, exactly as listed here. It is `core/kernel/src/mm/buddy.rs` and `core/kernel/src/mm/init.rs` as
a whole, and, in any other file, a changed line that names, or lies within the definition of, one of
these items: the boot memory map and the direct map (`translate_memory_map`, `max_ram_address`,
`direct_map_ceiling`, `compute_max_physical_address`, `init_kernel_page_tables`,
`BOOT_TABLE_POOL_SIZE`, and the stage-2 table carve, `stage2_table_bound`, `find_boot_table_carve`,
and its bootstrap, `carve_bootstrap_end`, `carve_frames_below`, `map_carve_rest`, `switch_to_carve`,
and `extend_carve_mapped`), and the drain of RAM into Memory caps (`drain_and_install_seed`,
`reserve_init_backing`, `coalesced_extent_count`, `init_info_descriptor_bound`,
`INIT_INFO_DESCRIPTOR_CAPACITY`, `populate_cspace`, `complete_extent_descriptors`, and
`INIT_INFO_MAX_PAGES`), the frame map table's DRAM-span sizing (`dram_bounds`, `DRAM_BOUNDS`,
`frame_map::init`, `chunk_slots`, and `CHUNK_ORDER`), the `CSpace` registry arena's RAM sizing
(`init_cspace_registry`, `chunks_for_ram`, and `REGISTRY_CHUNK_ORDER`), and the kernel-stack
guard-table reserve's RAM sizing (`reserve_frames`). The screen works as the boundary one does:

```sh
git diff --stat "$B" <head> -- core/kernel/src/mm/buddy.rs core/kernel/src/mm/init.rs
M='translate_memory_map|max_ram_address|direct_map_ceiling|compute_max_physical_address'
M="$M|init_kernel_page_tables|BOOT_TABLE_POOL_SIZE|stage2_table_bound|find_boot_table_carve"
M="$M|carve_bootstrap_end|carve_frames_below|map_carve_rest|switch_to_carve|extend_carve_mapped"
M="$M|drain_and_install_seed|reserve_init_backing|coalesced_extent_count"
M="$M|init_info_descriptor_bound|complete_extent_descriptors"
M="$M|INIT_INFO_DESCRIPTOR_CAPACITY|populate_cspace|INIT_INFO_MAX_PAGES"
M="$M|dram_bounds|DRAM_BOUNDS|frame_map::init|chunk_slots|CHUNK_ORDER"
M="$M|init_cspace_registry|chunks_for_ram|REGISTRY_CHUNK_ORDER|reserve_frames"
git diff -W "$B" <head> -- . ':(exclude)*.md' | grep -E "^\+\+\+ |\b($M)\b"

# Memory variation (either arch; boots the current sysroot, so a debug-profile build):
cargo xtask run --arch <arch> --cpus 4 --mem 1024 --runs 1 --timeout 300
```

**Device surfaces.** The device cells, the boots of the system's devices that the canonical cells do
not make, are owed when, and only when, the PR's own diff makes a non-inert change to a device
surface that owes them. They are the storage cells of Disk variations below, each on each
architecture (4kn, the 4Kn disk; second-disk, the data partition on a second disk; shared-line, that
disk on the first disk's interrupt line; and oversize-block, the refused 8192-byte second disk),
no-iommu, the no-IOMMU variant of Release host runs below, framebuffer, the boot of Framebuffer cell
below, debug-port, the boot of Debug-port cell below, and hotplug, the boots of Hotplug cell below,
each on each architecture, and cet, the boot pair of CET cell below, and tpm, the boot pair of TPM
cell below, on x86_64 alone. A driver's
device surface is that driver's code, with the harness check that drives that driver alone where its
row names one; the storage-wide surface is the code every storage cell runs beside its drivers; and
the shared surface is what every driver shares, the launchers' attachment of the IOMMU in front of
every device included. Each surface is the files and directories its row lists, as a whole, and, in
any other file, a changed line that names one of its listed items as a whole identifier or lies
within one's definition; an item the row lists by its definition alone is on a surface only by a
changed line within that definition. In a file outside a
surface's files and directories, a changed line that names a listed type only in an import or
re-export, or in a signature or type annotation, is not on that surface by that name; it stays on
one when it names another listed item or lies within a listed item's definition. A line that reads
or writes one of the type's fields, calls one of its methods, or constructs or matches its value
names it in another use and stays on the surface. The exemption reaches no listed function
or constant: each stays on a surface as the sentences above define. The listed
types are `InterruptObject`, `Iommu`, `InterruptRemapping`, `X86Irqchip`, `SecondDisk`, `DiskLine`,
`BlockSize`, `FramebufferInfo`, `InitFramebufferInfo`, `QemuDisplay`, `HotplugControl`,
`BootEntropy`, `Tpm`, and `TpmInterface`. A PR owes
the cells of every surface a non-inert line of its own diff is on.

| Surface | Files, directories, and items | Cells it owes |
|---|---|---|
| Shared: devmgr, the VirtIO core, the IRQ delivery path, and the devmgr protocol | `services/devmgr/` and the firmware-table formats it decodes with (`shared/firmware-tables/`), `services/drivers/virtio/core/`, `services/drivers/power/`, `core/kernel/src/irq.rs`, `core/kernel/src/arch/x86_64/ioapic.rs`, `core/kernel/src/arch/riscv64/aia.rs`, `core/kernel/src/arch/riscv64/aia_encoding.rs`, `core/kernel/src/arch/x86_64/msi.rs`, and `core/kernel/src/arch/x86_64/remap.rs`; the IRQ syscalls (`sys_irq_register`, `sys_irq_ack`, `sys_irq_msg_alloc`, `sys_irq_route`, and `sys_irq_remap`) and the kernel's Interrupt object (`InterruptObject`); the device-interrupt routing and entry (`route_device_irq`, `unroute_device_irq`, `irq_line_count`, `dispatch_device_irq`, the message-signaled targets' slots (`alloc_message_target`, `free_message_target`, and the slot entry a delivery reads, `slot_entry`), and, on x86_64, `irq_dispatch`, `common_irq_trampoline`, `device_irq_stubs`, `ioapics_into`, `select_ioapics`, and the allocation of the per-CPU device-vector rows the routes and targets take (`init_vector_storage`)); the interrupt-remapping switch and the entries it needs (`set_remap`, `remap_entry`, and `remap_handles`); the interrupt controller's acknowledge, mask, and unmask (by definition alone: `acknowledge`, `mask`, and `unmask` in `core/kernel/src/arch/*/interrupts.rs`); the riscv64 external-interrupt dispatch and claim (`dispatch_external`), the allocation of the IMSIC identity rows the routes and targets take (`init_eid_storage`), and the interrupt id range `SYS_IRQ_REGISTER` admits (`MIN_IRQ_ID` and `MAX_IRQ_ID`); and the devmgr protocol modules, as files (`shared/ipc/src/devmgr_labels.rs`, `shared/ipc/src/devmgr_errors.rs`, `shared/ipc/src/devmgr_dma_labels.rs`, `shared/ipc/src/devmgr_dma_errors.rs`, `shared/ipc/src/driver_power_labels.rs`, and `shared/ipc/src/device_info_kind.rs`); and the launchers' IOMMU attachment and the irqchip it decides (`Iommu`, `virtio_property`, `RISCV_IOMMU_DEVICE`, `X86_IOMMU_DEVICE`, `X86_IOMMU_DEVICE_DMA_ONLY`, `InterruptRemapping`, `X86Irqchip`, `X86_MACHINE_SPLIT_IRQCHIP`, and `X86_MACHINE_KVM_IRQCHIP`) | every device cell |
| Storage-wide: vfsd, the storage protocol, and xtask's disk tooling | `services/vfsd/` (its GPT crate, `services/vfsd/gpt/`, included), the crate of its rule for a held disk, `shared/held-disk/`, the storage statement's crate `shared/storage-statement/`, `xtask/src/disk.rs`, its GPT writer `xtask/src/gpt.rs`, its FAT writer `xtask/src/fat.rs`, and `xtask/src/commands/mkdisk.rs`; the protocol modules between vfsd, the filesystem drivers, and the block drivers, as files (`shared/ipc/src/vfsd_labels.rs`, `shared/ipc/src/vfsd_errors.rs`, `shared/ipc/src/fs_labels.rs`, `shared/ipc/src/fs_errors.rs`, `shared/ipc/src/blk_labels.rs`, `shared/ipc/src/blk_errors.rs`, `shared/ipc/src/blk_location.rs`, and `shared/ipc/src/blk_region.rs`); and the launchers' disk devices and options (`blk_device`, `drive_arg`, `disk_cache`, `DISK_CACHE_NO_FLUSH`, `check_block_size`, `SecondDisk`, `disk_block_size`, `second_disk` and the `second_disk_*` options, `second_src`, `second_dst`, `second_line`, `DiskLine`, `SecondSlot`, `FIRST_DISK_SLOT`, `SECOND_DISK_SLOT`, `SHARED_LINE_FIRST_DISK_SLOT`, `MOVED_DISK_SLOT`, `first_disk_slot`, `SECOND_DISK_LOCATION`, `BlockSize`, and `split_data`) | every storage cell |
| virtio-blk, and the server side of the block contract | `services/drivers/virtio/blk/` and the crate of the grants, regions and transfers it serves, `shared/blk-server/` | every storage cell, and no-iommu |
| fatfs | `services/fs/fat/` and `services/fs/session/` | 4kn |
| virtio-input | `services/drivers/virtio/input/` | no-iommu |
| virtio-rng and the `hwrng` class | `services/drivers/virtio/rng/`, its class protocol crate (`shared/hwrng-protocol/`), and svctest's hwrng checks, which drive it (by definition alone: `hwrng_read_phase`, `hwrng_restart_phase`, `hwrng_read`, `hwrng_denied`, and `hwrng_refusals`) | no-iommu |
| virtio-console, the debug port, and the GDB stub | `services/drivers/virtio/console/`, the fixture and the host test that drive it (`services/fixtures/debug-echo/` and `xtask/src/commands/test/debug_port/echo.rs`), the protocol crate both ends of that test frame with (`shared/gdb-rsp/`), and the launchers' debug-port attachment (`debug_port_args` and `DEBUG_PORT_CHARDEV`); the GDB stub, its target, and the host test that drives them (`services/gdbstub/`, `xtask/src/debug_stub.rs`, and `xtask/src/commands/test/debug_port/gdb.rs`; by definition alone: the `debugger` fixture's `gdb_target`, `gdb_target_tick`, and `gdb_target_worker_step`); and procmgr's side of a debugger's attach that only that test drives (by definition alone: `handle_list_processes`, `handle_detach_process`, `restore_crash_bindings`, `watch_debugger`, and `check_debuggers`) | debug-port |
| test-dma | `services/drivers/test-dma/`, its protocol module, a file (`shared/ipc/src/test_dma_labels.rs`), the launchers' `edu` attachment (`EDU_DEVICE`), and svctest's DMA confinement, MSI delivery, MSI forge, MSI churn and MSI release checks, which drive it (by definition alone: `dma_confinement_phase`, `msi_delivery_phase`, `msi_forge_phase`, `msi_churn_phase`, `msi_release_phase`, `iommu_restart_phase`, `call_test_dma`, and `served_test_dma`) | no-iommu, and hotplug |
| PCI Express hotplug | the fixture and the host test that drive it (`services/fixtures/hotplug-check/` and `xtask/src/commands/test/hotplug.rs`), and the launchers' hotplug ports (`hotplug_port_args`, `HOTPLUG_PORT_DEVICE`, `HOTPLUG_PORT_ID`, `HOTPLUG_DISK_PORT_DEVICE`, `HOTPLUG_DISK_PORT_ID`, `X86_NATIVE_HOTPLUG_GLOBAL`, `HotplugControl`, `HotplugPort`, `PortDisk`, `PORT_DISK_ID`, `PORT_DISK_NODE`, `PORT_DISK_LOCATION`, `port_disk_properties`, `port_disk_block_size`, `boot_disk_behind_port`, and `EDU_DMA_MASK`) and QMP's `blockdev-add`, `device_add` and `device_del` (`blockdev_add_raw`, `blockdev_add_raw_message`, `device_add`, `device_add_message`, `Property`, `device_del`, `device_del_message`, `device_del_request`, and `device_deleted`); and acpid's side of the firmware's ACPI PCI hotplug, which only the hotplug cell's firmware boot drives: its hotplug module (`services/acpid/src/hotplug.rs`), whose `HotplugSlots`, `HotplugJob`, and `HotplugNote` the server and the host hold, and the slots start-up hands to the evaluation thread (`hotplug_slots`); the hotplug thread and the evaluation thread's handling of a hotplug `Notify` and of a hotplug job's end (`HotplugServer`, `start_hotplug`, `route_hotplug_notes`, `ask_hotplug`, `end_hotplug_job`, `run_hotplug_methods`, and `Work::Hotplug`); the host's keeping of a hotplug `Notify` (`take_hotplug_notes`, and by definition alone: `notify` in `services/acpid/src/platform.rs`); and the `ACPI_HOTPLUG` call (`acpi_hotplug`) | hotplug |
| framebuffer, and the GOP framebuffer's path to it | `services/drivers/framebuffer/`, `core/boot/src/framebuffer.rs`, and `core/kernel/src/framebuffer.rs`, and the glyph chain every framebuffer renderer resolves through, `shared/text/` and `shared/font/`; the bootloader's GOP query and boot console (`query_gop` and `init_framebuffer`), the boot-protocol and init-protocol framebuffer records (`FramebufferInfo` and `InitFramebufferInfo`), and the kernel's console rebase and direct-map placement of the framebuffer (`rebase_framebuffer` and `framebuffer_above`), whose present-framebuffer paths only a boot with a GOP takes; and the launchers' display attachment (`QemuDisplay` and `display_args`) | framebuffer |
| serial, the RTC drivers, the IOMMU drivers, and the other test-only drivers | `services/drivers/serial/`, `services/drivers/cmos/`, `services/drivers/goldfish-rtc/`, `services/drivers/iommu/`, and `services/drivers/test-fault/` | none: the canonical cells boot their devices (Driver coverage above), and the no-iommu cell runs no IOMMU driver |
| TPM 2.0, and the bootloader's seed of its registers | `services/drivers/tpm/`, its class protocol crate (`shared/hwrng-protocol/`), which the virtio-rng row lists too, the host test that drives it and the recipe of its fixture (`xtask/src/commands/test/tpm.rs` and `rootfs/system/config/svcmgr/tests/device-sleep.svc`), and the launchers' TPM attachment (`Tpm`, `TpmInterface`, and `tpm_args`); and the bootloader's `TPM2` table seed, which only a boot with a TPM takes (`tpm2_register_window`, `tpm_register_window`, `TPM2_OFF_CONTROL_AREA`, `TPM2_OFF_START_METHOD`, `TPM2_MIN_LEN`, `TPM2_START_FIFO`, and `TPM2_START_CRB`) | tpm |
| The boot-entropy path of `virtio-rng-pci` | the bootloader's draw (`step5c_fetch_boot_entropy`, `BootEntropy`, and `take_rng_seed`) | none: the canonical cells boot it (Driver coverage above) |
| The CPU's CET shadow stacks, the kernel's x86_64 shadow-stack path | `core/kernel/src/arch/x86_64/shadow_stack.rs`, the host test that drives it and its gdbstub client (`xtask/src/commands/test/cet.rs` and `xtask/src/qemu_gdb.rs`), and the launchers' pin of the guest CPU's `cet-ss` property (`X86ShadowStack`); every use of the module (`shadow_stack`) and of the Thread slot's shadow-stack page (`shadow_page`, `shadow_offset`, and `set_shadow_stack_pages`); the per-CPU and boot shadow-stack pages (`shadow_on_boot_cpu`, `make_shadow_pages`, `idle_shadow_pages`, `cpu_shadow_pages`, and `idle_saved_state`); the direct-map encoding and its retry (`mm::stack_guard`'s `shadow_entry`, `new_shadow_stack_page`, and `kernel_write_fault_is_spurious`); the code that runs on the supervisor shadow stack at every entry from user mode, or decides whether shadow stacks are on (`seraph_enter_from_user`, `__x86_indirect_thunk_r11`, `rewrites_returns`, and `RETURN_REWRITING`); and the paths shadow stacks check or switch (by definition alone: the x86_64 `switch`, `syscall_entry`, and `page_fault_handler`, and `mm::stack_guard`'s `hole` and `close`) | cet |
| The hart's Zicfiss shadow stacks, the kernel's riscv64 shadow-stack path | `core/kernel/src/arch/riscv64/shadow_stack.rs`, the host test that drives it (`xtask/src/commands/test/zicfiss.rs`), and the launchers' `zicfiss` property (`RiscvZicfiss`) | none: the canonical riscv64 cells boot it, the `zicfiss` case among them |

The 4kn cell runs the virtio-blk and fatfs drivers at 4096-byte blocks; the second-disk,
shared-line, and oversize-block cells vary the disks virtio-blk serves, and none of them varies what
fatfs reads. The no-iommu cell boots devmgr, the test-dma driver, and svctest's DMA confinement and
MSI delivery, forge, churn, and release checks unconfined, and every VirtIO driver without
`VIRTIO_F_ACCESS_PLATFORM`, which the launchers have a device offer only with the IOMMU attached, so
the shared surface (the launchers' IOMMU attachment among it), virtio-blk, virtio-input, virtio-rng,
and test-dma owe it. The cet cell runs the kernel on the CPU's CET shadow stacks, which neither a CI
runner nor TCG does, so the canonical cells boot every path the CET row lists only with shadow
stacks off; the shared surface owes it too, since the IRQ entry and exit run on the shadow stack
when it is on. A PR that adds a driver adds its row, with its directory and the cells that
exercise its device, and a PR that adds a cell names the surfaces that owe it. `cargo xtask
lint-docs` checks this list as it checks the two above, its directories (written with a trailing
`/`) included, and resolves its items in xtask's own sources too. The screen works as the boundary
one does: the first command lists the changed files on a surface as a whole, and the others print
every candidate, which the PR owes the surface's cells for when a non-inert changed line names the
item or lies within its definition (within it alone for an item listed by definition alone), read
in that file's hunk, unless the line names a listed type only in an import, a re-export, a
signature, or a type annotation, as the first paragraph of Device surfaces defines it.

```sh
git diff --stat "$B" <head> -- services/devmgr/ shared/firmware-tables/ \
    services/drivers/virtio/core/ core/kernel/src/irq.rs core/kernel/src/arch/x86_64/ioapic.rs \
    core/kernel/src/arch/riscv64/aia.rs core/kernel/src/arch/riscv64/aia_encoding.rs \
    core/kernel/src/arch/x86_64/msi.rs core/kernel/src/arch/x86_64/remap.rs services/vfsd/ \
    shared/held-disk/ shared/storage-statement/ xtask/src/disk.rs xtask/src/gpt.rs \
    xtask/src/fat.rs xtask/src/commands/mkdisk.rs \
    services/drivers/virtio/blk/ shared/blk-server/ services/fs/fat/ services/fs/session/ \
    services/drivers/virtio/input/ services/drivers/virtio/rng/ shared/hwrng-protocol/ \
    services/drivers/test-dma/ services/drivers/framebuffer/ \
    services/drivers/virtio/console/ services/fixtures/debug-echo/ \
    xtask/src/commands/test/debug_port/echo.rs \
    services/fixtures/hotplug-check/ xtask/src/commands/test/hotplug.rs \
    services/acpid/src/hotplug.rs \
    shared/gdb-rsp/ services/gdbstub/ xtask/src/debug_stub.rs \
    xtask/src/commands/test/debug_port/gdb.rs \
    core/boot/src/framebuffer.rs core/kernel/src/framebuffer.rs shared/text/ shared/font/ \
    core/kernel/src/arch/x86_64/shadow_stack.rs xtask/src/commands/test/cet.rs \
    xtask/src/qemu_gdb.rs shared/ipc/src/devmgr_labels.rs shared/ipc/src/devmgr_errors.rs \
    shared/ipc/src/devmgr_dma_labels.rs shared/ipc/src/devmgr_dma_errors.rs \
    shared/ipc/src/blk_region.rs shared/ipc/src/blk_location.rs \
    shared/ipc/src/device_info_kind.rs shared/ipc/src/vfsd_labels.rs shared/ipc/src/vfsd_errors.rs \
    shared/ipc/src/fs_labels.rs shared/ipc/src/fs_errors.rs shared/ipc/src/blk_labels.rs \
    shared/ipc/src/blk_errors.rs shared/ipc/src/test_dma_labels.rs services/drivers/tpm/ \
    xtask/src/commands/test/tpm.rs rootfs/system/config/svcmgr/tests/device-sleep.svc
D='sys_irq_(register|ack|msg_alloc|route|remap)|(un)?route_device_irq|irq_line_count'
D="$D|dispatch_device_irq|set_remap|remap_entry|remap_handles"
D="$D|irq_dispatch|common_irq_trampoline|device_irq_stubs|ioapics_into|select_ioapics"
D="$D|(alloc|free)_message_target|slot_entry|init_vector_storage"
D="$D|InterruptObject|dispatch_external|init_eid_storage|M(IN|AX)_IRQ_ID"
D="$D|Iommu|virtio_property|RISCV_IOMMU_DEVICE"
D="$D|X86_IOMMU_DEVICE(_DMA_ONLY)?|InterruptRemapping|X86Irqchip"
D="$D|X86_MACHINE_(SPLIT|KVM)_IRQCHIP|EDU_DEVICE"
D="$D|dma_confinement_phase|msi_(delivery|forge|churn|release)_phase|(call|served)_test_dma"
D="$D|hwrng_re(ad|start)_phase|hwrng_read|hwrng_(denied|refusals)"
D="$D|QemuDisplay|display_args|query_gop|init_framebuffer|(Init)?FramebufferInfo"
D="$D|rebase_framebuffer|framebuffer_above|debug_port_args|DEBUG_PORT_CHARDEV"
D="$D|hotplug_port_args|HOTPLUG_(DISK_)?PORT_(DEVICE|ID)|X86_NATIVE_HOTPLUG_GLOBAL|HotplugControl"
D="$D|HotplugPort|PortDisk|PORT_DISK_(ID|NODE|LOCATION)|port_disk_(properties|block_size)"
D="$D|boot_disk_behind_port|Property|blockdev_add_raw(_message)?"
D="$D|EDU_DMA_MASK|device_add(_message)?|device_del(eted|_message|_request)?"
D="$D|Hotplug(Slots|Job|Note|Server)|hotplug_slots|start_hotplug|route_hotplug_notes"
D="$D|ask_hotplug|end_hotplug_job|run_hotplug_methods|Work::Hotplug|take_hotplug_notes"
D="$D|acpi_hotplug"
D="$D|gdb_target(_tick|_worker_step)?|handle_list_processes|handle_detach_process"
D="$D|restore_crash_bindings|watch_debugger|check_debuggers"
D="$D|blk_device|check_block_size|SecondDisk|disk_block_size|BlockSize|split_data"
D="$D|drive_arg|disk_cache|DISK_CACHE_NO_FLUSH"
D="$D|second_disk(_[a-z_]+)?|second_(src|dst|line)|DiskLine"
D="$D|(FIRST|SECOND|SHARED_LINE_FIRST|MOVED)_DISK_SLOT|first_disk_slot|SecondSlot"
D="$D|SECOND_DISK_LOCATION"
D="$D|shadow_stack|shadow_page|shadow_offset|set_shadow_stack_pages|shadow_on_boot_cpu"
D="$D|make_shadow_pages|(idle|cpu)_shadow_pages|idle_saved_state|shadow_entry"
D="$D|new_shadow_stack_page|kernel_write_fault_is_spurious"
D="$D|seraph_enter_from_user|__x86_indirect_thunk_r11|rewrites_returns|RETURN_REWRITING"
D="$D|Tpm|TpmInterface|tpm_args|tpm2?_register_window"
D="$D|TPM2_(OFF_CONTROL_AREA|OFF_START_METHOD|MIN_LEN|START_FIFO|START_CRB)"
git diff -W "$B" <head> -- . ':(exclude)*.md' | grep -E "^\+\+\+ |\b($D)\b"
git diff -W "$B" <head> -- 'core/kernel/src/arch/*/interrupts.rs' |
    grep -E "^\+\+\+ |\b(acknowledge|mask|unmask)\b"
git diff -W "$B" <head> -- core/kernel/src/arch/x86_64/ core/kernel/src/mm/stack_guard.rs |
    grep -E "^\+\+\+ |\b(switch|syscall_entry|page_fault_handler|hole|close)\b"
git diff -W "$B" <head> -- services/acpid/src/platform.rs | grep -E "^\+\+\+ |\bnotify\b"
```

**Repeat count.** Every owed run, local or release, runs once (`--runs 1`), apart from the
host-mode runs of [Benchmarks](#benchmarks-bench-cell), 5 of each boot; nothing else raises the
count. A PR states a concurrency-fix purpose when its body states that its purpose is the fix of a
concurrency defect in the scheduling, wake, or cross-CPU signalling mechanisms. Such a PR, unless
its changes outside Markdown are all inert, owes the whole boundary set, whether or not its diff
changes the CPU-count surface: a defect in those mechanisms shows at the boundary CPU counts, which
CI does not boot. A few repeats add almost nothing to the chance of catching a race that fails
rarely; the burn-in tier is the repeated-run check. A concurrency fix elsewhere is not a
concurrency-fix purpose, and a change to those mechanisms' files without that stated purpose owes
nothing on that account.

**When the runs are owed.** Each local host run a PR owes MUST pass at one head that covers the
merge head. For every local and release host run, only a `PASS` outcome of `run --runs`
([xtask/README.md](../xtask/README.md)) passes; a `QEMU-CRASH` run, a crash of the host emulator, is
run again and the re-run's outcome stands (`run --runs` exits non-zero on a set with one); a run
that ran beside another QEMU and HANGs or fails a timing check is run again once with no other QEMU
beside it (`--alone`), and the re-run's outcome stands; `OK`, `RESET` and `ERR` count as failures.
The PR's own diff at a head is the diff from that head's merge base with the fetched `master` to the
head (after `git fetch origin`, `git diff $(git merge-base <head> origin/master) <head>`), so it
excludes what a merge or rebase from `master` brings in. A run's surface is the surface that owes
it: the CPU-count surface for the boundary set and the userspace boundary boots, the memory surface
for the memory variation, the device surfaces that owe a device cell for that cell, and, for the
runs a concurrency-fix purpose or a performance purpose ([Benchmarks](#benchmarks-bench-cell)) owes,
every non-inert line of the PR's own diff. A run at head H covers a later head M when the PR's own
diff makes the same non-inert changes to that run's surface at H and at M. An update from `master`
that leaves those changes as they were therefore owes no run; one whose conflict resolution alters
them does. A fix round that alters them breaks the coverage of the runs that surface owes, and those
runs MUST be run again at a head after it. The head a run ran at is the commit its image was built
from, with no tracked file changed since but Markdown that no build embeds; a run of an image built
from an edited tree, or of components of two commits, counts at none. `run` records each run with
that commit, and the PR body carries the report `cargo xtask runs-report` makes of the records
([conventions.md](conventions.md#pr-body-checklist-discipline) § PR-body checklist discipline). The
body's prose MUST say which runs the PR owes, or state that none is owed and why: that its changes
outside Markdown are all inert, or that its non-inert lines change none of the CPU-count, memory,
and device surfaces and it states no concurrency-fix purpose as Repeat count defines it and no
performance purpose as [Benchmarks](#benchmarks-bench-cell) defines it. A PR whose lines are inert
by Identical images above quotes the command's verdict line and gives the head it ran at.

**Hangs at oversubscription.** A boundary run the PR does not owe, that is, one whose surface the
PR's own diff does not change, that HANGs (outlives its `--timeout` budget) or fails with a defect
an open Issue for that boundary already names is not the PR's defect: the preserved log is recorded
on the open Issue for that boundary, or on a new Issue when that boundary has none, and the run
does not block the PR. The prose of the PR body's `## Validation` section names the run and gives
the link to that record.
Any other HANG or failure of a run the PR does not owe (a memory-variation or device-cell HANG or
failure, or a boundary failure no open Issue for that boundary names), and any HANG or failure of a
run the PR owes, blocks the PR. Of a run that ran beside another QEMU and HANGs or fails a timing
check, the outcome judged is its re-run's alone (When the runs are owed). A flagged row of the
timing report is neither a HANG nor a failure.

**Disk variations.** Four svctest boots on x86_64, and five on riscv64, vary the disk: a 4Kn disk
(`mkdisk --block-size 4096`), booted from a 4096-byte-block ESP with its root and data partitions at
4096-byte blocks; the data and swap partitions on a second disk, which the storage statement the
pack stages names (`mkdisk --split-data`, booted with `--second-disk disk-data.img`), so
`/data/owners` lives only there; the same two disks on one `INTx` line (`--second-disk-shared-line`,
which moves the first disk onto the second's line and launches both with no MSI-X), so the svctest
phases that read `/data/owners` pass only when devmgr serves both virtio-blk devices on one line (a
lost interrupt costs a disk request up to its interrupt-service thread's timed read, `ISR_POLL_MS`,
not the boot, so the boot's time, not its outcome, shows whether both drivers acknowledge every
delivery, and the boot requires virtio-blk's `interrupt: first delivery on the wired line`, without
which the timed read alone would complete every request, and a line that stops delivering later in
the boot is logged by virtio-blk's `interrupt: no delivery on the wired line` at WARN, which `run`
names in a failed run's notes; on riscv64 the shared-line boot runs a second time at two NUMA nodes,
where QEMU's `virt` wires the PCI `INTx` lines to the second socket's APLIC domain); and a second
disk at 8192-byte blocks (`--second-disk-block-size 8192`), above virtio-blk's `MAX_BLOCK_SIZE`
(4096), which the boot goes on without. The storage and device documents own what each boot
exercises ([storage.md](storage.md) § GPT Role-GUID Discovery,
[device-management.md](device-management.md) § Relationship to Other Services and § Interrupt
Delivery), and [xtask/README.md](../xtask/README.md#cargo-xtask-run) gives the options. svctest is
staged as the canonical cells stage it, and its pass marker passes each boot. Each budget, 3420 s,
is the larger of three times the slowest of these boots on the reference host (the riscv64
4096-byte-block boot, 1119 s at 58f027c58, where the five riscv64 boots took 777 s to 1119 s, the
host keeping time on the acpi_pm clocksource, and the up to 15 s that boot left out: 14 s of
`system_sleep_abort` and of `system_sleep`'s pages on the swap disk, and 1 s of
`timed_rtc_answer`) and that time plus 100 s, rounded up to a minute, the rule the boundary budgets
above follow; a change to these boots' times re-derives it. The boots make
the four storage cells (Device surfaces above): in the commands below, 4kn is the first `run --runs`
boot, second-disk the second, shared-line the third (and on riscv64 the fourth), and oversize-block
the last, each after the `mkdisk` before it; a PR that owes some of the cells runs those boots, and
the release host runs run every boot of the list. The riscv64 two-node boot also carries svctest's
`memmgr_numa_refill` phase, which skips on one node and requires seven in eight of the pages of a
demand region faulted on each node's CPU to be backed from that node, by memmgr's node-local
chunk-cache refill and its node-ordered pool selection, and a superpage window faulted on the nodes'
CPUs in turn to lie whole on one node
([memory-pool.md](../services/memmgr/docs/memory-pool.md#per-cpu-caches) § Per-CPU caches), so that
phase is gated by the release host runs and by the PRs that owe the shared-line cell, not by every
PR that changes memmgr.

```sh
# Disk variations, per architecture (clean between architectures):
cargo xtask build --arch <arch>
cargo xtask mkdisk --arch <arch> --repack-only --svctest ci --block-size 4096
cargo xtask run --arch <arch> --runs 1 --timeout 3420 \
    --test-devices --suspend
cargo xtask mkdisk --arch <arch> --repack-only --split-data
cargo xtask run --arch <arch> --runs 1 --timeout 3420 \
    --second-disk disk-data.img --test-devices --suspend
cargo xtask run --arch <arch> --runs 1 --timeout 3420 \
    --second-disk disk-data.img --second-disk-shared-line --test-devices --suspend \
    --require '\[virtio-blk\] interrupt: first delivery on the wired line'
# riscv64 only: the shared-line boot at two NUMA nodes, which also runs svctest's
# memmgr_numa_refill phase
cargo xtask run --arch riscv64 --runs 1 --timeout 3420 --cpus 4 --numa-nodes 2 --mem 1024 \
    --second-disk disk-data.img --second-disk-shared-line --test-devices --suspend \
    --require '\[virtio-blk\] interrupt: first delivery on the wired line' \
    --require '\[svctest\] numa refill nodes=2 local'
cargo xtask mkdisk --arch <arch> --repack-only
cp disk.img target/xtask/second-disk.img
cargo xtask run --arch <arch> --runs 1 --timeout 3420 \
    --second-disk target/xtask/second-disk.img --second-disk-block-size 8192 \
    --test-devices --suspend
```

**Framebuffer cell.** One svctest boot, on each architecture, keeps QEMU std VGA with no display
window (`run --display framebuffer`,
[xtask/README.md](../xtask/README.md#classified-boots---runs)), so the bootloader hands the
kernel the adapter's GOP framebuffer, devmgr spawns the framebuffer driver, and svctest's drivers
and `logd_sinks` phases run their framebuffer cases
([services/svctest/README.md](../services/svctest/README.md)) instead of logging
`framebuffer case skipped`. The boot passes on svctest's pass marker with no
such line: its `--fail-also 'framebuffer case skipped'` makes a boot that logs the skip a `FAIL`.
svctest is staged as `build-test.yml` stages it, on a debug-profile sysroot, as the commands
below spell out. CI's release svctest cells make the same boot in the release profile, with the
same pattern beside their own (`build-test.yml`, [build-system.md](build-system.md) § Continuous
Integration), on every change that owes them. The framebuffer cell is still owed beside them, by a
non-inert change to the framebuffer device surface (Device surfaces above) and at every release host
run: it boots the debug profile, whose debug assertions and overflow checks the release boots
compile out. Its budget, 2700 s, is the larger of three times the slower of the two boots on the
reference host (the riscv64 boot, 878 s at 58f027c58, the host keeping time on the acpi_pm
clocksource, and the 15 s the disk variations' budget counts too) and that time plus 100 s, rounded
up to a minute, the rule the disk variations' budget follows; a change to these boots' times
re-derives it. The boot is the framebuffer device cell (Device surfaces above).

```sh
# Framebuffer cell, per architecture (clean between architectures):
cargo xtask build --arch <arch>
cargo xtask mkdisk --arch <arch> --repack-only --svctest ci
cargo xtask run --arch <arch> --runs 1 --timeout 2700 \
    --display framebuffer --test-devices --suspend --fail-also 'framebuffer case skipped'
```

**Debug-port cell.** Two boots, on each architecture, each of which attaches the debug port's
`virtio-console` device, so devmgr binds it and the virtio-console driver runs: the `debug-port`
case's first boot (Debug port (`debug-port` case) above), in which the `debug-echo` fixture answers
the host over the port, and its second (GDB stub (`debug-port` case) above), in which the GDB stub
serves a host GDB session against the `gdb-target` process. The case runs both boots, the second
whatever the first's outcome, and the cell passes when both host checks pass; the case stages and
unstages its own recipes on the current sysroot, a debug-profile build. The first boot is bounded to
the fixture's ready line by five minutes and each answer by twenty seconds; the second is bounded to
the stub's ready line by five minutes, the GDB session by three, and the stub's detach line by 30 s
after it. Neither has a boot budget. The two boots are the debug-port device cell (Device surfaces
above).

```sh
# Debug-port cell, per architecture (clean between architectures):
cargo xtask build --arch <arch>
cargo xtask test debug-port --arch <arch>
```

**Hotplug cell.** The boots of `cargo xtask test hotplug` (PCI Express hotplug (`hotplug` case)
above) on each architecture, four on x86_64 and three on riscv64, at 4 vCPUs. In the device boots,
two on x86_64 (the firmware's ACPI PCI hotplug, then native control) and one on riscv64, devmgr
takes two empty root ports' events, binds the `test-dma` fixture to the `edu` device the host
hot-adds behind one, withdraws it when the host removes the device, binds it again when the host
adds it again, and binds the drivers directory's virtio-blk to the disk the host then hot-adds
behind the other, with no MSI-X vectors, on its wired interrupt line. In the two storage boots, vfsd
tears down the mount of a disk removed behind a port and mounts it again when it is added again,
gives the data role to that disk back at its location and not to a copy of it added at another,
and ends at the loss of its root filesystem's driver and of the boot disk. The command stages and
unstages its own files on the current sysroot, a debug-profile build, and refuses one that stages a
harness (svctest's or ubench's recipe, or usertest's test profile), which would run beside the
fixture. It bounds each boot to its
markers by five minutes, the fixture's probes and the disk's bind by three minutes after each
hot-add, and the removal by one minute from `device_del`; it has no boot budget. The boots are the
hotplug device cell (Device surfaces above).

```sh
# Hotplug cell, per architecture (clean between architectures):
cargo xtask build --arch <arch>
cargo xtask test hotplug --arch <arch>
```

**CET cell.** One boot pair on x86_64, `cargo xtask test cet` (CET shadow stacks (`cet` case)
above), whose first boot runs ktest with the kernel on CET shadow stacks and whose second checks
that a corrupted kernel return address raises `#CP`, on a sysroot holding the composed ktest
bundle, a debug-profile build, at 4 vCPUs. It runs only under KVM on a host whose CPU reports CET
shadow stacks and enhanced or Automatic IBRS: on any other host the command fails, naming what is
missing, and never passes, so a PR that owes the cell runs it on such a host. On a host that is
itself a guest, a run that ends in the host's loss of the guest's CET state is inconclusive and run
again, up to four runs of each boot, and the cell passes only on runs without it (CET shadow stacks
(`cet` case) above). Each boot is bounded by five minutes and each gdbstub answer by 30 s; it has no
boot budget. The pair is the cet device cell (Device surfaces above).

```sh
# CET cell, x86_64 only:
cargo xtask build --arch x86_64
cargo xtask mkdisk --harness ktest
cargo xtask test cet
```

**TPM cell.** One boot pair on x86_64, `cargo xtask test tpm` (TPM (`tpm` case) above), at 4
vCPUs, on the default boot set of a debug-profile sysroot, each boot backed by `swtpm`: one with
`tpm-tis` and one with `tpm-crb`. The command fails before the boots when `swtpm` is not
installed, naming the package. Each boot is bounded by three minutes; it has no boot
budget. The pair is the tpm device cell (Device surfaces above).

```sh
# TPM cell, x86_64 only:
cargo xtask build --arch x86_64
cargo xtask mkdisk --arch x86_64 --harness init
cargo xtask test tpm
```

**Release host runs.** These are candidate checks of a release
([conventions.md](conventions.md#release-production) § Release Production, steps 2 and 4), run once
each (`--runs 1`) on `master`: the whole boundary set (riscv64 16 and 128 harts, x86_64 16 and 128
vCPUs) in the debug profile and in the release profile (`cargo xtask build --release`, then the same
`run` command, per the boundary commands above), and, in the debug profile, the userspace boundary
boots, the memory variation, the large-memory cell, the one-CPU cell, and every device cell (the
disk variations, the no-IOMMU variant, the framebuffer cell, the debug-port cell, the hotplug cell,
the CET cell, and the TPM cell). The no-IOMMU variant, the
no-iommu device cell, boots svctest once on each architecture with the machine's IOMMU detached, so
devmgr's unconfined path still serves every driver (svctest staged as `build-test.yml` stages it, on
a debug-profile sysroot). Its budget, 2940 s, is the larger of three times its riscv64 boot on the
reference host (963 s at 58f027c58, the host's clock source at `acpi_pm`, and the 15 s the disk
variations' budget counts too) and that time plus 100 s, rounded up to a minute, the rule the disk
variations' budget follows; a change to that boot's time re-derives it. A run whose outcome is not a
pass, as When the runs are owed classifies outcomes, blocks the release until its cause is fixed and
that run alone has passed again.

```sh
# No-IOMMU variant, each architecture (svctest staged, debug profile):
cargo xtask run --arch <arch> --iommu absent --runs 1 --timeout 2940 \
    --test-devices --suspend
```

**Large-memory cell.** One svctest boot, on each architecture, at 4 CPUs and 8192 MiB, staged as the
canonical svctest cell stages it (`mkdisk --svctest ci`, its fixtures, crashd's test recipe, oomd's
and logdisk's, with the test devices and `--suspend`) on a debug-profile sysroot; the release host
runs boot it once each, and no pull request owes it. svctest's phases size their work by the guest's
RAM against
margins that stay fixed, so a cost that grows with RAM overtakes such a margin only above some RAM
size, and only a boot above that size finds the defect; the memory variation's 1024 MiB can lie
below that size. No changed line identifies a sizing of that kind, so no surface could owe the cell
to a pull request without a judgement call; the release host runs boot it whatever the release's
pull requests touched, as they boot the boundary set. At 8192 MiB every byte count sized by RAM is
past 2^32 as well, and real hardware has that much RAM. Its budget, 3240 s, is the larger of three
times its riscv64 boot on the reference host (1034 s at b43c89747, with no other QEMU on the host,
which kept time on the acpi_pm clocksource, and the up to 42 s the userspace boundary boots' budgets
count too) and that time plus 100 s, rounded up to a minute, the rule the disk variations' budget
follows; a change to that boot's time re-derives it. The x86_64 boot, under KVM, takes 434 s there
without them.

```sh
# Large-memory cell, per architecture (clean between architectures):
cargo xtask build --arch <arch>
cargo xtask mkdisk --arch <arch> --repack-only --svctest ci
cargo xtask run --arch <arch> --cpus 4 --mem 8192 --runs 1 --timeout 3240 \
    --test-devices --suspend
```

**One-CPU cell.** One svctest boot and one usertest boot, on each architecture, at one CPU (`--cpus
1`) on a debug-profile sysroot: svctest staged as the canonical svctest cell stages it, with the
test devices, `--suspend`, and its crash reports read (`--crash-reports reports`), and usertest
staged as Gating stages it. CI makes the svctest boot, in the `one-cpu` job of `build-test.yml`, for
every change that owes the svctest cells, so a pull request owes neither boot locally; the release
host runs boot each once. The RT class runs by strict priority, so a thread at an RT level (21 to
30) that waits by yielding, never blocking, keeps its CPU from every level below its own, the whole
fair class included
([Scheduler § Scheduling Classes](../core/kernel/docs/scheduler.md#scheduling-classes)); at more
than one CPU another CPU runs those threads and the wait ends, so only a boot at one CPU finds such
a wait. No svctest boot is relied on to show that init-logd's history keeps every other sender's
lines beside a flood: the
[initflood](../services/fixtures/service-modes/README.md#initflood) fixture waits out init-logd's
refusals, so logd can take over, at one CPU as at four, before the flood fills the history, and the
host tests of `logd-codec` hold that rule. No changed line identifies such a wait, so no surface
could owe the cell without a judgement call: CI boots svctest at one CPU whatever part of its image
a change touches, and the release host runs boot the cell whatever the release's pull requests
touched. The usertest boot alone waits for the release, so a wait only a program reaches is found
there. CI's boot has its own budget, in its job ([build-system.md](build-system.md) § Continuous
Integration). The budgets of the commands below, 2460 s for svctest and 120 s for usertest, are each
the larger of three times a riscv64 boot on the reference host and that boot plus 100 s, rounded up
to a minute, the rule the disk variations' budget follows; a change to those boots' times re-derives
them. The svctest boot took 798 s, its system sleep included, with no other QEMU on a host that kept
time on the acpi_pm clocksource, and its budget counts the 15 s the disk variations' budget counts
too; the usertest boot took 19 s, the slower of two. The x86_64 boots, under KVM, take 467 s
(svctest, measured the same way, without the 15 s) and 3 s.

```sh
# One-CPU cell, per architecture (clean between architectures):
cargo xtask build --arch <arch>
cargo xtask mkdisk --arch <arch> --repack-only --svctest ci
cargo xtask run --arch <arch> --cpus 1 --runs 1 --timeout 2460 --test-devices --suspend \
    --crash-reports reports
cargo xtask mkdisk --arch <arch>
cargo xtask mkdisk --arch <arch> --repack-only --usertest
cargo xtask run --arch <arch> --cpus 1 --runs 1 --timeout 120 --crash-reports none
```

**Documentation-only and comment-only changes.** A diff that, Markdown
aside, alters only comment lines in source files cannot change program
behaviour other than the source positions that `#[track_caller]`, `line!()`,
and `column!()` record and assertion messages carry, which the CI gate's
boots cover, so none of the local host runs in this section are required for
it, whatever paths it touches. Source text a build embeds verbatim
(`include_str!`, `include_bytes!`, `global_asm!` inputs) is build input, not
comment or Markdown. The CI gate applies unchanged, and the
[pre-merge review](conventions.md#branch-and-pr-workflow) applies as
conventions.md § Branch and PR Workflow defines it, its auditor-only run
after a documentation- or comment-only fix round included; the PR body MUST
carry what
[conventions.md](conventions.md#pr-body-checklist-discipline) § PR-body checklist
discipline requires (the validated head, that the delta is documentation or
comments only, the runs report, and which local host runs the PR as a whole owes, or that none is
owed and why), and the pre-merge review's
audit MUST check that against the diff.

**Known boundaries**, established empirically (QEMU 11.0.1; update this
list as the tracking Issues move):

- x86_64 > 256 CPUs ([#376](https://github.com/kottlerg/seraph/issues/376),
  fixed): the per-CPU boot slabs (`AP_IST_STACKS`, `AP_TSS`) exceeded the
  buddy allocator's old `MAX_ORDER = 10` single-allocation cap (4 MiB) at
  257+ CPUs, failing Phase 4 regardless of guest memory size. A per-CPU slab
  may now span several buddy blocks (`alloc_zeroed_slab` through
  `BuddyAllocator::alloc_contiguous`), so no block size caps the CPU count.
  No local run boots past 128 vCPUs; the residual entry below states what
  covers the widths past it.
- riscv64 ≥ 128 harts ([#377](https://github.com/kottlerg/seraph/issues/377),
  fixed): boot died in UEFI (`ConvertPages: Incompatible memory types`) while
  loading the kernel ELF, because the bootloader requested the image at a fixed
  `p_paddr` (`0x80200000`) that hart-scaled firmware allocations had already
  claimed — independent of guest memory size. The kernel image is now placed as
  one contiguous span allocated anywhere (`AllocateAnyPages`; on x86_64, anywhere
  below 4 GiB with `AllocateMaxAddress`), so loading tolerates any firmware layout;
  `validate_kernel_layout` enforces the
  [relocation invariants](../core/boot/docs/elf-loading.md#elf-validation) (single
  offset, alignment, non-overlap, entry-in-image) at load time. 128 harts now
  boots clean at 8× hart oversubscription on a 16-core host (the boundary run above).
  The residual ceiling is upstream and pre-bootloader: at 192, 256, and 512
  harts under TCG the edk2 firmware emits
  no serial output at all (192: nothing in 60 min; 256/512: nothing in 20/30
  min) — an MP-init crawl that runs before Seraph's bootloader and cannot be
  addressed in-tree. High-hart cross-architecture parity is therefore
  theoretical, with real testing on hold pending faster firmware, KVM-capable
  RISC-V emulation, or real hardware.
- riscv64, userspace past 16 harts (residual): no local run boots svctest or usertest at more than
  16 harts, since svctest's timed checks are not stretched for oversubscription (Userspace boundary
  boots above). The x86_64 128-vCPU userspace boundary boot runs the same userspace code at that
  width, and the boundary set boots the riscv64 kernel at 128 harts.
- Both arches, widths past 128 CPUs (residual): the boundary set stops at 128,
  so no local run exercises x2APIC destinations above APIC id 255, threshold
  effects that begin past 128 CPUs (a third CPU-set word, a bound that grows
  with the width), or a boot that allocates the per-CPU slabs past 128. What
  covers widths up to `MAX_CPUS` instead: the host tests of `AtomicCpuMask` at
  1, 63, 64, 65, 512, 768 and `MAX_CPUS` CPUs (`core/kernel/src/cpu_mask.rs`);
  the host test that an address space's wrapper page holds its active-CPU set
  at `MAX_CPUS` (`core/kernel/src/mm/address_space.rs`); the host tests of
  `BuddyAllocator::alloc_contiguous` (`core/kernel/src/mm/buddy.rs`: a run
  past one block, a run that cannot be found, and requests of one block or
  less) and of the byte-to-page rounding `alloc_zeroed_slab` applies
  (`sched::slab_pages`); the sizing of every per-CPU slab, whose byte count
  each initialiser takes from its `sched::PerCpuSlab` descriptor, checked at
  the widths of `sched::SLAB_CHECK_WIDTHS` (the word edges, 512, 768 and
  `MAX_CPUS`; a slab sized at the ceiling is sized at every smaller count) for
  a count that does not overflow and `slab_pages` that cover it: by a
  compile-time assert beside each
  descriptor of a fixed per-CPU count, against the target's own layout on both
  architectures, and for the tag-state and TLB acknowledgement-set slabs,
  whose per-CPU counts `tag_count` and `cpu_mask::mask_words` set at boot, by
  host tests (`sched::slab_tests`); and the 128-CPU boots
  for two full words.
- Both arches, a partial second CPU-set word (residual): no local run boots
  a count past one 64-bit word that does not fill the next (65 to 127 CPUs).
  The host tests of `AtomicCpuMask` cover those mask paths instead, at 63, 64
  and 65 CPUs among their widths:
  `every_cpu_of_a_boot_sets_tests_takes_and_clears_its_own_bit` and
  `filling_from_every_cpu_below_a_count_excepts_one`, in
  `core/kernel/src/cpu_mask.rs`.
- Both arches, high CPU counts ([#375](https://github.com/kottlerg/seraph/issues/375),
  fixed): the intermittent silent wedge around the `thread::load_balancer_*`
  and `stress::double_enqueue_storm` tests was a load-balancer ticket-lock
  convoy — every idle CPU queuing interrupts-off on one victim's run-queue
  lock every tick; the pull path now try-locks and backs off. A new silent
  high-CPU HANG should instead produce a `=== WATCHDOG` dump (owed-wake /
  heartbeat detectors) naming the wedged state; file it with the preserved
  log rather than attributing it to #375.
- Both arches, guest RAM ≥ ~4 GiB ([#383](https://github.com/kottlerg/seraph/issues/383),
  fixed): boot died at Phase 9 (`FATAL: Phase 9: InitInfo region too large`)
  because the kernel minted one userspace Memory cap — and one `CapDescriptor`
  — per drained buddy block, and the buddy's largest block is order-11 (8 MiB),
  so the descriptor array grew ~linearly with RAM (≈64 descriptors at 512 MiB,
  ≈512 at 4 GiB) and overflowed the `INIT_INFO_MAX_PAGES = 4` (16 KiB) Phase-9
  InitInfo region — independent of where the kernel image is placed.
  `drain_and_install_seed` now coalesces physically-adjacent drained blocks
  into the fewest contiguous Memory caps before minting (see
  [process-lifecycle.md § Kernel → init](process-lifecycle.md#kernel--init)), so the descriptor
  count tracks memory-map fragmentation (a small fixed number of usable extents
  plus reservation holes), not total RAM. The capacity check now runs at Phase 7,
  where the drain and `push_descriptor` log the count against the reserved
  region's descriptor capacity before fatal-ing, so any residual overflow on a
  pathologically fragmented map is diagnosable rather than bare. Verified booting
  clean to the ktest pass marker on both arches at `--mem 4096`.

---

## Fuzzing

The parsers of hostile input are fuzzed on the host by an in-tree coverage-guided engine,
`xtask/fuzz/engine`, which uses no registry crate and no external tool
([coding-standards.md](coding-standards.md#dependencies) § Dependencies). `cargo xtask fuzz`
([xtask/README.md](../xtask/README.md#cargo-xtask-fuzz)) builds the fuzz targets of
`xtask/fuzz/targets` with the pinned rustc's SanitizerCoverage instrumentation (an 8-bit counter
per edge and compare tracing) and, where the host target supports it, AddressSanitizer, in the
`fuzz` profile, which keeps panics unwinding, debug assertions, and overflow checks
([build-system.md](build-system.md#build-profiles) § Build Profiles).

**Layout.** A fuzzed parser has three parts:

- Its property: `pub fn <parser>_holds(input: &[u8])` in the parser crate's `property` module,
  compiled under `#[cfg(any(test, kani, fuzzing))]`, so no image carries it. It panics when the
  parser breaks its contract on the input, and asserts that contract, not only that the parser
  returns:
  for the GPT parser (`services/vfsd/gpt`), that an accepted header's CRC32 and `MyLBA` match
  and the header and its entry array lie outside the usable range, that the partition walk reads
  exactly the array's blocks inside the disk and judges the array's CRC32 rightly, that an accepted
  array's partitions lie inside the usable range and share no block, that a disk's partitions come
  from the primary GPT or, when it fails, the backup, and that each decoded entry re-encodes to its
  own bytes.
- Its checked-in inputs, under `<crate>/fuzz/<target>/`: `seeds/`, inputs that reach the parser's
  paths, and `regressions/`, each failing input a fuzz run found, minimized, added by the PR that
  fixes it. A `#[cfg(test)]` test of the crate runs the property on every one, so
  `cargo xtask test` replays them on each change, on the host and under riscv64 emulation.
- Its target: `xtask/fuzz/targets/src/bin/<target>.rs`, which names the property, the inputs'
  directory, and the longest input the engine makes, and one line for it in each of the two
  name-ordered lists of `xtask/fuzz/targets/Cargo.toml`, the binaries and the parser crates.
  The target fuzzes the crate its inputs' directory lies in and each parser crate of that
  manifest its source names by path (`<crate>::`), the crates whose change owes a local run of
  it.

**The engine.** Each run is AFL-style: a queue of the inputs that reached a new edge or a new
hit-count bucket of one; havoc mutations and splices of the queued inputs; a dictionary of the
constants the target compares against; and input-to-state replacement, which writes one operand
of a comparison the parent input executed where the input holds the other. Every choice comes from
one generator seeded by `--seed`, and a supervising process runs the search with address-space
randomization off on a Linux host, since compare operands include addresses: a run of a fixed
execution count from a fixed seed, over the same checked-in inputs and working corpus, is
reproduced by the same command on the same host. A host that refuses to turn randomization off
(a container's default seccomp profile does) still runs the search, which then says that it is
not reproducible from its seed. The property runs under a panic catch; the
supervisor catches what no catch can: a signal, an AddressSanitizer report, an allocation over the
cap, and an input that runs over the time limit.

**Triage.** A failing input is minimized while it fails at the same location, and written with
its report under `target/xtask/fuzz/<target>/crashes/`: the panic message, its location, the
execution that found it, the seed, a symbolized backtrace, and the replay command
(`cargo xtask fuzz <target> --replay <file>`), which runs the property once on the input and
fails as the search did, on any host. The run exits non-zero.

**Cadence.**

| Tier | Where | When | Runs |
|---|---|---|---|
| Master | CI, the `fuzz` job of `kani-fuzz.yml` | every push to `master` (one run at a time; a newer push replaces a waiting run, never one that started) and manual dispatch; it gates no merge, and a failure is a defect of `master`, recorded and fixed before the release ([conventions.md § CI Gating](conventions.md#ci-gating)) | `cargo xtask fuzz --self-test`, then every target side by side, as many as the runner has CPUs, each for the default 200,000 executions from seed 0, from the checked-in inputs alone, under a wall-clock cap of 16 minutes |
| Pull request | developer host | a pull request whose change reaches a target: the target, its checked-in inputs, or the code of a crate it fuzzes, the engine, the targets' crate or the fuzz driver, as `cargo xtask cells` lists them (`==> local fuzz runs owed`), which leaves out a file the change alters in comment and blank lines alone (§ Coverage tiers, Documentation-only and comment-only changes) | `cargo xtask fuzz <target>` for each, at the default count, which the runs report in the PR body's `## Validation` section holds; no CI run of a pull request fuzzes |
| Campaign | CI, `fuzz.yml` | a manual dispatch, one on `master` for each release | every target for 30 minutes, one job per target side by side, from a seed that changes each run, over the checked-in inputs and the target's working corpus of an earlier run when the Actions cache still holds one; failing inputs upload as an artifact |
| Local | developer host | at will | `cargo xtask fuzz <target>` with `--runs` or `--time` |

**Time.** The default count's time is a stated budget. Each target's run of the default count is
capped at 16 minutes of wall-clock time (`DEFAULT_CAP_SECS`). In the `fuzz` job, which runs every
target in about 8 to 14 minutes by the runner it lands on, the slowest target, `gpt`, takes 4 to
7 minutes beside the targets that share the runner's CPUs. A target past the cap is
stopped and fails the job, named as over the cap, and is a defect of the target or of its property,
made faster before it merges. The usual causes are a property whose checks grow faster than the
input, over inputs of up to the target's longest, and one whose checks cost the same large work
on every input: a whole structure hashed, copied or compared at each step where the part the
step can change would do. The job's `timeout-minutes` is the
backstop for the rest, and every fuzz job sets one. A campaign job's, 60 minutes, holds a
dispatch's time of up to 2700 seconds per target with the build and the minimization, and
`fuzz.yml` fails a dispatch of a longer time before any target runs.

The self-test runs the engine on planted defects in `xtask/fuzz/targets` (an eight-byte magic
compared as one integer, a length field whose add overflows, and a state reached only through
three nested records with no checksum) and fails unless each is found within its execution budget
from seed 0, twice, at the same execution with the same minimized input.

The campaign gates no merge: a red campaign run is a finding, recorded as
[conventions.md](conventions.md#recording-findings) § Recording findings says. A release needs a
passing one ([conventions.md](conventions.md#release-production) § Release Production, step 2).

**Predating defects.** A failing input a pull request's owed local run finds, when the PR's own diff
does not introduce the defect (the same run fails at the merge base), is a defect of `master`, as a
failure of `kani-fuzz.yml`'s run is: it is recorded on the rolling Issue of the target's scope or on
an Issue of its own, and fixed before the release, in its own PR or in the same one
([conventions.md](conventions.md#ci-gating) § CI Gating).

**Parser rule.** A parser of hostile input (bytes from a disk image, a device, the network, or
another process across an IPC boundary) MUST land with its property function, its seeds, its replay
test, and its fuzz target, as Layout above describes, and with the proof harnesses of its property
([Bounded verification](#bounded-verification), Parser proofs).

---

## Bounded verification

Kani, a bounded model checker for Rust, proves a property of pure, sequential code for every input
up to the bounds a proof harness states, where a host unit test checks the inputs it names. It
covers the kernel's pure, sequential logic and the parsers of input from outside a component's
trust boundary. A harness is a `#[kani::proof]` function in a `#[cfg(kani)] mod proofs`, written
to the rules of [coding-standards.md](coding-standards.md#proof-harnesses) § Proof Harnesses.

`cargo xtask kani` ([xtask/README.md](../xtask/README.md#cargo-xtask-kani)) runs every harness of
every crate that holds one, each crate built in its host test configuration, with the pinned Kani
release ([build-system.md](build-system.md#toolchain) § Toolchain). It fails on any failed,
undetermined or unwinding-incomplete check, on a Kani release other than the pinned one, and on a
harness that lies in no package. It finds the crates from their harnesses, so a crate's first
harness adds it to the run. It holds each process of the run to 12 GiB of address space (Local
sizing below), so a harness that needs more fails, named as out of memory; it stops each
harness at a wall-clock time limit, so a harness that runs past it fails, named as over budget;
and it closes with every harness's verdict and verification time, then the ten slowest.

**Where the proofs run.** In CI's `kani` jobs (`.github/workflows/kani.yml`), which `kani-fuzz.yml`
calls on every push to `master` and each manual dispatch
([build-system.md](build-system.md#continuous-integration) § Continuous Integration). No pull
request's run and no push run of `build-test.yml` holds a proof job: the proofs gate no merge, a
newer push to `master` waits for the run in progress and cancels none that started, and a failure is
a defect of `master`, recorded and fixed before the release
([conventions.md](conventions.md#ci-gating) § CI Gating). A `plan` job selects the jobs (`cargo
xtask kani --plan`): every crate that holds a harness, each one job or one job a shard (below), less
each job whose pass a run of this repository stored at the same inputs (Stored passes below), at
most two `prove` jobs side by side. An input of every proof is Cargo's configuration, the toolchain
pin, the command's own source, which holds the Kani pin, the arguments and the judge, and
`kani.yml`, whose `prove` job runs the command and stores its pass. The workspace manifest and lock
file count by each crate's share of them (a lock entry its build resolves, or a line of the manifest
other than its member lists), and a crate a source of whose closure reads the file (`include!`,
`include_str!`, `include_bytes!` or `#[path]`) takes it whole. `cargo xtask kani --since <commit>`
selects, of the crates that hold a harness, those the change since the commit can affect: a crate
whose own package, a workspace package in its dependency closure (Markdown aside), or a file those
read, the change touches, every crate when it touches an input of every proof, and, for a change to
`kani-fuzz.yml`, which calls the jobs, the crate with the fewest harnesses. A run of `kani-fuzz.yml`
passes no `--since`, so a change to it proves nothing again: its call is exercised by the next run
that owes a `prove` job, or at once by a dispatch with `kani-prove-all`. A run that owes no job runs
no `prove` job and says so in a notice. The `kani-result` job judges the jobs: it fails when the
plan failed, or a `prove` job failed, ran past its timeout or was cancelled. A pull request proves
locally each harness it adds or changes, and each whose property its change changes, as `cargo xtask
cells` lists them (`==> local proof runs owed`; Local sizing, below). A release needs a passing run
of `master`'s newest tip ([conventions.md](conventions.md#release-production) § Release Production,
step 2).

**Shards.** A crate whose harnesses' verification times sum to more than about 10 minutes on CI's
runner is proved in several jobs, its shards: the fewest that keep each shard's sum under 450 s by
the times its weights (below) were taken from, so that the runner's spread of up to a third between
runs and the error of the weights stay under the 10 minutes, a count `SHARDS` in
`xtask/src/commands/kani.rs` lists; every other crate is one job. Shard `k/n` (`cargo xtask kani
--component <crate> --shard k/n`) takes, of the harnesses Kani lists for the crate's test build, the
ones a deal by weight gives the k-th part: the deal takes the harnesses heaviest first, by path
among equal weights, and gives each to the part whose weights sum least so far, the lowest-numbered
among equals. A harness's weight is its verification time on CI's runner as `WEIGHTS` in the same
file lists it, for each harness of a split crate that takes 60 s or more (`WEIGHT_THRESHOLD_SECS`);
every other harness weighs 16 s (`DEFAULT_WEIGHT_SECS`). The deal depends only on the paths and the
weights, so the n shards of a crate take each harness exactly once, every job of a run deals alike,
and a harness added to the crate joins a shard with no change to either table; a host test fails on
a `WEIGHTS` entry that names no harness of a split crate. Dealt by position instead, every n-th by
path, a crate's slow harnesses fall together by chance: ipc's 96 harnesses, 4413 s in `build-test`
run 49513072415, gave a largest shard of 406 s at 17 shards and 827 s at 18, and a few more
harnesses could move either past 600 s. Dealt by weight, its 120 harnesses, 6495 s in `build-test`
run 50116663585, took 312 to 400 s in 18 shards; its 132 harnesses, 7916 s in `kani-fuzz.yml` run
50935159438, took 363 to 439 s in 20 shards; its 186 harnesses, 9906 s by the newest closing report
that gives each, of `kani-fuzz.yml` runs 52101495159, 52127907292 and 52134516095, take 307 to 449 s
in 26 shards, which leaves about 1790 s of new harnesses before its mean shard reaches 450 s. Every
run closes with each harness's time and each crate's sum, a shard job's labelled with its shard
(`<package> k/n`), so a split crate's sum is the total over its shard jobs, and names each harness
of a split crate whose time lies past twice its weight or under half of it, by at least 30 s
(`WEIGHT_SLACK_SECS`), or that took 60 s or more with no weight. The sums and those names keep the
tables. The runs that prove are `kani-fuzz.yml`'s (Where the proofs run, above), so a change to the
tables takes its times from the newest of those that proved each shard of the crate, or from a
dispatch of `kani-fuzz.yml` with `kani-prove-all` on its branch. A run that shows a shard past the
10 minutes updates the weights of the harnesses it names, from its own times, and moves the crate's
count only when the deal by the new weights would leave a shard past 450 s. A run that shows a whole
crate past them splits it, with a weight for each of its harnesses that reaches the threshold. A
split crate that one shard fewer would deal with no shard past 450 s moves its count down. Each
`prove` job has a `timeout-minutes` of 40, the backstop beside the time limit below.

**Stored passes.** A job whose harnesses all passed stores its pass, and a later job with the same
key runs no `prove` job: a harness's verdict depends only on its inputs, so a pass keyed on every
input stands for any job with that key. The key is the SHA-512, cut to 256 bits, of a scheme version
(`PASS_SCHEME`), the package, the shard `k/n`, the Kani release the job ran (`cargo kani --version`,
which the run holds to the pin), the arguments `cargo kani` runs with (the time limit among them),
the memory limit, and the path and content of each input of the crate's verification: each tracked
file whose change selects the crate (Where the proofs run above, by the same test the selection
applies, which a host test checks file by file over the tree), so the workspace manifest, lock file,
Cargo configuration and toolchain pin, the command's own source and `kani.yml` among them, the
manifest and the lock file by the crate's share of them in place of their content, save one a source
of the crate's closure reads, which enters whole
([xtask/README.md](../xtask/README.md#cargo-xtask-kani) § `cargo xtask kani` says what a share
holds; a host test checks that the lock share holds every package Cargo resolves for the crate). A
`prove` job in which every harness of its shard passed, in the job or in a stored part below, and no
other ran, writes the key's record (`cargo xtask kani --pass-record`) and uploads it as the workflow
artifact `kani-pass-<key>`, whose content gives the key's fields, the run, its head and each
harness's time to whoever audits the pass; a job that failed, ran past a limit or its timeout, or
was cancelled stores no pass, and one that judged other harnesses than its shard's fails. The plan
(`--skip-passed`) asks GitHub for the artifacts of exactly that name, one request a job, and takes a
pass only from one that has not expired and that a run of this repository made, its head repository
the repository itself: a fork's run, which can upload an artifact of any name, never counts. A job a
pass covers runs no `prove` job, and the plan's log names its pass and the run that proved it. A
pass is found by its name from any run, so every CI run that proves respects the stored passes, and
stores the passes it proves: `kani-fuzz.yml`'s run of a push to `master` and of a dispatch. The
`kani-prove-all` input of a dispatch of `kani-fuzz.yml` proves every job the plan selects, stored
passes or not.

A pass is kept 90 days, the longest GitHub keeps an artifact of a public repository, and a run that
uses it does not store it again: each job in use is proved again once a quarter, when its pass
expires. Expiry is the only way a pass is lost, and it costs a run, never a verdict.

**Stored parts.** A `prove` job that failed or was cancelled stores the harnesses that passed before
it ended, as the artifact `kani-part-<key>` of its key: a harness is written once its outcome is
final, so a proof stopped mid-way or one a timeout overturns is never stored. A later job with the
same key (`--reuse-parts`, when the plan runs with `--skip-passed`) reads the newest five such
parts, under the same trust rule as a pass, and proves only the harnesses of its shard that none
holds; its pass, stored once every harness is covered, names each reused harness with the run that
proved it, and its summary gives the counts of harnesses reused and proved. A part a job writes
carries the harnesses it reused, so the newest part holds every harness of the key known to pass.

**Trust boundary of a pass.** A stored pass is a claim by a workflow run of this repository, on any
of its branches: anyone who can push a branch to the repository can store one, the trust that
pushing a workflow already takes, and a fork's run cannot. What the key leaves out is outside the
claim: the runner image, which `kani.yml` names by its label and not by its version. A stored part
is a claim of the same kind and trust, for the harnesses it names. A file a
crate's build reads by a path the key cannot follow, through a build script or an `include!` of a
computed path, would be outside it too: a host test fails when a package in the dependency closure
of a crate that holds a harness has a build script or such an include, save one it lists with why
its read is compiled out of the test build Kani verifies. A pass in doubt is checked by a dispatch
with `kani-prove-all`.

**Local sizing.** A harness is sized on the development host before CI runs it. The author of a
change that adds a harness, or changes one's body, bounds or `kani::any` sizes, MUST run it there
with `cargo xtask kani --component <crate> --harness <name>` before the first push that carries it,
under the limit the command sets on every process of the run: 12 GiB of address space, the share of
the 16 GB of CI's `kani` runner ([GitHub's standard Linux runner for a public
repository](https://docs.github.com/en/actions/reference/runners/github-hosted-runners)) that leaves
4 GB to the runner's own processes. The command builds the program the runner builds: it turns
incremental compilation off, as CI's job does, since rustc inlines only without it and the inlining
decides the program's size (a harness that validates UTF-8 made a program five times larger on the
runner than in an incremental local build). A harness the limit ends in CI is made to fit as one it
ends locally is. A run that the limit ends (an allocation failure, or a process killed) or that does
not finish MUST be made to fit before the harness is pushed, by smaller bounds that still cover the
property, by the induction form of the parser proofs below, or by the solver the harness names
(`#[kani::solver]`) when another solver holds the same problem in less memory, a comment at the
attribute stating each solver's measured peak resident memory and verification time. Beside the
memory limit, each harness has a time limit: the command stops a harness's CBMC after 10 minutes of
wall-clock time (`HARNESS_TIME_LIMIT_SECS`) and fails it as over budget. The limit is a backstop set
from the measured full run on CI's runner below, not a bound a harness is sized to: a harness over
it is a defect of the harness, made to fit the same way, by a narrower bound or a split into
harnesses that together cover the property. A failed, undetermined or unwinding-incomplete check is
not a sizing result: it is a defect in the code or the harness, fixed as such, and MUST NOT be
bounded away. The run MUST be of a commit, with no tracked file changed, and the command records,
for each harness, the verification time Kani reports, the unwind bounds the harness carries, and the
peak resident memory of the run (the maximum resident set size of its largest process, as GNU `time
-v` reports it), which the runs report of the PR's body gives. The run is owed again when the
harness, or anything it is read with ([xtask/README.md](../xtask/README.md#cargo-xtask-cells) §
`cargo xtask cells`), differs at the PR's head, a change a sync with `master` brings in included
([conventions.md](conventions.md#syncing-with-master) § Syncing with `master`). This run is owed
whatever § Coverage tiers owes, since a harness change is inert there.

**Measured time.** The whole set, 204 harnesses, took 86 minutes run serially on GitHub's standard
Linux runner (4 vCPUs, 16 GB; `build-test` run 45738265526), the harnesses' own verification times
summing to 82 minutes. The slowest, devmgr-firmware's proof of the AML IRQ descriptor with its flags
byte, took 306 s, and the next slowest 234 s. The small AML descriptors are proved one per harness,
since all four in one CBMC problem took 29 minutes. The time limit of 10 minutes was about twice the
slowest harness of that run: room for a slower runner, and a harness past it costs the run no more
than the limit. The slowest harnesses of `kani-fuzz.yml` run 50935159438, ipc's
`sessiond_labels::proofs::every_open_is_read_exactly` at 390 s and
`svcmgr_labels::proofs::every_stop_source_round_trips` at 373 s,
leave it more than the runner's spread of a third between runs. Split as `SHARDS` and `WEIGHTS`
give, a `prove` job holds at most 449 s of harnesses by the times the weights were taken from
(`kani-fuzz.yml` run 50935159438 for app-manifest, devmgr-firmware and fatfs-parse, runs
52101495159, 52127907292 and 52134516095 for ipc, and run 52123681298 for sessiond-config;
`build-test` run 49823436782 for boot-firmware, elf and objsig, but run 50425469333 for objsig's two
layout proofs of version 1): app-manifest's 1371 s in four shards of 333 to 369 s, boot-firmware's
1380 s in four of 311 to 370 s, devmgr-firmware's 1685 s in five of 318 to 371 s, elf's 911 s in
three of 281 to 325 s, fatfs-parse's 1261 s in three of 411 to 436 s, ipc's 9906 s in twenty-six of
307 to 449 s, objsig's 2279 s in six of 355 to 409 s, and sessiond-config's 4580 s in twelve of 342
to 448 s. Each job adds about 1.5 minutes of setup and build. The whole set is 82 jobs, at most two
side by side (`max-parallel` in `kani.yml`), an estimated 4 hours 45 minutes at the 6.9 minutes a
job took in run 50601983086. Before the bound, the 19 jobs of `build-test` run 45811677579 took 22.5
minutes from the first start to the last end, as runners came free beside the rest of the run, which
ended a minute later.

Kani verifies sequential code only: concurrency stays with the booted harnesses and the coverage
tiers above. It compiles inline assembly to a failing check, so a harness fails only if it reaches
one; its loops are bounded; and it does not detect every aliasing or provenance violation
([Kani's limitations](https://model-checking.github.io/kani/limitations.html),
[supported Rust features](https://model-checking.github.io/kani/rust-feature-support.html)).

**Parser proofs.** The property function of a parser of hostile input (§ Fuzzing, Layout) has a
third driver beside its replay test and its fuzz target: the `#[kani::proof]` harnesses in the
parser crate's `#[cfg(kani)] mod proofs`, which prove the property in one of two forms. A harness
runs the property, or its check of one structure the parser decodes (a header, an entry), on the
first `len` bytes of `kani::any::<[u8; N]>()`, `len` itself any value up to N, so the check holds
for every input of at most N bytes, not only for the inputs a search reached; its comment states N
and why inputs of that length cover the structure. Where a harness of the whole property cannot
be sized as Local sizing above says, the parser MUST write each loop over a structure of variable
length (the walk of an array, a search over its entries, a checksum over its bytes) as a step over
a small state, which two harnesses prove by induction: a base harness, that the loop starts in an
invariant the harness states, and a step harness, that one step from any state in the invariant
(`kani::any` under `kani::assume`) keeps it and does what the property asks of that step, with no
loop to unwind. Code other than the loops that drive the steps and the reads that feed them MUST NOT
lie outside the harnesses; the module's comment states how its harnesses compose into the property
and names those loops and reads, with the drivers that check them. Implemented for the parsers whose
crates hold a `property` module, each with its fuzz target in `xtask/fuzz/targets`; design
intent, not yet implemented, for every other parser of hostile input.

---

## Cross-harness conventions

These conventions apply to harnesses launched as svcmgr services (`svctest`) and to `usertest`,
the leader of a session, as stated below; `ktest`, the init replacement, has no recipe and powers
off directly via ACPI (x86_64) or SBI (riscv64) per `KtestConfig::DEFAULT.shutdown_policy` (see
[core/ktest/README.md § Shutdown](../core/ktest/README.md#shutdown)).

- **Completion behavior.** A harness MUST request `pwrmgr` shutdown when
  it finishes (pass or fail). This terminates the QEMU instance and lets
  CI move on. Harnesses launched as services obtain the shutdown
  capability via the seed-only `pwrmgr.shutdown` seed in their `.svc`
  recipe.
- **Restart policy.** A harness MUST set `restart = never` in its `.svc`
  recipe. Re-running on accidental exit corrupts CI semantics.
- **Critical class.** A harness MUST set `critical = no`. Harness death
  MUST NOT bring down the supervisor or trip the graceful-shutdown path.
- **Capability seeding.** A harness depends only on seeds declared in
  its `.svc` recipe and on public names it resolves through svcmgr's
  `QUERY_ENDPOINT`. A test that needs a seed the bootstrap rounds did not
  deliver, or a public name that did not resolve, MUST log the missing cap
  when it skips or fails, so failures attributable to missing capabilities
  are diagnosable.

usertest is not launched by svcmgr: it leads the test-profile session (§ Harnesses in sessions),
and the conventions hold for it through the test profile in place of a recipe. It holds no
`pwrmgr.shutdown` and exits when it finishes, pass or fail, and sessiond requests the shutdown on
that exit; the test profile never restarts its leader; and usertest depends only on the test
profile's named capabilities and the public names it resolves, logging a missing one as above.

---

## Troubleshooting

A failing boot is diagnosed with the tool that fits its class of defect:

| Defect class | Tool |
|---|---|
| Timing-sensitive race: a failure that comes and goes across boots, or moves with the CPU count or host load | Log instrumentation and repeat runs |
| Deterministic userspace fault | The crash report on the serial log, resolved with `cargo xtask symbolize --log` |
| Deterministic kernel crash; a failure before the serial console is up; a wedged guest; a question about raw machine state | QEMU's gdbstub |
| Per-process debugging of a running system | The GDB stub over the debug port |

**Races.** A debugger stops the CPUs it inspects and moves the timing a race depends on, so a
race is chased with log lines placed around the suspect window and with repeated boots, which turn
a rare failure into a rate: `cargo xtask run --runs N --parallel P --save-logs DIR`
([xtask/README.md](../xtask/README.md#classified-boots---runs)) keeps the log of every failing
run, and the CPU counts of [Coverage tiers](#coverage-tiers) are where SMP races show first. A race
in one ktest test is repeated without the rest of the boot by a focused build,
`cargo xtask build --ktest-only <prefix>[,<prefix>...]`, which runs only the tests whose names
start with a prefix, then `cargo xtask mkdisk --harness ktest` and
`cargo xtask run --runs N --ktest-only-ok`
([core/ktest/README.md](../core/ktest/README.md#test-selection) § Test selection); a focused image
is no validation boot, so `run --runs` refuses it without that option.

**Failures only CI shows.** A defect whose effect depends on where the linker placed a static,
such as a stack overflow into a neighbouring object, reproduces only in a build with the same
layout. `cargo xtask build` builds without incremental compilation, as CI's jobs do
([docs/build-system.md](build-system.md#build-profiles) § Build Profiles), but a pull request's
CI run builds the PR's merge commit with `master` (`refs/pull/<N>/merge` at the SHA the run
names), not the PR head, so a local reproduction builds that commit. A local binary still differs
from CI's in the rust-src paths of its panic-location strings, which name the runner's toolchain
directory, so a static placed after those strings sits at an offset from CI's address.

**Stalled disk requests.** The virtio-blk driver's `request in flight: ` line says only that the
device had completed nothing 5 s after the request's submission: the driver checks the used ring
every second, so the request is QEMU's, and a guest cannot see further. `cargo xtask run --runs`
takes the stall record at that line and keeps it as `<name>.stall.txt` beside the run's kept log
([xtask/README.md](../xtask/README.md#cargo-xtask-run) § Stall record). Its reading names the
layer: `held`, the device took the request and QEMU's block layer waits on the host, which the
record's thread waits and host I/O lines then place; `not taken`, the ring holds a request the
device never took, a missed notification or a stale view of the ring; `completed`, it completed
after the driver's check.

**Userspace faults.** With crashd staged, the default, a fault that kills a process procmgr
created leaves a crash report: a marked block in the system log carrying the registers, the bytes
at the instruction pointer, the load bias, and a stack walk
([services/crashd/README.md](../services/crashd/README.md),
[services/crashd/docs/block-format.md](../services/crashd/docs/block-format.md)). `cargo xtask
symbolize --log <file>` ([xtask/README.md](../xtask/README.md#cargo-xtask-symbolize)) prints every
block of a saved serial log with its instruction pointer and stack frames resolved to function,
file, and line against the symbols of the process's sysroot binary, which the symbols store keeps
under the binary's build id ([docs/build-system.md](build-system.md#symbols-store) § Symbols
Store), or to the nearest function symbol in a build without debug information, and
`run --runs` writes that report beside each log it keeps that holds a block. A process crashd
cannot cover (Crash reports above) leaves only the kernel's `USERSPACE FAULT` dump
([docs/fault-handling.md](fault-handling.md)), whose instruction pointer
(`rip=` on x86_64, `sepc=` on riscv64) is a runtime address in the process's image: with the load
bias from the creator's spawn line
([docs/userspace-memory-model.md](userspace-memory-model.md#image-placement) § Image Placement),
`cargo xtask symbolize --binary <binary> --bias <bias> <address>...` resolves it the same way.

**Kernel crashes, early failures, and wedged guests.** QEMU's gdbstub reads the machine whatever
state the guest is in, including before the serial console is up and after the kernel stops
answering. `cargo xtask run --gdb` starts the guest paused with the stub on `localhost:1234`;
`cargo xtask run --runs 1 --debug-listen --hold-on-hang` runs it unpaused and keeps a
hung guest alive for attaching
([xtask/README.md](../xtask/README.md#classified-boots---runs)). GDB runs in batch mode, so its
output lands in a file like any log. The kernel is static-PIE, so its symbols load at the KASLR
slide from the serial-only `kaslr: slide=` line, or at their link addresses in a boot whose disk
was authored with `cargo xtask mkdisk --knob nokaslr`; a userspace image's symbols load at its
bias, as [xtask/README.md](../xtask/README.md#cargo-xtask-run) describes under `--gdb`. Source lines
need the image built with debug information (`cargo xtask build --debug kernel`,
[docs/build-system.md](build-system.md#debuginfo-is-opt-in)). On riscv64 the GDB must be built for
that target ([docs/build-system.md](build-system.md#toolchain)).

```sh
# A wedged guest: boot until HANG, then, from another shell, read every CPU's
# state (SLIDE from the log's `kaslr: slide=` line; `bt 8` bounds each unwind,
# which otherwise runs on past a CPU's entry frame into stack words) and end
# the held guest:
cargo xtask run --arch riscv64 --runs 1 --timeout 300 \
    --debug-listen --hold-on-hang
gdb -batch -ex 'target remote :1234' \
    -ex "symbol-file -o $SLIDE sysroot/esp/EFI/seraph/kernel" \
    -ex 'thread apply all bt 8' -ex 'info registers' -ex kill

# A deterministic kernel crash: stop at the panic handler of a boot without
# KASLR, with source lines (a hardware breakpoint, since the kernel is not yet
# mapped when the guest starts paused, so a software one cannot be written):
cargo xtask build --debug kernel
cargo xtask mkdisk --knob nokaslr
cargo xtask run --gdb --display headless  # in one shell; waits paused
gdb -batch -ex 'target remote :1234' -ex 'hbreak kernel::panic' -ex continue \
    -ex bt -ex 'info registers' sysroot/esp/EFI/seraph/kernel
```

**A process of a running system.** The GDB stub
([services/gdbstub/README.md](../services/gdbstub/README.md)) debugs one process from a host GDB
while the rest of the system runs on: breakpoints, single-step, registers and memory of each of
its threads, then a detach that hands it back to the crash service. `cargo xtask run --debug-port
<PORT> --debug-target <NAME>` stages the stub for the boot, naming the process by its `argv[0]`
(for a service, the first word of its recipe's `argv`; for devmgr, vfsd and svcmgr, which init
creates, the service's name; for a driver devmgr binds, its bundle entry name or install path), and
prints the GDB command line, which loads the symbols store's file of the process binary's build id
(`symbols/<build-id>.elf`) for symbols; the stub reports the image's load bias (`qOffsets`), so
GDB relocates them itself
([xtask/README.md](../xtask/README.md#cargo-xtask-run)). A process that declared itself
undebuggable (the debug port's virtio-console driver and every debug-authority holder) refuses
the attach, and a process procmgr did not create (init,
memmgr, procmgr) is not listed.

```sh
# Debug the `gdb-target` fixture (staged by hand here; the `debug-port` case's GDB stub
# boot does the same):
cargo xtask build
cp sysroot/system/config/svcmgr/tests/gdb-target.svc sysroot/system/config/svcmgr/services/
cargo xtask mkdisk --repack-only
cargo xtask run --debug-port 4561 --debug-target gdb-target   # in one shell
# in another shell:
gdb -ex 'set architecture i386:x86-64' -ex 'set remotetimeout 30' \
    -ex 'target remote localhost:4561' \
    "symbols/$(awk '$1 == "/system/tests/fixtures/programs/debugger" {print $2}' symbols/manifest)"
```

---

## Historical naming

The identifier `usertest` formerly named the services-tier harness, which
lived at `base/usertest/`. The rename pass that landed under PR #119
relocated that harness to `services/svctest/`, freeing the `usertest`
name. As of this document, `usertest` is the programs-surface
orchestrator at `apps/usertest/`. References to `usertest` in commit
history before that rename refer to the prior services-tier harness.

See [conventions.md](conventions.md) for the original historical-naming
note in full.

---

## Summarized By

[README.md](../README.md), [apps/hello/README.md](../apps/hello/README.md),
[apps/log/README.md](../apps/log/README.md), [apps/shell/README.md](../apps/shell/README.md),
[apps/usertest/README.md](../apps/usertest/README.md),
[Kernel Entropy Subsystem](../core/kernel/docs/entropy.md),
[core/ktest/README.md](../core/ktest/README.md), [Build System](build-system.md),
[Console Model](console-model.md), [Project Conventions](conventions.md),
[Performance](performance.md), [Threat Model](threat-model.md),
[services/crashd/README.md](../services/crashd/README.md),
[services/drivers/virtio/console/README.md](../services/drivers/virtio/console/README.md),
[services/fixtures/crashme/README.md](../services/fixtures/crashme/README.md),
[services/fixtures/debug-echo/README.md](../services/fixtures/debug-echo/README.md),
[services/fixtures/debugger/README.md](../services/fixtures/debugger/README.md),
[services/fixtures/fsbench/README.md](../services/fixtures/fsbench/README.md),
[services/fixtures/hotplug-check/README.md](../services/fixtures/hotplug-check/README.md),
[services/fixtures/program-modes/README.md](../services/fixtures/program-modes/README.md),
[services/fixtures/service-modes/README.md](../services/fixtures/service-modes/README.md),
[services/fixtures/stdiotest/README.md](../services/fixtures/stdiotest/README.md),
[services/gdbstub/README.md](../services/gdbstub/README.md),
[services/pwrmgr/README.md](../services/pwrmgr/README.md),
[services/svcmgr/README.md](../services/svcmgr/README.md),
[Restart Protocol](../services/svcmgr/docs/restart-protocol.md),
[services/svctest/README.md](../services/svctest/README.md),
[services/terminal/README.md](../services/terminal/README.md),
[services/ubench/README.md](../services/ubench/README.md),
[shared/aml/README.md](../shared/aml/README.md), [xtask/README.md](../xtask/README.md)
