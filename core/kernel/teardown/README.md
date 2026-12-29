# core/kernel/teardown

The order in which the kernel tears down an object whose last reference is gone, as one future that
pauses after each step.

`no_std`, allocation-free, without `unsafe` code, and host-tested. The kernel alone uses it. The
crate knows no kernel type: an object and an arena page are addresses it hands back (`Object`,
`Page`), and every step is a method of the trait `Steps`, which the kernel implements
(`core/kernel/src/cap/object/teardown.rs`). It provides:

- **The teardown** (`teardown`): the steps for each kind of object (`Kind`), and the loop that goes
  on with whatever an object leaves unreferenced, in one future that returns what the steps leave to
  its driver when nothing is left. A poll makes one step.
- **The sort of the pages a dead `CSpace` keeps**, by address and in place, `SORT_BATCH` steps a
  poll.

It is a crate of its own so that no lock of the kernel's can be held across a pause: it cannot name
one, and the steps take and return plain values. Asynchronous code in the kernel is confined to it.
Why, and what drives the future, is
[core/kernel/docs/capability-internals.md](../docs/capability-internals.md#teardown) § Teardown.

The host tests (`src/tests.rs`) run the future over a model of the steps: the order of the steps of
each kind, one step a poll, a chain of 2000 `CSpace`s, and a teardown taken on by two drivers that
change at every pause, whose own memory goes last.

No stability obligation; internal code reuse only.

---

## Source Layout

```
core/kernel/teardown/
├── Cargo.toml                  # Workspace member; no_std library
├── README.md
└── src/
    ├── lib.rs                  # Steps, the teardown, the sort
    └── tests.rs                # Host tests over a model of the steps
```

---

## Relevant Design Documents

| Document | Content |
|---|---|
| [core/kernel/docs/capability-internals.md](../docs/capability-internals.md) | The steps' lengths, who runs a teardown, where its state lies |
| [core/kernel/docs/syscalls.md](../docs/syscalls.md) | `SYS_CAP_DELETE`, which is continued between two steps |

---

## Summarized By

[core/kernel/README.md](../README.md),
[Capability Subsystem Internals](../docs/capability-internals.md)
