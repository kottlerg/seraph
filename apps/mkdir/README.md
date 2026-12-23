# mkdir

Makes directories. It is an executable of the base app `seraph.commands`, which a session finds as
`/commands/mkdir`.

---

## Usage

```
mkdir [-p] dir...
```

- Without `-p`, each operand is created with its parent already present; an existing directory
  or a missing parent is an error.
- `-p` makes the parents too, and an existing directory is not an error, one whose parent takes no
  new directory (an entry of the view's root) included.
- An empty operand is an error.
- A failed operand is an error line `mkdir: <operand>: <error>` on stderr; the later operands are
  still run.
- Exit status: `0`; `1` if any operand failed; `2` for no operand or an unknown flag.
- It reads no standard input. No other POSIX option (`-m`, `-v`) is implemented.

---

## Tester

The `mkdir-tester` crate (`apps/mkdir/tester`) installs at `/system/tests/programs/mkdir`, per
the [per-program tester protocol](../../docs/testing.md#per-program-tester-protocol). It checks:

- a directory is made, and made again is refused with `1`
- `-p` makes `b/c/d` and accepts an existing directory, `/scratch`, `..` and `/` among them
- `-p ""` exits `1`
- a missing parent without `-p` exits `1`
- an unknown flag exits `2`

---

## Summarized By

[apps/README.md](../README.md)
