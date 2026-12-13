# libc

C standard library over Seraph's native interfaces for Seraph userspace (design intent; not yet
implemented). The design provides the C standard library (stdio, stdlib, string, math, etc.)
for components written in C or targeting C-compatible FFI. libc is a language runtime, and with
ruststd the compatibility layer: it looks and behaves like the C standard, POSIX-shaped where the
standard and the programs it ports expect, and builds every surface it presents from capabilities
the process holds, never from ambient authority; nothing below it is POSIX-shaped
([docs/architecture.md](../../docs/architecture.md) § Project Goals). Its scope, and the behaviours
that do not work and why, are [#681](https://github.com/kottlerg/seraph/issues/681)'s to decide,
and its compatibility paths and process calls
[#2177](https://github.com/kottlerg/seraph/issues/2177)'s.

Native Rust code does not go through libc. For its syscall interface, see
[`abi/syscall`](../../abi/syscall/README.md) and
[`shared/syscall`](../../shared/syscall/README.md);
[`ruststd`](../ruststd/README.md) provides the `std` platform layer.

## Status

Not yet implemented.

---

## Summarized By

None
