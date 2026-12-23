# cli-support

What every command-line tool under `apps/` shares, as a library: its flags read from the front
of its arguments (`split_flags`, and `line_count` for a `-n <count>` option, which refuses any other
flag), an operand resolved against the working directory (`resolve`, `absolute`), its error lines
(`report`, `usage`) and its exit status.

A tool reports a failed operand on a line of its own on stderr, `<tool>: <operand>: <error>`, goes
on with the operands after it, and exits 1 once it has run them all; a command line it cannot read
is a usage line, `<tool>: usage: <tool> <synopsis>`, and exit 2, before any operand runs. `grep`
alone differs: it exits 2 for a failed operand, as POSIX `grep` does.

`resolve` collapses `.` and `..` and joins a relative operand to `std::env::current_dir`, as the
shell resolves its own paths (`shell-path`'s `resolve_path`): the runtime's walk refuses `.` and
`..` components, so only a resolved path reaches the parent of the working directory. A child
learns its working directory's path from its spawner
([runtime/ruststd/README.md](../../runtime/ruststd/README.md) § Namespace capabilities); with no
path, a relative operand opens through the working directory's capability as it is. `absolute` is
`resolve` for a tool that compares two operands' paths (`cp`, `mv`): with no working directory
path it refuses a relative operand, since a relative path and an absolute one can name one file.
Both refuse an empty operand as a file that does not exist, in every tool, since joined to the
working directory it would name that directory.

No tool reads standard input: there are no pipes, and the shell has no end-of-input key, so a
command waiting on input would hold the shell. A file operand is required where POSIX would read
standard input.

## Source Layout

```
cli-support/
├── Cargo.toml
├── README.md
└── src/lib.rs     # split_flags, line_count, resolve, absolute, report, usage; host-tested
```

---

## Summarized By

[apps/README.md](../README.md)
