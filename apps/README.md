# apps

General-purpose userspace applications and utilities, among them the command-line tools a shell user
runs (`ls`, `cat`, `cp` and the rest, each an executable of the base app `seraph.commands`, its
tester installed as `/system/tests/programs/<name>`), and `usertest`, the programs-surface test
orchestrator. The image packs the shell, `log`, `hello`, the runner and the command-line tools as
the base apps `seraph.shell`, `seraph.log`, `seraph.hello`, `seraph.run` and `seraph.commands`,
whose commands a session finds under `/commands`
([xtask/README.md](../xtask/README.md#apps-and-sets) § Apps and sets;
[docs/application-model.md](../docs/application-model.md) § Today). The test fixtures the harnesses
spawn are under [`services/fixtures/`](../services/fixtures/README.md).

| Crate | Purpose |
|---|---|
| [`cat/`](cat/README.md) | Writes files to stdout |
| [`cli-support/`](cli-support/README.md) | What the command-line tools share: flags, operand resolution, error lines, exit status |
| [`cli-tester/`](cli-tester/README.md) | What the command-line tools' testers share: a fixture directory, a run of the tool, the verdict lines |
| [`cp/`](cp/README.md) | Copies files |
| [`date/`](date/README.md) | Writes the wall clock in UTC |
| [`echo/`](echo/README.md) | Writes its arguments |
| [`fb-charset/`](fb-charset/README.md) | Framebuffer character-set demo program |
| [`free/`](free/README.md) | Writes memmgr's memory-pressure level and draw-room state |
| [`grep/`](grep/README.md) | Writes the lines of files that contain a fixed string |
| [`head/`](head/README.md) | Writes the first lines of files |
| [`hello/`](hello/README.md) | Hello-world app; std-only, no Seraph cap awareness |
| [`log/`](log/README.md) | Shows, filters and follows logd's history; lists and sets its sinks |
| [`ls/`](ls/README.md) | Lists directories |
| [`mkdir/`](mkdir/README.md) | Makes directories |
| [`mv/`](mv/README.md) | Moves and renames files and directories |
| [`nproc/`](nproc/README.md) | Writes the number of CPUs |
| [`pwd/`](pwd/README.md) | Writes the working directory |
| [`rm/`](rm/README.md) | Removes files and directories |
| [`run/`](run/README.md) | The runner, the base app `seraph.run`: runs a file a leader names as its agent |
| [`shell/`](shell/README.md) | Minimal interactive shell, the base app `seraph.shell`; the leader of the [terminal](../services/terminal/README.md)'s sessions |
| [`stat/`](stat/README.md) | Writes a path's kind and size |
| [`tail/`](tail/README.md) | Writes the last lines of files |
| [`touch/`](touch/README.md) | Creates empty files |
| [`uptime/`](uptime/README.md) | Writes the time since the kernel timer started |
| [`usertest/`](usertest/README.md) | Programs-surface test orchestrator, the hidden entry `usertest` of the app `test.seraph.usertest`, installed as `/system/tests/usertest` |
| [`wc/`](wc/README.md) | Counts the lines, words and bytes of files |

---

## Summarized By

None
