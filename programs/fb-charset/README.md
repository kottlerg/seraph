# fb-charset

A small demo program — a step above "hello world" — that prints a
representative sample of every glyph class the framebuffer driver can render,
for eyeballing font output the way `tput` / `showcfont` make the VT character
set inspectable elsewhere.

It is **not** a service and does **not** auto-start. Run it from the shell:

```
$ fb-charset
```

The shell's stdout is relayed by [`services/terminal`](../../services/terminal/README.md) to
the framebuffer (and serial), so this exercises the driver's glyph rendering
through the normal stdio path — no driver or capability awareness in the program
itself.

---

## Source Layout

```
programs/fb-charset/
├── Cargo.toml
├── README.md
└── src/
    └── main.rs            # Writes the labelled glyph and colour sample to stdout
```

---

## Output

Pure `std`: the sample is written to stdout in labelled sections —

- 7-bit ASCII printable (`0x20..=0x7E`),
- CP437 high half (accented Latin, math/symbols, Greek, punctuation/currency),
- CP437 box-drawing (single, double, and mixed junction grids),
- block / shading elements,
- the font-extension table (em-dash, ellipsis, `×`, `⇒`, `≠`, `✓`, arrows, …),
- the ASCII multi-byte substitute path (`©` → `(C)`, `™` → `(TM)`, …), whose
  substitute table [`shared/text`](../../shared/text/README.md) owns and the
  [framebuffer driver](../../services/drivers/framebuffer/README.md) applies,
- one deliberately ill-formed UTF-8 sequence so the `U+FFFD` glyph is reachable (the
  [driver](../../services/drivers/framebuffer/README.md) emits it for invalid UTF-8),
- a 16-colour ANSI SGR sample: normal and bright foreground and background rows, bold
  promoting a base colour to bright, `ESC[39m` / `ESC[49m` default restore, and a non-SGR
  CSI that is swallowed rather than rendered. The terminal's
  [`shared/ansi`](../../shared/ansi/README.md) parser maps these sequences to
  `FB_SET_ATTRS` colour changes; serial receives the raw bytes.

There are no assertions and no PASS/FAIL — the verdict is visual, which is why
there is no automated tester (CI cannot inspect rendered pixels). With no stdout
attached the output silently drops.

---

## Relevant Design Documents

| Document | Content |
|---|---|
| [docs/console-model.md](../../docs/console-model.md) | Console and framebuffer output ownership across boot |
| [services/drivers/framebuffer/README.md](../../services/drivers/framebuffer/README.md) | The driver whose glyph rendering this exercises |
| [shared/text/README.md](../../shared/text/README.md) | Owner of the ASCII substitute table |
| [shared/ansi/README.md](../../shared/ansi/README.md) | SGR parser that maps the colour rows to `FB_SET_ATTRS` |

---

## Summarized By

[Console Model](../../docs/console-model.md),
[services/drivers/framebuffer/README.md](../../services/drivers/framebuffer/README.md)
