# NOTICE

This project is AGPL-3.0. It is built on work by other people, and this file
says exactly which parts.

## Copied verbatim

| File | Origin | Licence |
|---|---|---|
| `core.js` | [well0nez/afterglow-web](https://github.com/well0nez/afterglow-web) | AGPL-3.0 |
| `mem.js` | same | AGPL-3.0 |
| `int64.js` | same | AGPL-3.0 |
| `ps4_offsets.js` | same | AGPL-3.0 |
| `LICENSE` | same | AGPL-3.0 |

`afterglow-web` in turn carries:

- the **raw13g** host substrate — MIT, see `LICENSE-raw13g`
- the **slopkit** in-process primitive by jordyidk — the `establishPrimitive`
  and `installWindowP` machinery in `core.js` / `mem.js`

## New in this project

| File | What it is |
|---|---|
| `probe1404.js` | the probe: 14.04 table alias, gadget verification with relocation, syscall gate, stub census, apm substrate test |
| `index.html` | landing page with firmware detection |
| `probe1404.html` | probe page shell |
| `README.md` | this project's documentation |

## Deliberately not included

The upstream repository also ships `afterglow.js` (the kernel exploit),
`hen.bin` and `goldhen.bin` (prebuilt payloads), and eleven `patchset-*.bin`
kernel patch blobs.

None of those are here. This page does not run a kernel exploit and does not
need any of them. They are available upstream under the same licence.

## No warranty

This software is provided as-is. Running browser exploits on a games console
can crash the console. The probe is written to avoid that — it writes no kernel
memory — but it does build a real WebKit exploit in the browser process, and
that can take the browser down. A browser crash is recoverable with a page
reload.
