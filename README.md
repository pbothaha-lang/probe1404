# probe1404

A WebKit gate for **PS4 firmware 14.04**, run from the console's own browser.

14.04 shipped 2026-12-03. There is no public userland chain and no public
kernel chain for it. Before anyone can port one or find a new one, one question
has to be answered: **does the WebKit primitive still land?**

This page answers it. It writes nothing to the kernel.

---

## What it does

| # | Stage | What it proves |
|---|---|---|
| 1 | build the slopkit primitive | the WebKit bug still lands on this firmware |
| 2 | derive `webkitBase` / `libkernelBase` | the 14.02 offset table still resolves |
| 3 | verify 15 WebKit gadgets | every ROP gadget is byte-identical, or where it moved to |
| 4 | build the syscall gate | ring 3 can reach ring 0 syscall stubs |
| 5 | seed and verify syscall stubs | each RVA from the offset table, confirmed byte-for-byte — with an automatic bounded sweep if the table is stale |
| 6 | call `getuid` / `getpid` / `thr_self` | the gate actually works |
| 7 | print the syscall census | the kernel attack surface, as a list |
| 8 | open `/dev/apm` once per node | does Afterglow's substrate still exist? |
| 9 | restore `m_function` | disarms cleanly |

### What it does NOT do

- does not open `/dev/apm` a second time
- does not arm a kqueue
- does not spray sockets
- does not build a kernel ROP chain
- does not write a single kernel byte

A failure costs a page reload. Nothing is left armed.

---

## Reading the verdict

| Verdict | Meaning | Next step |
|---|---|---|
| `PROBE-PASS` | primitive landed, gadgets verified, syscalls return | 14.04 is a table port, not a rewrite |
| `PROBE-WEBKIT-MOVED` | primitive landed, gadgets are elsewhere or one is unaccounted for | the page prints the corrected RVAs — paste them into `PS4["14.04"]` |
| `PROBE-SYSCALL-FAIL` | gadgets verified, but no syscall returned | libkernel's base moved; the page prints each table/base pair with its verified count |
| `PROBE-NO-MEMORY` | the web process could not spare 8 MB, so nothing was attempted | close the browser application, reopen it, run once |
| `PROBE-PRIMITIVE-FAIL` | the primitive did not land | restart the browser once first — a full web process looks identical to a patched bug |

### If the console shows *"There is not enough free system memory"*

That dialog is the console refusing to give the browser memory. On a blank page
it means the web process died before this page could run, so it is not a probe
result.

The PS4 browser runs **one web process** for every page it has shown, and it is
not recycled on navigation. Each run of this page builds a primitive — socket
spray, a 0x50001-slot groom, a forged cell — and never tears it down, because a
read primitive cannot safely tear itself down. After a few runs the process is
full, and every placement attempt throws because each one allocates more than
the last.

There is no in-page trick that empties it: the browser owns that memory, and a
page cannot ask for it back. What does work, cheapest first:

1. **Close every other tab**, then close the browser application and reopen it.
   Navigate straight to the probe URL — do not pass through the landing page.
2. **Run it once per browser launch.** A second run on the same process starts
   from whatever the first one left behind.
3. If it still refuses, the web process outlives the application on this
   firmware and a reboot is the only thing that clears it.

The page itself is now as small as it can be, and it measures before it
allocates. Stage 0 walks a bounded ladder, prints what it found next to what the
groom costs, and **refuses before touching the primitive** when the two do not
fit — a refusal names both numbers instead of leaving a heap-layout mystery. On
the default geometry the groom needs **44.6 MB** (32.0 MB drain, 4.0 MB slab,
3.1 MB of holes, ~5.5 MB of graph arrays). `?preflight=0` skips the measurement,
`?force=1` runs anyway.

#### memtest — is it the console or the page?

`memtest.html` answers that in one screen. It loads **no modules, no exploit, no
imports**: it allocates one buffer at a time from `64 KB` up to `64 MB`, touches a
byte per `4 KiB` page so the memory is genuinely committed, reports each result,
and releases the buffer before trying the next size.

* **Renders and reports** → the browser has memory and the probe is what failed.
* **Renders nothing, console shows its own memory dialog** → the console is out
  of memory and no change to the probe can fix it.

It reports the largest single allocation it managed. That number is the one to
quote: `≥ 8 MB` means the browser has room; a small number means something else
on the console is holding memory. Running it costs one small page load, so run it
before the probe when a run has just failed.

When a gadget has moved, the page searches ±32 KiB for the exact byte pattern
and reports the new offset:

```
GADGET-MOVED POP_RDI_RET  table=0x357a0 real=0x357b0 delta=+0x10
```

A pattern with too few concrete bytes to be unique is reported as a miss rather
than guessed. Guessing an address is how a console dies.

#### Stage 0c — can 14.04 round-trip the state object?

The first stage of the primitive is not an allocation. It is a
`history.replaceState()` of a graph whose exact shape matters, followed by
`history.state`, which deserialises it. If that round trip fails, nothing
downstream can work, and the failure looks identical to a heap miss.

Stage 0c does the round trip **in the same page load as the primitive** — no
drain, no slab, no forged cell — and it runs *before* the headroom measurement,
so the number stage 0d prints is what the groom actually has left.

r15 measured size and killed that theory outright: the exact graph failed and so
did every filler count down to `0xff`. A few kilobytes is not a limit, so the
break is in the *content*. r16 walked the graph apart and named it — on 14.04:

```
    exact   FAILED  [object Array] len=-327681 refs=false ctrl=- first=object firstLen=65533 first0=bigint
    bigint  OK      [object Array] len=65536  refs=true  ctrl=-64000 first=object firstLen=65533 first0=number
```

One slot, one value, and the array comes back with a **negative length** and no
reference identity. `replaceState` accepts it and `history.state` throws on the
way out, which is a serialiser writing a tag its own deserialiser cannot parse.

**`core.js` no longer puts a BigInt in the graph.** `FILLER_SCALARS` fills that
slot with `1 << 40` as a Number — exact in a double, same eight bytes, and the
groom never reads the value; it exists so the serialiser sees a non-object in
the array and keeps it dense.

Stage 0c keeps both variants so every run re-proves the diagnosis instead of
trusting a commit message:

```
[0c] history state round-trip -- which part of the graph breaks?
    exact             OK      [object Array] len=65536 refs=true ctrl=-64000 first=object firstLen=65533 first0=number
    bigint            OK      [object Array] len=65536 refs=true ctrl=-64000 first=object firstLen=65533 first0=bigint
    no-filler         OK      [object Array] len=65536 refs=true ctrl=-64000 first=- firstLen=- first0=-
    minimal           OK      [object Object] len=- refs=true ctrl=- first=- firstLen=- first0=-
```

| variant | what it isolates |
| --- | --- |
| `exact` | core.js's graph as it is now, Number in the filler |
| `bigint` | the same graph with `1n << 40n` — the r16 finding |
| `no-filler` | `outer[0] = null`, isolates the nested array |
| `minimal` | a plain object, isolates the shape from the bulk |

##### What the BigInt did and did not cause

A landed groom **overwrites** the whole serialised buffer with the predecessor's
fake pointers, so a successful reclaim never sees the BigInt at all. A missed
groom leaves the real graph in place, and *that* is what the BigInt breaks. So
the throw was a **miss detector**, not the cause of the miss.

Removing it still matters, because of what happens on a miss. `loadHistoryCritical`
checks the deserialised length against `EXPECTED_LENGTH = 0x50001` before it
touches anything:

```js
result = history.state;
compositionLength = result.length;
if (compositionLength !== EXPECTED_LENGTH) { … retrySafe = true; compositionState = 3; }
```

With the BigInt, the read threw and the length check was never reached. Without
it, a miss returns the real graph — length `0x10000`, not `0x50001` — and the
loop takes the **clean** path: state 3, `retrySafe = true`, retry. That is the
difference between a miss that kills the attempt and a miss that reports itself
and asks for another.

Which is why `?attempts=` is meaningful again. One attempt is still the default;
four is now worth a run, because a miss no longer poisons the retry decision.

##### What a miss reports now

`COMPOSITION-LENGTH-MISS` used to carry `rw=false-holder=false-…-hex=0000…` and
nothing else, which said the length was wrong without ever saying *what* it was.
r18 adds the three fields that matter:

```
COMPOSITION-LENGTH-MISS [1]  rw=false-…-retry-safe=true-identity=0
    -len=0x10000-want=0x50001-refs=true-slot0=object-slot1=object-hex=0000…
```

* `len=0x10000` → the stored graph came straight back. Nothing reclaimed the
  buffer at all; the drain and slab sizes are the lever.
* `len=0` → the read landed on zeroed memory. The buffer was freed and nothing
  was placed in it yet — the predecessor is landing one allocation late.
* `refs=true` → it is the real graph, not a fabrication. The clone preserved
  reference identity, so the read path is intact and only the placement missed.
* anything else → the read landed on *something*, just not the predecessor.

The probe parses those numbers out of the event and prints them as a three-line
block, so the next run says which of those four it is without a second load.

Every branch prints the shape it actually got back — class, length, reference
identity, sentinel, and the type of the filler's first slot — so a mismatch is
never a bare `FAILED` with no numbers.

* **`exact` OK, `bigint` FAILED** → the fix holds; the serialiser is out of the
  way and a stage 1 miss is placement. Tune `?g=slab:` / `?g=pred:`.
* **both OK** → this browser never had the BigInt problem; the fix is harmless.
* **`no-filler` OK, `exact` FAILED** → the nested filler array is the break.
* **`minimal` FAILED too** → history state is broken on this page and the
  primitive needs a first stage that does not go through `replaceState`.

`?hist=0` skips it.

`histtest.html` still exists as the standalone version — control object, the
exact graph eight times, a size ladder from `0x2ffff` filler down to `0x3ff`, and
the exact graph again after 32 MB of drain churn. It needs a second page load,
so it is the fallback, not the first move.

#### Reading a run that died

A crash in the primitive does not leave a partial report — it leaves a blank
page, because the whole web process goes with it. So every line is written
through to `localStorage` as it is produced (the first line immediately, then
every five). The last thing saved is the last thing that happened.

Load:

```
probe1404.html?report=1
```

That prints the previous run's log and builds nothing — no modules, no imports,
no allocation — so it works on a console that has just crashed. The header says
whether the run finished or where it stopped.

The same storage holds the stub census: if a sweep found stubs and then died,
the table survives and the next run reports how many it inherited before
spending another sweep to rediscover them.

---

## Running it

Serve this folder over HTTP on the same network as the console, then open it in
the PS4 browser.

```sh
python3 -m http.server 8000
```

```
http://<your-pc-ip>:8000/
```

Or use GitHub Pages — push the folder and open the published URL on the console.

### Query parameters

| Param | Effect |
|---|---|
| `?verbose=1` | do not truncate log lines |
| `?attempts=N` | primitive placement attempts, default 8 |
| `?preflight=0` | skip the memory check before stage 1 |
| `?report=1` | print the previous run's log and build nothing |
| `?census=1` | sweep for the full syscall list even when seeding already resolved everything |
| `?scan=<hex>` | with `?census=1`, override the sweep window (default `0x30000`) |

### Build ids and the cache

GitHub Pages sends `Cache-Control: max-age=600`. A console that loaded this page
in the last ten minutes gets the **previous** build out of cache, with nothing
on screen to say so — which cost one hardware run before it was noticed.

Every module is therefore imported with the build id in the query string, and
the id is printed twice: on the `build` line at the top of the report, and in
the footer. If either says something older than the commit you deployed, the
page is stale — reload, or append the current id to the URL yourself:

```
https://pbothaha-lang.github.io/probe1404/probe1404.html?v=r5
```

A new query string is a new URL, so it bypasses the cache entirely.

---

## Firmware support

Written for **14.04**. It aliases the 14.02 offset table at runtime, so it will
also run on 14.00 and 14.02 — and on those it should pass, which is a useful
control before trusting a 14.04 result.

It will not run on firmware where the slopkit primitive does not land. That is
the point.

---

## Why this exists

The port plan for a new firmware is normally: dump the kernel, diff it against
the previous one, derive four tables. That plan needs a kernel image, and
getting one needs kernel read, and kernel read needs the exploit. Circular.

The way out is to test the userland stage first, because it is free. If the
WebKit primitive lands on 14.04, the whole job reduces to three tables. If it
does not, the job is a new userland bug and every kernel plan is blocked behind
it.

---

## Licence

AGPL-3.0. See `LICENSE` and `NOTICE.md`.

The primitive (`core.js`, `mem.js`, `int64.js`) and the offset table
(`ps4_offsets.js`) come from
[well0nez/afterglow-web](https://github.com/well0nez/afterglow-web), which
carries the raw13g host substrate (MIT) and jordyidk's slopkit primitive.
`probe1404.js` and this page are new.

---

## Status

**Run on hardware.** PS4 on firmware 14.04, from the console's own browser.

### Run 1

```
READ-PRIMITIVE-PASS
PRIMITIVE-OK
libkernel realigned by 0x3d80
webkitBase   80c844000
libkernelBase 806aa8000
15/15 WebKit gadgets verified at the 14.02 table addresses
```

The primitive lands on 14.04 and the WebKit gadgets have not moved. WebKit is
unchanged between 14.02 and 14.04. That run then stopped at stage 5 on a bug in
this probe — it called `p.readInto`, which `installWindowP` did not publish.

### Run 2

```
[2] webkitBase 812364000
    libkernelBase 833498000
[3] verifying 15 WebKit gadgets
    15/15 usable
[5] scanning 0x40000 of libkernel for syscall stubs
    ... 0x10000 / 0x40000, 0 stubs
    ... 0x20000 / 0x40000, 0 stubs
    ... 0x30000 / 0x40000, 298 stubs
```

**298 distinct syscall stubs.** The realigned `libkernelBase` is correct — the
`0x3d80` correction was real, and `k__error` did move since 13.52. The first
0x20000 of libkernel carries no syscall wrappers at all; they begin after that
and are dense.

The run then died with *"There is not enough free system memory."* That is what
reading past a module's last mapping looks like from inside WebKit — not a
throw, a dead web process. The table's `k_scan_stage1` of `0x40000` is inherited
from 13.52 and is too wide for 14.04.

The default window is now `0x30000`, which is proven readable on this firmware
and already contains the whole syscall table. `?scan=<hex>` still widens it, at
the risk of another crash.

### Run 3

```
[5] scanning 0x30000 of libkernel for syscall stubs
    ... 0x10000 / 0x30000, 0 stubs
    ... 0x20000 / 0x30000, 0 stubs
```

Same death, earlier, with a *smaller* window. That ruled out the window as the
cause: the run-to-run variation points at the `await yieldToBrowser()` calls
added in run 2's fix.

Upstream never yields to the event loop while the primitive is live — `jb.js`
yields only *before* `establishPrimitive`. Handing control back to the engine
mid-primitive gives GC a chance to walk a forged object, and both crashes landed
immediately after a yield. Every yield inside the scan has been removed.

### Run 4

```
[2] webkitBase 832128000
    libkernelBase 839048000
[3] verifying 15 WebKit gadgets
    15/15 usable
[5] 13.52 table, realigned base 839048000 -> 0/5 verified  missing: getuid,getpid,thr_self,open,close
    13.52 table, raw base 83904bd80 -> 0/5 verified  missing: getuid,getpid,thr_self,open,close
    using 839048000, 0 stubs verified
PROBE-SYSCALL-FAIL
```

**Zero of five, at both bases.** Seeding is working exactly as designed — it
refused five stale RVAs rather than calling into the middle of a function — but
that result settles the question it was built to ask.

This is not a wrong base. Run 2 found **298 stubs** in `0x00000..0x2ffff` from
the realigned base, so libkernel is where the probe thinks it is. The RVAs moved
*within* the module. libkernel on 14.04 kept its address and rearranged its
guts — which is precisely why `PS4["14.00"]` blanks `k_stubs` instead of
inheriting 13.52's.

(That run was actually served the previous build from cache — the report had no
`sweep` line because that build had none. See *Build ids and the cache*. The
0/5 result is still valid; it came from the build that could only seed.)

So seeding is the cheap path, not the only path. When it comes up short, stage 5
now sweeps automatically — over `0x30000`, a window this console has already
read end to end, not the inherited `0x40000` that killed two earlier runs.

### Run 5

```
build    r5
[1] building the primitive (this is the slow, loud part)
    AUTO-RETRY-SCHEDULED [1]  reason=placement-throw-next-attempt=2
    ... through attempt 8 ...
    establishPrimitive threw: core: gave up after 8 attempts (attempt-ceiling)
PROBE-PRIMITIVE-FAIL
```

Preceded by *"There is not enough free system memory."* on a blank blue screen.

This is not the firmware. The web process was already full from four earlier
runs, so every placement attempt threw — and each attempt allocates more than
the last, which is why eight of them changed nothing.

The page now checks for headroom before starting and reports
`PROBE-NO-MEMORY` instead of spending eight attempts to discover the same thing.
See *If it says `PROBE-NO-MEMORY`* above.

The run did prove one thing: build stamping works. `build r5` and the footer
both said `r5`, so the page was not stale — it was genuinely out of memory.

### Run 6 — memtest

```
memtest -- allocation headroom
ua       Mozilla/5.0 (PlayStation; PlayStation 4/14.04) AppleWebKit/605.1.15 ...
cores    4

  OK    64 KB ... OK    64 MB
largest single allocation: 64 MB
no failure up to 64 MB

VERDICT: the browser has room. Run the probe.
```

Settles the question runs 3–5 were guessing at. The console has memory, the page
paints, and every allocation up to the top of the ladder succeeds. So the blank
blue screens were a web process that had already died from an earlier run — not a
console that cannot give the browser memory, and not a reason to reboot it.

The probe is what fails, and that is the thing to fix.

### Where stage 5 is now

1. **Seed.** Five `read8` calls against the offset table. If every entry
   verifies, done — no scan, no risk.
2. **Step scan.** afterglow's own resolver, ported: walk libkernel in 16-byte
   steps and read eight bytes at each step. The stub encoding is
   `48 c7 c0 <nr32> 49 89 ca 0f 05`, so the number is legible in the first eight
   bytes and nothing else is needed. It allocates nothing — no block buffer, no
   pooled array — and its bound is `k_scan_stage1`, which is `0x40000` on every
   firmware in the lineage including 14.02.
3. **Block sweep.** Only if the stepped walk comes up short. The stepped walk
   assumes a stub starts on a 16-byte boundary, which holds on every firmware
   afterglow supports but has never been checked on 14.04. The block sweep steps
   a byte at a time and cannot be defeated by alignment. It is safe now because
   `readBlock` keeps one pooled buffer for the whole run; the earlier version
   allocated 4 KB per chunk and that, not an unmapped page, is what killed the
   run at offset `0x30000`.
4. **Print the RVAs that resolved**, in paste-ready form, so the next build seeds
   from a correct table and never scans at all.

A wrong base still cannot produce a working stub: every RVA lands on different
bytes and every match fails.

`?census=1` runs the block sweep for the full syscall list rather than the five
the gate needs. `?scan=0x80000` widens it.

`test-scan.mjs` runs offline against a synthetic module image: the buffer pool,
gadget relocation, the sweep, single-read stub verification, the blank-table
fallback, stale-RVA refusal, base selection, the seed-then-sweep merge, the
stepped scan's alignment behaviour and its stop at the mapping edge. **48
checks.**
