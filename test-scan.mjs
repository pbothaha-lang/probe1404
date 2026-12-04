/*
    Offline proof of the probe's two memory-scanning algorithms against a
    synthetic module image. Runs in Node with no PS4 involved.

    What is tested:
      1. readBlock      -- bulk read assembled from a mock window primitive
      2. relocate       -- gadget search within +-span, uniqueness rule
      3. sweepStubs     -- opt-in syscall census across chunk boundaries
      4. stubMatches    -- single-read stub verification
      5. seedStubs      -- table/ base candidate loop, blank-table fallback
      6. bounds         -- a read past the mapping throws

    Stage 5 no longer sweeps by default. It seeds stub RVAs from the offset
    table and verifies each with one read8, because the primitive cannot tell
    mapped memory from unmapped and a sweep that leaves the module is a dead
    web process with no report. 14.04's table blanks k_stubs, so the seeding
    path has to fall through to an inherited table -- and refuse every entry
    that does not verify byte-for-byte. Both are covered here.

    The mock primitive models the real carrier: a 0x100-byte window, an aim
    that fails outside the mapping, and reads that must not be cached.
*/

const WINDOW = 0x100;
const MODULE_BASE = 0x800100000n;
const MODULE_LEN = 0x40000;

/* ------------------------------------------------------------- the image */

const image = new Uint8Array(MODULE_LEN);

/* sprinkle real syscall stubs at known offsets, deliberately crossing
   0x1000 chunk boundaries so the chunking logic is exercised */
const planted = new Map([
  [0x000010, 20],   // getpid
  [0x001ff4, 0],    // straddles the 0x2000 chunk edge
  [0x0020a8, 23],   // getuid
  [0x003ff0, 328],  // thr_self, straddles the 0x4000 edge
  [0x00a004, 1],    // exit
  [0x01b7c6, 202],  // a syscall deep in the module
]);

for (const [off, num] of planted) {
  image[off + 0] = 0x48; // mov rax, imm32
  image[off + 1] = 0xc7;
  image[off + 2] = 0xc0;
  image[off + 3] = num & 0xff;
  image[off + 4] = (num >>> 8) & 0xff;
  image[off + 5] = (num >>> 16) & 0xff;
  image[off + 6] = (num >>> 24) & 0xff;
  image[off + 7] = 0x49; // mov r10, rcx
  image[off + 8] = 0x89;
  image[off + 9] = 0xca;
  image[off + 10] = 0x0f; // syscall
  image[off + 11] = 0x05;
}

/* a decoy: the same mov rax prefix with no syscall tail. must not match. */
image[0x5000 + 0] = 0x48;
image[0x5000 + 1] = 0xc7;
image[0x5000 + 2] = 0xc0;
image[0x5000 + 3] = 0x63;
image[0x5000 + 7] = 0x90;

/* a gadget placed 0x2a10 past where the table claims it lives */
const GADGET_TRUE_RVA = 0x357a0 + 0x2a10;
const GADGET_BYTES = [0x5f, 0xc3]; // pop rdi ; ret
image[GADGET_TRUE_RVA + 0] = GADGET_BYTES[0];
image[GADGET_TRUE_RVA + 1] = GADGET_BYTES[1];

/* ------------------------------------------------------------------ mock */

function makeInt64(lo, hi) {
  return {
    low: lo >>> 0,
    hi: hi >>> 0,
    add32(v) {
      const nl = (((this.low >>> 0) + v) & 0xffffffff) >>> 0;
      const nh = this.hi >>> 0;
      return makeInt64(nl, nh + (nl < this.low ? 1 : 0));
    },
    sub32(v) {
      const nl = (((this.low >>> 0) - v) & 0xffffffff) >>> 0;
      const nh = this.hi >>> 0;
      return makeInt64(nl, nh - (nl > this.low ? 1 : 0));
    },
    toString() {
      return "0x" + ((BigInt(this.hi) << 32n) | BigInt(this.low)).toString(16);
    },
  };
}

function toBig(a) {
  return (BigInt(a.hi) << 32n) | BigInt(a.low);
}

let aims = 0;

function aimFor(addr, size) {
  aims++;
  const off = toBig(addr) - MODULE_BASE;
  if (off < 0n || off + BigInt(size) > BigInt(MODULE_LEN)) {
    throw new Error("aim out of mapping at " + addr.toString());
  }
  return Number(off);
}

const p = {
  read1(addr) {
    const o = aimFor(addr, 1);
    return image[o];
  },
  read2(addr) {
    const o = aimFor(addr, 2);
    return image[o] | (image[o + 1] << 8);
  },
  read4(addr) {
    const o = aimFor(addr, 4);
    return (image[o] | (image[o + 1] << 8) | (image[o + 2] << 16) | (image[o + 3] << 24)) >>> 0;
  },
  read8(addr) {
    const o = aimFor(addr, 8);
    const lo = (image[o] | (image[o + 1] << 8) | (image[o + 2] << 16) | (image[o + 3] << 24)) >>> 0;
    const hi = (image[o + 4] | (image[o + 5] << 8) | (image[o + 6] << 16) | (image[o + 7] << 24)) >>> 0;
    return makeInt64(lo, hi);
  },
  readInto(dest, addr, count) {
    const off = aimFor(addr, count);
    let done = 0;
    while (done < count) {
      const chunk = Math.min(count - done, WINDOW);
      aims++; /* one carrier window per chunk, as the real readInto does */
      for (let i = 0; i < chunk; ++i) dest[done + i] = image[off + done + i];
      done += chunk;
    }
    return dest;
  },
};

/* --------------------------------------------- code lifted from probe1404 */

let blockBuf = null;
let allocs = 0;
function readBlock(p, addr, len) {
  if (!blockBuf || blockBuf.length < len) {
    blockBuf = new Uint8Array(len);
    allocs++;
  }
  const view = blockBuf.length === len ? blockBuf : blockBuf.subarray(0, len);
  return p.readInto(view, addr, len);
}

function relocate(p, base, centerRva, pattern, span) {
  const n = span * 2;
  const start = centerRva - span;
  if (start < 0) return { hits: [], why: "span underflows module start" };

  let buf;
  try {
    buf = readBlock(p, base.add32(start), n);
  } catch (e) {
    return { hits: [], why: "read failed: " + (e && e.message) };
  }

  const hits = [];
  const plen = pattern.length;
  for (let i = 0; i + plen <= n; i++) {
    let ok = true;
    for (let k = 0; k < plen; k++) {
      const want = pattern[k];
      if (want === null) continue;
      if (buf[i + k] !== want) {
        ok = false;
        break;
      }
    }
    if (ok) {
      hits.push(start + i);
      if (hits.length > 4) break;
    }
  }
  return { hits: hits, why: null };
}

/*
    sweepStubs, as it now exists in probe1404.js: synchronous, and returning a
    plain array of [num, rva] pairs rather than a Map. The array matters --
    the census merges it into the seeded Map without allocating a second one.
*/
function sweepStubs(p, base, start, len) {
  const found = [];
  const CHUNK = 0x1000;
  const end = start + len;
  for (let o = start; o < end; o += CHUNK) {
    const n = Math.min(CHUNK, end - o);
    let buf;
    try {
      buf = readBlock(p, base.add32(o), n);
    } catch (e) {
      return { found: found, stoppedAt: o, why: e && e.message };
    }
    for (let i = 0; i + 12 <= n; i++) {
      if (buf[i] !== 0x48 || buf[i + 1] !== 0xc7 || buf[i + 2] !== 0xc0) continue;
      if (buf[i + 7] !== 0x49 || buf[i + 8] !== 0x89 || buf[i + 9] !== 0xca) continue;
      if (buf[i + 10] !== 0x0f || buf[i + 11] !== 0x05) continue;
      const num =
        buf[i + 3] | (buf[i + 4] << 8) | (buf[i + 5] << 16) | (buf[i + 6] << 24);
      let seen = false;
      for (let k = 0; k < found.length; k++) {
        if (found[k][0] === num) {
          seen = true;
          break;
        }
      }
      if (!seen) found.push([num, o + i]);
    }
  }
  return { found: found, stoppedAt: null, why: null };
}

/*
    stepScanStubs, as it now exists in probe1404.js: afterglow's own resolver.
    It walks the module in 16-byte steps and reads eight bytes at each step, so
    it allocates nothing and the syscall number is legible without the tail of
    the instruction. The seed map is passed in because the probe's copy closes
    over the live one.
*/
function stepScanStubs(p, base, limit, wanted, seeded) {
  const found = new Map();
  const need = new Set();
  for (const [name, num] of wanted) {
    if (!seeded.has(num)) need.add(num);
  }
  if (!need.size) return { found: found, read: 0, stoppedAt: null, why: null };

  let o = 0;
  for (; o < limit; o += 16) {
    let q;
    try {
      q = p.read8(base.add32(o));
    } catch (e) {
      return { found: found, read: o, stoppedAt: o, why: e && e.message };
    }
    if ((q.low & 0x00ffffff) !== 0xc0c748) continue;
    if (q.hi >>> 24 !== 0x49) continue;
    const num = ((q.low >>> 24) | ((q.hi & 0x00ffffff) << 8)) >>> 0;
    if (!need.has(num)) continue;
    found.set(num, o);
    need.delete(num);
    if (!need.size) break;
  }
  return { found: found, read: o, stoppedAt: null, why: null };
}

/*
    stubMatches, as it now exists in probe1404.js: one read8, an exact encoding
    check, and a refusal to accept anything that does not decode to the syscall
    number asked for.
*/
function stubMatches(p, base, rva, num) {
  let v;
  try {
    v = p.read8(base.add32(rva));
  } catch (e) {
    return false;
  }
  if ((v.low & 0x00ffffff) !== 0xc0c748) return false;
  if (v.hi >>> 24 !== 0x49) return false;
  return (((v.low >>> 24) | ((v.hi & 0x00ffffff) << 8)) >>> 0) === num;
}

/*
    seedStubs, the shape of stage 5's inner loop: walk every table/bases pair,
    verify each entry, keep whichever pair proves the most.
*/
function seedStubs(p, tables, bases, wanted) {
  let best = new Map();
  let usedBase = null;
  let usedTable = null;
  for (const [tableName, table] of tables) {
    for (const [baseName, base] of bases) {
      const found = new Map();
      for (const [name, num] of wanted) {
        const rva = table[num];
        if (rva === undefined) continue;
        if (stubMatches(p, base, rva, num)) found.set(num, rva);
      }
      if (found.size > best.size) {
        best = found;
        usedBase = baseName;
        usedTable = tableName;
      }
      if (best.size === wanted.length) break;
    }
    if (best.size === wanted.length) break;
  }
  return { stubs: best, usedBase: usedBase, usedTable: usedTable };
}

/* ----------------------------------------------------------------- tests */

let failures = 0;
function check(name, cond, detail) {
  if (cond) {
    console.log("  PASS  " + name);
  } else {
    failures++;
    console.log("  FAIL  " + name + (detail ? "  -- " + detail : ""));
  }
}

const base = makeInt64(Number(MODULE_BASE & 0xffffffffn), Number(MODULE_BASE >> 32n));

console.log("readBlock");
{
  const buf = readBlock(p, base.add32(0x1ff0), 0x20);
  check("returns requested length", buf.length === 0x20, "got " + buf.length);
  check(
    "reads across the window edge",
    buf[0x04] === 0x48 && buf[0x0f] === 0x05,
    "0x04=0x" + buf[0x04].toString(16) + " 0x0f=0x" + buf[0x0f].toString(16),
  );

  /* the pool must grow to the largest request and then stop growing */
  const before = allocs;
  for (let i = 0; i < 50; i++) readBlock(p, base.add32(i * 8), 0x20);
  check("pool reuses one buffer", allocs === before, "allocs grew by " + (allocs - before));

  const big = readBlock(p, base.add32(0), 0x10000);
  check("pool grows for a larger request", big.length === 0x10000);

  /* the returned view is only valid until the next call -- the call sites
     consume it inside one loop iteration, so this documents the contract */
  const first = readBlock(p, base.add32(0x1ff0), 0x20);
  const seen = first[0x04];
  readBlock(p, base.add32(0), 0x20);
  check(
    "view is borrowed, not owned",
    seen === 0x48 && first[0x04] !== 0x48,
    "aliasing contract changed -- call sites may now be unsafe",
  );
}

console.log("relocate");
{
  aims = 0;
  const r = relocate(p, base, 0x357a0, GADGET_BYTES, 0x8000);
  check("finds the moved gadget", r.hits.length === 1, "hits=" + JSON.stringify(r.hits));
  check(
    "reports the true RVA",
    r.hits[0] === GADGET_TRUE_RVA,
    "got 0x" + (r.hits[0] || 0).toString(16) + " want 0x" + GADGET_TRUE_RVA.toString(16),
  );
  check("bulk read, not per-byte", aims <= 0x102, "aims=" + aims);

  const miss = relocate(p, base, 0x1000, [0x0f, 0x0b], 0x100);
  check("miss returns empty, not a guess", miss.hits.length === 0);

  const under = relocate(p, base, 0x10, [0x90], 0x100);
  check("span underflow is refused", under.hits.length === 0 && !!under.why);
}

console.log("sweepStubs");
{
  aims = 0;
  const r = sweepStubs(p, base, 0, MODULE_LEN);
  check("stoppedAt is null", r.stoppedAt === null, String(r.why));
  check(
    "found exactly the planted syscalls",
    r.found.length === planted.size,
    "found " + r.found.length + " of " + planted.size,
  );
  let allOk = true;
  for (const [off, num] of planted) {
    const hit = r.found.find((e) => e[0] === num);
    if (!hit || hit[1] !== off) {
      allOk = false;
      console.log(
        "        syscall " + num + " -> " +
          (hit ? "0x" + hit[1].toString(16) : "MISSING") +
          ", want 0x" + off.toString(16),
      );
    }
  }
  check("every syscall at the right offset", allOk);
  check("decoy rejected", !r.found.some((e) => e[0] === 0x63));
  check(
    "one aim per 0x100 bytes plus one per chunk",
    aims <= MODULE_LEN / WINDOW + MODULE_LEN / 0x1000 + 8,
    "aims=" + aims,
  );
  check("returns pairs, not a Map", Array.isArray(r.found) && Array.isArray(r.found[0]));
}

console.log("stubMatches");
{
  aims = 0;
  check("accepts a real stub", stubMatches(p, base, 0x000010, 20));
  check(
    "rejects the right rva with the wrong number",
    !stubMatches(p, base, 0x000010, 21),
  );
  check(
    "rejects a stale rva",
    !stubMatches(p, base, 0x000010 + 0x40, 20),
  );
  check(
    "rejects the decoy prefix",
    !stubMatches(p, base, 0x5000, 0x63),
  );
  check("one aim, one read", aims === 4, "aims=" + aims);
}

console.log("seedStubs");
{
  const wanted = [
    ["getpid", 20],
    ["getuid", 23],
    ["thr_self", 328],
  ];
  const liveTable = {};
  for (const [off, num] of planted) liveTable[num] = off;

  /* the honest case: native table, correct base */
  const honest = seedStubs(p, [["native", liveTable]], [["realigned", base]], wanted);
  check("resolves every entry", honest.stubs.size === wanted.length,
    "got " + honest.stubs.size);
  check("records the table it used", honest.usedTable === "native", String(honest.usedTable));

  /*
     the 14.04 case: the native table is blank, exactly as PS4["14.00"] sets it.
     stage 5 must fall through to the inherited table rather than resolving zero.
  */
  const stale = {};
  for (const [name, num] of wanted) stale[num] = liveTable[num];
  stale[23] = 0x1000; /* wrong place -- verifiable, so it must be refused */
  const fallback = seedStubs(
    p,
    [["native", {}], ["13.52", stale]],
    [["realigned", base]],
    wanted,
  );
  check("blank native table falls through", fallback.usedTable === "13.52",
    "used " + fallback.usedTable);
  check("stale rva is refused, the rest survive", fallback.stubs.size === wanted.length - 1,
    "got " + fallback.stubs.size);
  check("the refused entry is the stale one", !fallback.stubs.has(23));

  /* a table entry that is simply absent must not be invented */
  const partial = seedStubs(
    p,
    [["native", { 20: 0x10 }]],
    [["realigned", base]],
    wanted,
  );
  check("absent entries are skipped, not guessed", partial.stubs.size === 1,
    "got " + partial.stubs.size);
}

console.log("seed then sweep");
{
  /*
     the 14.04 hardware result, reproduced offline: the base is correct, the
     RVAs are stale, and every seeded read fails. the sweep has to recover.
  */
  const wanted = Array.from(planted, ([off, num]) => ["s" + num, num]);

  /* planted is keyed by offset; the stub table is keyed by syscall number */
  const liveTable = {};
  for (const [off, num] of planted) liveTable[num] = off;

  const staleTable = {};
  for (const num in liveTable) staleTable[num] = liveTable[num] + 0x40; /* all wrong */

  const seeded = seedStubs(
    p,
    [["13.52", staleTable]],
    [["realigned", base]],
    wanted,
  );
  check("stale table verifies nothing", seeded.stubs.size === 0,
    "got " + seeded.stubs.size);

  /* the merge stage 5 performs when seeding comes up short */
  const swept = sweepStubs(p, base, 0, MODULE_LEN);
  const merged = new Map(seeded.stubs);
  for (const [num, rva] of swept.found) if (!merged.has(num)) merged.set(num, rva);

  check("sweep recovers every stub", merged.size === wanted.length,
    "got " + merged.size + " of " + wanted.length);
  check("recovered RVAs are the real ones",
    merged.get(20) === liveTable[20] && merged.get(202) === liveTable[202],
    "20->0x" + (merged.get(20) || 0).toString(16) +
      " 202->0x" + (merged.get(202) || 0).toString(16));

  /* and the merge must not overwrite a verified seed with a swept entry */
  const good = seedStubs(p, [["native", liveTable]], [["realigned", base]], wanted);
  const keep = new Map(good.stubs);
  for (const [num, rva] of swept.found) if (!keep.has(num)) keep.set(num, rva);
  check("merge preserves verified entries", keep.size === good.stubs.size,
    "grew by " + (keep.size - good.stubs.size));
}

console.log("stepScanStubs");
{
  const wanted = Array.from(planted, ([off, num]) => ["s" + num, num]);
  const aligned = Array.from(planted).filter(([off]) => off % 16 === 0);

  aims = 0;
  allocs = 0;
  const stepped = stepScanStubs(p, base, MODULE_LEN, wanted, new Map());
  check(
    "finds every 16-byte-aligned stub",
    aligned.every(([off, num]) => stepped.found.get(num) === off),
    "found " + stepped.found.size + " of " + aligned.length,
  );
  check(
    "does not invent the unaligned ones",
    stepped.found.size === aligned.length,
    "found " + stepped.found.size + ", aligned " + aligned.length,
  );
  check(
    "one aim per step, no block buffer",
    aims === stepped.read / 16 && allocs === 0,
    "aims=" + aims + " steps=" + stepped.read / 16 + " allocs=" + allocs,
  );

  /*
      The fixture plants three stubs on unaligned offsets on purpose. The
      stepped walk cannot see them, which is exactly why the probe keeps the
      block sweep behind it -- a missed stub is a syscall the gate cannot
      prove, and 14.04 has never been checked for alignment.
  */
  const merged = new Map(stepped.found);
  for (const [num, rva] of sweepStubs(p, base, 0, MODULE_LEN).found) {
    if (!merged.has(num)) merged.set(num, rva);
  }
  check(
    "block sweep recovers the unaligned stubs",
    merged.size === planted.size,
    "merged " + merged.size + " of " + planted.size,
  );

  /* walking past the mapping must stop, not throw out of the scan */
  const past = stepScanStubs(p, base, MODULE_LEN + 0x1000, [["exit", 1]], new Map());
  check(
    "stops at the mapping edge instead of throwing",
    past.stoppedAt !== null && typeof past.why === "string",
    "stoppedAt=" + past.stoppedAt,
  );

  /* a stub already seeded must not be read for again */
  aims = 0;
  const none = stepScanStubs(p, base, MODULE_LEN, [["getpid", 20]], new Map([[20, 0x10]]));
  check(
    "nothing missing, nothing read",
    none.read === 0 && aims === 0,
    "read=" + none.read + " aims=" + aims,
  );
}

console.log("base selection");
{
  /* the raw base is 0x3d80 too low -- exactly the realignment seen on 14.04 */
  const rawBase = base.sub32(0x3d80);
  const rawScan = sweepStubs(p, rawBase, 0, MODULE_LEN);
  const realigned = sweepStubs(p, base, 0, MODULE_LEN);

  check("wrong base finds nothing or less", rawScan.found.length < realigned.found.length,
    "raw=" + rawScan.found.length + " realigned=" + realigned.found.length);

  /*
     and the same wrongness through the seeding path: every rva lands on the
     wrong bytes, so every match must fail. a wrong base cannot silently
     produce a working stub.
  */
  const liveTable = {};
  for (const [off, num] of planted) liveTable[num] = off;
  const wanted = Array.from(planted, ([off, num]) => ["s" + num, num]);
  const onRaw = seedStubs(p, [["native", liveTable]], [["raw", rawBase]], wanted);
  const onReal = seedStubs(p, [["native", liveTable]], [["realigned", base]], wanted);
  check("seeding refuses the wrong base", onRaw.stubs.size === 0,
    "got " + onRaw.stubs.size);
  check("seeding accepts the right base", onReal.stubs.size === wanted.length,
    "got " + onReal.stubs.size);

  /* and the candidate loop must pick the realigned one when both are offered */
  const picked = seedStubs(
    p,
    [["native", liveTable]],
    [["realigned", base], ["raw", rawBase]],
    wanted,
  );
  check("picks the realigned base", picked.usedBase === "realigned",
    "picked " + picked.usedBase);
}

console.log("stub band");
{
  /*
     stage 5 sweeps 0x28000..0x2f000 first, because every 13.52 stub lives in
     0x2b430..0x2d840 and the band travels with the firmware. The band sweep
     has to find a stub that sits inside it and miss one that does not, and the
     full window has to recover the rest.

     The shared image is edited in place and restored, so the later bounds check
     still sees the original module.
  */
  const bandStart = 0x28000;
  const bandLen = 0x7000;
  const inBand = [
    [0x2b970, 5],   /* open */
    [0x2cb70, 20],  /* getpid */
    [0x2d5e0, 24],  /* getuid */
  ];

  const saved = inBand.map(([off]) => image.slice(off, off + 12));
  for (const [off, num] of inBand) {
    image[off + 0] = 0x48;
    image[off + 1] = 0xc7;
    image[off + 2] = 0xc0;
    image[off + 3] = num & 0xff;
    image[off + 4] = (num >>> 8) & 0xff;
    image[off + 5] = (num >>> 16) & 0xff;
    image[off + 6] = (num >>> 24) & 0xff;
    image[off + 7] = 0x49;
    image[off + 8] = 0x89;
    image[off + 9] = 0xca;
    image[off + 10] = 0x0f;
    image[off + 11] = 0x05;
  }

  aims = 0;
  const band = sweepStubs(p, base, bandStart, bandLen);
  check("band finds the three inside it", band.found.length === 3,
    "got " + band.found.length);
  check("band reports their true offsets",
    band.found.every(([num, rva]) => inBand.some(([o, n]) => n === num && o === rva)),
    JSON.stringify(band.found));
  check("band reads only the band",
    aims <= bandLen / WINDOW + bandLen / 0x1000 + 4, "aims=" + aims);

  /* put the module back the way it was */
  for (let i = 0; i < inBand.length; i++) image.set(saved[i], inBand[i][0]);

  const empty = sweepStubs(p, base, bandStart, bandLen);
  check("band misses stubs outside it", empty.found.length === 0,
    "got " + empty.found.length);

  /* and the full window recovers them, which is the widening step */
  const full = sweepStubs(p, base, 0, MODULE_LEN);
  check("full window still recovers everything", full.found.length === planted.size,
    "got " + full.found.length);
}

console.log("bounds");
{
  let threw = false;
  try {
    readBlock(p, base.add32(MODULE_LEN - 0x40), 0x100);
  } catch {
    threw = true;
  }
  check("read past the mapping throws rather than returning zeros", threw);
}

console.log("");
if (failures) {
  console.log("RESULT: " + failures + " FAILED");
  process.exit(1);
} else {
  console.log("RESULT: all checks passed");
}
