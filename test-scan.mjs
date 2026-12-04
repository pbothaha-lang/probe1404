/*
    Offline proof of the probe's two memory-scanning algorithms against a
    synthetic module image. Runs in Node with no PS4 involved.

    What is tested:
      1. readBlock      -- bulk read assembled from a mock window primitive
      2. relocate       -- gadget search within +-span, uniqueness rule
      3. scanStubs      -- syscall-stub discovery across chunk boundaries
      4. base selection -- the realigned-vs-raw candidate loop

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

let yields = 0;
function yieldToBrowser() {
  yields++;
  return Promise.resolve();
}

async function scanStubs(p, base, len) {
  const found = new Map();
  const CHUNK = 0x1000;
  const REPORT_EVERY = 16; /* 0x10000 bytes */
  for (let o = 0; o < len; o += CHUNK) {
    const n = Math.min(CHUNK, len - o);
    if (o !== 0 && o % (CHUNK * REPORT_EVERY) === 0) {
      await yieldToBrowser();
    }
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
      if (!found.has(num)) found.set(num, o + i);
    }
  }
  return { found: found, stoppedAt: null, why: null };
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

console.log("scanStubs");
{
  aims = 0;
  yields = 0;
  const r = await scanStubs(p, base, MODULE_LEN);
  check("stoppedAt is null", r.stoppedAt === null, String(r.why));
  check(
    "found exactly the planted syscalls",
    r.found.size === planted.size,
    "found " + r.found.size + " of " + planted.size,
  );
  let allOk = true;
  for (const [off, num] of planted) {
    const got = r.found.get(num);
    if (got !== off) {
      allOk = false;
      console.log(
        "        syscall " + num + " -> 0x" + (got === undefined ? "MISSING" : got.toString(16)) +
          ", want 0x" + off.toString(16),
      );
    }
  }
  check("every syscall at the right offset", allOk);
  check("decoy rejected", !r.found.has(0x63));
  check(
    "one aim per 0x100 bytes plus one per chunk",
    aims <= MODULE_LEN / WINDOW + MODULE_LEN / 0x1000 + 8,
    "aims=" + aims,
  );
  check(
    "yields often enough to keep the page painting",
    yields === MODULE_LEN / 0x10000 - 1,
    "yields=" + yields,
  );
}

console.log("base selection");
{
  /* the raw base is 0x3d80 too low -- exactly the realignment seen on 14.04 */
  const rawBase = base.sub32(0x3d80);
  const rawScan = await scanStubs(p, rawBase, MODULE_LEN);
  const realigned = await scanStubs(p, base, MODULE_LEN);

  check("wrong base finds nothing or less", rawScan.found.size < realigned.found.size,
    "raw=" + rawScan.found.size + " realigned=" + realigned.found.size);

  const candidates = [["realigned", base], ["raw", rawBase]];
  let best = new Map();
  let used = null;
  for (const [label, b] of candidates) {
    const r = await scanStubs(p, b, MODULE_LEN);
    if (r.found.size > best.size) {
      best = r.found;
      used = label;
    }
    if (best.size >= 8) break;
  }
  check("picks the realigned base", used === "realigned", "picked " + used);
  check("recovers all stubs", best.size === planted.size);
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
