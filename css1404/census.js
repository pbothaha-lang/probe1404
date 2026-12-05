/* cssfontface 14.04 constants census.
   Reads the chain's own per-firmware table (constants.js) and reports what the
   Proxy actually resolves on this console, key by key, with the source entry.
   No allocation beyond strings, no exploit, no module load. Safe to run on the
   console itself. */
(function () {
  "use strict";

  var headEl = document.getElementById("head");
  var covEl = document.getElementById("coverage");
  var verdictEl = document.getElementById("verdict");
  var tbodyEl = document.querySelector("#table tbody");
  var seedEl = document.getElementById("seed");
  var pinnedEl = document.getElementById("pinned");
  var nextEl = document.getElementById("next");

  function esc(s) {
    return String(s).replace(/&/g, "&amp;").replace(/</g, "&lt;");
  }

  function hx(v) {
    if (typeof v === "number") {
      return "0x" + v.toString(16);
    }
    if (typeof v === "string") {
      return JSON.stringify(v);
    }
    return String(v);
  }

  function kv(k, v) {
    return "<div><b>" + esc(k) + "</b><span>" + esc(v) + "</span></div>";
  }

  try {
    version.init();
  } catch (e) {
    headEl.innerHTML = kv("error", e.message);
    return;
  }

  var fwLabel = version.major + "." + version.minor.toString(16).padStart(2, "0");

  headEl.innerHTML =
    kv("agent", version.ua) +
    kv("firmware", fwLabel) +
    kv("console", "PS" + version.console) +
    kv("table major", version.major) +
    kv("table minor", "0x" + version.minor.toString(16)) +
    kv("own entry", "computing");

  var majors = Object.keys(constants_map).map(Number).sort(function (a, b) { return a - b; });

  var entries = [];
  for (var mi = 0; mi < majors.length; mi++) {
    var major = majors[mi];
    var mins = Object.keys(constants_map[major]).map(Number).sort(function (a, b) { return a - b; });
    var labels = [];
    for (var ni = 0; ni < mins.length; ni++) {
      labels.push(major + "." + mins[ni].toString(16).padStart(2, "0"));
    }
    entries.push("PS4 " + major + ": " + labels.join(" "));
  }

  var ownMajor = Object.prototype.hasOwnProperty.call(constants_map, version.major);
  var hasOwn = ownMajor &&
    Object.prototype.hasOwnProperty.call(constants_map[version.major], version.minor);

  var origin_note = version.preview
    ? "?ps= override - PREVIEW, not measured on this console"
    : "console user agent - this is the real firmware";

  headEl.innerHTML =
    kv("agent", version.ua) +
    kv("source", origin_note) +
    kv("firmware", fwLabel) +
    kv("console", "PS" + version.console) +
    kv("table major", version.major) +
    kv("table minor", "0x" + version.minor.toString(16)) +
    kv("own entry", hasOwn ? "yes" : "no");

  covEl.innerHTML =
    kv("entries", entries.join("  |  ")) +
    kv("own entry", hasOwn ? "yes" : "no - every key falls back") +
    kv("fallback", "major descends, then minor descends from 0xff");

  /* every key the table knows about, across all supported firmwares */
  var keys = new Set();
  for (var mj = 0; mj < majors.length; mj++) {
    var mjKeys = Object.keys(constants_map[majors[mj]]);
    for (var mk = 0; mk < mjKeys.length; mk++) {
      var inner = Object.keys(constants_map[majors[mj]][mjKeys[mk]]);
      for (var ik = 0; ik < inner.length; ik++) {
        keys.add(inner[ik]);
      }
    }
  }

  var REF_MAJOR = 11;
  var REF_MINOR = 2;
  var ref = null;
  if (Object.prototype.hasOwnProperty.call(constants_map, REF_MAJOR) &&
      Object.prototype.hasOwnProperty.call(constants_map[REF_MAJOR], REF_MINOR)) {
    ref = constants_map[REF_MAJOR][REF_MINOR];
  }

  /* replicate the Proxy's own search so the source entry can be named */
  function source(k) {
    for (var major = version.major; major >= 0; major--) {
      if (!(major in constants_map)) {
        continue;
      }
      var startMinor = major === version.major ? version.minor : 0xff;
      for (var minor = startMinor; minor >= 0; minor--) {
        if (minor in constants_map[major] && k in constants_map[major][minor]) {
          return {
            major: major,
            minor: minor,
            value: constants_map[major][minor][k]
          };
        }
      }
    }
    return null;
  }

  var sorted = Array.from(keys).sort();
  var stale = 0;
  var missing = 0;
  var results = [];

  for (var si = 0; si < sorted.length; si++) {
    var key = sorted[si];
    var found = source(key);
    var refVal = ref !== null && Object.prototype.hasOwnProperty.call(ref, key) ? ref[key] : undefined;
    var stateHtml = "";
    var label = "";

    if (found === null) {
      stateHtml = '<span class="bad">missing</span>';
      label = "missing";
      missing++;
    } else if (found.major === version.major && found.minor === version.minor) {
      stateHtml = '<span class="ok">own</span>';
      label = "own";
    } else {
      stateHtml = '<span class="stale">fallback</span>';
      label = "fallback";
      stale++;
    }

    results.push({
      key: key,
      ref: refVal === undefined || refVal === null ? "-" : hx(refVal),
      got: found === null ? "-" : hx(found.value),
      src: found === null ? "-" : found.major + "[" + found.minor.toString(16) + "]",
      stateHtml: stateHtml,
      state: label,
      value: found === null ? null : found.value
    });
  }

  if (hasOwn) {
    verdictEl.innerHTML = '<span class="ok">this console has its own entry.</span> ' +
      "compare each value against the " + REF_MAJOR + "." + REF_MINOR.toString(16).padStart(2, "0") +
      " column: anything equal is probably still stale.";
  } else {
    verdictEl.innerHTML = '<span class="stale">no ' + fwLabel + " entry.</span> all " +
      stale + " key" + (stale === 1 ? "" : "s") + " resolve from an older firmware - " +
      "the chain runs on " + (ref !== null ? REF_MAJOR + "." + REF_MINOR.toString(16).padStart(2, "0") : "a partial table") +
      " offsets. " + (missing ? missing + " key(s) do not resolve at all. " : "") +
      "That is the silent fallback: the Proxy walks backwards until something matches, " +
      "so an unknown firmware never fails loudly - it runs whatever the last supported firmware shipped.";
  }

  var out = [];
  for (var ri = 0; ri < results.length; ri++) {
    var res = results[ri];
    out.push(
      "<tr><td>" + esc(res.key) + "</td>" +
      '<td class="hex">' + esc(res.ref) + "</td>" +
      '<td class="hex">' + esc(res.got) + "</td>" +
      '<td class="src">' + esc(res.src) + "</td>" +
      "<td>" + res.stateHtml + "</td></tr>"
    );
  }
  tbodyEl.innerHTML = out.join("");

  /* seed block in the exact shape constants.js uses */
  function lit(v) {
    if (typeof v === "string") {
      return JSON.stringify(v);
    }
    if (typeof v === "number") {
      return "0x" + v.toString(16);
    }
    return String(v);
  }

  var seed = "    " + version.major + ": {\n      " + version.minor + ": {\n";
  for (var fj = 0; fj < results.length; fj++) {
    var r2 = results[fj];
    if (r2.value === null) {
      seed += "        " + r2.key + ": null, // no value anywhere\n";
      continue;
    }
    var origin = r2.state === "own"
      ? "own"
      : "stale, from " + r2.src;
    seed += "        " + r2.key + ": " + lit(r2.value) + ", // " + origin + "\n";
  }
  seed += "      },\n    },\n";
  seedEl.textContent = seed;

  document.getElementById("copySeed").addEventListener("click", function () {
    var btn = document.getElementById("copySeed");
    if (navigator.clipboard && navigator.clipboard.writeText) {
      navigator.clipboard.writeText(seed).then(function () {
        btn.textContent = "copied";
      }, function () {
        btn.textContent = "copy blocked - select the block";
      });
    } else {
      btn.textContent = "no clipboard - select the block";
    }
  });

  /* values the SploitHEN log already pins on 14.04 */
  var log = {
    webkit_base: 0x817928000,
    libc_base: 0x81d24c000,
    libkernel_base: 0x818dfd80,
    m_function: 0x819eae880,
    error_addr: 0x818f9e70,
    strerror_addr: 0x81d25cd00
  };

  var pinned = [
    ["wk_expm1_builtin", log.m_function - log.webkit_base,
      "m_function 0x" + log.m_function.toString(16) + " - webkit_base 0x" + log.webkit_base.toString(16)],
    ["k__error", log.error_addr - log.libkernel_base,
      "_error 0x" + log.error_addr.toString(16) + " - libkernel 0x" + log.libkernel_base.toString(16)],
    ["c_strerror", log.strerror_addr - log.libc_base,
      "strerror 0x" + log.strerror_addr.toString(16) + " - libc 0x" + log.libc_base.toString(16)]
  ];

  var pinnedLines = [];
  for (var pi = 0; pi < pinned.length; pi++) {
    var p = pinned[pi];
    var refNote = ref !== null && Object.prototype.hasOwnProperty.call(ref, p[0])
      ? "   " + REF_MAJOR + "." + REF_MINOR.toString(16).padStart(2, "0") + ": 0x" + ref[p[0]].toString(16)
      : "";
    pinnedLines.push(p[0].padEnd(22) + "0x" + p[1].toString(16) + "  = " + p[2] + refNote);
  }
  pinnedEl.textContent = pinnedLines.join("\n");

  nextEl.innerHTML =
    "These three are the only constants the log hands over for free. Everything else in the seed block " +
    "needs the chain's own <code>arw</code> to measure: the CSSFontFace structure offsets by probing a live " +
    "rule, the gadget RVAs by scanning <code>libSceNKWebKit</code> for the byte patterns named in the key, " +
    "and the four kernel values (<code>SYSENT_661</code>, <code>JMP_RSI_GADGET</code>, <code>EVF_OFFSET</code>, " +
    "<code>KL_LOCK</code>) only after the kernel read exists.";
})();
