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
  var strictEl = document.getElementById("strict");
  var deltasEl = document.getElementById("deltas");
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

  function pad(s, n) {
    var out = String(s);
    while (out.length < n) {
      out += " ";
    }
    return out;
  }

  try {
    version.init();
  } catch (e) {
    headEl.innerHTML = kv("error", e.message);
    return;
  }

  var fwLabel = version.major + "." + version.minor.toString(16).padStart(2, "0");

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

  var hasOwn = Object.prototype.hasOwnProperty.call(constants_map, version.major) &&
    Object.prototype.hasOwnProperty.call(constants_map[version.major], version.minor);

  var originNote = version.preview
    ? "?ps= override - PREVIEW, not measured on this console"
    : "console user agent - this is the real firmware";

  headEl.innerHTML =
    kv("agent", version.ua) +
    kv("source", originNote) +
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

  /* values the SploitHEN run log pins on 14.04. computed, never typed. */
  var log = {
    webkit_base: 0x817928000,
    libc_base: 0x81d24c000,
    libkernel_base: 0x818dfd80,
    m_function: 0x819eae880,
    error_addr: 0x818f9e70,
    strerror_addr: 0x81d25cd00
  };

  var PINS = {
    wk_expm1_builtin: log.m_function - log.webkit_base,
    k__error: log.error_addr - log.libkernel_base,
    c_strerror: log.strerror_addr - log.libc_base
  };
  var PIN_NOTE = {
    wk_expm1_builtin: "m_function 0x" + log.m_function.toString(16) + " - webkit_base 0x" + log.webkit_base.toString(16),
    k__error: "_error 0x" + log.error_addr.toString(16) + " - libkernel 0x" + log.libkernel_base.toString(16),
    c_strerror: "strerror 0x" + log.strerror_addr.toString(16) + " - libc 0x" + log.libc_base.toString(16)
  };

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

  function lit(v) {
    if (v === null || v === undefined) {
      return "null";
    }
    if (typeof v === "string") {
      return JSON.stringify(v);
    }
    if (typeof v === "number") {
      return "0x" + v.toString(16);
    }
    return String(v);
  }

  /* ---- draft seed: today's resolved values, runnable, tagged ---- */
  var seed = "    " + version.major + ": {\n      " + version.minor + ": {\n";
  for (var fj = 0; fj < results.length; fj++) {
    var r2 = results[fj];
    if (r2.value === null) {
      seed += "        " + r2.key + ": null, // no value anywhere\n";
      continue;
    }
    var origin2 = r2.state === "own" ? "own" : "stale, from " + r2.src;
    seed += "        " + r2.key + ": " + lit(r2.value) + ", // " + origin2 + "\n";
  }
  seed += "      },\n    },\n";
  seedEl.textContent = seed;

  /* ---- strict seed: measured or null. the Proxy throws on null. ---- */
  var strict = "    " + version.major + ": {\n      " + version.minor + ": {\n";
  var strictKnown = 0;
  var strictNull = 0;
  for (var gj = 0; gj < results.length; gj++) {
    var r3 = results[gj];
    if (Object.prototype.hasOwnProperty.call(PINS, r3.key)) {
      strict += "        " + r3.key + ": " + lit(PINS[r3.key]) + ", // measured\n";
      strictKnown++;
      continue;
    }
    strict += "        " + r3.key + ": null,\n";
    strictNull++;
  }
  strict += "      },\n    },\n";
  strictEl.textContent = strict;

  function wireCopy(btnId, text) {
    var btn = document.getElementById(btnId);
    btn.addEventListener("click", function () {
      if (navigator.clipboard && navigator.clipboard.writeText) {
        navigator.clipboard.writeText(text).then(function () {
          btn.textContent = "copied";
        }, function () {
          btn.textContent = "copy blocked - select the block";
        });
      } else {
        btn.textContent = "no clipboard - select the block";
      }
    });
  }
  wireCopy("copySeed", seed);
  wireCopy("copyStrict", strict);

  /* ---- anchor deltas: how far each measured value moved ---- */
  var order = ["wk_expm1_builtin", "k__error", "c_strerror"];
  var deltaLines = [];
  deltaLines.push(pad("constant", 20) + pad("chain would use", 18) + pad("measured", 14) + "delta");
  deltaLines.push("--------------------------------------------------------------------------");
  for (var dj = 0; dj < order.length; dj++) {
    var name = order[dj];
    var base = null;
    var baseSrc = "-";
    for (var bj = 0; bj < results.length; bj++) {
      if (results[bj].key === name) {
        base = results[bj].value;
        baseSrc = results[bj].src;
        break;
      }
    }
    if (base === null) {
      deltaLines.push(pad(name, 20) + pad("none", 18) + pad("0x" + PINS[name].toString(16), 14) + "n/a");
      continue;
    }
    var d = PINS[name] - base;
    var sign = d >= 0 ? "+" : "-";
    var absD = d < 0 ? -d : d;
    deltaLines.push(
      pad(name, 20) +
      pad("0x" + base.toString(16) + " (" + baseSrc + ")", 18) +
      pad("0x" + PINS[name].toString(16), 14) +
      sign + "0x" + absD.toString(16)
    );
  }
  deltasEl.textContent = deltaLines.join("\n");

  var pinLines = [];
  for (var pi = 0; pi < order.length; pi++) {
    var pn = order[pi];
    pinLines.push(pad(pn, 22) + "0x" + PINS[pn].toString(16) + "  = " + PIN_NOTE[pn]);
  }
  pinnedEl.textContent = pinLines.join("\n");

  nextEl.innerHTML =
    "The strict seed resolves " + strictKnown + " key" + (strictKnown === 1 ? "" : "s") +
    " and nulls " + strictNull + ". Drop that block into <code>ps4/constants.js</code> as a " +
    "<code>" + version.major + ": { " + version.minor + ": { ... } }</code> entry and the Proxy " +
    "stops falling back: <code>if (value === null) throw</code> fires on the first unknown, so the chain " +
    "names what it is missing instead of running 11.02 offsets into a silent crash.";
})();
