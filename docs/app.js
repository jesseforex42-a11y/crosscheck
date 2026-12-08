(() => {
  "use strict";

  const RPC_URL = "https://rpc.onyx.testnets.gno.land:443";
  const REGISTRY_PKG = "gno.land/r/g19hmgm8zj0uyss4v5g98p2n9x8nu2epvldmqyp4/crosscheck";

  const REMEDIATION_DIFFS = {
    "GNO-01": {
      bad: `// vulnerable_vault.gno:43\nif unsafe.OriginCaller() != admin {\n  panic("not admin")\n}`,
      good: `// hardened_vault.gno:73\ncaller := cur.Previous().Address()\nassertOwner(caller)`,
    },
    "GNO-02": {
      bad: `// vulnerable_vault.gno:52\nfunc SetFee(cur realm, nextFee int64) {\n  feeBps = nextFee // unguarded!\n}`,
      good: `// hardened_vault.gno:72\nfunc SetFee(cur realm, nextFee int64) {\n  assertOwner(cur.Previous().Address())\n  if nextFee < 0 || nextFee > maxFeeBps { panic(...) }\n  feeBps = nextFee\n}`,
    },
    "GNO-03": {
      bad: `// vulnerable_vault.gno:70 (CEI violated)\nb.SendCoins(cur.Address(), to, coins)\nbalances.Set(caller.String(), curBal-amount)`,
      good: `// hardened_vault.gno:121 (Effects first)\nbalances.Set(caller.String(), curBal-amount)\ntotalDep -= amount\nb.SendCoins(cur.Address(), to, coins)`,
    },
    "GNO-04": {
      bad: `// vulnerable_vault.gno:99 (unbounded)\nnotes.Iterate("", "", func(k string, v any) bool {\n  sb.WriteString(...)\n  return false\n})`,
      good: `// hardened_vault.gno / crosscheck.gno (capped)\ncount := 0\nrecords.Iterate("", "", func(k string, v any) bool {\n  if count >= maxRenderRows { return true }\n  count++; return false\n})`,
    },
    "GNO-05": {
      bad: `// vulnerable_vault.gno:20,31,46\nvar cachedBanker banker.Banker\nsent := unsafe.OriginSend()`,
      good: `// hardened_vault.gno:83,90,125\nruntime.AssertOriginCall()\nif !cur.Previous().IsUserCall() { panic(...) }\nob := banker.NewBanker(banker.BankerTypeOriginSend, cur)`,
    },
    "GNO-06": {
      bad: `// vulnerable_vault.gno:77\nfunc SharePrice(assets, shares int64) int64 {\n  return (assets * 10000) / shares\n}`,
      good: `// hardened_vault.gno:130\nif assets < 0 || shares <= 0 {\n  panic("vault: invalid assets or zero shares")\n}\nreturn safeMul(assets, 10000) / shares`,
    },
    "GNO-07": {
      bad: `// vulnerable_vault.gno:18,57\nvar admin = address("g1edq4dugw0sgat4zxcw9xardvuydqf6cgleuc8p")\nfunc SetAdmin(cur realm, next address) { admin = next }`,
      good: `// hardened_vault.gno:31,52,62\nfunc init(cur realm) { owner = cur.Previous().Address() }\nProposeOwner(cur, next) -> AcceptOwnership(cur)`,
    },
    "GNO-08": {
      bad: `// vulnerable_vault.gno:98\nsb.WriteString(ufmt.Sprintf("# Vault (%s)\\n", path))`,
      good: `// hardened_vault.gno:165\nimport "gno.land/p/nt/markdown/sanitize/v0"\nsafePath := sanitize.InlineText(path)`,
    },
  };

  let appData = null;
  let activeProfileId = "vulnerable_vault";
  let activeSeverity = "ALL";
  let activeRule = "ALL";

  const $ = (id) => document.getElementById(id);

  function escHtml(str) {
    return String(str)
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;")
      .replace(/'/g, "&#39;");
  }

  function showToast(msg) {
    const el = $("toast");
    el.textContent = msg;
    el.classList.add("show");
    clearTimeout(showToast._t);
    showToast._t = setTimeout(() => el.classList.remove("show"), 2400);
  }

  async function copyText(text, label) {
    try {
      await navigator.clipboard.writeText(text);
      showToast(`Copied ${label}`);
    } catch {
      showToast(`Copy failed (${label})`);
    }
  }

  function b64EncodeUtf8(str) {
    const bytes = new TextEncoder().encode(str);
    let bin = "";
    for (const b of bytes) bin += String.fromCharCode(b);
    return btoa(bin);
  }

  function b64DecodeUtf8(b64) {
    const bin = atob(b64);
    const bytes = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
    return new TextDecoder().decode(bytes);
  }

  async function queryAbci(abciPath, dataStr) {
    const b64 = b64EncodeUtf8(dataStr);
    const qPath = encodeURIComponent(JSON.stringify(abciPath));
    const qData = encodeURIComponent(JSON.stringify(b64));
    const url = `${RPC_URL}/abci_query?path=${qPath}&data=${qData}`;
    const res = await fetch(url, { mode: "cors" });
    if (!res.ok) throw new Error(`HTTP ${res.status}`);
    const payload = await res.json();
    if (payload.error) throw new Error(payload.error.data || payload.error.message);
    const rb = payload.result?.response?.ResponseBase;
    if (!rb) throw new Error("Empty ResponseBase");
    if (rb.Error) throw new Error(rb.Log || "ABCI query error");
    return rb.Data ? b64DecodeUtf8(rb.Data) : "";
  }

  async function refreshRpcStatus() {
    const dot = $("rpc-dot");
    const txt = $("rpc-status-text");
    try {
      const res = await fetch(`${RPC_URL}/status`, { mode: "cors" });
      if (!res.ok) throw new Error(`HTTP ${res.status}`);
      const json = await res.json();
      const net = json.result?.node_info?.network || "onyx-1";
      const height = json.result?.sync_info?.latest_block_height || "?";
      dot.className = "dot live";
      txt.textContent = `${net} • height #${height}`;
    } catch (err) {
      dot.className = "dot err";
      txt.textContent = `onyx-1 RPC offline (${err.message})`;
    }
  }

  function renderMarkdownSafe(md) {
    const lines = String(md || "").split("\n");
    const out = [];
    let inTable = false;

    for (const rawLine of lines) {
      const line = rawLine.trimEnd();
      if (line.startsWith("|")) {
        if (/^\|\s*:?-+:?\s*\|/.test(line)) continue;
        if (!inTable) {
          out.push("<table>");
          inTable = true;
        }
        const cells = line.split("|").slice(1, -1).map((c) => formatInlineMd(c.trim()));
        out.push(`<tr>${cells.map((c) => `<td>${c}</td>`).join("")}</tr>`);
        continue;
      }
      if (inTable) {
        out.push("</table>");
        inTable = false;
      }
      if (line.startsWith("# ")) {
        out.push(`<h3 style="margin:6px 0;">${formatInlineMd(line.slice(2))}</h3>`);
      } else if (line.startsWith("## ")) {
        out.push(`<h4 style="margin:8px 0 4px;">${formatInlineMd(line.slice(3))}</h4>`);
      } else if (line.startsWith("- ")) {
        out.push(`<div style="margin:3px 0;">&bull; ${formatInlineMd(line.slice(2))}</div>`);
      } else if (line === "---") {
        out.push('<hr style="border:none;border-top:1px solid var(--border);margin:8px 0;" />');
      } else if (line === "") {
        out.push('<div style="height:6px;"></div>');
      } else {
        out.push(`<div>${formatInlineMd(line)}</div>`);
      }
    }
    if (inTable) out.push("</table>");
    return out.join("");
  }

  function formatInlineMd(text) {
    let s = escHtml(text);
    // Render inline SVG data-URI badges safely
    s = s.replace(
      /!\[([^\]]*)\]\((data:image\/svg\+xml;base64,[A-Za-z0-9+/=]+)\)/g,
      (_, alt, uri) => `<img src="${uri}" alt="${alt}" style="vertical-align:middle;max-height:22px;" />`
    );
    s = s.replace(/\\([._\-])/g, "$1");
    s = s.replace(/`([^`]+)`/g, "<code>$1</code>");
    s = s.replace(/\*\*([^*]+)\*\*/g, "<strong>$1</strong>");
    return s;
  }

  async function runQRender() {
    const pkg = $("qrender-pkg").value.trim();
    const rpath = $("qrender-path").value.trim();
    const box = $("qrender-output");
    box.innerHTML = `<span style="color:var(--text-muted);">Querying <code>${escHtml(pkg)}:${escHtml(rpath)}</code> on <code>onyx-1</code>...</span>`;
    try {
      const md = await queryAbci("vm/qrender", `${pkg}:${rpath}`);
      box.innerHTML = renderMarkdownSafe(md);
    } catch (err) {
      box.innerHTML = `<div style="color:var(--crimson);">Live RPC query failed (${escHtml(err.message)}). Pre-seeded CLI verification data remains active above.</div>`;
    }
  }

  async function fetchLiveBadgeSVG() {
    const prof = appData.profiles[activeProfileId];
    const targetPkg = prof.scan.package_path;
    try {
      const raw = await queryAbci("vm/qeval", `${REGISTRY_PKG}.GetBadgeSVG(${JSON.stringify(targetPkg)})`);
      let decoded = raw;
      const quoted = raw.match(/^\s*\(\s*("(?:\\.|[^"\\])*")\s+string\s*\)\s*$/s);
      if (quoted) {
        decoded = JSON.parse(quoted[1]);
      } else {
        decoded = raw.replace(/\\"/g, '"').replace(/\\n/g, "\n").replace(/\\\\/g, "\\");
      }
      const match = decoded.match(/<svg[\s\S]*?<\/svg>/);
      if (match) {
        $("badge-preview").innerHTML = match[0];
        showToast("Fetched live SVG badge from onyx-1");
        return;
      }
      throw new Error("Unexpected qeval payload");
    } catch (err) {
      showToast(`Live SVG fallback (${err.message})`);
    }
  }

  function getActiveProfile() {
    return appData.profiles[activeProfileId];
  }

  function renderProfile() {
    const prof = getActiveProfile();
    const scan = prof.scan;
    const isBlock = scan.verdict === "BLOCK";

    // Switcher button state
    document.querySelectorAll("#profile-switcher .switch-btn").forEach((btn) => {
      btn.classList.toggle("active", btn.dataset.profile === activeProfileId);
    });

    // Score card
    const ring = $("score-ring");
    ring.textContent = scan.score;
    ring.classList.toggle("is-block", isBlock);

    $("active-pkg").textContent = scan.package_path;
    const verdictEl = $("active-verdict");
    verdictEl.textContent = scan.verdict;
    verdictEl.className = `tag ${isBlock ? "tag-block" : "tag-verified"}`;

    $("active-digest").textContent = scan.attestation_digest;
    $("active-tx-info").innerHTML = `Block <code>#${prof.onyx_block_height}</code> &bull; TX <code>${escHtml(prof.onyx_tx_hash)}</code>`;

    $("cnt-critical").textContent = scan.summary.critical;
    $("cnt-high").textContent = scan.summary.high;
    $("cnt-medium").textContent = scan.summary.medium;
    $("cnt-low").textContent = scan.summary.low;

    renderRuleMatrix(scan);
    renderFindings(scan);
    renderFuzzer(prof.fuzz, scan.call_graph || []);
    renderBadge(prof);
  }

  function cleanTitle(str) {
    return String(str || "").replace(/^\]\s*/, "");
  }

  function renderRuleMatrix(scan) {
    const counts = {};
    for (const f of scan.findings || []) {
      counts[f.rule_id] = (counts[f.rule_id] || 0) + 1;
    }

    const html = appData.rule_catalog
      .map((rule) => {
        const c = counts[rule.id] || 0;
        const badge = c > 0 ? `<span class="tag sev-${escHtml(rule.severity)}">${c} hit${c > 1 ? "s" : ""}</span>` : `<span class="tag tag-verified">PASS</span>`;
        const activeCls = activeRule === rule.id ? "active" : "";
        const title = cleanTitle(rule.title);
        return `
          <button class="rule-chip ${activeCls}" data-rule="${escHtml(rule.id)}">
            <div class="rule-chip-top">
              <span>${escHtml(rule.id)}</span>
              ${badge}
            </div>
            <div class="rule-chip-name" title="${escHtml(title)}">${escHtml(title)}</div>
          </button>
        `;
      })
      .join("");

    $("rule-matrix").innerHTML = html;
    $("rule-matrix").querySelectorAll(".rule-chip").forEach((el) => {
      el.addEventListener("click", () => {
        activeRule = activeRule === el.dataset.rule ? "ALL" : el.dataset.rule;
        renderRuleMatrix(getActiveProfile().scan);
        renderFindings(getActiveProfile().scan);
      });
    });
  }

  function renderFindings(scan) {
    const list = $("findings-list");
    const findings = (scan.findings || []).filter((f) => {
      if (activeSeverity !== "ALL" && f.severity !== activeSeverity) return false;
      if (activeRule !== "ALL" && f.rule_id !== activeRule) return false;
      return true;
    });

    if (findings.length === 0) {
      list.innerHTML = `
        <div class="finding-card is-clean">
          <div class="finding-head">
            <strong>0 Interrealm Phase-3 Findings${activeRule !== "ALL" ? ` for ${escHtml(activeRule)}` : ""}</strong>
            <span class="tag tag-verified">CLEAN PASS</span>
          </div>
          <div class="finding-msg" style="margin-bottom:0;">
            All checked detectors passed for <code>${escHtml(scan.package_path)}</code>. Attestation digest <code class="mono-wrap">${escHtml(scan.attestation_digest)}</code> is anchored on <code>onyx-1</code>.
          </div>
        </div>
      `;
      return;
    }

    list.innerHTML = findings
      .map((f) => {
        const diff = REMEDIATION_DIFFS[f.rule_id];
        const diffHtml = diff
          ? `
            <div class="diff-grid">
              <div class="diff-box bad">
                <div class="diff-label">Vulnerable Pattern</div>
                <pre>${escHtml(diff.bad)}</pre>
              </div>
              <div class="diff-box good">
                <div class="diff-label">Hardened Remediation</div>
                <pre>${escHtml(diff.good)}</pre>
              </div>
            </div>
          `
          : "";
        return `
          <div class="finding-card">
            <div class="finding-head">
              <div class="finding-title-group">
                <span class="tag sev-${escHtml(f.severity)}">${escHtml(f.severity)}</span>
                <strong>${escHtml(f.rule_id)} &mdash; ${escHtml(cleanTitle(f.title))}</strong>
              </div>
              <span class="finding-loc">${escHtml(f.file)}:${f.line} ${f.function ? `(${escHtml(f.function)})` : ""}</span>
            </div>
            <div class="code-block">${escHtml(f.snippet)}</div>
            <div class="finding-msg">${escHtml(f.message)}</div>
            <div class="finding-fix"><strong>Fix:</strong> ${escHtml(f.remediation)}</div>
            ${diffHtml}
          </div>
        `;
      })
      .join("");
  }

  function renderFuzzer(fuzz, callGraph) {
    const pill = $("fuzz-status-pill");
    pill.textContent = fuzz.passed ? "PASS" : "FAIL";
    pill.className = `tag ${fuzz.passed ? "tag-verified" : "tag-block"}`;
    $("fuzz-meta").textContent = `seed=${fuzz.seed} | steps=${fuzz.iterations} | invariants=${fuzz.invariants_checked} | failures=${(fuzz.failures || []).length}`;

    const tracesEl = $("fuzz-traces");
    if (!fuzz.failures || fuzz.failures.length === 0) {
      tracesEl.innerHTML = `
        <div class="trace-card is-clean">
          <strong>All ${fuzz.invariants_checked} Stateful Invariants Held Across ${fuzz.iterations} Steps</strong>
          <div style="font-size:12.5px;color:var(--text-muted);margin-top:4px;">
            Conservation of funds, caller isolation, admin immutability, arithmetic non-panic, bounded gas execution, and banker envelope integrity held with 0 counterexamples.
          </div>
        </div>
      `;
    } else {
      tracesEl.innerHTML = fuzz.failures
        .map((fail) => {
          const steps = (fail.counterexample || [])
            .map((s, idx) => {
              const isLast = idx === fail.counterexample.length - 1;
              return `<span class="step-chip ${isLast ? "crash" : ""}">${escHtml(s)}</span>`;
            })
            .join(" &rarr; ");
          return `
            <div class="trace-card">
              <div class="finding-head">
                <strong>${escHtml(fail.invariant)}</strong>
                <span class="tag tag-block">${escHtml(fail.rule_id)} @ step ${fail.step}</span>
              </div>
              <div style="font-size:12.5px;color:var(--text-muted);">${escHtml(fail.details)}</div>
              <div class="trace-steps">${steps}</div>
            </div>
          `;
        })
        .join("");
    }

    const cgEl = $("call-graph-list");
    cgEl.innerHTML = callGraph
      .slice(0, 24)
      .map(
        (e) => `
        <div class="finding-card cg-card">
          <div class="cg-row">
            <span class="mono-wrap"><strong>${escHtml(e.from)}</strong> &rarr; ${escHtml(e.to)}</span>
            <span class="tag ${e.kind === "unsafe_origin" ? "tag-block" : "tag-low"}">${escHtml(e.kind)}</span>
          </div>
          <div class="cg-meta">${escHtml(e.file)}:${e.line} ${e.crossing ? "&bull; crossing(cur realm)" : ""}</div>
        </div>
      `
      )
      .join("");
  }

  function renderBadge(prof) {
    $("badge-preview").innerHTML = prof.badge_svg;
    const pkg = prof.scan.package_path;
    $("badge-snippet").textContent =
      `import "${REGISTRY_PKG}"\n\n// Inside any Gno realm Render(path string):\n` +
      `crosscheck.GetBadgeMarkdown("${pkg}")`;
  }

  function bindEvents() {
    document.querySelectorAll("#profile-switcher .switch-btn").forEach((btn) => {
      btn.addEventListener("click", () => {
        activeProfileId = btn.dataset.profile;
        activeRule = "ALL";
        renderProfile();
      });
    });

    document.querySelectorAll("#sev-filters .filter-btn").forEach((btn) => {
      btn.addEventListener("click", () => {
        activeSeverity = btn.dataset.sev;
        document.querySelectorAll("#sev-filters .filter-btn").forEach((b) => b.classList.toggle("active", b === btn));
        renderFindings(getActiveProfile().scan);
      });
    });

    $("btn-copy-digest").addEventListener("click", () => {
      copyText(getActiveProfile().scan.attestation_digest, "SHA-256 Digest");
    });

    $("btn-download-sarif").addEventListener("click", () => {
      const prof = getActiveProfile();
      const blob = new Blob([JSON.stringify(prof.sarif, null, 2)], { type: "application/sarif+json" });
      const url = URL.createObjectURL(blob);
      const a = document.createElement("a");
      a.href = url;
      a.download = `${prof.id}.sarif.json`;
      a.click();
      URL.revokeObjectURL(url);
      showToast(`Downloaded ${prof.id}.sarif.json`);
    });

    $("btn-copy-gno-embed").addEventListener("click", () => {
      copyText($("badge-snippet").textContent, "Gno Render() Embed");
    });

    $("btn-copy-md-badge").addEventListener("click", () => {
      const prof = getActiveProfile();
      const b64 = b64EncodeUtf8(prof.badge_svg);
      const md = `![CrossCheck ${prof.scan.verdict} ${prof.scan.score}/100](data:image/svg+xml;base64,${b64})`;
      copyText(md, "Markdown Data-URI Badge");
    });

    $("btn-refresh-rpc").addEventListener("click", () => {
      refreshRpcStatus();
      runQRender();
    });

    $("btn-run-qrender").addEventListener("click", runQRender);

    document.querySelectorAll(".preset-qrender").forEach((btn) => {
      btn.addEventListener("click", () => {
        $("qrender-pkg").value = REGISTRY_PKG;
        $("qrender-path").value = btn.dataset.rpath;
        runQRender();
      });
    });

    $("btn-live-svg").addEventListener("click", fetchLiveBadgeSVG);
  }

  async function init() {
    bindEvents();
    try {
      const res = await fetch("demo-data.json");
      if (!res.ok) throw new Error(`HTTP ${res.status}`);
      appData = await res.json();
      renderProfile();
    } catch (err) {
      $("findings-list").innerHTML = `<div class="finding-card">Failed to load demo-data.json: ${escHtml(err.message)}</div>`;
    }
    refreshRpcStatus();
    runQRender();
  }

  init();
})();
