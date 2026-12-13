(function () {
  "use strict";

  // Mobile navigation drawer
  var menuBtn = document.getElementById("menu-toggle");
  var navLinks = document.getElementById("nav-links");
  if (menuBtn && navLinks) {
    menuBtn.addEventListener("click", function () {
      var expanded = menuBtn.getAttribute("aria-expanded") === "true";
      menuBtn.setAttribute("aria-expanded", String(!expanded));
      navLinks.classList.toggle("open", !expanded);
    });
    navLinks.querySelectorAll("a").forEach(function (link) {
      link.addEventListener("click", function () {
        menuBtn.setAttribute("aria-expanded", "false");
        navLinks.classList.remove("open");
      });
    });
  }

  // Specification tabs with keyboard support
  var tabs = Array.prototype.slice.call(document.querySelectorAll('[role="tab"]'));
  function activateTab(tab) {
    tabs.forEach(function (t) {
      var selected = t === tab;
      t.setAttribute("aria-selected", String(selected));
      t.setAttribute("tabindex", selected ? "0" : "-1");
      var panel = document.getElementById(t.getAttribute("aria-controls"));
      if (panel) panel.hidden = !selected;
    });
  }
  tabs.forEach(function (tab, idx) {
    tab.addEventListener("click", function () { activateTab(tab); });
    tab.addEventListener("keydown", function (e) {
      var nextIdx = null;
      if (e.key === "ArrowRight") nextIdx = (idx + 1) % tabs.length;
      if (e.key === "ArrowLeft") nextIdx = (idx - 1 + tabs.length) % tabs.length;
      if (nextIdx !== null) {
        e.preventDefault();
        activateTab(tabs[nextIdx]);
        tabs[nextIdx].focus();
      }
    });
  });

  // Benchmark tokenizer toggle (BPE_APPROX vs TOKEN_RE from results/head_to_head_benchmarks.csv)
  var benchData = {
    bpe: [
      { wl: "Workload A (3 turns)", arch: "MCP-Naive", turns: 3, uncached: "404,210", cached: "0", out: "5,329", cost: "430,855.0", hi: false },
      { wl: "Workload A (3 turns)", arch: "MCP-Stateless+Cache", turns: 3, uncached: "29,914", cached: "44,096", out: "5,329", cost: "60,968.6", hi: false },
      { wl: "Workload A (3 turns)", arch: "Tool-Search (PBV)", turns: 4, uncached: "11,602", cached: "8,203", out: "5,343", cost: "39,137.3", hi: false },
      { wl: "Workload A (3 turns)", arch: "ACTP (Pipe-AST + IFC)", turns: 3, uncached: "940", cached: "1,679", out: "134", cost: "1,777.9", hi: true },
      { wl: "Workload C (4-hop)", arch: "MCP-Naive", turns: 5, uncached: "727,879", cached: "0", out: "10,606", cost: "780,909.0", hi: false },
      { wl: "Workload C (4-hop)", arch: "MCP-Stateless+Cache", turns: 5, uncached: "68,669", cached: "229,542", out: "10,606", cost: "144,653.2", hi: false },
      { wl: "Workload C (4-hop)", arch: "Tool-Search (PBV)", turns: 6, uncached: "22,525", cached: "45,697", out: "10,623", cost: "80,209.7", hi: false },
      { wl: "Workload C (4-hop)", arch: "ACTP (Pipe-AST + IFC)", turns: 3, uncached: "946", cached: "1,693", out: "138", cost: "1,805.3", hi: true }
    ],
    token_re: [
      { wl: "Workload A (3 turns)", arch: "MCP-Naive", turns: 3, uncached: "809,819", cached: "0", out: "10,911", cost: "864,374.0", hi: false },
      { wl: "Workload A (3 turns)", arch: "MCP-Stateless+Cache", turns: 3, uncached: "54,967", cached: "77,474", out: "10,911", cost: "117,269.4", hi: false },
      { wl: "Workload A (3 turns)", arch: "Tool-Search (PBV)", turns: 4, uncached: "23,082", cached: "14,477", out: "10,939", cost: "79,224.7", hi: false },
      { wl: "Workload A (3 turns)", arch: "ACTP (Pipe-AST + IFC)", turns: 3, uncached: "1,210", cached: "2,027", out: "190", cost: "2,362.7", hi: true },
      { wl: "Workload C (4-hop)", arch: "MCP-Naive", turns: 5, uncached: "1,424,500", cached: "0", out: "23,302", cost: "1,541,010.0", hi: false },
      { wl: "Workload C (4-hop)", arch: "MCP-Stateless+Cache", turns: 5, uncached: "128,737", cached: "413,843", out: "23,302", cost: "286,631.3", hi: false },
      { wl: "Workload C (4-hop)", arch: "Tool-Search (PBV)", turns: 6, uncached: "48,487", cached: "93,616", out: "23,334", cost: "174,518.6", hi: false },
      { wl: "Workload C (4-hop)", arch: "ACTP (Pipe-AST + IFC)", turns: 3, uncached: "1,230", cached: "2,048", out: "202", cost: "2,444.8", hi: true }
    ]
  };

  var benchBody = document.getElementById("bench-tbody");
  var tokBtns = document.querySelectorAll("[data-tokenizer]");
  function renderBench(mode) {
    if (!benchBody || !benchData[mode]) return;
    benchBody.innerHTML = benchData[mode].map(function (r) {
      return '<tr class="' + (r.hi ? "highlight-row" : "") + '">' +
        "<td>" + r.wl + "</td>" +
        "<td>" + r.arch + "</td>" +
        '<td class="num">' + r.turns + "</td>" +
        '<td class="num">' + r.uncached + "</td>" +
        '<td class="num">' + r.cached + "</td>" +
        '<td class="num">' + r.out + "</td>" +
        '<td class="num">' + r.cost + "</td>" +
        "</tr>";
    }).join("");
  }
  tokBtns.forEach(function (btn) {
    btn.addEventListener("click", function () {
      var mode = btn.getAttribute("data-tokenizer");
      tokBtns.forEach(function (b) { b.setAttribute("aria-pressed", String(b === btn)); });
      renderBench(mode);
    });
  });
  renderBench("bpe");

  // Security category filter
  var secFilter = document.getElementById("sec-filter");
  var secRows = document.querySelectorAll("#sec-tbody tr");
  if (secFilter) {
    secFilter.addEventListener("input", function () {
      var q = secFilter.value.trim().toLowerCase();
      secRows.forEach(function (row) {
        row.hidden = q !== "" && row.textContent.toLowerCase().indexOf(q) === -1;
      });
    });
  }

  // Copy buttons with accessible status
  var liveRegion = document.getElementById("copy-status");
  document.querySelectorAll(".copy-btn").forEach(function (btn) {
    var label = btn.textContent;
    var timer;
    btn.addEventListener("click", async function () {
      var el = document.getElementById(btn.dataset.copyTarget);
      if (!el) return;
      try {
        await navigator.clipboard.writeText(el.textContent);
        btn.textContent = "Copied";
        if (liveRegion) liveRegion.textContent = "Copied to clipboard.";
      } catch {
        var range = document.createRange();
        range.selectNodeContents(el);
        var selection = window.getSelection();
        selection.removeAllRanges();
        selection.addRange(range);
        btn.textContent = "Selected";
        if (liveRegion) liveRegion.textContent = "Text selected. Use your device’s copy command.";
      }
      clearTimeout(timer);
      timer = setTimeout(function () { btn.textContent = label; }, 1800);
    });
  });
})();
