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
