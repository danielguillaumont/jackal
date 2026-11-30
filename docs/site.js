// Jackal project site: theme toggle, topbar state, scroll reveal, hero parallax
// and the screenshot lightbox. Vanilla JS, no dependencies. Everything here is an
// enhancement: without JS the page is fully readable (see the `.js` class in CSS).
(function () {
  "use strict";

  var root = document.documentElement;
  var reduceMotion = window.matchMedia("(prefers-reduced-motion: reduce)");

  // --- theme toggle (dark is the default) ---------------------------------
  var toggle = document.querySelector(".theme-toggle");

  function syncToggleLabel() {
    if (!toggle) return;
    var light = root.dataset.theme === "light";
    toggle.setAttribute("aria-label", light ? "Switch to dark theme" : "Switch to light theme");
  }

  if (toggle) {
    syncToggleLabel();
    toggle.addEventListener("click", function () {
      var next = root.dataset.theme === "light" ? "dark" : "light";
      root.dataset.theme = next;
      try { localStorage.setItem("jackal-theme", next); } catch (e) { /* storage unavailable */ }
      syncToggleLabel();
    });
  }

  // --- topbar: transparent over the hero, solid once scrolled -------------
  var topbar = document.querySelector(".topbar");
  var hero = document.querySelector(".hero");

  // --- hero parallax -------------------------------------------------------
  var layers = Array.prototype.slice.call(document.querySelectorAll(".hero [data-depth]"));
  var ticking = false;

  function onScroll() {
    if (ticking) return;
    ticking = true;
    window.requestAnimationFrame(function () {
      var y = window.scrollY || window.pageYOffset;
      if (topbar) topbar.classList.toggle("is-scrolled", y > 24);
      if (!reduceMotion.matches && hero && y < hero.offsetHeight) {
        layers.forEach(function (el) {
          var depth = parseFloat(el.dataset.depth) || 0;
          el.style.transform = "translate3d(0," + (y * depth).toFixed(1) + "px,0)";
        });
      }
      ticking = false;
    });
  }

  window.addEventListener("scroll", onScroll, { passive: true });
  onScroll();

  reduceMotion.addEventListener && reduceMotion.addEventListener("change", function () {
    if (reduceMotion.matches) layers.forEach(function (el) { el.style.transform = ""; });
  });

  // --- scroll reveal ---------------------------------------------------------
  var reveals = Array.prototype.slice.call(document.querySelectorAll(".reveal"));

  // Stagger siblings that share a parent, so lists cascade in.
  reveals.forEach(function (el) {
    var siblings = Array.prototype.filter.call(el.parentNode.children, function (c) {
      return c.classList.contains("reveal");
    });
    var i = siblings.indexOf(el);
    if (i > 0) el.style.setProperty("--d", Math.min(i * 0.08, 0.48) + "s");
  });

  if (!("IntersectionObserver" in window) || reduceMotion.matches) {
    reveals.forEach(function (el) { el.classList.add("is-in"); });
  } else {
    var io = new IntersectionObserver(function (entries) {
      entries.forEach(function (entry) {
        if (entry.isIntersecting) {
          entry.target.classList.add("is-in");
          io.unobserve(entry.target);
        }
      });
    }, { rootMargin: "0px 0px -8% 0px", threshold: 0.12 });
    reveals.forEach(function (el) { io.observe(el); });
  }

  // --- lightbox --------------------------------------------------------------
  var dialog = document.querySelector(".lightbox");
  if (!dialog || typeof dialog.showModal !== "function") return;

  var img = dialog.querySelector("img");
  var caption = dialog.querySelector(".lightbox__caption");
  var shots = Array.prototype.slice.call(document.querySelectorAll(".shot"));
  var current = 0;

  function show(i) {
    current = (i + shots.length) % shots.length;
    var shot = shots[current];
    var thumb = shot.querySelector("img");
    img.src = shot.dataset.full;
    img.alt = thumb ? thumb.alt : "";
    caption.textContent = "";
    var n = document.createElement("b");
    n.textContent = shot.querySelector(".shot__n").textContent;
    caption.appendChild(n);
    caption.appendChild(document.createTextNode(" " + shot.querySelector(".shot__text").textContent));
    dialog.scrollTop = 0;
  }

  shots.forEach(function (shot, i) {
    shot.addEventListener("click", function () {
      show(i);
      dialog.showModal();
      dialog.scrollTop = 0;
    });
  });

  dialog.querySelectorAll("[data-step]").forEach(function (btn) {
    btn.addEventListener("click", function () { show(current + parseInt(btn.dataset.step, 10)); });
  });

  dialog.addEventListener("keydown", function (e) {
    if (e.key === "ArrowRight") { show(current + 1); e.preventDefault(); }
    if (e.key === "ArrowLeft") { show(current - 1); e.preventDefault(); }
  });

  // Return focus to the screenshot that opened the dialog.
  dialog.addEventListener("close", function () {
    if (shots[current]) shots[current].focus();
  });

  // Click on the backdrop closes the dialog.
  dialog.addEventListener("click", function (e) {
    if (e.target === dialog) dialog.close();
  });
})();
