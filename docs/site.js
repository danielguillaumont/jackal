// Jackal project site: theme toggle and screenshot lightbox. No dependencies.
(function () {
  "use strict";

  // --- theme toggle --------------------------------------------------------
  var root = document.documentElement;
  var toggle = document.querySelector(".theme-toggle");

  function currentTheme() {
    if (root.dataset.theme) return root.dataset.theme;
    return window.matchMedia("(prefers-color-scheme: dark)").matches ? "dark" : "light";
  }

  if (toggle) {
    toggle.addEventListener("click", function () {
      var next = currentTheme() === "dark" ? "light" : "dark";
      root.dataset.theme = next;
      try { localStorage.setItem("jackal-theme", next); } catch (e) { /* storage unavailable */ }
    });
  }

  // --- lightbox -----------------------------------------------------------
  var dialog = document.querySelector(".lightbox");
  if (!dialog || typeof dialog.showModal !== "function") return; // links still degrade to nothing harmful

  var img = dialog.querySelector("img");
  var caption = dialog.querySelector(".lightbox__caption");

  document.querySelectorAll(".shot").forEach(function (shot) {
    shot.addEventListener("click", function () {
      var thumb = shot.querySelector("img");
      img.src = shot.dataset.full;
      img.alt = thumb ? thumb.alt : "";
      caption.textContent = shot.querySelector("span").textContent;
      dialog.showModal();
      dialog.scrollTop = 0;
    });
  });

  // Click on the backdrop closes the dialog.
  dialog.addEventListener("click", function (e) {
    if (e.target === dialog) dialog.close();
  });
})();
