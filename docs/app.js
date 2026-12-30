/* laravel-docusign — minimal progressive enhancement */
(function () {
  const root = document.documentElement;
  const savedTheme = localStorage.getItem("ld_theme");
  const prefersDark = window.matchMedia && window.matchMedia("(prefers-color-scheme: dark)").matches;
  const initialTheme = savedTheme || (prefersDark ? "dark" : "light");
  root.setAttribute("data-theme", initialTheme);

  function updateThemeButton(btn) {
    if (!btn) return;
    const isDark = root.getAttribute("data-theme") === "dark";
    btn.textContent = isDark ? "Light" : "Dark";
    btn.setAttribute("aria-label", isDark ? "Switch to light theme" : "Switch to dark theme");
  }

  document.querySelectorAll("[data-theme-toggle]").forEach(function (btn) {
    updateThemeButton(btn);
    btn.addEventListener("click", function () {
      const next = root.getAttribute("data-theme") === "dark" ? "light" : "dark";
      root.setAttribute("data-theme", next);
      localStorage.setItem("ld_theme", next);
      document.querySelectorAll("[data-theme-toggle]").forEach(updateThemeButton);
    });
  });

  // Copy buttons for code blocks and install box
  document.querySelectorAll("[data-copy-target]").forEach(function (btn) {
    btn.addEventListener("click", function () {
      const id = btn.getAttribute("data-copy-target");
      const target = document.getElementById(id);
      if (!target) return;
      const text = target.innerText.replace(/^Cargo\.toml\s*/, "").trim();
      navigator.clipboard.writeText(text).then(function () {
        const prev = btn.textContent;
        btn.textContent = "Copied";
        btn.classList.add("copied");
        setTimeout(function () {
          btn.textContent = prev;
          btn.classList.remove("copied");
        }, 1600);
      });
    });
  });

  document.querySelectorAll(".code-wrap pre").forEach(function (pre) {
    if (pre.parentElement && pre.parentElement.querySelector(".copy-btn")) return;
    const btn = document.createElement("button");
    btn.type = "button";
    btn.className = "copy-btn";
    btn.textContent = "Copy";
    btn.addEventListener("click", function () {
      navigator.clipboard.writeText(pre.innerText).then(function () {
        btn.textContent = "Copied";
        btn.classList.add("copied");
        setTimeout(function () {
          btn.textContent = "Copy";
          btn.classList.remove("copied");
        }, 1600);
      });
    });
    pre.parentElement.appendChild(btn);
  });

  // Tabbed code showcase
  document.querySelectorAll("[data-tabs]").forEach(function (group) {
    const buttons = group.querySelectorAll(".tab-btn");
    const panels = group.querySelectorAll(".tab-panel");
    buttons.forEach(function (btn) {
      btn.addEventListener("click", function () {
        const name = btn.getAttribute("data-tab");
        buttons.forEach(function (b) { b.classList.toggle("active", b === btn); });
        panels.forEach(function (p) {
          p.classList.toggle("active", p.getAttribute("data-panel") === name);
        });
      });
    });
  });

  // Mobile docs sidebar toggle
  const sidebar = document.querySelector(".docs-sidebar");
  const menuBtn = document.querySelector("[data-sidebar-toggle]");
  if (sidebar && menuBtn) {
    menuBtn.addEventListener("click", function () {
      sidebar.classList.toggle("open");
    });
    sidebar.querySelectorAll("a").forEach(function (link) {
      link.addEventListener("click", function () {
        sidebar.classList.remove("open");
      });
    });
  }

  // Live docs section filter
  const searchInput = document.querySelector("[data-docs-search]");
  if (searchInput && sidebar) {
    const links = Array.from(sidebar.querySelectorAll("a"));
    searchInput.addEventListener("input", function () {
      const q = searchInput.value.trim().toLowerCase();
      links.forEach(function (link) {
        const targetId = (link.getAttribute("href") || "").replace(/^#/, "");
        const section = targetId ? document.getElementById(targetId) : null;
        const text = (link.textContent + " " + (section ? section.textContent : "")).toLowerCase();
        const match = !q || text.includes(q);
        link.classList.toggle("hidden-by-filter", !match);
        if (section) {
          section.classList.toggle("hidden-by-filter", !match);
        }
      });
      sidebar.querySelectorAll(".sidebar-group").forEach(function (group) {
        const visible = group.querySelectorAll("a:not(.hidden-by-filter)").length > 0;
        group.classList.toggle("hidden-by-filter", !visible);
      });
    });
  }

  // Scroll-spy for docs sidebar
  const docSections = Array.from(document.querySelectorAll(".docs-section[id]"));
  if (docSections.length && sidebar) {
    const navLinks = Array.from(sidebar.querySelectorAll("a[href^='#']"));
    const observer = new IntersectionObserver(
      function (entries) {
        const visible = entries.find(function (entry) { return entry.isIntersecting; });
        if (!visible) return;
        const id = "#" + visible.target.id;
        navLinks.forEach(function (link) {
          link.classList.toggle("active", link.getAttribute("href") === id);
        });
      },
      { rootMargin: "-90px 0px -70% 0px", threshold: 0 }
    );
    docSections.forEach(function (sec) { observer.observe(sec); });
  }
})();
