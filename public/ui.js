/* Shared, dependency-free interaction helpers for SnapFind public workspaces. */
(function () {
  function bindPendingSubmit(formOrSelector, pendingLabel) {
    const form = typeof formOrSelector === "string"
      ? document.querySelector(formOrSelector)
      : formOrSelector;
    if (!form || typeof form.onsubmit !== "function" || form.dataset.pendingSubmitBound === "true") {
      return false;
    }

    const originalHandler = form.onsubmit;
    form.dataset.pendingSubmitBound = "true";
    form.onsubmit = async function (event) {
      if (form.dataset.submitting === "true") {
        event.preventDefault();
        return;
      }

      form.dataset.submitting = "true";
      const button = event.submitter || form.querySelector('button[type="submit"], input[type="submit"]');
      const isInputButton = button?.tagName === "INPUT";
      const originalLabel = button ? (isInputButton ? button.value : button.textContent) : null;
      const wasDisabled = button?.disabled ?? false;
      const hadBusy = button?.hasAttribute("aria-busy") ?? false;
      const originalBusy = button?.getAttribute("aria-busy");

      if (button) {
        button.disabled = true;
        if (isInputButton) button.value = pendingLabel;
        else button.textContent = pendingLabel;
        button.setAttribute("aria-busy", "true");
      }

      try {
        return await originalHandler.call(this, event);
      } finally {
        delete form.dataset.submitting;
        if (button?.isConnected) {
          button.disabled = wasDisabled;
          if (isInputButton) button.value = originalLabel;
          else button.textContent = originalLabel;
          if (hadBusy) button.setAttribute("aria-busy", originalBusy ?? "");
          else button.removeAttribute("aria-busy");
        }
      }
    };

    return true;
  }


  function bindPendingAction(buttonOrSelector, pendingLabel) {
    const button = typeof buttonOrSelector === "string"
      ? document.querySelector(buttonOrSelector)
      : buttonOrSelector;
    if (!button || typeof button.onclick !== "function" || button.dataset.pendingActionBound === "true") {
      return false;
    }

    const originalHandler = button.onclick;
    button.dataset.pendingActionBound = "true";
    button.onclick = async function (event) {
      if (button.dataset.submitting === "true") {
        event.preventDefault();
        return;
      }

      button.dataset.submitting = "true";
      const originalLabel = button.textContent;
      const wasDisabled = button.disabled;
      const hadBusy = button.hasAttribute("aria-busy");
      const originalBusy = button.getAttribute("aria-busy");
      button.disabled = true;
      button.textContent = pendingLabel;
      button.setAttribute("aria-busy", "true");

      try {
        return await originalHandler.call(this, event);
      } finally {
        delete button.dataset.submitting;
        if (button.isConnected) {
          button.disabled = wasDisabled;
          button.textContent = originalLabel;
          if (hadBusy) button.setAttribute("aria-busy", originalBusy ?? "");
          else button.removeAttribute("aria-busy");
        }
      }
    };
    return true;
  }

  function enhanceDataTables(containerOrSelector, labels) {
    const container = typeof containerOrSelector === "string"
      ? document.querySelector(containerOrSelector)
      : containerOrSelector;
    if (!container) return 0;

    const tables = Array.from(container.querySelectorAll("table"));
    tables.forEach((table, index) => {
      const sectionHeading = table.closest(".panel-box")?.querySelector("h3")?.textContent.trim();
      const label = sectionHeading || (Array.isArray(labels)
        ? (labels[index] || `Data table ${index + 1}`)
        : (tables.length > 1 ? `${labels || "Data"} ${index + 1}` : (labels || "Data table")));
      let caption = table.caption;
      if (!caption) {
        caption = table.createCaption();
        caption.className = "sr-only";
      }
      if (!caption.textContent.trim()) caption.textContent = label;

      const headerRow = table.tHead?.rows[0] || table.querySelector("tr");
      if (headerRow) {
        const headerCells = Array.from(headerRow.querySelectorAll("th"));
        if (headerCells.length) {
          if (!table.tHead) table.createTHead().append(headerRow);
          headerCells.forEach((cell) => {
            if (!cell.hasAttribute("scope")) cell.setAttribute("scope", "col");
          });
        }
      }

      const region = table.closest(".table-wrap") || (container.matches(".table-wrap") ? container : null);
      if (region) {
        region.setAttribute("role", "region");
        region.setAttribute("aria-label", label);
        if (!region.hasAttribute("tabindex")) region.tabIndex = 0;
      }
    });

    return tables.length;
  }

  function installImageFallbacks() {
    if (document.documentElement.dataset.uiImageFallbacks === "true") return false;
    document.documentElement.dataset.uiImageFallbacks = "true";

    // Capture image errors so previews inserted later by workspace renderers are covered too.
    document.addEventListener("error", (event) => {
      const image = event.target;
      if (!(image instanceof HTMLImageElement) || !image.isConnected || !image.hasAttribute("data-ui-image-fallback")) return;
      image.removeAttribute("data-ui-image-fallback");
      image.hidden = true;

      const fallback = document.createElement("span");
      fallback.className = "image-fallback";
      fallback.textContent = image.dataset.fallbackText || "Preview unavailable";
      if (image.closest("button")) {
        fallback.setAttribute("aria-hidden", "true");
      } else {
        const label = image.dataset.fallbackLabel || image.alt || "Image";
        fallback.setAttribute("role", "img");
        fallback.setAttribute("aria-label", `${label}: preview unavailable`);
      }
      image.insertAdjacentElement("afterend", fallback);
    }, true);
    return true;
  }

  installImageFallbacks();
  window.SnapFindUI = Object.freeze({ bindPendingSubmit, bindPendingAction, enhanceDataTables, installImageFallbacks });
})();
