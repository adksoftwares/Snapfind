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

  window.SnapFindUI = Object.freeze({ bindPendingSubmit });
})();
