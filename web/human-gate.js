"use strict";

(() => {
  const byId = (id) => document.getElementById(id);
  const challengeForm = byId("challenge-form");
  const submitForm = byId("submit-form");
  const tokenInput = byId("oidc-token");
  let activeOrderId = null;

  function setStatus(id, message, isError = false) {
    const node = byId(id);
    node.textContent = message;
    node.dataset.state = isError ? "error" : "ok";
  }

  async function responseJson(response) {
    let value;
    try {
      value = await response.json();
    } catch {
      throw new Error("Server returned a non-JSON response.");
    }
    if (!response.ok) {
      const detail = value && typeof value.detail === "string" ? value.detail : "Request rejected.";
      throw new Error(detail);
    }
    return value;
  }

  function bearerHeaders() {
    const token = tokenInput.value.trim();
    if (!token) throw new Error("Enter a current OIDC bearer token.");
    return { "Authorization": "Bearer " + token, "Content-Type": "application/json" };
  }

  challengeForm.addEventListener("submit", async (event) => {
    event.preventDefault();
    const button = challengeForm.querySelector('button[type="submit"]');
    const submitButton = submitForm.querySelector('button[type="submit"]');
    button.disabled = true;
    submitButton.disabled = true;
    activeOrderId = null;
    byId("signed-envelope").value = "";
    byId("submit-result").hidden = true;
    byId("challenge-output").hidden = true;
    setStatus("challenge-status", "Validating the order and preparing its signed Evidence challenge…");
    try {
      const orderId = byId("order-id").value.trim();
      const reason = byId("reason").value.trim();
      const response = await fetch("/checkout-orders/" + encodeURIComponent(orderId) + "/signed-approval/challenge", {
        method: "POST",
        headers: bearerHeaders(),
        cache: "no-store",
        credentials: "omit",
        redirect: "error",
        referrerPolicy: "no-referrer",
        body: JSON.stringify({ reason })
      });
      const value = await responseJson(response);
      if (value.status !== "CHALLENGE_READY" || value.requires_external_signature !== true ||
          value.private_key_available_in_ola !== false || !value.signing ||
          value.signing.algorithm !== "Ed25519" || typeof value.signing.input !== "string" ||
          typeof value.signing.input_sha256 !== "string" || !value.payload ||
          !value.order_preview || typeof value.order_preview.task_text !== "string" ||
          typeof value.order_preview.task_sha256 !== "string" ||
          value.order_preview.order_id !== orderId) {
        throw new Error("Challenge response does not match the Signed Approval v1 contract.");
      }
      activeOrderId = orderId;
      submitButton.disabled = false;
      byId("signing-input").value = value.signing.input;
      byId("signing-digest").textContent = "SHA-256: " + value.signing.input_sha256 + " · Expires: " + String(value.expires_at || "unknown");
      byId("challenge-payload").textContent = JSON.stringify({
        order_preview: value.order_preview,
        signed_approval_payload: value.payload,
        afe_assessment: value.afe_assessment || { status: "NOT_CONFIGURED" }
      }, null, 2);
      byId("challenge-output").hidden = false;
      setStatus("challenge-status", "Task preview and digest are bound to this challenge. " +
        (value.afe_assessment && value.afe_assessment.status !== "NOT_CONFIGURED"
        ? "One order-bound Vantage advisory Evidence record is included; its decision is not an execution permit."
        : "Vantage advisory is not configured; OLA Human Gate remains mandatory."));
    } catch (error) {
      setStatus("challenge-status", error instanceof Error ? error.message : "Challenge failed.", true);
    } finally {
      button.disabled = false;
    }
  });

  byId("copy-input").addEventListener("click", async () => {
    const input = byId("signing-input");
    try {
      await navigator.clipboard.writeText(input.value);
      setStatus("challenge-status", "Canonical signing input copied.");
    } catch {
      input.focus();
      input.select();
      setStatus("challenge-status", "Clipboard unavailable; signing input selected for manual copy.", true);
    }
  });

  submitForm.addEventListener("submit", async (event) => {
    event.preventDefault();
    const button = submitForm.querySelector('button[type="submit"]');
    button.disabled = true;
    byId("submit-result").hidden = true;
    setStatus("submit-status", "Submitting the external signature for verification…");
    try {
      const orderId = activeOrderId;
      if (!orderId || byId("order-id").value.trim() !== orderId) {
        throw new Error("Generate a fresh challenge for the current order before submitting.");
      }
      let envelope;
      try {
        envelope = JSON.parse(byId("signed-envelope").value);
      } catch {
        throw new Error("Signed envelope must be valid JSON.");
      }
      const response = await fetch("/checkout-orders/" + encodeURIComponent(orderId) + "/signed-approval", {
        method: "POST",
        headers: bearerHeaders(),
        cache: "no-store",
        credentials: "omit",
        redirect: "error",
        referrerPolicy: "no-referrer",
        body: JSON.stringify({ envelope })
      });
      const value = await responseJson(response);
      byId("submit-result").textContent = JSON.stringify(value, null, 2);
      byId("submit-result").hidden = false;
      setStatus("submit-status", "Signature accepted. Approval is queued; execution has not started.");
      activeOrderId = null;
      tokenInput.value = "";
      byId("signed-envelope").value = "";
    } catch (error) {
      setStatus("submit-status", error instanceof Error ? error.message : "Submission failed.", true);
    } finally {
      button.disabled = !activeOrderId || !byId("signed-envelope").value.trim();
    }
  });

  byId("order-id").addEventListener("input", () => {
    if (activeOrderId && byId("order-id").value.trim() !== activeOrderId) {
      activeOrderId = null;
      submitForm.querySelector('button[type="submit"]').disabled = true;
      byId("signed-envelope").value = "";
      byId("challenge-output").hidden = true;
      setStatus("challenge-status", "Order changed. Generate a new challenge before submission.");
    }
  });

  window.addEventListener("pagehide", () => {
    activeOrderId = null;
    tokenInput.value = "";
    byId("signing-input").value = "";
    byId("signed-envelope").value = "";
    byId("challenge-payload").textContent = "";
  }, { once: true });
})();
