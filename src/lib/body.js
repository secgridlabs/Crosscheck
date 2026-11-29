/*
 * Rebuilds a replayable request body from Firefox's webRequest `requestBody`.
 * Pure; no browser APIs.
 */
(function (root, factory) {
  const api = factory();
  if (typeof module === "object" && module.exports) module.exports = api;
  else root.CrosscheckBody = api;
})(typeof self !== "undefined" ? self : this, function () {
  "use strict";

  const MULTIPART_NOTE = "Rebuilt from parsed form fields; file contents can't be replayed.";
  const encoder = new TextEncoder();

  function concatBytes(chunks) {
    const total = chunks.reduce((n, c) => n + c.byteLength, 0);
    const out = new Uint8Array(total);
    let offset = 0;
    for (const chunk of chunks) {
      out.set(new Uint8Array(chunk), offset);
      offset += chunk.byteLength;
    }
    return out;
  }

  function mediaType(contentType) {
    return String(contentType || "").split(";")[0].trim().toLowerCase();
  }

  function randomBoundary() {
    let hex = "";
    for (let i = 0; i < 24; i++) hex += Math.floor(Math.random() * 16).toString(16);
    return "----crosscheck" + hex;
  }

  // Field names are escaped the way browsers do (HTML spec multipart encoding).
  function escapeFieldName(name) {
    return String(name).replace(/\r\n|\r|\n/g, "%0D%0A").replace(/"/g, "%22");
  }

  function buildMultipart(formData, boundary) {
    let text = "";
    for (const [name, values] of Object.entries(formData)) {
      for (const value of [].concat(values)) {
        text += `--${boundary}\r\nContent-Disposition: form-data; name="${escapeFieldName(name)}"\r\n\r\n${value}\r\n`;
      }
    }
    text += `--${boundary}--\r\n`;
    return text;
  }

  function buildUrlEncoded(formData) {
    const params = new URLSearchParams();
    for (const [name, values] of Object.entries(formData)) {
      for (const value of [].concat(values)) params.append(name, value);
    }
    return params.toString();
  }

  /*
   * Returns one of:
   *   { ok: true, bytes: null, missing: true }            no body was reported
   *   { ok: true, bytes, contentType?, rebuilt?, lowConfidence?, note? }
   *   { ok: false, reason }                               not replayable
   * `contentType` is only set when the replay must use a different one
   * (a rebuilt multipart body has a new boundary).
   */
  function rebuildBody(requestBody, contentType, maxBytes) {
    if (!requestBody) return { ok: true, bytes: null, missing: true };
    if (requestBody.error) return { ok: false, reason: "body-unavailable" };

    if (Array.isArray(requestBody.raw)) {
      if (requestBody.raw.some((part) => part.file !== undefined)) return { ok: false, reason: "file-upload" };
      const bytes = concatBytes(requestBody.raw.map((part) => part.bytes || new ArrayBuffer(0)));
      if (bytes.byteLength > maxBytes) return { ok: false, reason: "body-too-large" };
      return { ok: true, bytes };
    }

    if (requestBody.formData && typeof requestBody.formData === "object") {
      const type = mediaType(contentType);
      let result;
      if (type === "multipart/form-data") {
        const boundary = randomBoundary();
        result = {
          ok: true,
          bytes: encoder.encode(buildMultipart(requestBody.formData, boundary)),
          contentType: `multipart/form-data; boundary=${boundary}`,
          rebuilt: "multipart",
          lowConfidence: true,
          note: MULTIPART_NOTE,
        };
      } else if (type === "application/x-www-form-urlencoded" || type === "") {
        result = { ok: true, bytes: encoder.encode(buildUrlEncoded(requestBody.formData)) };
      } else {
        return { ok: false, reason: "body-unavailable" };
      }
      if (result.bytes.byteLength > maxBytes) return { ok: false, reason: "body-too-large" };
      return result;
    }
    return { ok: true, bytes: null, missing: true };
  }

  // Best-effort text view of a body for display, diffing and match/replace.
  // Returns null for binary-looking data.
  function isBinaryType(contentType) {
    const type = mediaType(contentType);
    return /^(image|audio|video|font)\//.test(type) || /octet-stream|pdf|zip|protobuf/.test(type);
  }

  function decoderFor(contentType) {
    const charset = (String(contentType || "").match(/charset\s*=\s*"?([\w-]+)/i) || [])[1];
    try {
      return new TextDecoder(charset || "utf-8", { fatal: false });
    } catch (e) {
      return new TextDecoder("utf-8", { fatal: false });
    }
  }

  function bodyText(bytes, contentType) {
    if (!bytes || !bytes.byteLength) return "";
    if (isBinaryType(contentType)) return null;
    const text = decoderFor(contentType).decode(bytes);
    // Many replacement characters means it wasn't really text.
    const bad = (text.match(/�/g) || []).length;
    return bad > Math.max(4, text.length / 50) ? null : text;
  }

  return { rebuildBody, bodyText, isBinaryType, buildMultipart, buildUrlEncoded, concatBytes, MULTIPART_NOTE };
});
