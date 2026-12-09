"use strict";

const fs = require("fs");
const path = require("path");
const crypto = require("crypto");

const NONCE_PLACEHOLDER = "__DECOY_STYLE_NONCE__";
const STYLE_TAG_RE = /<style(\s[^>]*)?>/gi;
const NONCE_ATTR_RE = /\bnonce\s*=/i;

function generateNonce() {
  return crypto.randomBytes(18).toString("base64url");
}

function injectNoncePlaceholder(html) {
  return html.replace(STYLE_TAG_RE, (match, attrs = "") => {
    if (NONCE_ATTR_RE.test(attrs)) return match;
    const cleaned = String(attrs || "").replace(/\s+$/, "");
    return `<style${cleaned} nonce="${NONCE_PLACEHOLDER}">`;
  });
}

function refreshCopyrightYear(html) {
  const year = String(new Date().getUTCFullYear());
  return html.replace(/©\s*\d{4}/g, `© ${year}`);
}

function createDecoySiteStore(options = {}) {
  const dir = options.dir;
  const rotateNoncePerRequest = options.rotateNoncePerRequest !== false;
  const maxTemplates = Math.max(1, Number(options.maxTemplates) || 64);

  if (!dir) throw new Error("decoySiteStore: dir is required");
  if (!fs.existsSync(dir)) throw new Error(`decoySiteStore: directory not found: ${dir}`);

  const files = fs.readdirSync(dir)
    .filter((name) => /^index\d+\.html$/i.test(name))
    .sort((a, b) => a.localeCompare(b, undefined, { numeric: true }))
    .slice(0, maxTemplates);

  if (!files.length) throw new Error(`decoySiteStore: no indexN.html files in ${dir}`);

  const entries = files.map((name) => {
    const raw = fs.readFileSync(path.join(dir, name), "utf8");
    const html = injectNoncePlaceholder(refreshCopyrightYear(raw));
    const staticNonce = generateNonce();
    return { id: name, html, staticNonce };
  });

  function pick(linkHash, dayKey) {
    const seedInput = `${String(linkHash || "unknown")}|${String(dayKey || "")}`;
    const digest = crypto.createHash("sha256").update(seedInput).digest();
    const idx = digest.readUInt32BE(0) % entries.length;
    return entries[idx];
  }

  function materialize(entry) {
    if (!entry) return null;
    const nonce = rotateNoncePerRequest ? generateNonce() : entry.staticNonce;
    const body = entry.html.split(NONCE_PLACEHOLDER).join(nonce);
    return { id: entry.id, nonce, body };
  }

  return {
    pick,
    materialize,
    count: entries.length,
    dir
  };
}

module.exports = createDecoySiteStore;
module.exports.NONCE_PLACEHOLDER = NONCE_PLACEHOLDER;
