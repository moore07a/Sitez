"use strict";

/**
 * Shadow metrics for the scanner-safe (decoy) lane.
 *
 * Goals:
 *  - Measure decoy effectiveness empirically (repeat scans, timing distribution,
 *    template/profile/linkHash spread) without changing response behavior.
 *  - Bounded memory (ring buffers + capped maps), safe under load.
 *  - Optional persistence hook so aggregates survive restarts (wire to
 *    diskAnalytics / Redis if available; otherwise in-memory only).
 *
 * This module is intentionally dependency-light: it only needs `crypto` for
 * hashing and an optional `addLog`/`onFlush` callback from the caller.
 */

const crypto = require("crypto");

const TIMING_RING_MAX = 512;          // last N durationMs samples
const LINKHASH_MAP_MAX = 10000;       // distinct linkHashes tracked
const TEMPLATE_MAP_MAX = 64;          // distinct template ids
const PROFILE_MAP_MAX = 64;           // distinct profile names
const REPEAT_WINDOW_MS = 10 * 60 * 1000; // "repeat" = same linkHash within 10 min

function hashKey(value) {
  try {
    return crypto.createHash("sha256").update(String(value || "")).digest("hex").slice(0, 16);
  } catch {
    return "na";
  }
}

function createDecoyShadowMetrics(options = {}) {
  const onFlush = typeof options.onFlush === "function" ? options.onFlush : null;
  const addLog = typeof options.addLog === "function" ? options.addLog : () => {};
  const now = typeof options.now === "function" ? options.now : () => Date.now();

  const state = {
    startedAt: new Date(now()).toISOString(),
    total: 0,
    repeats: 0,
    firstHits: 0,
    byTemplate: new Map(),   // templateId -> count
    byProfile: new Map(),    // profileName -> count
    byKnown: { known: 0, unknown: 0 },
    byStatus: new Map(),     // "200" | "204" | "fallback" -> count
    timing: [],              // ring buffer of durationMs
    linkHashes: new Map(),   // hash(linkHash) -> { count, firstAt, lastAt, templateId, profile, known }
    lastFlushAt: now(),
    flushCount: 0
  };

  function bump(map, key, max, delta = 1) {
    const k = String(key || "unknown");
    const cur = map.get(k) || 0;
    map.set(k, cur + delta);
    if (map.size > max) {
      // evict the least-recently-bumped: we don't track recency per key, so
      // evict the first inserted (Map preserves insertion order).
      const oldest = map.keys().next().value;
      if (oldest !== undefined) map.delete(oldest);
    }
  }

  function record(event) {
    const ts = now();
    const durationMs = Number.isFinite(event.durationMs) ? Math.max(0, Math.trunc(event.durationMs)) : null;
    const templateId = String(event.templateId || "unknown");
    const profileName = String(event.profileName || "unknown");
    const status = String(event.status || "200");
    const known = event.known === true;

    state.total += 1;
    bump(state.byTemplate, templateId, TEMPLATE_MAP_MAX);
    bump(state.byProfile, profileName, PROFILE_MAP_MAX);
    bump(state.byStatus, status, 16);
    if (known) state.byKnown.known += 1; else state.byKnown.unknown += 1;

    // linkHash dedupe / repeat detection
    const lhKey = hashKey(event.linkHash || "unknown");
    const prev = state.linkHashes.get(lhKey);
    if (prev && (ts - prev.lastAt) <= REPEAT_WINDOW_MS) {
      prev.count += 1;
      prev.lastAt = ts;
      state.repeats += 1;
    } else {
      if (state.linkHashes.size >= LINKHASH_MAP_MAX) {
        const oldest = state.linkHashes.keys().next().value;
        if (oldest !== undefined) state.linkHashes.delete(oldest);
      }
      state.linkHashes.set(lhKey, {
        count: 1, firstAt: ts, lastAt: ts, templateId, profile: profileName, known: known ? 1 : 0
      });
      state.firstHits += 1;
    }

    if (durationMs !== null) {
      state.timing.push(durationMs);
      if (state.timing.length > TIMING_RING_MAX) state.timing.shift();
    }

    return {
      templateId,
      linkHash: lhKey,
      profile: profileName,
      known: known ? 1 : 0,
      status,
      durationMs,
      repeat: prev ? 1 : 0
    };
  }

  function percentile(sorted, q) {
    if (!sorted.length) return null;
    const idx = Math.min(sorted.length - 1, Math.max(0, Math.floor(q * sorted.length)));
    return sorted[idx];
  }

  function snapshot() {
    const t = state.timing.slice().sort((a, b) => a - b);
    const byTemplate = Object.fromEntries(state.byTemplate.entries());
    const byProfile = Object.fromEntries(state.byProfile.entries());
    const byStatus = Object.fromEntries(state.byStatus.entries());
    const repeatRate = state.total > 0 ? Number((state.repeats / state.total).toFixed(4)) : 0;
    return {
      ok: true,
      startedAt: state.startedAt,
      total: state.total,
      firstHits: state.firstHits,
      repeats: state.repeats,
      repeatRate,
      uniqueLinkHashes: state.linkHashes.size,
      byTemplate,
      byProfile,
      byStatus,
      byKnown: { ...state.byKnown },
      timingMs: {
        n: t.length,
        p50: percentile(t, 0.5),
        p90: percentile(t, 0.9),
        p99: percentile(t, 0.99),
        min: t.length ? t[0] : null,
        max: t.length ? t[t.length - 1] : null
      },
      lastFlushAt: new Date(state.lastFlushAt).toISOString(),
      flushCount: state.flushCount
    };
  }

  function flush(reason = "periodic") {
    const snap = snapshot();
    state.lastFlushAt = now();
    state.flushCount += 1;
    try { onFlush?.(snap, reason); } catch (_) {}
    try {
      addLog(
        `[DECOY_SHADOW] reason=${reason} total=${snap.total} firstHits=${snap.firstHits} repeats=${snap.repeats} repeatRate=${snap.repeatRate} uniqueLinkHashes=${snap.uniqueLinkHashes} ` +
        `templates=${JSON.stringify(snap.byTemplate)} profiles=${JSON.stringify(snap.byProfile)} known=${snap.byKnown.known} unknown=${snap.byKnown.unknown} ` +
        `timing_p50=${snap.timingMs.p50} timing_p90=${snap.timingMs.p90} timing_p99=${snap.timingMs.p99} n=${snap.timingMs.n}`
      );
    } catch (_) {}
    return snap;
  }

  function reset() {
    state.total = 0;
    state.repeats = 0;
    state.firstHits = 0;
    state.byTemplate.clear();
    state.byProfile.clear();
    state.byStatus.clear();
    state.byKnown.known = 0;
    state.byKnown.unknown = 0;
    state.timing.length = 0;
    state.linkHashes.clear();
    state.startedAt = new Date(now()).toISOString();
    state.lastFlushAt = now();
    state.flushCount = 0;
  }

  return { record, snapshot, flush, reset };
}

module.exports = createDecoyShadowMetrics;
