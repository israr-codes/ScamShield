import test from "node:test";
import assert from "node:assert/strict";
import { assessRisk } from "../src/services/risk-analysis.js";

const cleanProviders = {
  googleSafeBrowsing: { status: "clean", threats: [] },
  virusTotal: { status: "clean", malicious: 0, suspicious: 0 },
};

test("does not call an unknown or partially checked URL safe", () => {
  const result = assessRisk("https://example.com/", {
    googleSafeBrowsing: { status: "clean", threats: [] },
    virusTotal: { status: "unavailable", reason: "rate_limited" },
  });
  assert.equal(result.status, "inconclusive");
  assert.equal(result.detectionStatus, "inconclusive");
});

test("reports no known threats only when both providers completed cleanly", () => {
  const result = assessRisk("https://example.com/", cleanProviders);
  assert.equal(result.status, "no_known_threats");
  assert.match(result.recommendations[0], /does not prove the URL is safe/u);
});

test("reports provider detections as malicious with deterministic evidence", () => {
  const result = assessRisk("https://example.com/", {
    googleSafeBrowsing: { status: "detected", threats: ["SOCIAL_ENGINEERING"] },
    virusTotal: { status: "pending" },
  });
  assert.equal(result.status, "malicious");
  assert.equal(result.riskScore, 100);
  assert.ok(result.evidence.some((item) => item.code === "google_safe_browsing_match"));
});

test("scores URL characteristics deterministically", () => {
  const result = assessRisk(
    "http://xn--bad-label.a.b.c.d.example.com:8080/path?next=https://elsewhere.test",
    {
      googleSafeBrowsing: { status: "clean", threats: [] },
      virusTotal: { status: "clean", malicious: 0, suspicious: 0 },
    },
  );
  assert.equal(result.status, "suspicious");
  assert.equal(result.riskScore, 50);
  assert.equal(result.scoring.method, "deterministic-v1");
});
