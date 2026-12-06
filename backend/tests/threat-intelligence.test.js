import test from "node:test";
import assert from "node:assert/strict";
import { scanUrl } from "../src/services/threat-intelligence.js";

test("uses only the configured provider origins and reports clean results", async () => {
  const requestedUrls = [];
  const fetchImpl = async (input) => {
    const url = String(input);
    requestedUrls.push(url);
    if (url.startsWith("https://safebrowsing.googleapis.com/")) {
      return Response.json({ matches: [] });
    }
    if (url.endsWith("/urls")) {
      return Response.json({ data: { id: "analysis-1" } });
    }
    return Response.json({
      data: { attributes: { status: "completed", stats: { malicious: 0, suspicious: 0 } } },
    });
  };
  const result = await scanUrl("https://example.com/", {
    env: { GOOGLE_SAFE_BROWSING_API_KEY: "test-google", VIRUSTOTAL_API_KEY: "test-vt" },
    fetchImpl,
  });

  assert.equal(result.googleSafeBrowsing.status, "clean");
  assert.equal(result.virusTotal.status, "clean");
  assert.ok(requestedUrls.every((url) =>
    url.startsWith("https://safebrowsing.googleapis.com/") ||
    url.startsWith("https://www.virustotal.com/api/v3/"),
  ));
});

test("reports missing credentials as unavailable, not clean", async () => {
  const result = await scanUrl("https://example.com/", { env: {}, fetchImpl: async () => {
    throw new Error("Provider must not be called without credentials.");
  } });

  assert.equal(result.googleSafeBrowsing.status, "unavailable");
  assert.equal(result.virusTotal.status, "unavailable");
  assert.equal(result.googleSafeBrowsing.reason, "not_configured");
});

test("keeps queued VirusTotal analyses pending", async () => {
  const fetchImpl = async (input) => {
    if (String(input).endsWith("/urls")) return Response.json({ data: { id: "analysis-2" } });
    return Response.json({ data: { attributes: { status: "queued" } } });
  };
  const result = await scanUrl("https://example.com/", {
    env: { VIRUSTOTAL_API_KEY: "test-vt" },
    fetchImpl,
  });
  assert.equal(result.virusTotal.status, "pending");
});

test("treats malformed provider data and API rate limits as unavailable", async () => {
  const fetchImpl = async (input) => {
    if (String(input).startsWith("https://safebrowsing.googleapis.com/")) {
      return Response.json({ matches: [{ threatType: 7 }] });
    }
    return new Response("rate limited", { status: 429 });
  };
  const result = await scanUrl("https://example.com/", {
    env: { GOOGLE_SAFE_BROWSING_API_KEY: "test-google", VIRUSTOTAL_API_KEY: "test-vt" },
    fetchImpl,
  });
  assert.equal(result.googleSafeBrowsing.status, "unavailable");
  assert.equal(result.virusTotal.status, "unavailable");
  assert.equal(result.virusTotal.reason, "rate_limited");
});
