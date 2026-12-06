import test from "node:test";
import assert from "node:assert/strict";
import { createApp } from "../src/app.js";

test("validates request bodies and returns structured scan results", async (t) => {
  const app = createApp({
    scan: async () => ({
      googleSafeBrowsing: { status: "clean", threats: [] },
      virusTotal: { status: "clean", malicious: 0, suspicious: 0 },
    }),
    env: { RATE_LIMIT_MAX: "5" },
  });
  const server = app.listen(0, "127.0.0.1");
  await new Promise((resolve) => server.once("listening", resolve));
  t.after(() => new Promise((resolve, reject) =>
    server.close((error) => error ? reject(error) : resolve()),
  ));
  const address = server.address();
  const endpoint = `http://127.0.0.1:${address.port}/api/scan/url`;

  const invalidResponse = await fetch(endpoint, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({ url: "http://127.0.0.1/" }),
  });
  assert.equal(invalidResponse.status, 400);
  assert.equal((await invalidResponse.json()).error.code, "non_public_host");

  const validResponse = await fetch(endpoint, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({ url: "https://example.com/" }),
  });
  assert.equal(validResponse.status, 200);
  const result = await validResponse.json();
  assert.equal(result.status, "no_known_threats");
  assert.equal(result.providers.googleSafeBrowsing.status, "clean");
});
