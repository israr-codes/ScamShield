import test from "node:test";
import assert from "node:assert/strict";
import { createApp } from "../src/app.js";

test("rate limits scan API requests without limiting health checks", async (t) => {
  const app = createApp({
    scan: async () => ({
      googleSafeBrowsing: { status: "clean", threats: [] },
      virusTotal: { status: "clean", malicious: 0, suspicious: 0 },
    }),
    env: { RATE_LIMIT_MAX: "1", RATE_LIMIT_WINDOW_MS: "60000" },
  });
  const server = app.listen(0, "127.0.0.1");
  await new Promise((resolve) => server.once("listening", resolve));
  t.after(() => new Promise((resolve, reject) =>
    server.close((error) => error ? reject(error) : resolve()),
  ));
  const root = `http://127.0.0.1:${server.address().port}`;
  const request = () => fetch(`${root}/api/scan/url`, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({ url: "https://example.com/" }),
  });

  assert.equal((await request()).status, 200);
  assert.equal((await request()).status, 429);
  assert.equal((await fetch(`${root}/api/health`)).status, 200);
});
