import test from "node:test";
import assert from "node:assert/strict";
import { validateAndNormalizeUrl } from "../src/utils/validate-url.js";
import { HttpError } from "../src/errors/http-error.js";

test("normalizes a public URL and removes its fragment", () => {
  assert.equal(
    validateAndNormalizeUrl(" HTTPS://Example.COM/path#fragment "),
    "https://example.com/path",
  );
});

test("rejects malformed, non-web, credentialed, and local URLs", () => {
  for (const url of [
    "not a url",
    "file:///etc/passwd",
    "https://user:pass@example.com/",
    "http://127.0.0.1/",
    "http://[::1]/",
    "http://intranet/",
    "http://service.local/",
  ]) {
    assert.throws(() => validateAndNormalizeUrl(url), HttpError, url);
  }
});

test("rejects oversized values", () => {
  assert.throws(() => validateAndNormalizeUrl(`https://example.com/${"a".repeat(2050)}`), {
    code: "invalid_url",
  });
});
