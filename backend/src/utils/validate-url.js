import { isIP } from "node:net";
import { HttpError } from "../errors/http-error.js";

const MAX_URL_LENGTH = 2048;
const LOCAL_SUFFIXES = [".localhost", ".local", ".internal", ".intranet"];

export function validateAndNormalizeUrl(input) {
  if (typeof input !== "string") {
    throw new HttpError(400, "invalid_url", "Provide a valid public website URL.");
  }

  const value = input.trim();
  if (
    value.length === 0 ||
    value.length > MAX_URL_LENGTH ||
    /[\u0000-\u001f\u007f]/u.test(value)
  ) {
    throw new HttpError(400, "invalid_url", "URL must be between 1 and 2048 characters.");
  }

  let parsed;
  try {
    parsed = new URL(value);
  } catch {
    throw new HttpError(400, "invalid_url", "Provide a valid absolute URL.");
  }

  if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
    throw new HttpError(400, "unsupported_protocol", "Only HTTP and HTTPS URLs can be scanned.");
  }
  if (parsed.username || parsed.password) {
    throw new HttpError(400, "credentials_not_allowed", "URLs containing embedded credentials cannot be scanned.");
  }

  const hostname = parsed.hostname.toLowerCase().replace(/\.$/u, "");
  if (
    !hostname ||
    isIP(hostname) !== 0 ||
    !hostname.includes(".") ||
    LOCAL_SUFFIXES.some((suffix) => hostname === suffix.slice(1) || hostname.endsWith(suffix))
  ) {
    throw new HttpError(400, "non_public_host", "Only public hostnames (not local names or IP addresses) can be scanned.");
  }

  if (
    hostname.split(".").some(
      (label) =>
        label.length === 0 ||
        label.length > 63 ||
        !/^[a-z0-9](?:[a-z0-9-]*[a-z0-9])?$/u.test(label),
    )
  ) {
    throw new HttpError(400, "invalid_host", "The URL contains an invalid hostname.");
  }

  parsed.hash = "";
  return parsed.toString();
}
