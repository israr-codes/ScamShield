async function postScan(path, body) {
  let response;
  try {
    response = await fetch(path, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify(body),
    });
  } catch {
    throw new Error("Could not reach the ScamShield API. Check that the backend is running.");
  }

  let payload;
  try {
    payload = await response.json();
  } catch {
    throw new Error("The ScamShield API returned an unreadable response.");
  }
  if (!response.ok) {
    throw new Error(payload?.error?.message ?? "The URL could not be scanned.");
  }
  return payload;
}

export function scanUrl(url) {
  return postScan("/api/scan", { url });
}

export function scanDomain(domain) {
  return postScan("/api/scan/domain", { domain });
}

export function scanIp(ip) {
  return postScan("/api/scan/ip", { ip });
}
