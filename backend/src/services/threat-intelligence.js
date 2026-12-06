const GOOGLE_ENDPOINT = "https://safebrowsing.googleapis.com/v4/threatMatches:find";
const VIRUSTOTAL_ENDPOINT = "https://www.virustotal.com/api/v3";
const REQUEST_TIMEOUT_MS = 8000;

function providerFailure(error) {
  if (error?.name === "TimeoutError" || error?.name === "AbortError") {
    return "timeout";
  }
  if (error?.name === "ProviderHttpError") {
    if (error.status === 429) return "rate_limited";
    if (error.status === 401 || error.status === 403) return "credentials_invalid";
  }
  return "provider_error";
}

async function readJson(response) {
  if (!response.ok) {
    const error = new Error("provider_http_error");
    error.name = "ProviderHttpError";
    error.status = response.status;
    throw error;
  }

  let payload;
  try {
    payload = await response.json();
  } catch {
    throw new Error("invalid_provider_response");
  }
  return payload;
}

function unavailable(error) {
  return { status: "unavailable", reason: providerFailure(error) };
}

async function checkGoogleSafeBrowsing(url, { apiKey, fetchImpl }) {
  if (!apiKey) return { status: "unavailable", reason: "not_configured" };

  try {
    const endpoint = new URL(GOOGLE_ENDPOINT);
    endpoint.searchParams.set("key", apiKey);
    const response = await fetchImpl(endpoint, {
      method: "POST",
      redirect: "error",
      signal: AbortSignal.timeout(REQUEST_TIMEOUT_MS),
      headers: { "content-type": "application/json" },
      body: JSON.stringify({
        client: { clientId: "scamshield", clientVersion: "1.0.0" },
        threatInfo: {
          threatTypes: [
            "MALWARE",
            "SOCIAL_ENGINEERING",
            "UNWANTED_SOFTWARE",
            "POTENTIALLY_HARMFUL_APPLICATION",
          ],
          platformTypes: ["ANY_PLATFORM"],
          threatEntryTypes: ["URL"],
          threatEntries: [{ url }],
        },
      }),
    });
    const payload = await readJson(response);
    if (payload.matches !== undefined && !Array.isArray(payload.matches)) {
      throw new Error("invalid_provider_response");
    }
    const matches = payload.matches ?? [];
    if (matches.some((match) => typeof match?.threatType !== "string")) {
      throw new Error("invalid_provider_response");
    }
    const threats = matches.map((match) => match.threatType);
    return threats.length > 0
      ? { status: "detected", threats: [...new Set(threats)] }
      : { status: "clean", threats: [] };
  } catch (error) {
    return unavailable(error);
  }
}

async function checkVirusTotal(url, { apiKey, fetchImpl }) {
  if (!apiKey) return { status: "unavailable", reason: "not_configured" };

  try {
    const form = new URLSearchParams({ url });
    const submitResponse = await fetchImpl(`${VIRUSTOTAL_ENDPOINT}/urls`, {
      method: "POST",
      redirect: "error",
      signal: AbortSignal.timeout(REQUEST_TIMEOUT_MS),
      headers: {
        "content-type": "application/x-www-form-urlencoded",
        "x-apikey": apiKey,
      },
      body: form,
    });
    const submitted = await readJson(submitResponse);
    const analysisId = submitted?.data?.id;
    if (typeof analysisId !== "string" || analysisId.length === 0) {
      throw new Error("invalid_provider_response");
    }

    const analysisResponse = await fetchImpl(
      `${VIRUSTOTAL_ENDPOINT}/analyses/${encodeURIComponent(analysisId)}`,
      {
        method: "GET",
        redirect: "error",
        signal: AbortSignal.timeout(REQUEST_TIMEOUT_MS),
        headers: { "x-apikey": apiKey },
      },
    );
    if (analysisResponse.status === 404) {
      return { status: "pending" };
    }
    const analysis = await readJson(analysisResponse);
    const attributes = analysis?.data?.attributes;
    if (attributes?.status === "queued" || attributes?.status === "in-progress") {
      return { status: "pending" };
    }
    if (attributes?.status !== "completed" || !attributes.stats || typeof attributes.stats !== "object") {
      throw new Error("invalid_provider_response");
    }

    const { malicious, suspicious } = attributes.stats;
    if (
      !Number.isInteger(malicious) ||
      malicious < 0 ||
      !Number.isInteger(suspicious) ||
      suspicious < 0
    ) {
      throw new Error("invalid_provider_response");
    }
    return {
      status: malicious > 0 || suspicious > 0 ? "detected" : "clean",
      malicious,
      suspicious,
    };
  } catch (error) {
    return unavailable(error);
  }
}

export async function scanUrl(url, {
  env = process.env,
  fetchImpl = globalThis.fetch,
} = {}) {
  if (typeof fetchImpl !== "function") {
    throw new Error("This Node.js runtime must provide the Fetch API.");
  }

  const credentials = {
    googleApiKey: env.GOOGLE_SAFE_BROWSING_API_KEY,
    virusTotalApiKey: env.VIRUSTOTAL_API_KEY,
    fetchImpl,
  };
  const [googleSafeBrowsing, virusTotal] = await Promise.all([
    checkGoogleSafeBrowsing(url, {
      apiKey: credentials.googleApiKey,
      fetchImpl,
    }),
    checkVirusTotal(url, {
      apiKey: credentials.virusTotalApiKey,
      fetchImpl,
    }),
  ]);
  return { googleSafeBrowsing, virusTotal };
}
