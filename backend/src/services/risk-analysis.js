function collectUrlSignals(url) {
  const parsed = new URL(url);
  const signals = [];
  let score = 0;

  function add(points, description) {
    score += points;
    signals.push({ code: description.code, description: description.text, points });
  }

  if (parsed.protocol === "http:") {
    add(10, { code: "unencrypted_http", text: "The link uses HTTP rather than HTTPS." });
  }
  if (parsed.hostname.split(".").some((label) => label.startsWith("xn--"))) {
    add(20, { code: "internationalized_hostname", text: "The hostname uses an internationalized (punycode) label." });
  }
  if (parsed.hostname.split(".").length > 4) {
    add(15, { code: "many_subdomains", text: "The hostname contains an unusually high number of subdomains." });
  }
  if (parsed.port) {
    add(10, { code: "nonstandard_port", text: "The URL uses a non-default network port." });
  }
  if (url.length > 180) {
    add(10, { code: "long_url", text: "The URL is unusually long." });
  }
  if ([...parsed.searchParams.keys()].some((key) => /^(redirect|redirect_url|return|returnto|continue|next|target)$/iu.test(key))) {
    add(10, { code: "redirect_parameter", text: "The URL includes a parameter commonly used to redirect to another destination." });
  }

  return { score: Math.min(score, 50), signals };
}

const recommendationsByStatus = {
  malicious: [
    "Do not open the link or enter information on the site.",
    "If you already interacted with it, change exposed credentials through the official website and contact your financial institution if needed.",
    "Report the message to the platform where you received it.",
  ],
  suspicious: [
    "Avoid opening the link until you independently verify it.",
    "Contact the organization through a trusted phone number or official website.",
    "Never share passwords, payment details, or verification codes.",
  ],
  no_known_threats: [
    "No threats were reported by the configured providers at scan time; this does not prove the URL is safe.",
    "Check the domain carefully and avoid sharing sensitive information unless you trust the destination.",
  ],
  inconclusive: [
    "The available providers could not complete verification; treat the URL as unverified.",
    "Do not enter sensitive information until you verify the destination through an independent trusted channel.",
  ],
};

export function assessRisk(url, providers, timestamp = new Date()) {
  const { score: heuristicScore, signals } = collectUrlSignals(url);
  const google = providers.googleSafeBrowsing;
  const virusTotal = providers.virusTotal;
  const googleDetected = google.status === "detected";
  const vtMalicious = virusTotal.status === "detected" && virusTotal.malicious > 0;
  const vtSuspicious = virusTotal.status === "detected" && virusTotal.suspicious > 0;
  let status;
  let riskScore;

  if (googleDetected || vtMalicious) {
    status = "malicious";
    riskScore = 100;
  } else if (vtSuspicious || heuristicScore >= 35) {
    status = "suspicious";
    riskScore = Math.max(vtSuspicious ? 65 : 0, heuristicScore);
  } else if (google.status === "clean" && virusTotal.status === "clean") {
    status = "no_known_threats";
    riskScore = heuristicScore;
  } else {
    status = "inconclusive";
    riskScore = heuristicScore;
  }

  const evidence = [...signals];
  if (googleDetected) {
    evidence.push({
      code: "google_safe_browsing_match",
      description: `Google Safe Browsing reported: ${google.threats.join(", ")}.`,
      points: 100,
    });
  }
  if (vtMalicious) {
    evidence.push({
      code: "virustotal_malicious_detections",
      description: `${virusTotal.malicious} VirusTotal engine(s) classified this URL as malicious.`,
      points: 100,
    });
  } else if (vtSuspicious) {
    evidence.push({
      code: "virustotal_suspicious_detections",
      description: `${virusTotal.suspicious} VirusTotal engine(s) classified this URL as suspicious.`,
      points: 65,
    });
  }

  if (status === "no_known_threats") {
    evidence.push({
      code: "no_provider_detections",
      description: "Neither configured provider reported a known threat; this is not a guarantee of safety.",
      points: 0,
    });
  } else if (status === "inconclusive") {
    evidence.push({
      code: "verification_incomplete",
      description: "At least one provider was unavailable or still processing, so a clean result cannot be established.",
      points: 0,
    });
  }

  return {
    url,
    status,
    riskScore,
    detectionStatus: status,
    evidence,
    providers,
    scannedAt: timestamp.toISOString(),
    recommendations: recommendationsByStatus[status],
    scoring: {
      method: "deterministic-v1",
      explanation: "Google Safe Browsing matches score 100; VirusTotal malicious detections score 100 and suspicious detections score at least 65. URL heuristics add fixed documented points (HTTP 10, punycode 20, more than four hostname labels 15, non-default port 10, URL longer than 180 characters 10, redirect parameter 10), capped at 50. Unknown or unavailable provider results never count as clean.",
    },
  };
}
