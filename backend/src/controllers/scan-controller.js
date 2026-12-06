import { HttpError } from "../errors/http-error.js";
import { validateAndNormalizeUrl } from "../utils/validate-url.js";
import { assessRisk } from "../services/risk-analysis.js";

export function createScanController({ scan }) {
  return async function scanUrlController(request, response, next) {
    try {
      if (!request.body || typeof request.body.url !== "string") {
        throw new HttpError(400, "invalid_request", "Provide a URL in the 'url' field.");
      }

      const url = validateAndNormalizeUrl(request.body.url);
      const providers = await scan(url);
      response.json(assessRisk(url, providers));
    } catch (error) {
      next(error);
    }
  };
}
