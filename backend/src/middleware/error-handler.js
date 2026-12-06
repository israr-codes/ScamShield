import { HttpError } from "../errors/http-error.js";

export function handleError(error, _request, response, _next) {
  if (response.headersSent) return;

  if (error instanceof HttpError) {
    response.status(error.status).json({
      error: { code: error.code, message: error.message },
    });
    return;
  }

  if (error?.type === "entity.too.large") {
    response.status(413).json({
      error: { code: "request_too_large", message: "Request body exceeds the 10 KB limit." },
    });
    return;
  }

  if (error instanceof SyntaxError && "body" in error) {
    response.status(400).json({
      error: { code: "invalid_json", message: "Request body must contain valid JSON." },
    });
    return;
  }

  console.error("Unhandled API error", {
    name: typeof error?.name === "string" ? error.name : "Error",
    code: typeof error?.code === "string" ? error.code : undefined,
  });
  response.status(500).json({
    error: { code: "internal_error", message: "The scan could not be completed." },
  });
}
