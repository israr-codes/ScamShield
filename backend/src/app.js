import express from "express";
import helmet from "helmet";
import { rateLimit } from "express-rate-limit";
import { createScanRouter } from "./routes/scan-routes.js";
import { handleError } from "./middleware/error-handler.js";
import { scanUrl } from "./services/threat-intelligence.js";

export function createApp({ scan = scanUrl, env = process.env } = {}) {
  const app = express();
  app.disable("x-powered-by");
  app.use(helmet());
  app.use(express.json({ limit: "10kb", strict: true }));

  const windowMs = Number.parseInt(env.RATE_LIMIT_WINDOW_MS ?? "900000", 10);
  const max = Number.parseInt(env.RATE_LIMIT_MAX ?? "20", 10);
  const scanLimiter = rateLimit({
    windowMs: Number.isInteger(windowMs) && windowMs > 0 ? windowMs : 900000,
    limit: Number.isInteger(max) && max > 0 ? max : 20,
    standardHeaders: "draft-8",
    legacyHeaders: false,
    message: {
      error: {
        code: "rate_limited",
        message: "Too many scan requests. Please wait before trying again.",
      },
    },
  });

  app.get("/api/health", (_request, response) => {
    response.json({ status: "ok" });
  });
  app.use("/api/scan", scanLimiter, createScanRouter({ scan }));
  app.use((_request, response) => {
    response.status(404).json({
      error: { code: "not_found", message: "The requested API route was not found." },
    });
  });
  app.use(handleError);
  return app;
}
