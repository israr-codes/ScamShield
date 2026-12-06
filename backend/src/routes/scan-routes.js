import { Router } from "express";
import { createScanController } from "../controllers/scan-controller.js";

export function createScanRouter({ scan }) {
  const router = Router();
  router.post("/url", createScanController({ scan }));
  return router;
}
