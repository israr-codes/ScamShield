import "dotenv/config";
import { createApp } from "./src/app.js";

const port = Number.parseInt(process.env.PORT ?? "3001", 10);
if (!Number.isInteger(port) || port < 1 || port > 65535) {
  throw new Error("PORT must be a valid TCP port.");
}

const app = createApp();
app.listen(port, "127.0.0.1", () => {
  console.log(`ScamShield API listening on http://127.0.0.1:${port}`);
});
