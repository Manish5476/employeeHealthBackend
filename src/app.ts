import path from "node:path";
import cors from "cors";
import express from "express";
import helmet from "helmet";
import { env } from "./config/env.js";
import { query } from "./db/pool.js";
import { errorHandler } from "./middleware/error.js";
import { adminRouter } from "./routes/admin.routes.js";
import { auditPrivacyRouter } from "./routes/audit-privacy.routes.js";
import { authRouter } from "./routes/auth.routes.js";
import { cardsRouter } from "./routes/cards.routes.js";
import { employeesRouter } from "./routes/employees.routes.js";
import { medicalRouter } from "./routes/medical.routes.js";
import { publicEmergencyRouter } from "./routes/public-emergency.routes.js";
import { uploadsRouter } from "./routes/uploads.routes.js";

export function createApp() {
  const app = express();

  app.use(helmet());
  app.use(
    cors({
      origin: env.corsOrigin === "*" ? true : env.corsOrigin.split(",").map((s) => s.trim()),
      credentials: true,
    }),
  );
  app.use(express.json({ limit: "2mb" }));
  app.use("/uploads", express.static(path.resolve(process.cwd(), "uploads")));

  app.get("/api/health", async (_req, res) => {
    try {
      await query("SELECT 1");
      res.json({ ok: true, database: "connected", timestamp: new Date().toISOString() });
    } catch {
      res.status(200).json({ ok: true, database: "disconnected", timestamp: new Date().toISOString() });
    }
  });

  app.use("/api/auth", authRouter);
  app.use("/api/employees", employeesRouter);
  app.use("/api/medical", medicalRouter);
  app.use("/api/cards", cardsRouter);
  app.use("/api/public/emergency", publicEmergencyRouter);
  app.use("/api/admin", adminRouter);
  app.use("/api", auditPrivacyRouter);
  app.use("/api/uploads", uploadsRouter);

  app.use(errorHandler);
  return app;
}
