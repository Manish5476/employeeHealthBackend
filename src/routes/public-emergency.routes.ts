import { Router } from "express";
import { asyncHandler } from "../middleware/error.js";
import { resolveEmergencyDossier } from "../services/public-emergency.service.js";

export const publicEmergencyRouter = Router();

publicEmergencyRouter.get(
  "/:tokenOrCode",
  asyncHandler(async (req, res) => {
    const rawParam = req.params.tokenOrCode;
    const tokenOrCode = Array.isArray(rawParam) ? rawParam[0] ?? "" : rawParam || "";
    const dependentCode =
      typeof req.query.dependent === "string" ? req.query.dependent : null;

    const dossier = await resolveEmergencyDossier(tokenOrCode, {
      ip: req.ip || null,
      userAgent: req.headers["user-agent"] || null,
      dependentCode,
    });

    res.json(dossier);
  }),
);
