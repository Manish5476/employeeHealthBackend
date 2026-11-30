import { Router } from "express";
import { z } from "zod";
import { requireAdmin, requireAuth, type AuthenticatedRequest } from "../middleware/auth.js";
import { asyncHandler } from "../middleware/error.js";
import {
  getUserConsent,
  listAuditLogs,
  purgeAuditLogs,
  upsertUserConsent,
} from "../services/audit-privacy.service.js";

export const auditPrivacyRouter = Router();

const deleteLogsSchema = z.object({
  deleteAll: z.boolean().default(false),
  days: z.number().int().min(1).default(30),
  ids: z.array(z.string().uuid()).optional(),
  target: z.enum(["all", "admin", "qr"]).default("all"),
});

const consentSchema = z.object({
  status: z.enum(["granted", "withdrawn"]),
  purpose: z.string().default("emergency_health_disclosure"),
});

auditPrivacyRouter.get(
  "/audit-logs",
  requireAuth,
  requireAdmin,
  asyncHandler(async (req: AuthenticatedRequest, res) => {
    const logs = await listAuditLogs(req.user!.organizationId);
    res.json(logs);
  }),
);

auditPrivacyRouter.delete(
  "/audit-logs",
  requireAuth,
  requireAdmin,
  asyncHandler(async (req: AuthenticatedRequest, res) => {
    const body = deleteLogsSchema.parse(req.body ?? {});
    const counts = await purgeAuditLogs(req.user!.organizationId, body);
    res.json({ success: true, ...counts });
  }),
);

auditPrivacyRouter.get(
  "/privacy/consents",
  requireAuth,
  asyncHandler(async (req: AuthenticatedRequest, res) => {
    const consent = await getUserConsent(req.user!.id);
    res.json({ consent });
  }),
);

auditPrivacyRouter.post(
  "/privacy/consents",
  requireAuth,
  asyncHandler(async (req: AuthenticatedRequest, res) => {
    const { status, purpose } = consentSchema.parse(req.body);
    const result = await upsertUserConsent(req.user!.id, status, purpose);
    res.status(result.created ? 201 : 200).json({ consent: result.consent });
  }),
);
