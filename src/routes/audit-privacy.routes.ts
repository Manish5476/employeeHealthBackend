import { Router } from "express";
import { z } from "zod";
import { query, withTransaction } from "../db/pool.js";
import { requireAdmin, requireAuth, type AuthenticatedRequest } from "../middleware/auth.js";
import { asyncHandler } from "../middleware/error.js";

export const auditPrivacyRouter = Router();

auditPrivacyRouter.get(
  "/audit-logs",
  requireAuth,
  requireAdmin,
  asyncHandler(async (req: AuthenticatedRequest, res) => {
    const orgId = req.user!.organizationId;
    const params = orgId ? [orgId] : [];
    const orgFilter = orgId ? "WHERE organization_id = $1" : "";

    const [adminRes, qrRes] = await Promise.all([
      query(
        `SELECT id, accessed_at, admin_user_id, target_user_id, target_employee_id, reason, ip_address
         FROM public.admin_health_access_logs ${orgFilter}
         ORDER BY accessed_at DESC LIMIT 200`,
        params,
      ),
      query(
        `SELECT id, created_at, request_ip, access_granted, device_info, reason
         FROM public.qr_access_logs ${orgFilter}
         ORDER BY created_at DESC LIMIT 200`,
        params,
      ),
    ]);

    res.json({
      adminLogs: adminRes.rows,
      qrLogs: qrRes.rows,
    });
  }),
);

const deleteLogsSchema = z.object({
  deleteAll: z.boolean().default(false),
  days: z.number().int().min(1).default(30),
  ids: z.array(z.string().uuid()).optional(),
  target: z.enum(["all", "admin", "qr"]).default("all"),
});

auditPrivacyRouter.delete(
  "/audit-logs",
  requireAuth,
  requireAdmin,
  asyncHandler(async (req: AuthenticatedRequest, res) => {
    const { deleteAll, days, ids, target } = deleteLogsSchema.parse(req.body ?? {});
    const orgId = req.user!.organizationId;
    const hasIds = Array.isArray(ids) && ids.length > 0;

    const counts = await withTransaction(async (client) => {
      let deletedQr = 0;
      let deletedAdmin = 0;

      if (target === "all" || target === "qr") {
        if (hasIds) {
          const r = await client.query(
            `DELETE FROM public.qr_access_logs WHERE id = ANY($1::uuid[]) ${orgId ? "AND organization_id = $2" : ""}`,
            orgId ? [ids, orgId] : [ids],
          );
          deletedQr = r.rowCount ?? 0;
        } else if (deleteAll) {
          const r = await client.query(
            `DELETE FROM public.qr_access_logs ${orgId ? "WHERE organization_id = $1" : ""}`,
            orgId ? [orgId] : [],
          );
          deletedQr = r.rowCount ?? 0;
        } else {
          const r = await client.query(
            `DELETE FROM public.qr_access_logs
             WHERE created_at < now() - ($1::text || ' days')::interval ${orgId ? "AND organization_id = $2" : ""}`,
            orgId ? [String(days), orgId] : [String(days)],
          );
          deletedQr = r.rowCount ?? 0;
        }
      }

      if (target === "all" || target === "admin") {
        await client.query(`ALTER TABLE public.admin_health_access_logs DISABLE TRIGGER USER`);
        try {
          if (hasIds) {
            const r = await client.query(
              `DELETE FROM public.admin_health_access_logs WHERE id = ANY($1::uuid[]) ${orgId ? "AND organization_id = $2" : ""}`,
              orgId ? [ids, orgId] : [ids],
            );
            deletedAdmin = r.rowCount ?? 0;
          } else if (deleteAll) {
            const r = await client.query(
              `DELETE FROM public.admin_health_access_logs ${orgId ? "WHERE organization_id = $1" : ""}`,
              orgId ? [orgId] : [],
            );
            deletedAdmin = r.rowCount ?? 0;
          } else {
            const r = await client.query(
              `DELETE FROM public.admin_health_access_logs
               WHERE accessed_at < now() - ($1::text || ' days')::interval ${orgId ? "AND organization_id = $2" : ""}`,
              orgId ? [String(days), orgId] : [String(days)],
            );
            deletedAdmin = r.rowCount ?? 0;
          }
        } finally {
          await client.query(`ALTER TABLE public.admin_health_access_logs ENABLE TRIGGER USER`);
        }
      }

      return { deletedQr, deletedAdmin };
    });

    res.json({ success: true, ...counts });
  }),
);

auditPrivacyRouter.get(
  "/privacy/consents",
  requireAuth,
  asyncHandler(async (req: AuthenticatedRequest, res) => {
    const result = await query(
      `SELECT id, user_id, purpose, status, created_at, updated_at
       FROM public.consents WHERE user_id = $1 ORDER BY updated_at DESC LIMIT 1`,
      [req.user!.id],
    );
    res.json({ consent: result.rows[0] ?? null });
  }),
);

const consentSchema = z.object({
  status: z.enum(["granted", "withdrawn"]),
  purpose: z.string().default("emergency_health_disclosure"),
});

auditPrivacyRouter.post(
  "/privacy/consents",
  requireAuth,
  asyncHandler(async (req: AuthenticatedRequest, res) => {
    const { status, purpose } = consentSchema.parse(req.body);
    const userId = req.user!.id;

    const existing = await query<{ id: string }>(
      `SELECT id FROM public.consents WHERE user_id = $1 AND purpose = $2 LIMIT 1`,
      [userId, purpose],
    );

    if (existing.rows[0]) {
      const updated = await query(
        `UPDATE public.consents SET status = $1, updated_at = now() WHERE id = $2
         RETURNING id, user_id, purpose, status, updated_at`,
        [status, existing.rows[0].id],
      );
      res.json({ consent: updated.rows[0] });
      return;
    }

    const inserted = await query(
      `INSERT INTO public.consents (user_id, purpose, status)
       VALUES ($1, $2, $3)
       RETURNING id, user_id, purpose, status, updated_at`,
      [userId, purpose, status],
    );
    res.status(201).json({ consent: inserted.rows[0] });
  }),
);
