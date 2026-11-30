import { query, withTransaction } from "../db/pool.js";

export async function listAuditLogs(orgId: string | null) {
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

  return {
    adminLogs: adminRes.rows,
    qrLogs: qrRes.rows,
  };
}

export async function purgeAuditLogs(
  orgId: string | null,
  input: { deleteAll: boolean; days: number; ids?: string[]; target: "all" | "admin" | "qr" },
) {
  const hasIds = Array.isArray(input.ids) && input.ids.length > 0;

  return withTransaction(async (client) => {
    let deletedQr = 0;
    let deletedAdmin = 0;

    if (input.target === "all" || input.target === "qr") {
      if (hasIds) {
        const r = await client.query(
          `DELETE FROM public.qr_access_logs WHERE id = ANY($1::uuid[]) ${orgId ? "AND organization_id = $2" : ""}`,
          orgId ? [input.ids, orgId] : [input.ids],
        );
        deletedQr = r.rowCount ?? 0;
      } else if (input.deleteAll) {
        const r = await client.query(
          `DELETE FROM public.qr_access_logs ${orgId ? "WHERE organization_id = $1" : ""}`,
          orgId ? [orgId] : [],
        );
        deletedQr = r.rowCount ?? 0;
      } else {
        const r = await client.query(
          `DELETE FROM public.qr_access_logs
           WHERE created_at < now() - ($1::text || ' days')::interval ${orgId ? "AND organization_id = $2" : ""}`,
          orgId ? [String(input.days), orgId] : [String(input.days)],
        );
        deletedQr = r.rowCount ?? 0;
      }
    }

    if (input.target === "all" || input.target === "admin") {
      await client.query(`ALTER TABLE public.admin_health_access_logs DISABLE TRIGGER USER`);
      try {
        if (hasIds) {
          const r = await client.query(
            `DELETE FROM public.admin_health_access_logs WHERE id = ANY($1::uuid[]) ${orgId ? "AND organization_id = $2" : ""}`,
            orgId ? [input.ids, orgId] : [input.ids],
          );
          deletedAdmin = r.rowCount ?? 0;
        } else if (input.deleteAll) {
          const r = await client.query(
            `DELETE FROM public.admin_health_access_logs ${orgId ? "WHERE organization_id = $1" : ""}`,
            orgId ? [orgId] : [],
          );
          deletedAdmin = r.rowCount ?? 0;
        } else {
          const r = await client.query(
            `DELETE FROM public.admin_health_access_logs
             WHERE accessed_at < now() - ($1::text || ' days')::interval ${orgId ? "AND organization_id = $2" : ""}`,
            orgId ? [String(input.days), orgId] : [String(input.days)],
          );
          deletedAdmin = r.rowCount ?? 0;
        }
      } finally {
        await client.query(`ALTER TABLE public.admin_health_access_logs ENABLE TRIGGER USER`);
      }
    }

    return { deletedQr, deletedAdmin };
  });
}

export async function getUserConsent(userId: string) {
  const result = await query(
    `SELECT id, user_id, purpose, status, created_at, updated_at
     FROM public.consents WHERE user_id = $1 ORDER BY updated_at DESC LIMIT 1`,
    [userId],
  );
  return result.rows[0] ?? null;
}

export async function upsertUserConsent(
  userId: string,
  status: "granted" | "withdrawn",
  purpose: string,
) {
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
    return { created: false, consent: updated.rows[0] };
  }

  const inserted = await query(
    `INSERT INTO public.consents (user_id, purpose, status)
     VALUES ($1, $2, $3)
     RETURNING id, user_id, purpose, status, updated_at`,
    [userId, purpose, status],
  );
  return { created: true, consent: inserted.rows[0] };
}
