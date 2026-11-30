import crypto from "node:crypto";
import { query, withTransaction } from "../db/pool.js";
import { HttpError } from "../middleware/error.js";

export async function getActiveCardForEmployee(employeeId: string) {
  const result = await query(
    `SELECT id, employee_id, card_number, status, valid_until, issued_at, created_at
     FROM public.id_cards
     WHERE employee_id = $1 AND status = 'active'
     ORDER BY created_at DESC
     LIMIT 1`,
    [employeeId],
  );
  return result.rows[0] ?? null;
}

export async function issueEmployeeQrToken(employeeId: string) {
  const empRes = await query<{ id: string; user_id: string | null; employee_id: string }>(
    `SELECT id, user_id, employee_id FROM public.employees WHERE id = $1 AND deleted_at IS NULL LIMIT 1`,
    [employeeId],
  );
  const emp = empRes.rows[0];
  if (!emp) {
    throw new HttpError(404, "Employee not found");
  }

  const rawToken = crypto.randomBytes(16).toString("hex");
  const tokenHash = crypto.createHash("sha256").update(rawToken).digest("hex");
  const cardNumber = `CR80-${emp.employee_id || "ACTIVE"}`;

  await withTransaction(async (client) => {
    if (emp.user_id) {
      await client.query(
        `UPDATE public.qr_tokens SET status = 'revoked', updated_at = now()
         WHERE owner_user_id = $1 AND status = 'active'`,
        [emp.user_id],
      );
      await client.query(
        `INSERT INTO public.qr_tokens (owner_user_id, token_hash, status)
         VALUES ($1, $2, 'active')`,
        [emp.user_id, tokenHash],
      );
    }

    await client.query(
      `UPDATE public.id_cards SET status = 'revoked' WHERE employee_id = $1 AND status = 'active'`,
      [emp.id],
    );
    await client.query(
      `INSERT INTO public.id_cards (employee_id, card_number, status, valid_until)
       VALUES ($1, $2, 'active', '2028-12-31')`,
      [emp.id, cardNumber],
    );
  });

  return {
    raw_token: rawToken,
    card_number: cardNumber,
    valid_until: "2028-12-31",
  };
}

export async function listFamilyDependents(employeeOrUserId: string) {
  const result = await query(
    `SELECT id, user_id, employee_id, dependent_code, full_name, relation, blood_group,
            date_of_birth, medical_notes, phone, photo_path, photo_url, card_number, valid_until, is_dependent, created_at
     FROM public.family_members
     WHERE (employee_id = $1 OR user_id = $1) AND deleted_at IS NULL
     ORDER BY created_at ASC`,
    [employeeOrUserId],
  );
  return result.rows;
}

export interface FamilyMemberInput {
  employee_id?: string;
  user_id?: string;
  dependent_code?: string | null;
  full_name: string;
  relation: "spouse" | "child" | "parent" | "sibling" | "other";
  blood_group?: string | null;
  date_of_birth?: string | null;
  medical_notes?: string | null;
  phone?: string | null;
  photo_path?: string | null;
  photo_url?: string | null;
  card_number?: string | null;
  valid_until?: string | null;
}

export async function createOrUpsertFamilyDependent(body: FamilyMemberInput) {
  const inserted = await query(
    `INSERT INTO public.family_members (
       employee_id, user_id, dependent_code, full_name, relation, blood_group,
       date_of_birth, medical_notes, phone, photo_path, photo_url, card_number, valid_until, is_dependent
     )
     VALUES ($1, $2, $3, $4, $5::public.family_relation, $6, $7, $8, $9, $10, $11, $12, $13, true)
     RETURNING id, employee_id, user_id, dependent_code, full_name, relation, blood_group,
               date_of_birth, medical_notes, phone, photo_path, photo_url, card_number, valid_until, is_dependent`,
    [
      body.employee_id ?? null,
      body.user_id ?? null,
      body.dependent_code ?? null,
      body.full_name,
      body.relation,
      body.blood_group ?? null,
      body.date_of_birth ?? null,
      body.medical_notes ?? null,
      body.phone ?? null,
      body.photo_path ?? null,
      body.photo_url ?? null,
      body.card_number ?? null,
      body.valid_until ?? null,
    ],
  );
  return inserted.rows[0];
}
