import crypto from "node:crypto";
import { Router } from "express";
import { z } from "zod";
import { query, withTransaction } from "../db/pool.js";
import { requireAdmin, requireAuth } from "../middleware/auth.js";
import { asyncHandler, HttpError } from "../middleware/error.js";

export const cardsRouter = Router();

cardsRouter.get(
  "/employee/:employeeId",
  requireAuth,
  asyncHandler(async (req, res) => {
    const result = await query(
      `SELECT id, employee_id, card_number, status, valid_until, issued_at, created_at
       FROM public.id_cards
       WHERE employee_id = $1 AND status = 'active'
       ORDER BY created_at DESC
       LIMIT 1`,
      [req.params.employeeId],
    );
    res.json({ card: result.rows[0] ?? null });
  }),
);

const issueTokenSchema = z.object({
  employeeId: z.string().uuid(),
});

cardsRouter.post(
  "/issue-token",
  requireAuth,
  requireAdmin,
  asyncHandler(async (req, res) => {
    const { employeeId } = issueTokenSchema.parse(req.body);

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

      const cardNum = `CR80-${emp.employee_id || "ACTIVE"}`;
      await client.query(
        `UPDATE public.id_cards SET status = 'revoked' WHERE employee_id = $1 AND status = 'active'`,
        [emp.id],
      );
      await client.query(
        `INSERT INTO public.id_cards (employee_id, card_number, status, valid_until)
         VALUES ($1, $2, 'active', '2028-12-31')`,
        [emp.id, cardNum],
      );
    });

    res.status(201).json({
      raw_token: rawToken,
      card_number: `CR80-${emp.employee_id || "ACTIVE"}`,
      valid_until: "2028-12-31",
    });
  }),
);

cardsRouter.get(
  "/family/:employeeOrUserId",
  requireAuth,
  asyncHandler(async (req, res) => {
    const { employeeOrUserId } = req.params;
    const result = await query(
      `SELECT id, user_id, employee_id, dependent_code, full_name, relation, blood_group,
              date_of_birth, medical_notes, phone, photo_path, card_number, valid_until, is_dependent, created_at
       FROM public.family_members
       WHERE (employee_id = $1 OR user_id = $1) AND deleted_at IS NULL
       ORDER BY created_at ASC`,
      [employeeOrUserId],
    );
    res.json({ familyMembers: result.rows });
  }),
);

const familyMemberSchema = z.object({
  employee_id: z.string().uuid().optional(),
  user_id: z.string().uuid().optional(),
  dependent_code: z.string().optional().nullable(),
  full_name: z.string().min(1),
  relation: z.enum(["spouse", "child", "parent", "sibling", "other"]).default("spouse"),
  blood_group: z.string().optional().nullable(),
  date_of_birth: z.string().optional().nullable(),
  medical_notes: z.string().optional().nullable(),
  phone: z.string().optional().nullable(),
  photo_path: z.string().optional().nullable(),
  card_number: z.string().optional().nullable(),
  valid_until: z.string().optional().nullable(),
});

cardsRouter.post(
  "/family",
  requireAuth,
  asyncHandler(async (req, res) => {
    const body = familyMemberSchema.parse(req.body);
    const inserted = await query(
      `INSERT INTO public.family_members (
         employee_id, user_id, dependent_code, full_name, relation, blood_group,
         date_of_birth, medical_notes, phone, photo_path, card_number, valid_until, is_dependent
       )
       VALUES ($1, $2, $3, $4, $5::public.family_relation, $6, $7, $8, $9, $10, $11, $12, true)
       RETURNING id, employee_id, user_id, dependent_code, full_name, relation, blood_group,
                 date_of_birth, medical_notes, phone, photo_path, card_number, valid_until, is_dependent`,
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
        body.card_number ?? null,
        body.valid_until ?? null,
      ],
    );
    res.status(201).json({ familyMember: inserted.rows[0] });
  }),
);
