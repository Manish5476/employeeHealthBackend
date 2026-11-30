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
  "/family/:userId",
  requireAuth,
  asyncHandler(async (req, res) => {
    const result = await query(
      `SELECT id, user_id, full_name, relation, blood_group, date_of_birth, phone, photo_path, is_dependent, created_at
       FROM public.family_members
       WHERE user_id = $1 AND deleted_at IS NULL
       ORDER BY created_at ASC`,
      [req.params.userId],
    );
    res.json({ familyMembers: result.rows });
  }),
);

const familyMemberSchema = z.object({
  user_id: z.string().uuid(),
  full_name: z.string().min(1),
  relation: z.enum(["spouse", "child", "parent", "sibling", "other"]).default("spouse"),
  blood_group: z.string().optional().nullable(),
  date_of_birth: z.string().optional().nullable(),
  phone: z.string().optional().nullable(),
  photo_path: z.string().optional().nullable(),
});

cardsRouter.post(
  "/family",
  requireAuth,
  asyncHandler(async (req, res) => {
    const body = familyMemberSchema.parse(req.body);
    const inserted = await query(
      `INSERT INTO public.family_members (user_id, full_name, relation, blood_group, date_of_birth, phone, photo_path, is_dependent)
       VALUES ($1, $2, $3::public.family_relation, $4, $5, $6, $7, true)
       RETURNING id, user_id, full_name, relation, blood_group, date_of_birth, phone, photo_path, is_dependent`,
      [
        body.user_id,
        body.full_name,
        body.relation,
        body.blood_group ?? null,
        body.date_of_birth ?? null,
        body.phone ?? null,
        body.photo_path ?? null,
      ],
    );
    res.status(201).json({ familyMember: inserted.rows[0] });
  }),
);
