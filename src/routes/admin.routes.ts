import crypto from "node:crypto";
import bcrypt from "bcryptjs";
import { Router } from "express";
import { z } from "zod";
import { query, withTransaction } from "../db/pool.js";
import { requireAdmin, requireAuth, type AuthenticatedRequest } from "../middleware/auth.js";
import { asyncHandler, HttpError } from "../middleware/error.js";

export const adminRouter = Router();

adminRouter.get(
  "/staff",
  requireAuth,
  requireAdmin,
  asyncHandler(async (req: AuthenticatedRequest, res) => {
    const user = req.user!;
    const params: unknown[] = [];
    let orgClause = "";
    if (user.organizationId && user.role !== "super_admin") {
      params.push(user.organizationId);
      orgClause = `AND e.organization_id = $${params.length}`;
    }

    const result = await query(
      `SELECT
         e.id, e.full_name, e.email, e.employee_id, e.department, e.designation,
         e.user_id, e.is_active, e.organization_id,
         COALESCE(ur.role::text, 'employee') AS system_role
       FROM public.employees e
       LEFT JOIN LATERAL (
         SELECT role FROM public.user_roles
         WHERE user_id = e.user_id AND deleted_at IS NULL
         ORDER BY created_at DESC LIMIT 1
       ) ur ON e.user_id IS NOT NULL
       WHERE e.deleted_at IS NULL ${orgClause}
       ORDER BY e.full_name ASC`,
      params,
    );

    res.json({ staff: result.rows });
  }),
);

const provisionLoginSchema = z.object({
  employeeId: z.string().uuid(),
  email: z.string().email(),
  password: z.string().min(6),
  role: z.enum(["employee", "org_admin", "hr", "admin", "super_admin"]).default("employee"),
});

adminRouter.post(
  "/provision-login",
  requireAuth,
  requireAdmin,
  asyncHandler(async (req, res) => {
    const body = provisionLoginSchema.parse(req.body);
    const passwordHash = await bcrypt.hash(body.password, 10);
    const normalizedEmail = body.email.trim().toLowerCase();

    const userId = await withTransaction(async (client) => {
      const empRes = await client.query<{
        id: string;
        user_id: string | null;
        organization_id: string | null;
        full_name: string;
      }>(
        `SELECT id, user_id, organization_id, full_name FROM public.employees WHERE id = $1 AND deleted_at IS NULL LIMIT 1`,
        [body.employeeId],
      );
      const emp = empRes.rows[0];
      if (!emp) throw new HttpError(404, "Employee not found");

      let uid = emp.user_id;
      if (!uid) {
        const existingUser = await client.query<{ id: string }>(
          `SELECT id FROM auth.users WHERE lower(email) = $1 LIMIT 1`,
          [normalizedEmail],
        );
        if (existingUser.rows[0]) {
          uid = existingUser.rows[0].id;
          await client.query(
            `UPDATE auth.users
             SET
               encrypted_password = $1,
               confirmation_token = COALESCE(confirmation_token, ''),
               recovery_token = COALESCE(recovery_token, ''),
               email_change_token_new = COALESCE(email_change_token_new, ''),
               email_change = COALESCE(email_change, ''),
               email_change_token_current = COALESCE(email_change_token_current, ''),
               phone_change = COALESCE(phone_change, ''),
               phone_change_token = COALESCE(phone_change_token, ''),
               reauthentication_token = COALESCE(reauthentication_token, ''),
               is_sso_user = COALESCE(is_sso_user, false),
               updated_at = now()
             WHERE id = $2`,
            [passwordHash, uid],
          );
        } else {
          uid = crypto.randomUUID();
          await client.query(
            `INSERT INTO auth.users (
               instance_id, id, aud, role, email, encrypted_password, email_confirmed_at,
               confirmation_token, recovery_token, email_change_token_new, email_change,
               email_change_token_current, phone_change, phone_change_token, reauthentication_token,
               is_sso_user, raw_app_meta_data, raw_user_meta_data, created_at, updated_at
             ) VALUES (
               '00000000-0000-0000-0000-000000000000', $1, 'authenticated', 'authenticated',
               $2, $3, now(), '', '', '', '', '', '', '', '', false,
               '{"provider":"email","providers":["email"]}'::jsonb,
               jsonb_build_object('full_name', $4::text),
               now(), now()
             )`,
            [uid, normalizedEmail, passwordHash, emp.full_name],
          );

          await client.query(
            `INSERT INTO auth.identities (
               id, provider_id, user_id, identity_data, provider, last_sign_in_at, created_at, updated_at
             ) VALUES (
               $1, $2, $3,
               jsonb_build_object('sub', $2::text, 'email', $4::text, 'email_verified', true, 'phone_verified', false),
               'email', now(), now(), now()
             )`,
            [crypto.randomUUID(), uid, uid, normalizedEmail],
          );
        }
        await client.query(
          `UPDATE public.employees SET user_id = $1, is_active = true, updated_at = now() WHERE id = $2`,
          [uid, emp.id],
        );
      } else {
        await client.query(
          `UPDATE auth.users
           SET
             encrypted_password = $1,
             confirmation_token = COALESCE(confirmation_token, ''),
             recovery_token = COALESCE(recovery_token, ''),
             email_change_token_new = COALESCE(email_change_token_new, ''),
             email_change = COALESCE(email_change, ''),
             email_change_token_current = COALESCE(email_change_token_current, ''),
             phone_change = COALESCE(phone_change, ''),
             phone_change_token = COALESCE(phone_change_token, ''),
             reauthentication_token = COALESCE(reauthentication_token, ''),
             is_sso_user = COALESCE(is_sso_user, false),
             updated_at = now()
           WHERE id = $2`,
          [passwordHash, uid],
        );
      }

      await client.query(
        `INSERT INTO public.profiles (id, display_name)
         VALUES ($1, $2)
         ON CONFLICT (id) DO UPDATE SET display_name = EXCLUDED.display_name`,
        [uid, emp.full_name],
      );

      await client.query(`DELETE FROM public.user_roles WHERE user_id = $1`, [uid]);
      await client.query(
        `INSERT INTO public.user_roles (user_id, organization_id, role)
         VALUES ($1, $2, $3::public.app_role)`,
        [uid, emp.organization_id, body.role],
      );

      return uid;
    });

    res.status(201).json({ success: true, userId });
  }),
);

const manageLoginSchema = z.object({
  employeeId: z.string().uuid(),
  isActive: z.boolean().optional(),
  role: z.enum(["employee", "org_admin", "hr", "admin"]).optional(),
});

adminRouter.patch(
  "/manage-login",
  requireAuth,
  requireAdmin,
  asyncHandler(async (req, res) => {
    const body = manageLoginSchema.parse(req.body);

    await withTransaction(async (client) => {
      const empRes = await client.query<{ id: string; user_id: string | null; organization_id: string | null }>(
        `SELECT id, user_id, organization_id FROM public.employees WHERE id = $1 LIMIT 1`,
        [body.employeeId],
      );
      const emp = empRes.rows[0];
      if (!emp) throw new HttpError(404, "Employee not found");

      if (typeof body.isActive === "boolean") {
        await client.query(`UPDATE public.employees SET is_active = $1, updated_at = now() WHERE id = $2`, [
          body.isActive,
          emp.id,
        ]);
      }

      if (body.role && emp.user_id) {
        await client.query(`DELETE FROM public.user_roles WHERE user_id = $1`, [emp.user_id]);
        await client.query(
          `INSERT INTO public.user_roles (user_id, organization_id, role)
           VALUES ($1, $2, $3::public.app_role)`,
          [emp.user_id, emp.organization_id, body.role],
        );
      }
    });

    res.json({ success: true });
  }),
);

adminRouter.get(
  "/change-requests",
  requireAuth,
  requireAdmin,
  asyncHandler(async (_req, res) => {
    const result = await query(
      `SELECT id, employee_id, user_id, organization_id, status, proposed_changes, previous_values, review_notes, created_at, reviewed_at
       FROM public.profile_change_requests
       ORDER BY created_at DESC`,
    );
    res.json({ requests: result.rows });
  }),
);

const reviewSchema = z.object({
  decision: z.enum(["approved", "rejected"]),
  reviewNotes: z.string().optional(),
});

adminRouter.patch(
  "/change-requests/:id/review",
  requireAuth,
  requireAdmin,
  asyncHandler(async (req: AuthenticatedRequest, res) => {
    const { id } = req.params;
    const { decision, reviewNotes } = reviewSchema.parse(req.body);

    await withTransaction(async (client) => {
      const reqRes = await client.query<{
        id: string;
        employee_id: string;
        proposed_changes: Record<string, string | null>;
      }>(
        `SELECT id, employee_id, proposed_changes FROM public.profile_change_requests WHERE id = $1 LIMIT 1`,
        [id],
      );
      const changeReq = reqRes.rows[0];
      if (!changeReq) throw new HttpError(404, "Change request not found");

      await client.query(
        `UPDATE public.profile_change_requests
         SET status = $1, review_notes = $2, reviewed_by = $3, reviewed_at = now()
         WHERE id = $4`,
        [decision, reviewNotes ?? null, req.user!.id, id],
      );

      if (decision === "approved" && changeReq.proposed_changes) {
        const p = changeReq.proposed_changes;
        await client.query(
          `UPDATE public.employees
           SET
             full_name = COALESCE($1, full_name),
             phone = COALESCE($2, phone),
             emergency_phone = COALESCE($3, emergency_phone),
             office_phone = COALESCE($4, office_phone),
             address = COALESCE($5, address),
             blood_group = COALESCE($6, blood_group),
             date_of_birth = COALESCE($7, date_of_birth),
             updated_at = now()
           WHERE id = $8`,
          [
            p.full_name ?? null,
            p.phone ?? null,
            p.emergency_phone ?? null,
            p.office_phone ?? null,
            p.address ?? null,
            p.blood_group ?? null,
            p.date_of_birth ?? null,
            changeReq.employee_id,
          ],
        );

        if (p.blood_group) {
          await client.query(
            `UPDATE public.medical_profiles
             SET blood_group = $1, updated_at = now()
             WHERE employee_id = $2`,
            [p.blood_group, changeReq.employee_id],
          );
        }
      }
    });

    res.json({ success: true });
  }),
);

adminRouter.get(
  "/hospital-queue",
  requireAuth,
  requireAdmin,
  asyncHandler(async (_req, res) => {
    const result = await query(
      `SELECT id, user_id, hospital_name, license_number, status, created_at
       FROM public.hospital_staff_approvals
       ORDER BY created_at DESC`,
    );
    res.json({ applications: result.rows });
  }),
);

const submitChangeRequestSchema = z.object({
  employeeId: z.string().uuid(),
  proposedChanges: z.record(z.string().nullable()),
});

adminRouter.post(
  "/change-requests",
  requireAuth,
  asyncHandler(async (req: AuthenticatedRequest, res) => {
    const body = submitChangeRequestSchema.parse(req.body);
    const empRes = await query<{
      id: string;
      organization_id: string | null;
      full_name: string;
      phone: string | null;
      emergency_phone: string | null;
      office_phone: string | null;
      address: string | null;
      blood_group: string | null;
      date_of_birth: string | null;
    }>(
      `SELECT id, organization_id, full_name, phone, emergency_phone, office_phone, address, blood_group, date_of_birth
       FROM public.employees WHERE id = $1 AND deleted_at IS NULL LIMIT 1`,
      [body.employeeId],
    );
    const emp = empRes.rows[0];
    if (!emp) throw new HttpError(404, "Employee not found");

    const inserted = await query(
      `INSERT INTO public.profile_change_requests (
         employee_id, user_id, organization_id, status, proposed_changes, previous_values
       ) VALUES ($1, $2, $3, 'pending', $4::jsonb, $5::jsonb)
       RETURNING id, employee_id, status, proposed_changes, previous_values, created_at`,
      [
        emp.id,
        req.user!.id,
        emp.organization_id,
        JSON.stringify(body.proposedChanges),
        JSON.stringify({
          full_name: emp.full_name,
          phone: emp.phone,
          emergency_phone: emp.emergency_phone,
          office_phone: emp.office_phone,
          address: emp.address,
          blood_group: emp.blood_group,
          date_of_birth: emp.date_of_birth,
        }),
      ],
    );

    res.status(201).json({ request: inserted.rows[0] });
  }),
);

adminRouter.get(
  "/edit-grants",
  requireAuth,
  requireAdmin,
  asyncHandler(async (_req, res) => {
    const result = await query(
      `SELECT id, employee_id, granted_by, expires_at, created_at
       FROM public.edit_grants
       ORDER BY created_at DESC`,
    );
    res.json({ grants: result.rows });
  }),
);

const editGrantSchema = z.object({
  employeeId: z.string().uuid(),
  expiresAt: z.string().optional(),
});

adminRouter.post(
  "/edit-grants",
  requireAuth,
  requireAdmin,
  asyncHandler(async (req: AuthenticatedRequest, res) => {
    const body = editGrantSchema.parse(req.body);
    const expiresAt = body.expiresAt || new Date(Date.now() + 24 * 60 * 60 * 1000).toISOString();
    const inserted = await query(
      `INSERT INTO public.edit_grants (employee_id, granted_by, expires_at)
       VALUES ($1, $2, $3)
       RETURNING id, employee_id, granted_by, expires_at, created_at`,
      [body.employeeId, req.user!.id, expiresAt],
    );
    res.status(201).json({ grant: inserted.rows[0] });
  }),
);

adminRouter.delete(
  "/edit-grants/:id",
  requireAuth,
  requireAdmin,
  asyncHandler(async (req, res) => {
    await query(`DELETE FROM public.edit_grants WHERE id = $1`, [req.params.id]);
    res.json({ success: true });
  }),
);
