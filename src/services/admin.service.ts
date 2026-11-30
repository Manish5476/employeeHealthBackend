import crypto from "node:crypto";
import bcrypt from "bcryptjs";
import { query, withTransaction } from "../db/pool.js";
import type { AuthenticatedUser } from "../middleware/auth.js";
import { HttpError } from "../middleware/error.js";

export async function listStaffWithAccess(user: AuthenticatedUser) {
  const params: unknown[] = [];
  let orgClause = "";
  if (user.organizationId && user.role !== "super_admin") {
    params.push(user.organizationId);
    orgClause = `AND e.organization_id = $${params.length}`;
  }

  const result = await query(
    `SELECT
       e.id, e.full_name, e.email, e.employee_id, e.department, e.designation,
       e.user_id, e.is_active, e.can_self_edit, e.organization_id,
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
  return result.rows;
}

export async function provisionEmployeeLogin(input: {
  employeeId: string;
  email: string;
  password: string;
  role: "employee" | "org_admin" | "hr" | "admin" | "super_admin";
}) {
  const passwordHash = await bcrypt.hash(input.password, 10);
  const normalizedEmail = input.email.trim().toLowerCase();

  return withTransaction(async (client) => {
    const empRes = await client.query<{
      id: string;
      user_id: string | null;
      organization_id: string | null;
      full_name: string;
    }>(
      `SELECT id, user_id, organization_id, full_name FROM public.employees WHERE id = $1 AND deleted_at IS NULL LIMIT 1`,
      [input.employeeId],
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
      [uid, emp.organization_id, input.role],
    );

    return uid;
  });
}

export async function manageEmployeeLogin(input: {
  employeeId: string;
  isActive?: boolean;
  canSelfEdit?: boolean;
  role?: "employee" | "org_admin" | "hr" | "admin";
}) {
  await withTransaction(async (client) => {
    const empRes = await client.query<{ id: string; user_id: string | null; organization_id: string | null }>(
      `SELECT id, user_id, organization_id FROM public.employees WHERE id = $1 LIMIT 1`,
      [input.employeeId],
    );
    const emp = empRes.rows[0];
    if (!emp) throw new HttpError(404, "Employee not found");

    if (typeof input.isActive === "boolean" || typeof input.canSelfEdit === "boolean") {
      await client.query(
        `UPDATE public.employees
         SET is_active = COALESCE($1, is_active),
             can_self_edit = COALESCE($2, can_self_edit),
             updated_at = now()
         WHERE id = $3`,
        [input.isActive ?? null, input.canSelfEdit ?? null, emp.id],
      );
    }

    if (input.role && emp.user_id) {
      await client.query(`DELETE FROM public.user_roles WHERE user_id = $1`, [emp.user_id]);
      await client.query(
        `INSERT INTO public.user_roles (user_id, organization_id, role)
         VALUES ($1, $2, $3::public.app_role)`,
        [emp.user_id, emp.organization_id, input.role],
      );
    }
  });
}

export async function listProfileChangeRequests() {
  const result = await query(
    `SELECT id, employee_id, user_id, organization_id, status, proposed_changes, previous_values, review_notes, created_at, reviewed_at
     FROM public.profile_change_requests
     ORDER BY created_at DESC`,
  );
  return result.rows;
}

export async function submitProfileChangeRequest(
  callerUserId: string,
  employeeId: string,
  proposedChanges: Record<string, string | null>,
) {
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
    [employeeId],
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
      callerUserId,
      emp.organization_id,
      JSON.stringify(proposedChanges),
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
  return inserted.rows[0];
}

export async function reviewProfileChangeRequest(
  requestId: string,
  reviewerId: string,
  decision: "approved" | "rejected",
  reviewNotes?: string,
) {
  await withTransaction(async (client) => {
    const reqRes = await client.query<{
      id: string;
      employee_id: string;
      proposed_changes: Record<string, string | null>;
    }>(
      `SELECT id, employee_id, proposed_changes FROM public.profile_change_requests WHERE id = $1 LIMIT 1`,
      [requestId],
    );
    const changeReq = reqRes.rows[0];
    if (!changeReq) throw new HttpError(404, "Change request not found");

    await client.query(
      `UPDATE public.profile_change_requests
       SET status = $1, review_notes = $2, reviewed_by = $3, reviewed_at = now()
       WHERE id = $4`,
      [decision, reviewNotes ?? null, reviewerId, requestId],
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
          `UPDATE public.medical_profiles SET blood_group = $1, updated_at = now() WHERE employee_id = $2`,
          [p.blood_group, changeReq.employee_id],
        );
      }
    }
  });
}

export async function listHospitalQueue() {
  const result = await query(
    `SELECT id, user_id, hospital_name, license_number, status, created_at
     FROM public.hospital_staff_approvals
     ORDER BY created_at DESC`,
  );
  return result.rows;
}

export async function listEditGrants() {
  const result = await query(
    `SELECT id, employee_id, granted_by, expires_at, created_at
     FROM public.edit_grants
     ORDER BY created_at DESC`,
  );
  return result.rows;
}

export async function createEditGrant(employeeId: string, grantedBy: string, expiresAt?: string) {
  const expiry = expiresAt || new Date(Date.now() + 24 * 60 * 60 * 1000).toISOString();
  const inserted = await query(
    `INSERT INTO public.edit_grants (employee_id, granted_by, expires_at)
     VALUES ($1, $2, $3)
     RETURNING id, employee_id, granted_by, expires_at, created_at`,
    [employeeId, grantedBy, expiry],
  );
  return inserted.rows[0];
}

export async function deleteEditGrant(id: string) {
  await query(`DELETE FROM public.edit_grants WHERE id = $1`, [id]);
}

export async function listFieldVisibilitySettings(organizationId: string | null) {
  const params = organizationId ? [organizationId] : [];
  const where = organizationId ? "WHERE organization_id = $1" : "";
  const result = await query(
    `SELECT id, organization_id, employee_id, field_name, tier, is_locked_by_org, updated_at
     FROM public.field_visibility_settings ${where}
     ORDER BY field_name ASC`,
    params,
  );
  return result.rows;
}

export async function upsertFieldVisibilitySetting(input: {
  organizationId: string | null;
  employeeId?: string | null;
  fieldName: string;
  tier: string;
  isLockedByOrg: boolean;
}) {
  const existing = await query<{ id: string }>(
    `SELECT id FROM public.field_visibility_settings
     WHERE organization_id IS NOT DISTINCT FROM $1
       AND employee_id IS NOT DISTINCT FROM $2
       AND field_name = $3
     LIMIT 1`,
    [input.organizationId, input.employeeId ?? null, input.fieldName],
  );

  if (existing.rows[0]) {
    const updated = await query(
      `UPDATE public.field_visibility_settings
       SET tier = $1, is_locked_by_org = $2, updated_at = now()
       WHERE id = $3
       RETURNING id, organization_id, employee_id, field_name, tier, is_locked_by_org, updated_at`,
      [input.tier, input.isLockedByOrg, existing.rows[0].id],
    );
    return updated.rows[0];
  }

  const inserted = await query(
    `INSERT INTO public.field_visibility_settings (organization_id, employee_id, field_name, tier, is_locked_by_org)
     VALUES ($1, $2, $3, $4, $5)
     RETURNING id, organization_id, employee_id, field_name, tier, is_locked_by_org, updated_at`,
    [input.organizationId, input.employeeId ?? null, input.fieldName, input.tier, input.isLockedByOrg],
  );
  return inserted.rows[0];
}
