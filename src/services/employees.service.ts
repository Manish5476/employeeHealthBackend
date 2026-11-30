import { query, withTransaction } from "../db/pool.js";
import { isAdminRole, type AuthenticatedUser } from "../middleware/auth.js";
import { HttpError } from "../middleware/error.js";

export const EMPLOYEE_COLUMNS = `
  id, organization_id, user_id, employee_id, full_name, email,
  department, designation, phone, office_phone, emergency_phone,
  date_of_birth, blood_group, address, location, photo_url, is_active, can_self_edit, created_at, updated_at
`;

export interface EmployeeInput {
  full_name: string;
  email: string;
  employee_id: string;
  department?: string | null;
  designation?: string | null;
  date_of_birth?: string | null;
  blood_group?: string | null;
  phone?: string | null;
  emergency_phone?: string | null;
  office_phone?: string | null;
  address?: string | null;
  location?: string | null;
  photo_url?: string | null;
}

export async function listEmployees(
  user: AuthenticatedUser,
  opts: { page: number; pageSize: number; search: string; department: string },
) {
  const offset = (opts.page - 1) * opts.pageSize;
  const conditions: string[] = ["deleted_at IS NULL", "is_active = true"];
  const params: unknown[] = [];

  if (user.organizationId && user.role !== "super_admin") {
    params.push(user.organizationId);
    conditions.push(`organization_id = $${params.length}`);
  }
  if (!isAdminRole(user.role)) {
    params.push(user.id);
    conditions.push(`user_id = $${params.length}`);
  }
  if (opts.department && opts.department !== "all") {
    params.push(opts.department);
    conditions.push(`department = $${params.length}`);
  }
  if (opts.search) {
    params.push(`%${opts.search}%`);
    const idx = params.length;
    conditions.push(
      `(full_name ILIKE $${idx} OR employee_id ILIKE $${idx} OR department ILIKE $${idx} OR designation ILIKE $${idx} OR email ILIKE $${idx})`,
    );
  }

  const whereClause = conditions.join(" AND ");
  const countRes = await query<{ total: string }>(
    `SELECT count(*)::text AS total FROM public.employees WHERE ${whereClause}`,
    params,
  );

  const listParams = [...params, opts.pageSize, offset];
  const itemsRes = await query(
    `SELECT ${EMPLOYEE_COLUMNS}
     FROM public.employees
     WHERE ${whereClause}
     ORDER BY full_name ASC
     LIMIT $${listParams.length - 1} OFFSET $${listParams.length}`,
    listParams,
  );

  return {
    items: itemsRes.rows,
    total: Number(countRes.rows[0]?.total || 0),
    page: opts.page,
    pageSize: opts.pageSize,
  };
}

export async function listDepartments(user: AuthenticatedUser): Promise<string[]> {
  const params: unknown[] = [];
  let orgClause = "";
  if (user.organizationId && user.role !== "super_admin") {
    params.push(user.organizationId);
    orgClause = `AND organization_id = $${params.length}`;
  }

  const result = await query<{ department: string }>(
    `SELECT DISTINCT department
     FROM public.employees
     WHERE deleted_at IS NULL AND is_active = true AND department IS NOT NULL AND department <> '' ${orgClause}
     ORDER BY department ASC`,
    params,
  );

  return result.rows.map((r) => r.department);
}

export async function getEmployeeDetail(id: string, user: AuthenticatedUser) {
  const empRes = await query(
    `SELECT ${EMPLOYEE_COLUMNS} FROM public.employees WHERE id = $1 AND deleted_at IS NULL LIMIT 1`,
    [id],
  );
  const employee = empRes.rows[0];
  if (!employee) {
    throw new HttpError(404, "Employee not found");
  }
  if (!isAdminRole(user.role) && employee.user_id !== user.id) {
    throw new HttpError(403, "Access denied");
  }

  const [medRes, allergiesRes, conditionsRes, medsRes, contactsRes] = await Promise.all([
    query(
      `SELECT id, blood_group, organ_donor, emergency_notes, updated_at
       FROM public.medical_profiles WHERE employee_id = $1 LIMIT 1`,
      [id],
    ),
    query(
      `SELECT id, allergen, kind, severity, reaction_description, created_at
       FROM public.allergies WHERE employee_id = $1 AND deleted_at IS NULL ORDER BY created_at DESC`,
      [id],
    ),
    query(
      `SELECT id, condition_name, severity, diagnosed_on, notes, created_at
       FROM public.conditions WHERE employee_id = $1 AND deleted_at IS NULL ORDER BY created_at DESC`,
      [id],
    ),
    query(
      `SELECT id, name, dose, frequency, start_date, end_date, created_at
       FROM public.medications WHERE employee_id = $1 AND deleted_at IS NULL ORDER BY created_at DESC`,
      [id],
    ),
    query(
      `SELECT id, name, relation, phone, is_primary, created_at
       FROM public.emergency_contacts WHERE employee_id = $1 AND deleted_at IS NULL ORDER BY is_primary DESC`,
      [id],
    ),
  ]);

  return {
    employee,
    medicalProfile: medRes.rows[0] ?? null,
    allergies: allergiesRes.rows,
    conditions: conditionsRes.rows,
    medications: medsRes.rows,
    emergencyContacts: contactsRes.rows,
  };
}

export async function createEmployee(orgId: string | null, body: EmployeeInput) {
  const inserted = await query(
    `INSERT INTO public.employees (
       organization_id, full_name, email, employee_id, department, designation,
       date_of_birth, blood_group, phone, emergency_phone, office_phone, address, location, photo_url, is_active
     ) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,true)
     RETURNING ${EMPLOYEE_COLUMNS}`,
    [
      orgId,
      body.full_name.trim(),
      body.email.trim().toLowerCase(),
      body.employee_id.trim(),
      body.department || "General",
      body.designation || "Staff",
      body.date_of_birth || null,
      body.blood_group || null,
      body.phone || null,
      body.emergency_phone || null,
      body.office_phone || null,
      body.address || null,
      body.location || null,
      body.photo_url || null,
    ],
  );
  return inserted.rows[0];
}

export async function bulkImportEmployees(orgId: string | null, rows: EmployeeInput[]) {
  return withTransaction(async (client) => {
    let count = 0;
    for (const r of rows) {
      await client.query(
        `INSERT INTO public.employees (
           organization_id, full_name, email, employee_id, department, designation,
           date_of_birth, blood_group, phone, emergency_phone, office_phone, address, location, is_active
         ) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,true)`,
        [
          orgId,
          r.full_name.trim(),
          r.email.trim().toLowerCase(),
          r.employee_id.trim(),
          r.department || "General",
          r.designation || "Staff",
          r.date_of_birth || null,
          r.blood_group || null,
          r.phone || null,
          r.emergency_phone || null,
          r.office_phone || null,
          r.address || null,
          r.location || null,
        ],
      );
      count++;
    }
    return count;
  });
}

export async function updateEmployee(id: string, body: Partial<EmployeeInput>) {
  const updated = await query(
    `UPDATE public.employees
     SET
       full_name = COALESCE($1, full_name),
       email = COALESCE($2, email),
       employee_id = COALESCE($3, employee_id),
       department = COALESCE($4, department),
       designation = COALESCE($5, designation),
       date_of_birth = COALESCE($6, date_of_birth),
       blood_group = COALESCE($7, blood_group),
       phone = COALESCE($8, phone),
       emergency_phone = COALESCE($9, emergency_phone),
       office_phone = COALESCE($10, office_phone),
       address = COALESCE($11, address),
       location = COALESCE($12, location),
       photo_url = COALESCE($13, photo_url),
       updated_at = now()
     WHERE id = $14 AND deleted_at IS NULL
     RETURNING ${EMPLOYEE_COLUMNS}`,
    [
      body.full_name ?? null,
      body.email ? body.email.toLowerCase() : null,
      body.employee_id ?? null,
      body.department ?? null,
      body.designation ?? null,
      body.date_of_birth ?? null,
      body.blood_group ?? null,
      body.phone ?? null,
      body.emergency_phone ?? null,
      body.office_phone ?? null,
      body.address ?? null,
      body.location ?? null,
      body.photo_url ?? null,
      id,
    ],
  );

  if (!updated.rows[0]) {
    throw new HttpError(404, "Employee not found");
  }
  return updated.rows[0];
}

export async function softDeleteEmployee(id: string) {
  const deleted = await query(
    `UPDATE public.employees SET deleted_at = now(), is_active = false WHERE id = $1 AND deleted_at IS NULL RETURNING id`,
    [id],
  );
  if (!deleted.rows[0]) {
    throw new HttpError(404, "Employee not found");
  }
  return deleted.rows[0];
}
