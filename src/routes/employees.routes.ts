import { Router } from "express";
import { z } from "zod";
import { query, withTransaction } from "../db/pool.js";
import {
  isAdminRole,
  requireAdmin,
  requireAuth,
  type AuthenticatedRequest,
} from "../middleware/auth.js";
import { asyncHandler, HttpError } from "../middleware/error.js";

export const employeesRouter = Router();

const EMPLOYEE_COLUMNS = `
  id, organization_id, user_id, employee_id, full_name, email,
  department, designation, phone, office_phone, emergency_phone,
  date_of_birth, blood_group, address, location, is_active, created_at, updated_at
`;

const createEmployeeSchema = z.object({
  full_name: z.string().min(1),
  email: z.string().email(),
  employee_id: z.string().min(1),
  department: z.string().optional().nullable(),
  designation: z.string().optional().nullable(),
  date_of_birth: z.string().optional().nullable(),
  blood_group: z.string().optional().nullable(),
  phone: z.string().optional().nullable(),
  emergency_phone: z.string().optional().nullable(),
  office_phone: z.string().optional().nullable(),
  address: z.string().optional().nullable(),
  location: z.string().optional().nullable(),
});

employeesRouter.get(
  "/",
  requireAuth,
  asyncHandler(async (req: AuthenticatedRequest, res) => {
    const user = req.user!;
    const page = Math.max(1, Number(req.query.page || 1));
    const pageSize = Math.min(100, Math.max(1, Number(req.query.pageSize || 25)));
    const offset = (page - 1) * pageSize;
    const search = typeof req.query.search === "string" ? req.query.search.trim() : "";
    const department = typeof req.query.department === "string" ? req.query.department.trim() : "";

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
    if (department && department !== "all") {
      params.push(department);
      conditions.push(`department = $${params.length}`);
    }
    if (search) {
      params.push(`%${search}%`);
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

    const listParams = [...params, pageSize, offset];
    const itemsRes = await query(
      `SELECT ${EMPLOYEE_COLUMNS}
       FROM public.employees
       WHERE ${whereClause}
       ORDER BY full_name ASC
       LIMIT $${listParams.length - 1} OFFSET $${listParams.length}`,
      listParams,
    );

    res.json({
      items: itemsRes.rows,
      total: Number(countRes.rows[0]?.total || 0),
      page,
      pageSize,
    });
  }),
);

employeesRouter.get(
  "/departments",
  requireAuth,
  asyncHandler(async (req: AuthenticatedRequest, res) => {
    const user = req.user!;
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

    res.json({ departments: result.rows.map((r) => r.department) });
  }),
);

employeesRouter.get(
  "/:id",
  requireAuth,
  asyncHandler(async (req: AuthenticatedRequest, res) => {
    const { id } = req.params;
    const empRes = await query(
      `SELECT ${EMPLOYEE_COLUMNS} FROM public.employees WHERE id = $1 AND deleted_at IS NULL LIMIT 1`,
      [id],
    );
    const employee = empRes.rows[0];
    if (!employee) {
      throw new HttpError(404, "Employee not found");
    }

    const user = req.user!;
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

    res.json({
      employee,
      medicalProfile: medRes.rows[0] ?? null,
      allergies: allergiesRes.rows,
      conditions: conditionsRes.rows,
      medications: medsRes.rows,
      emergencyContacts: contactsRes.rows,
    });
  }),
);

employeesRouter.post(
  "/",
  requireAuth,
  requireAdmin,
  asyncHandler(async (req: AuthenticatedRequest, res) => {
    const body = createEmployeeSchema.parse(req.body);
    const orgId = req.user!.organizationId;

    const inserted = await query(
      `INSERT INTO public.employees (
         organization_id, full_name, email, employee_id, department, designation,
         date_of_birth, blood_group, phone, emergency_phone, office_phone, address, location, is_active
       ) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,true)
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
      ],
    );

    res.status(201).json({ employee: inserted.rows[0] });
  }),
);

const bulkImportSchema = z.object({
  rows: z.array(createEmployeeSchema).min(1).max(2000),
});

employeesRouter.post(
  "/bulk-import",
  requireAuth,
  requireAdmin,
  asyncHandler(async (req: AuthenticatedRequest, res) => {
    const { rows } = bulkImportSchema.parse(req.body);
    const orgId = req.user!.organizationId;

    const importedCount = await withTransaction(async (client) => {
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

    res.status(201).json({ importedCount });
  }),
);

employeesRouter.patch(
  "/:id",
  requireAuth,
  requireAdmin,
  asyncHandler(async (req, res) => {
    const body = createEmployeeSchema.partial().parse(req.body);
    const { id } = req.params;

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
         updated_at = now()
       WHERE id = $13 AND deleted_at IS NULL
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
        id,
      ],
    );

    if (!updated.rows[0]) {
      throw new HttpError(404, "Employee not found");
    }

    res.json({ employee: updated.rows[0] });
  }),
);

employeesRouter.delete(
  "/:id",
  requireAuth,
  requireAdmin,
  asyncHandler(async (req, res) => {
    const { id } = req.params;
    const deleted = await query(
      `UPDATE public.employees SET deleted_at = now(), is_active = false WHERE id = $1 AND deleted_at IS NULL RETURNING id`,
      [id],
    );
    if (!deleted.rows[0]) {
      throw new HttpError(404, "Employee not found");
    }
    res.json({ success: true, id });
  }),
);
