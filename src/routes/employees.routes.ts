import { Router } from "express";
import { z } from "zod";
import { requireAdmin, requireAuth, type AuthenticatedRequest } from "../middleware/auth.js";
import { asyncHandler } from "../middleware/error.js";
import {
  bulkImportEmployees,
  createEmployee,
  getEmployeeDetail,
  listDepartments,
  listEmployees,
  softDeleteEmployee,
  updateEmployee,
} from "../services/employees.service.js";

export const employeesRouter = Router();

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
  photo_url: z.string().optional().nullable(),
});

const bulkImportSchema = z.object({
  rows: z.array(createEmployeeSchema).min(1).max(2000),
});

employeesRouter.get(
  "/",
  requireAuth,
  asyncHandler(async (req: AuthenticatedRequest, res) => {
    const page = Math.max(1, Number(req.query.page || 1));
    const pageSize = Math.min(100, Math.max(1, Number(req.query.pageSize || 25)));
    const search = typeof req.query.search === "string" ? req.query.search.trim() : "";
    const department = typeof req.query.department === "string" ? req.query.department.trim() : "";

    const result = await listEmployees(req.user!, { page, pageSize, search, department });
    res.json(result);
  }),
);

employeesRouter.get(
  "/departments",
  requireAuth,
  asyncHandler(async (req: AuthenticatedRequest, res) => {
    const departments = await listDepartments(req.user!);
    res.json({ departments });
  }),
);

employeesRouter.get(
  "/:id",
  requireAuth,
  asyncHandler(async (req: AuthenticatedRequest, res) => {
    const id = String(req.params.id);
    const detail = await getEmployeeDetail(id, req.user!);
    res.json(detail);
  }),
);

employeesRouter.post(
  "/",
  requireAuth,
  requireAdmin,
  asyncHandler(async (req: AuthenticatedRequest, res) => {
    const body = createEmployeeSchema.parse(req.body);
    const employee = await createEmployee(req.user!.organizationId, body);
    res.status(201).json({ employee });
  }),
);

employeesRouter.post(
  "/bulk-import",
  requireAuth,
  requireAdmin,
  asyncHandler(async (req: AuthenticatedRequest, res) => {
    const { rows } = bulkImportSchema.parse(req.body);
    const importedCount = await bulkImportEmployees(req.user!.organizationId, rows);
    res.status(201).json({ importedCount });
  }),
);

employeesRouter.patch(
  "/:id",
  requireAuth,
  requireAdmin,
  asyncHandler(async (req, res) => {
    const body = createEmployeeSchema.partial().parse(req.body);
    const employee = await updateEmployee(String(req.params.id), body);
    res.json({ employee });
  }),
);

employeesRouter.delete(
  "/:id",
  requireAuth,
  requireAdmin,
  asyncHandler(async (req, res) => {
    const id = String(req.params.id);
    await softDeleteEmployee(id);
    res.json({ success: true, id });
  }),
);
