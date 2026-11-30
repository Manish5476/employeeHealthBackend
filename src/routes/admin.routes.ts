import { Router } from "express";
import { z } from "zod";
import { requireAdmin, requireAuth, type AuthenticatedRequest } from "../middleware/auth.js";
import { asyncHandler } from "../middleware/error.js";
import {
  createEditGrant,
  deleteEditGrant,
  listEditGrants,
  listFieldVisibilitySettings,
  listHospitalQueue,
  listProfileChangeRequests,
  listStaffWithAccess,
  manageEmployeeLogin,
  provisionEmployeeLogin,
  reviewProfileChangeRequest,
  submitProfileChangeRequest,
  upsertFieldVisibilitySetting,
} from "../services/admin.service.js";

export const adminRouter = Router();

const provisionLoginSchema = z.object({
  employeeId: z.string().uuid(),
  email: z.string().email(),
  password: z.string().min(6),
  role: z.enum(["employee", "org_admin", "hr", "admin", "super_admin"]).default("employee"),
});

const manageLoginSchema = z.object({
  employeeId: z.string().uuid(),
  isActive: z.boolean().optional(),
  canSelfEdit: z.boolean().optional(),
  role: z.enum(["employee", "org_admin", "hr", "admin"]).optional(),
});

const reviewSchema = z.object({
  decision: z.enum(["approved", "rejected"]),
  reviewNotes: z.string().optional(),
});

const submitChangeRequestSchema = z.object({
  employeeId: z.string().uuid(),
  proposedChanges: z.record(z.string().nullable()),
});

const editGrantSchema = z.object({
  employeeId: z.string().uuid(),
  expiresAt: z.string().optional(),
});

const visibilitySchema = z.object({
  employeeId: z.string().uuid().optional().nullable(),
  fieldName: z.enum([
    "blood_group",
    "allergies",
    "conditions",
    "medications",
    "emergency_contacts",
    "department_designation",
    "family_members",
  ]),
  tier: z.enum(["public_emergency", "hr_only", "private"]).default("public_emergency"),
  isLockedByOrg: z.boolean().default(false),
});

adminRouter.get(
  "/staff",
  requireAuth,
  requireAdmin,
  asyncHandler(async (req: AuthenticatedRequest, res) => {
    const staff = await listStaffWithAccess(req.user!);
    res.json({ staff });
  }),
);

adminRouter.post(
  "/provision-login",
  requireAuth,
  requireAdmin,
  asyncHandler(async (req, res) => {
    const body = provisionLoginSchema.parse(req.body);
    const userId = await provisionEmployeeLogin(body);
    res.status(201).json({ success: true, userId });
  }),
);

adminRouter.patch(
  "/manage-login",
  requireAuth,
  requireAdmin,
  asyncHandler(async (req, res) => {
    const body = manageLoginSchema.parse(req.body);
    await manageEmployeeLogin(body);
    res.json({ success: true });
  }),
);

adminRouter.get(
  "/change-requests",
  requireAuth,
  requireAdmin,
  asyncHandler(async (_req, res) => {
    const requests = await listProfileChangeRequests();
    res.json({ requests });
  }),
);

adminRouter.post(
  "/change-requests",
  requireAuth,
  asyncHandler(async (req: AuthenticatedRequest, res) => {
    const body = submitChangeRequestSchema.parse(req.body);
    const request = await submitProfileChangeRequest(
      req.user!.id,
      body.employeeId,
      body.proposedChanges,
    );
    res.status(201).json({ request });
  }),
);

adminRouter.patch(
  "/change-requests/:id/review",
  requireAuth,
  requireAdmin,
  asyncHandler(async (req: AuthenticatedRequest, res) => {
    const { decision, reviewNotes } = reviewSchema.parse(req.body);
    await reviewProfileChangeRequest(String(req.params.id), req.user!.id, decision, reviewNotes);
    res.json({ success: true });
  }),
);

adminRouter.get(
  "/hospital-queue",
  requireAuth,
  requireAdmin,
  asyncHandler(async (_req, res) => {
    const applications = await listHospitalQueue();
    res.json({ applications });
  }),
);

adminRouter.get(
  "/edit-grants",
  requireAuth,
  requireAdmin,
  asyncHandler(async (_req, res) => {
    const grants = await listEditGrants();
    res.json({ grants });
  }),
);

adminRouter.post(
  "/edit-grants",
  requireAuth,
  requireAdmin,
  asyncHandler(async (req: AuthenticatedRequest, res) => {
    const body = editGrantSchema.parse(req.body);
    const grant = await createEditGrant(body.employeeId, req.user!.id, body.expiresAt);
    res.status(201).json({ grant });
  }),
);

adminRouter.delete(
  "/edit-grants/:id",
  requireAuth,
  requireAdmin,
  asyncHandler(async (req, res) => {
    await deleteEditGrant(String(req.params.id));
    res.json({ success: true });
  }),
);

adminRouter.get(
  "/visibility",
  requireAuth,
  requireAdmin,
  asyncHandler(async (req: AuthenticatedRequest, res) => {
    const settings = await listFieldVisibilitySettings(req.user!.organizationId);
    res.json({ settings });
  }),
);

adminRouter.put(
  "/visibility",
  requireAuth,
  requireAdmin,
  asyncHandler(async (req: AuthenticatedRequest, res) => {
    const body = visibilitySchema.parse(req.body);
    const setting = await upsertFieldVisibilitySetting({
      organizationId: req.user!.organizationId,
      employeeId: body.employeeId ?? null,
      fieldName: body.fieldName,
      tier: body.tier,
      isLockedByOrg: body.isLockedByOrg,
    });
    res.json({ setting });
  }),
);
