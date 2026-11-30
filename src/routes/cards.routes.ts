import { Router } from "express";
import { z } from "zod";
import { requireAdmin, requireAuth } from "../middleware/auth.js";
import { asyncHandler } from "../middleware/error.js";
import {
  createOrUpsertFamilyDependent,
  getActiveCardForEmployee,
  issueEmployeeQrToken,
  listFamilyDependents,
} from "../services/cards.service.js";

export const cardsRouter = Router();

const issueTokenSchema = z.object({
  employeeId: z.string().uuid(),
});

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
  photo_url: z.string().optional().nullable(),
  card_number: z.string().optional().nullable(),
  valid_until: z.string().optional().nullable(),
});

cardsRouter.get(
  "/employee/:employeeId",
  requireAuth,
  asyncHandler(async (req, res) => {
    const card = await getActiveCardForEmployee(String(req.params.employeeId));
    res.json({ card });
  }),
);

cardsRouter.post(
  "/issue-token",
  requireAuth,
  requireAdmin,
  asyncHandler(async (req, res) => {
    const { employeeId } = issueTokenSchema.parse(req.body);
    const result = await issueEmployeeQrToken(employeeId);
    res.status(201).json(result);
  }),
);

cardsRouter.get(
  "/family/:employeeOrUserId",
  requireAuth,
  asyncHandler(async (req, res) => {
    const familyMembers = await listFamilyDependents(String(req.params.employeeOrUserId));
    res.json({ familyMembers });
  }),
);

cardsRouter.post(
  "/family",
  requireAuth,
  asyncHandler(async (req, res) => {
    const body = familyMemberSchema.parse(req.body);
    const familyMember = await createOrUpsertFamilyDependent(body);
    res.status(201).json({ familyMember });
  }),
);
