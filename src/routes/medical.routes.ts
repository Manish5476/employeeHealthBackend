import { Router } from "express";
import { z } from "zod";
import { requireAdmin, requireAuth } from "../middleware/auth.js";
import { asyncHandler } from "../middleware/error.js";
import {
  addAllergy,
  addCondition,
  addEmergencyContact,
  addMedication,
  softDeleteMedicalRecord,
  upsertMedicalProfile,
} from "../services/medical.service.js";

export const medicalRouter = Router();

const profileSchema = z.object({
  blood_group: z.string().min(1),
  organ_donor: z.boolean().optional(),
  emergency_notes: z.string().optional().nullable(),
});

const allergySchema = z.object({
  allergen: z.string().min(1),
  kind: z.string().default("food"),
  severity: z.string().default("moderate"),
  reaction_description: z.string().optional().nullable(),
});

const conditionSchema = z.object({
  condition_name: z.string().min(1),
  severity: z.string().default("moderate"),
  notes: z.string().optional().nullable(),
});

const medicationSchema = z.object({
  name: z.string().min(1),
  dose: z.string().optional().nullable(),
  frequency: z.string().optional().nullable(),
});

const contactSchema = z.object({
  name: z.string().min(1),
  relation: z.string().default("Family"),
  phone: z.string().min(3),
  is_primary: z.boolean().default(false),
});

medicalRouter.put(
  "/:employeeId/profile",
  requireAuth,
  requireAdmin,
  asyncHandler(async (req, res) => {
    const body = profileSchema.parse(req.body);
    const result = await upsertMedicalProfile(String(req.params.employeeId), body);
    res.status(result.created ? 201 : 200).json({ medicalProfile: result.medicalProfile });
  }),
);

medicalRouter.post(
  "/:employeeId/allergies",
  requireAuth,
  requireAdmin,
  asyncHandler(async (req, res) => {
    const body = allergySchema.parse(req.body);
    const allergy = await addAllergy(String(req.params.employeeId), body);
    res.status(201).json({ allergy });
  }),
);

medicalRouter.delete(
  "/allergies/:id",
  requireAuth,
  requireAdmin,
  asyncHandler(async (req, res) => {
    await softDeleteMedicalRecord("allergies", String(req.params.id));
    res.json({ success: true });
  }),
);

medicalRouter.post(
  "/:employeeId/conditions",
  requireAuth,
  requireAdmin,
  asyncHandler(async (req, res) => {
    const body = conditionSchema.parse(req.body);
    const condition = await addCondition(String(req.params.employeeId), body);
    res.status(201).json({ condition });
  }),
);

medicalRouter.delete(
  "/conditions/:id",
  requireAuth,
  requireAdmin,
  asyncHandler(async (req, res) => {
    await softDeleteMedicalRecord("conditions", String(req.params.id));
    res.json({ success: true });
  }),
);

medicalRouter.post(
  "/:employeeId/medications",
  requireAuth,
  requireAdmin,
  asyncHandler(async (req, res) => {
    const body = medicationSchema.parse(req.body);
    const medication = await addMedication(String(req.params.employeeId), body);
    res.status(201).json({ medication });
  }),
);

medicalRouter.delete(
  "/medications/:id",
  requireAuth,
  requireAdmin,
  asyncHandler(async (req, res) => {
    await softDeleteMedicalRecord("medications", String(req.params.id));
    res.json({ success: true });
  }),
);

medicalRouter.post(
  "/:employeeId/emergency-contacts",
  requireAuth,
  requireAdmin,
  asyncHandler(async (req, res) => {
    const body = contactSchema.parse(req.body);
    const contact = await addEmergencyContact(String(req.params.employeeId), body);
    res.status(201).json({ contact });
  }),
);

medicalRouter.delete(
  "/emergency-contacts/:id",
  requireAuth,
  requireAdmin,
  asyncHandler(async (req, res) => {
    await softDeleteMedicalRecord("emergency_contacts", String(req.params.id));
    res.json({ success: true });
  }),
);
