import { Router } from "express";
import { z } from "zod";
import { query } from "../db/pool.js";
import { requireAdmin, requireAuth } from "../middleware/auth.js";
import { asyncHandler } from "../middleware/error.js";

export const medicalRouter = Router();

const profileSchema = z.object({
  blood_group: z.string().min(1),
  organ_donor: z.boolean().optional(),
  emergency_notes: z.string().optional().nullable(),
});

medicalRouter.put(
  "/:employeeId/profile",
  requireAuth,
  requireAdmin,
  asyncHandler(async (req, res) => {
    const { employeeId } = req.params;
    const { blood_group, organ_donor, emergency_notes } = profileSchema.parse(req.body);

    const existing = await query<{ id: string }>(
      `SELECT id FROM public.medical_profiles WHERE employee_id = $1 LIMIT 1`,
      [employeeId],
    );

    if (existing.rows[0]) {
      const updated = await query(
        `UPDATE public.medical_profiles
         SET blood_group = $1, organ_donor = COALESCE($2, organ_donor), emergency_notes = COALESCE($3, emergency_notes), updated_at = now()
         WHERE id = $4
         RETURNING id, employee_id, blood_group, organ_donor, emergency_notes`,
        [blood_group, organ_donor ?? null, emergency_notes ?? null, existing.rows[0].id],
      );
      res.json({ medicalProfile: updated.rows[0] });
      return;
    }

    const inserted = await query(
      `INSERT INTO public.medical_profiles (employee_id, blood_group, organ_donor, emergency_notes)
       VALUES ($1, $2, $3, $4)
       RETURNING id, employee_id, blood_group, organ_donor, emergency_notes`,
      [employeeId, blood_group, organ_donor ?? false, emergency_notes ?? null],
    );
    res.status(201).json({ medicalProfile: inserted.rows[0] });
  }),
);

const allergySchema = z.object({
  allergen: z.string().min(1),
  kind: z.string().default("food"),
  severity: z.string().default("moderate"),
  reaction_description: z.string().optional().nullable(),
});

medicalRouter.post(
  "/:employeeId/allergies",
  requireAuth,
  requireAdmin,
  asyncHandler(async (req, res) => {
    const { employeeId } = req.params;
    const body = allergySchema.parse(req.body);
    const inserted = await query(
      `INSERT INTO public.allergies (employee_id, allergen, kind, severity, reaction_description)
       VALUES ($1, $2, $3::public.allergy_kind, $4::public.severity_level, $5)
       RETURNING id, allergen, kind, severity, reaction_description`,
      [employeeId, body.allergen, body.kind, body.severity, body.reaction_description ?? null],
    );
    res.status(201).json({ allergy: inserted.rows[0] });
  }),
);

medicalRouter.delete(
  "/allergies/:id",
  requireAuth,
  requireAdmin,
  asyncHandler(async (req, res) => {
    await query(`UPDATE public.allergies SET deleted_at = now() WHERE id = $1`, [req.params.id]);
    res.json({ success: true });
  }),
);

const conditionSchema = z.object({
  condition_name: z.string().min(1),
  severity: z.string().default("moderate"),
  notes: z.string().optional().nullable(),
});

medicalRouter.post(
  "/:employeeId/conditions",
  requireAuth,
  requireAdmin,
  asyncHandler(async (req, res) => {
    const { employeeId } = req.params;
    const body = conditionSchema.parse(req.body);
    const inserted = await query(
      `INSERT INTO public.conditions (employee_id, condition_name, severity, notes)
       VALUES ($1, $2, $3::public.severity_level, $4)
       RETURNING id, condition_name, severity, notes`,
      [employeeId, body.condition_name, body.severity, body.notes ?? null],
    );
    res.status(201).json({ condition: inserted.rows[0] });
  }),
);

medicalRouter.delete(
  "/conditions/:id",
  requireAuth,
  requireAdmin,
  asyncHandler(async (req, res) => {
    await query(`UPDATE public.conditions SET deleted_at = now() WHERE id = $1`, [req.params.id]);
    res.json({ success: true });
  }),
);

const medicationSchema = z.object({
  name: z.string().min(1),
  dose: z.string().optional().nullable(),
  frequency: z.string().optional().nullable(),
});

medicalRouter.post(
  "/:employeeId/medications",
  requireAuth,
  requireAdmin,
  asyncHandler(async (req, res) => {
    const { employeeId } = req.params;
    const body = medicationSchema.parse(req.body);
    const inserted = await query(
      `INSERT INTO public.medications (employee_id, name, dose, frequency)
       VALUES ($1, $2, $3, $4)
       RETURNING id, name, dose, frequency`,
      [employeeId, body.name, body.dose ?? null, body.frequency ?? null],
    );
    res.status(201).json({ medication: inserted.rows[0] });
  }),
);

medicalRouter.delete(
  "/medications/:id",
  requireAuth,
  requireAdmin,
  asyncHandler(async (req, res) => {
    await query(`UPDATE public.medications SET deleted_at = now() WHERE id = $1`, [req.params.id]);
    res.json({ success: true });
  }),
);

const contactSchema = z.object({
  name: z.string().min(1),
  relation: z.string().default("Family"),
  phone: z.string().min(3),
  is_primary: z.boolean().default(false),
});

medicalRouter.post(
  "/:employeeId/emergency-contacts",
  requireAuth,
  requireAdmin,
  asyncHandler(async (req, res) => {
    const { employeeId } = req.params;
    const body = contactSchema.parse(req.body);
    const inserted = await query(
      `INSERT INTO public.emergency_contacts (employee_id, name, relation, phone, is_primary)
       VALUES ($1, $2, $3, $4, $5)
       RETURNING id, name, relation, phone, is_primary`,
      [employeeId, body.name, body.relation, body.phone, body.is_primary],
    );
    res.status(201).json({ contact: inserted.rows[0] });
  }),
);

medicalRouter.delete(
  "/emergency-contacts/:id",
  requireAuth,
  requireAdmin,
  asyncHandler(async (req, res) => {
    await query(`UPDATE public.emergency_contacts SET deleted_at = now() WHERE id = $1`, [
      req.params.id,
    ]);
    res.json({ success: true });
  }),
);
