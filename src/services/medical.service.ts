import { query } from "../db/pool.js";

export async function upsertMedicalProfile(
  employeeId: string,
  input: { blood_group: string; organ_donor?: boolean; emergency_notes?: string | null },
) {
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
      [input.blood_group, input.organ_donor ?? null, input.emergency_notes ?? null, existing.rows[0].id],
    );
    return { created: false, medicalProfile: updated.rows[0] };
  }

  const inserted = await query(
    `INSERT INTO public.medical_profiles (employee_id, blood_group, organ_donor, emergency_notes)
     VALUES ($1, $2, $3, $4)
     RETURNING id, employee_id, blood_group, organ_donor, emergency_notes`,
    [employeeId, input.blood_group, input.organ_donor ?? false, input.emergency_notes ?? null],
  );
  return { created: true, medicalProfile: inserted.rows[0] };
}

export async function addAllergy(
  employeeId: string,
  input: { allergen: string; kind: string; severity: string; reaction_description?: string | null },
) {
  const res = await query(
    `INSERT INTO public.allergies (employee_id, allergen, kind, severity, reaction_description)
     VALUES ($1, $2, $3::public.allergy_kind, $4::public.severity_level, $5)
     RETURNING id, allergen, kind, severity, reaction_description`,
    [employeeId, input.allergen, input.kind, input.severity, input.reaction_description ?? null],
  );
  return res.rows[0];
}

export async function addCondition(
  employeeId: string,
  input: { condition_name: string; severity: string; notes?: string | null },
) {
  const res = await query(
    `INSERT INTO public.conditions (employee_id, condition_name, severity, notes)
     VALUES ($1, $2, $3::public.severity_level, $4)
     RETURNING id, condition_name, severity, notes`,
    [employeeId, input.condition_name, input.severity, input.notes ?? null],
  );
  return res.rows[0];
}

export async function addMedication(
  employeeId: string,
  input: { name: string; dose?: string | null; frequency?: string | null },
) {
  const res = await query(
    `INSERT INTO public.medications (employee_id, name, dose, frequency)
     VALUES ($1, $2, $3, $4)
     RETURNING id, name, dose, frequency`,
    [employeeId, input.name, input.dose ?? null, input.frequency ?? null],
  );
  return res.rows[0];
}

export async function addEmergencyContact(
  employeeId: string,
  input: { name: string; relation: string; phone: string; is_primary: boolean },
) {
  const res = await query(
    `INSERT INTO public.emergency_contacts (employee_id, name, relation, phone, is_primary)
     VALUES ($1, $2, $3, $4, $5)
     RETURNING id, name, relation, phone, is_primary`,
    [employeeId, input.name, input.relation, input.phone, input.is_primary],
  );
  return res.rows[0];
}

export async function softDeleteMedicalRecord(
  table: "allergies" | "conditions" | "medications" | "emergency_contacts",
  id: string,
) {
  await query(`UPDATE public.${table} SET deleted_at = now() WHERE id = $1`, [id]);
}
