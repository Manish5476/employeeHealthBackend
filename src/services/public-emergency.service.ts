import crypto from "node:crypto";
import { query } from "../db/pool.js";
import { HttpError } from "../middleware/error.js";

interface EmergencyEmpRow {
  id: string;
  user_id: string | null;
  organization_id: string | null;
  employee_id: string;
  full_name: string;
  department: string | null;
  designation: string | null;
  blood_group: string | null;
  phone: string | null;
  emergency_phone: string | null;
  office_phone: string | null;
  photo_url: string | null;
}

interface VisibilitySettingRow {
  field_name: string;
  tier: string;
  is_locked_by_org: boolean;
}

export async function resolveEmergencyDossier(
  tokenOrCode: string,
  meta: { ip: string | null; userAgent: string | null; dependentCode?: string | null },
) {
  const raw = tokenOrCode.trim();
  if (!raw) {
    throw new HttpError(400, "Missing emergency token or employee code");
  }

  const tokenHash = crypto.createHash("sha256").update(raw).digest("hex");

  const tokenRes = await query<{ id: string; owner_user_id: string }>(
    `SELECT id, owner_user_id FROM public.qr_tokens
     WHERE token_hash = $1 AND status = 'active' LIMIT 1`,
    [tokenHash],
  );

  let emp: EmergencyEmpRow | undefined;
  const qrTokenId = tokenRes.rows[0]?.id ?? null;

  if (tokenRes.rows[0]) {
    const empByUser = await query<EmergencyEmpRow>(
      `SELECT id, user_id, organization_id, employee_id, full_name, department, designation,
              blood_group, phone, emergency_phone, office_phone, photo_url
       FROM public.employees WHERE user_id = $1 AND deleted_at IS NULL LIMIT 1`,
      [tokenRes.rows[0].owner_user_id],
    );
    emp = empByUser.rows[0];
  }

  if (!emp) {
    const empByCode = await query<EmergencyEmpRow>(
      `SELECT id, user_id, organization_id, employee_id, full_name, department, designation,
              blood_group, phone, emergency_phone, office_phone, photo_url
       FROM public.employees
       WHERE (lower(employee_id) = lower($1) OR id::text = $1) AND deleted_at IS NULL
       LIMIT 1`,
      [raw],
    );
    emp = empByCode.rows[0];
  }

  if (!emp) {
    throw new HttpError(404, "No active emergency health profile found for this QR code");
  }

  if (emp.user_id) {
    const consentRes = await query<{ status: string }>(
      `SELECT status FROM public.consents WHERE user_id = $1 ORDER BY updated_at DESC LIMIT 1`,
      [emp.user_id],
    );
    const consentStatus = consentRes.rows[0]?.status;
    if (consentStatus === "withdrawn" || consentStatus === "revoked") {
      await query(
        `INSERT INTO public.qr_access_logs (qr_token_id, owner_user_id, organization_id, access_granted, request_ip, device_info, reason)
         VALUES ($1, $2, $3, false, $4, $5, 'Consent withdrawn by employee')`,
        [qrTokenId, emp.user_id, emp.organization_id, meta.ip, meta.userAgent],
      );
      throw new HttpError(403, "Emergency profile access withdrawn by cardholder");
    }
  }

  // Load org-level + employee-level public QR screen visibility settings
  const visMap: Record<string, boolean> = {
    blood_group: true,
    allergies: true,
    conditions: true,
    medications: true,
    emergency_contacts: true,
    department_designation: true,
    family_members: true,
  };

  try {
    const visRes = await query<VisibilitySettingRow>(
      `SELECT field_name, tier, is_locked_by_org
       FROM public.field_visibility_settings
       WHERE organization_id = $1 AND (employee_id IS NULL OR employee_id = $2)`,
      [emp.organization_id, emp.id],
    );
    for (const row of visRes.rows) {
      if (row.field_name in visMap) {
        const allowed = row.tier === "public_emergency" && !row.is_locked_by_org;
        visMap[row.field_name] = Boolean(visMap[row.field_name]) && allowed;
      }
    }
  } catch {
    // Default all visible if table is absent
  }

  const [medRes, allergiesRes, conditionsRes, medsRes, contactsRes, familyRes] = await Promise.all([
    query<{ blood_group: string | null; organ_donor: boolean; emergency_notes: string | null }>(
      `SELECT blood_group, organ_donor, emergency_notes FROM public.medical_profiles WHERE employee_id = $1 LIMIT 1`,
      [emp.id],
    ),
    query(
      `SELECT allergen, kind, severity, reaction_description FROM public.allergies WHERE employee_id = $1 AND deleted_at IS NULL`,
      [emp.id],
    ),
    query(
      `SELECT condition_name, severity, notes FROM public.conditions WHERE employee_id = $1 AND deleted_at IS NULL`,
      [emp.id],
    ),
    query(
      `SELECT name, dose, frequency FROM public.medications WHERE employee_id = $1 AND deleted_at IS NULL`,
      [emp.id],
    ),
    query(
      `SELECT name, relation, phone, is_primary FROM public.emergency_contacts WHERE employee_id = $1 AND deleted_at IS NULL ORDER BY is_primary DESC`,
      [emp.id],
    ),
    query<{
      id: string;
      dependent_code: string | null;
      full_name: string;
      relation: string;
      blood_group: string | null;
      date_of_birth: string | null;
      medical_notes: string | null;
      phone: string | null;
      photo_url: string | null;
      card_number: string | null;
      valid_until: string | null;
    }>(
      `SELECT id, dependent_code, full_name, relation, blood_group, date_of_birth, medical_notes, phone, photo_url, card_number, valid_until
       FROM public.family_members
       WHERE (employee_id = $1 OR ($2::uuid IS NOT NULL AND user_id = $2)) AND deleted_at IS NULL
       ORDER BY created_at ASC`,
      [emp.id, emp.user_id],
    ),
  ]);

  await query(
    `INSERT INTO public.qr_access_logs (qr_token_id, owner_user_id, organization_id, access_granted, request_ip, device_info, reason)
     VALUES ($1, $2, $3, true, $4, $5, 'Public Emergency Scan')`,
    [qrTokenId, emp.user_id, emp.organization_id, meta.ip, meta.userAgent],
  );

  // If a specific dependent QR code was scanned, isolate that dependent's record
  const depFilter = meta.dependentCode?.trim().toLowerCase();
  const matchedDependent = depFilter
    ? familyRes.rows.find(
        (f) =>
          f.dependent_code?.toLowerCase() === depFilter ||
          f.dependent_code?.toLowerCase().endsWith(`-${depFilter}`) ||
          f.id.toLowerCase() === depFilter,
      ) ?? null
    : null;

  const med = medRes.rows[0];
  return {
    full_name: emp.full_name,
    employee_id: emp.employee_id,
    photo_url: emp.photo_url ?? null,
    department: visMap.department_designation ? emp.department : null,
    designation: visMap.department_designation ? emp.designation : null,
    blood_group: visMap.blood_group ? med?.blood_group || emp.blood_group || "O+" : null,
    organ_donor: med?.organ_donor ?? false,
    emergency_notes: med?.emergency_notes ?? null,
    emergency_phone: visMap.emergency_contacts ? emp.emergency_phone ?? null : null,
    office_phone: emp.office_phone ?? null,
    allergies: visMap.allergies ? allergiesRes.rows : [],
    conditions: visMap.conditions ? conditionsRes.rows : [],
    medications: visMap.medications ? medsRes.rows : [],
    emergency_contacts: visMap.emergency_contacts ? contactsRes.rows : [],
    family_members: visMap.family_members ? familyRes.rows : [],
    matched_dependent: matchedDependent,
    visibility: visMap,
  };
}
