import crypto from "node:crypto";
import { Router } from "express";
import { query } from "../db/pool.js";
import { asyncHandler, HttpError } from "../middleware/error.js";

export const publicEmergencyRouter = Router();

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
}

publicEmergencyRouter.get(
  "/:tokenOrCode",
  asyncHandler(async (req, res) => {
    const rawParam = req.params.tokenOrCode;
    const raw = (Array.isArray(rawParam) ? rawParam[0] ?? "" : rawParam || "").trim();
    if (!raw) {
      throw new HttpError(400, "Missing emergency token or employee code");
    }

    const tokenHash = crypto.createHash("sha256").update(raw).digest("hex");

    // 1. Try matching active qr_tokens hash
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
                blood_group, phone, emergency_phone, office_phone
         FROM public.employees WHERE user_id = $1 AND deleted_at IS NULL LIMIT 1`,
        [tokenRes.rows[0].owner_user_id],
      );
      emp = empByUser.rows[0];
    }

    // 2. Fallback: match by employee_id code or UUID
    if (!emp) {
      const empByCode = await query<EmergencyEmpRow>(
        `SELECT id, user_id, organization_id, employee_id, full_name, department, designation,
                blood_group, phone, emergency_phone, office_phone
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

    // 3. Check DPDP consent if user_id is linked
    if (emp.user_id) {
      const consentRes = await query<{ status: string }>(
        `SELECT status FROM public.consents
         WHERE user_id = $1 ORDER BY updated_at DESC LIMIT 1`,
        [emp.user_id],
      );
      const consentStatus = consentRes.rows[0]?.status;
      if (consentStatus === "withdrawn" || consentStatus === "revoked") {
        await query(
          `INSERT INTO public.qr_access_logs (qr_token_id, owner_user_id, organization_id, access_granted, request_ip, device_info, reason)
           VALUES ($1, $2, $3, false, $4, $5, 'Consent withdrawn by employee')`,
          [qrTokenId, emp.user_id, emp.organization_id, req.ip || null, req.headers["user-agent"] || null],
        );
        throw new HttpError(403, "Emergency profile access withdrawn by cardholder");
      }
    }

    // 4. Load medical dossier + family dependents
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
      query(
        `SELECT id, dependent_code, full_name, relation, blood_group, date_of_birth, medical_notes, phone, card_number, valid_until
         FROM public.family_members
         WHERE (employee_id = $1 OR ($2::uuid IS NOT NULL AND user_id = $2)) AND deleted_at IS NULL
         ORDER BY created_at ASC`,
        [emp.id, emp.user_id],
      ),
    ]);

    // 5. Log QR access
    await query(
      `INSERT INTO public.qr_access_logs (qr_token_id, owner_user_id, organization_id, access_granted, request_ip, device_info, reason)
       VALUES ($1, $2, $3, true, $4, $5, 'Public Emergency Scan')`,
      [qrTokenId, emp.user_id, emp.organization_id, req.ip || null, req.headers["user-agent"] || null],
    );

    const med = medRes.rows[0];
    res.json({
      full_name: emp.full_name,
      employee_id: emp.employee_id,
      department: emp.department,
      designation: emp.designation,
      blood_group: med?.blood_group || emp.blood_group || "O+",
      organ_donor: med?.organ_donor ?? false,
      emergency_notes: med?.emergency_notes ?? null,
      emergency_phone: emp.emergency_phone ?? null,
      office_phone: emp.office_phone ?? null,
      allergies: allergiesRes.rows,
      conditions: conditionsRes.rows,
      medications: medsRes.rows,
      emergency_contacts: contactsRes.rows,
      family_members: familyRes.rows,
    });
  }),
);
