import { Router } from "express";
import bcrypt from "bcryptjs";
import { z } from "zod";
import { query } from "../db/pool.js";
import {
  requireAuth,
  signAuthToken,
  type AppRole,
  type AuthenticatedRequest,
} from "../middleware/auth.js";
import { asyncHandler, HttpError } from "../middleware/error.js";

export const authRouter = Router();

const loginSchema = z.object({
  email: z.string().email(),
  password: z.string().min(1),
});

interface AuthUserRow {
  id: string;
  email: string;
  encrypted_password: string | null;
}

interface RoleRow {
  role: AppRole;
  organization_id: string | null;
}

interface EmployeeAccessRow {
  id: string;
  full_name: string;
  employee_id: string;
  is_active: boolean;
  organization_id: string | null;
}

authRouter.post(
  "/login",
  asyncHandler(async (req, res) => {
    const { email, password } = loginSchema.parse(req.body);
    const normalizedEmail = email.trim().toLowerCase();

    const userRes = await query<AuthUserRow>(
      `SELECT id, email, encrypted_password
       FROM auth.users
       WHERE lower(email) = $1 AND deleted_at IS NULL
       LIMIT 1`,
      [normalizedEmail],
    );

    const authUser = userRes.rows[0];
    if (!authUser || !authUser.encrypted_password) {
      throw new HttpError(401, "Invalid email or password");
    }

    const passwordValid = await bcrypt.compare(password, authUser.encrypted_password);
    if (!passwordValid) {
      throw new HttpError(401, "Invalid email or password");
    }

    const roleRes = await query<RoleRow>(
      `SELECT role, organization_id
       FROM public.user_roles
       WHERE user_id = $1 AND deleted_at IS NULL
       ORDER BY created_at DESC
       LIMIT 1`,
      [authUser.id],
    );

    const empRes = await query<EmployeeAccessRow>(
      `SELECT id, full_name, employee_id, is_active, organization_id
       FROM public.employees
       WHERE user_id = $1 AND deleted_at IS NULL
       LIMIT 1`,
      [authUser.id],
    );

    const emp = empRes.rows[0];
    if (emp && !emp.is_active) {
      throw new HttpError(403, "Employee login access is currently blocked by administrator");
    }

    const role: AppRole = roleRes.rows[0]?.role ?? "employee";
    const organizationId = roleRes.rows[0]?.organization_id ?? emp?.organization_id ?? null;

    const token = signAuthToken({
      id: authUser.id,
      email: authUser.email,
      role,
      organizationId,
    });

    res.json({
      token,
      user: {
        id: authUser.id,
        email: authUser.email,
        role,
        organizationId,
        employee: emp ?? null,
      },
    });
  }),
);

authRouter.get(
  "/me",
  requireAuth,
  asyncHandler(async (req: AuthenticatedRequest, res) => {
    const user = req.user!;
    const empRes = await query<EmployeeAccessRow>(
      `SELECT id, full_name, employee_id, is_active, organization_id
       FROM public.employees
       WHERE user_id = $1 AND deleted_at IS NULL
       LIMIT 1`,
      [user.id],
    );

    res.json({
      user: {
        ...user,
        employee: empRes.rows[0] ?? null,
      },
    });
  }),
);

const changePasswordSchema = z.object({
  currentPassword: z.string().min(1),
  newPassword: z.string().min(8),
});

authRouter.post(
  "/change-password",
  requireAuth,
  asyncHandler(async (req: AuthenticatedRequest, res) => {
    const user = req.user!;
    const { currentPassword, newPassword } = changePasswordSchema.parse(req.body);

    const userRes = await query<AuthUserRow>(
      `SELECT id, email, encrypted_password FROM auth.users WHERE id = $1 LIMIT 1`,
      [user.id],
    );
    const authUser = userRes.rows[0];
    if (!authUser?.encrypted_password) {
      throw new HttpError(404, "User account not found");
    }

    const valid = await bcrypt.compare(currentPassword, authUser.encrypted_password);
    if (!valid) {
      throw new HttpError(401, "Current password is incorrect");
    }

    const hash = await bcrypt.hash(newPassword, 10);
    await query(
      `UPDATE auth.users SET encrypted_password = $1, updated_at = now() WHERE id = $2`,
      [hash, user.id],
    );

    res.json({ success: true });
  }),
);
