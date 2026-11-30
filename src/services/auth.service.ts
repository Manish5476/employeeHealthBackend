import bcrypt from "bcryptjs";
import { query } from "../db/pool.js";
import { signAuthToken, type AppRole, type AuthenticatedUser } from "../middleware/auth.js";
import { HttpError } from "../middleware/error.js";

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

export async function loginWithPassword(email: string, password: string) {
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

  const [roleRes, empRes] = await Promise.all([
    query<RoleRow>(
      `SELECT role, organization_id
       FROM public.user_roles
       WHERE user_id = $1 AND deleted_at IS NULL
       ORDER BY created_at DESC
       LIMIT 1`,
      [authUser.id],
    ),
    query<EmployeeAccessRow>(
      `SELECT id, full_name, employee_id, is_active, organization_id
       FROM public.employees
       WHERE user_id = $1 AND deleted_at IS NULL
       LIMIT 1`,
      [authUser.id],
    ),
  ]);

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

  return {
    token,
    user: {
      id: authUser.id,
      email: authUser.email,
      role,
      organizationId,
      employee: emp ?? null,
    },
  };
}

export async function getCurrentUserProfile(user: AuthenticatedUser) {
  const empRes = await query<EmployeeAccessRow>(
    `SELECT id, full_name, employee_id, is_active, organization_id
     FROM public.employees
     WHERE user_id = $1 AND deleted_at IS NULL
     LIMIT 1`,
    [user.id],
  );

  return {
    ...user,
    employee: empRes.rows[0] ?? null,
  };
}

export async function changeUserPassword(
  userId: string,
  currentPassword: string,
  newPassword: string,
) {
  const userRes = await query<AuthUserRow>(
    `SELECT id, email, encrypted_password FROM auth.users WHERE id = $1 LIMIT 1`,
    [userId],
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
    [hash, userId],
  );
}
