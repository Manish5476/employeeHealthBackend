import { Router } from "express";
import { z } from "zod";
import { requireAuth, type AuthenticatedRequest } from "../middleware/auth.js";
import { asyncHandler } from "../middleware/error.js";
import {
  changeUserPassword,
  getCurrentUserProfile,
  loginWithPassword,
} from "../services/auth.service.js";

export const authRouter = Router();

const loginSchema = z.object({
  email: z.string().email(),
  password: z.string().min(1),
});

const changePasswordSchema = z.object({
  currentPassword: z.string().min(1),
  newPassword: z.string().min(8),
});

authRouter.post(
  "/login",
  asyncHandler(async (req, res) => {
    const { email, password } = loginSchema.parse(req.body);
    const result = await loginWithPassword(email, password);
    res.json(result);
  }),
);

authRouter.get(
  "/me",
  requireAuth,
  asyncHandler(async (req: AuthenticatedRequest, res) => {
    const user = await getCurrentUserProfile(req.user!);
    res.json({ user });
  }),
);

authRouter.post(
  "/change-password",
  requireAuth,
  asyncHandler(async (req: AuthenticatedRequest, res) => {
    const { currentPassword, newPassword } = changePasswordSchema.parse(req.body);
    await changeUserPassword(req.user!.id, currentPassword, newPassword);
    res.json({ success: true });
  }),
);
