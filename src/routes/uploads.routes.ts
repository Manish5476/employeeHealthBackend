import { Router } from "express";
import multer from "multer";
import { requireAuth } from "../middleware/auth.js";
import { asyncHandler, HttpError } from "../middleware/error.js";
import { uploadImageAsset } from "../services/uploads.service.js";

export const uploadsRouter = Router();

const ALLOWED_MIME_TYPES = new Set(["image/webp", "image/jpeg", "image/png"]);

const upload = multer({
  storage: multer.memoryStorage(),
  limits: { fileSize: 2 * 1024 * 1024 },
  fileFilter: (_req, file, cb) => {
    if (ALLOWED_MIME_TYPES.has(file.mimetype)) {
      cb(null, true);
    } else {
      cb(new HttpError(400, "Only WebP, JPEG, and PNG images (max 2MB) are allowed"));
    }
  },
});

uploadsRouter.post(
  "/image",
  requireAuth,
  upload.single("file"),
  asyncHandler(async (req, res) => {
    if (!req.file) {
      throw new HttpError(400, "No image file provided");
    }
    const result = await uploadImageAsset(req.file);
    res.status(201).json(result);
  }),
);
