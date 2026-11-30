import crypto from "node:crypto";
import fs from "node:fs/promises";
import path from "node:path";
import { Router } from "express";
import multer from "multer";
import { env } from "../config/env.js";
import { requireAuth } from "../middleware/auth.js";
import { asyncHandler, HttpError } from "../middleware/error.js";

export const uploadsRouter = Router();

const upload = multer({
  storage: multer.memoryStorage(),
  limits: { fileSize: 5 * 1024 * 1024 },
});

uploadsRouter.post(
  "/image",
  requireAuth,
  upload.single("file"),
  asyncHandler(async (req, res) => {
    const file = req.file;
    if (!file) {
      throw new HttpError(400, "No image file provided");
    }

    // 1. If Cloudinary credentials are configured, upload directly to Cloudinary
    if (env.cloudinaryCloudName && env.cloudinaryApiKey && env.cloudinaryApiSecret) {
      const timestamp = Math.floor(Date.now() / 1000);
      const signaturePayload = `folder=${env.cloudinaryFolder}&timestamp=${timestamp}${env.cloudinaryApiSecret}`;
      const signature = crypto.createHash("sha1").update(signaturePayload).digest("hex");

      const form = new FormData();
      form.append("file", new Blob([new Uint8Array(file.buffer)], { type: file.mimetype }), file.originalname);
      form.append("api_key", env.cloudinaryApiKey);
      form.append("timestamp", String(timestamp));
      form.append("folder", env.cloudinaryFolder);
      form.append("signature", signature);

      const response = await fetch(
        `https://api.cloudinary.com/v1_1/${env.cloudinaryCloudName}/image/upload`,
        { method: "POST", body: form },
      );

      if (!response.ok) {
        const text = await response.text();
        throw new HttpError(502, `Cloudinary upload failed: ${text}`);
      }

      const data = (await response.json()) as { secure_url: string; public_id: string };
      res.status(201).json({ url: data.secure_url, provider: "cloudinary", key: data.public_id });
      return;
    }

    // 2. Local disk fallback for development
    const uploadsDir = path.resolve(process.cwd(), "uploads");
    await fs.mkdir(uploadsDir, { recursive: true });
    const ext = path.extname(file.originalname) || ".png";
    const filename = `${crypto.randomUUID()}${ext}`;
    await fs.writeFile(path.join(uploadsDir, filename), file.buffer);

    res.status(201).json({
      url: `/uploads/${filename}`,
      provider: "local",
      key: filename,
    });
  }),
);
