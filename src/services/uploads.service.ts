import crypto from "node:crypto";
import fs from "node:fs/promises";
import path from "node:path";
import { env } from "../config/env.js";
import { HttpError } from "../middleware/error.js";

export async function uploadImageAsset(file: Express.Multer.File) {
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
    return { url: data.secure_url, provider: "cloudinary", key: data.public_id };
  }

  const uploadsDir = path.resolve(process.cwd(), "uploads");
  await fs.mkdir(uploadsDir, { recursive: true });
  const ext = path.extname(file.originalname) || ".png";
  const filename = `${crypto.randomUUID()}${ext}`;
  await fs.writeFile(path.join(uploadsDir, filename), file.buffer);

  return {
    url: `/uploads/${filename}`,
    provider: "local",
    key: filename,
  };
}
