import { describe, expect, it } from "vitest";
import { isAdminRole, signAuthToken } from "../middleware/auth.js";

describe("Backend Auth Helpers", () => {
  it("recognizes admin roles accurately", () => {
    expect(isAdminRole("super_admin")).toBe(true);
    expect(isAdminRole("org_admin")).toBe(true);
    expect(isAdminRole("admin")).toBe(true);
    expect(isAdminRole("employee")).toBe(false);
    expect(isAdminRole(null)).toBe(false);
  });

  it("signs a valid JWT containing user claims", () => {
    const token = signAuthToken({
      id: "00000000-0000-0000-0000-000000000001",
      email: "admin@org.in",
      role: "org_admin",
      organizationId: "00000000-0000-0000-0000-000000000002",
    });
    expect(token.split(".")).toHaveLength(3);
  });
});
