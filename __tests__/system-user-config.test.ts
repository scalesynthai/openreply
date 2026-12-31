import { describe, expect, it } from "vitest";
import { getSystemUserConfig, validateSystemUserToken } from "@/lib/meta/system-user-config";

const env = { NODE_ENV: "test" as const, ALLOWED_EMAILS: "Owner@example.com", META_SYSTEM_USER_ACCESS_TOKEN: "test-token",
  META_APP_ID: "1", META_PAGE_ID: "2", META_IG_USER_ID: "3", FACEBOOK_APP_SECRET: "test-secret" };

describe("manual System User configuration", () => {
  it("requires an explicitly allowlisted single owner", () => {
    expect(getSystemUserConfig(env)?.ownerEmail).toBe("owner@example.com");
    expect(getSystemUserConfig({ ...env, ALLOWED_EMAILS: "" })).toBeNull();
    expect(getSystemUserConfig({ ...env, ALLOWED_EMAILS: "owner@example.com,other@example.com" })).toBeNull();
    expect(getSystemUserConfig({ ...env, ALLOWED_EMAILS: "owner@example.com,other@example.com", META_SYSTEM_USER_OWNER_EMAIL: "other@example.com" })?.ownerEmail).toBe("other@example.com");
    expect(getSystemUserConfig({ ...env, META_SYSTEM_USER_OWNER_EMAIL: "stranger@example.com" })).toBeNull();
  });
  it("rejects incomplete or nonnumeric account settings", () => {
    expect(getSystemUserConfig({ ...env, META_PAGE_ID: "" })).toBeNull();
    expect(getSystemUserConfig({ ...env, META_IG_USER_ID: "other/path" })).toBeNull();
  });
  it("rejects expired, wrong-app, invalid, or insufficient tokens", () => {
    const token = { is_valid: true, app_id: "1", expires_at: 0, data_access_expires_at: 0,
      scopes: ["instagram_basic", "instagram_manage_comments", "instagram_manage_messages", "pages_manage_metadata"] };
    expect(validateSystemUserToken(token, "1")).toBe(true);
    expect(validateSystemUserToken(token, "2")).toBe(false);
    expect(validateSystemUserToken({ ...token, is_valid: false }, "1")).toBe(false);
    expect(validateSystemUserToken({ ...token, expires_at: 1 }, "1")).toBe(false);
    expect(validateSystemUserToken({ ...token, scopes: ["instagram_basic"] }, "1")).toBe(false);
  });
});
