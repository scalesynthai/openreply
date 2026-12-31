// Server-side configuration for the explicitly provisioned, self-hosted account.
// Limit import to one named owner; never accept token/account IDs from a browser.
const REQUIRED_SCOPES = ["instagram_basic", "instagram_manage_comments", "instagram_manage_messages", "pages_manage_metadata"];

export function getSystemUserConfig(env: NodeJS.ProcessEnv = process.env) {
  const allowlist = (env.ALLOWED_EMAILS ?? "").split(",").map(x => x.trim().toLowerCase()).filter(Boolean);
  const ownerEmail = env.META_SYSTEM_USER_OWNER_EMAIL?.trim().toLowerCase() || (allowlist.length === 1 ? allowlist[0] : "");
  const token = env.META_SYSTEM_USER_ACCESS_TOKEN?.trim();
  const appId = env.META_APP_ID?.trim();
  const pageId = env.META_PAGE_ID?.trim();
  const instagramId = env.META_IG_USER_ID?.trim();
  const appSecret = env.FACEBOOK_APP_SECRET?.trim();
  if (!ownerEmail || !allowlist.includes(ownerEmail) || !token || !appSecret ||
      !appId || !pageId || !instagramId || ![appId,pageId,instagramId].every(id => /^\d+$/.test(id))) return null;
  return { ownerEmail, token, appId, pageId, instagramId, appSecret };
}

export function validateSystemUserToken(data: unknown, appId: string): boolean {
  if (!data || typeof data !== "object") return false;
  const d = data as { is_valid?: boolean; app_id?: string; scopes?: unknown; expires_at?: number; data_access_expires_at?: number };
  const now = Math.floor(Date.now() / 1000);
  return d.is_valid === true && String(d.app_id) === appId &&
    Array.isArray(d.scopes) && REQUIRED_SCOPES.every(scope => (d.scopes as unknown[]).includes(scope)) &&
    (d.expires_at === 0 || (typeof d.expires_at === "number" && d.expires_at > now)) &&
    (d.data_access_expires_at == null || d.data_access_expires_at === 0 || d.data_access_expires_at > now);
}
