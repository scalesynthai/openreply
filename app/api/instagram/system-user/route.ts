import { NextRequest, NextResponse } from "next/server";
import { prisma } from "@/lib/db/client";
import { getCurrentWorkspaceContext } from "@/lib/workspace-access";
import { getBaseUrl, getMetaGraphApiVersion, getMissingInstagramOAuthEnv } from "@/lib/env";
import { debugToken, subscribeInstagramAccountToWebhooks } from "@/lib/meta/client";
import { encryptToken } from "@/lib/meta/oauth";
import { getSystemUserConfig, validateSystemUserToken } from "@/lib/meta/system-user-config";

export const runtime = "nodejs";
export const dynamic = "force-dynamic";

function fail(error: string, status: number) {
  return NextResponse.json({ success: false, error }, { status });
}

async function authorizedOwner(ownerEmail: string) {
  const context = await getCurrentWorkspaceContext();
  if (!context || context.role !== "OWNER" || context.workspace.ownerId !== context.userId) return null;
  const user = await prisma.user.findUnique({ where: { id: context.userId }, select: { email: true } });
  return user?.email?.toLowerCase() === ownerEmail ? context : null;
}

// The client never receives the credential, only whether this owner is allowed
// to import the account configured by the instance operator.
export async function GET() {
  const config = getSystemUserConfig();
  const enabled = !!config && !!(await authorizedOwner(config.ownerEmail));
  return NextResponse.json({ success: true, enabled, ...(enabled && config ? { instagramId: config.instagramId, oauthConfigured: getMissingInstagramOAuthEnv().length === 0 } : {}) });
}

async function graphGet<T>(path: string, token: string, fields?: string) {
  const url = new URL(`https://graph.facebook.com/${getMetaGraphApiVersion()}/${path}`);
  if (fields) url.searchParams.set("fields", fields);
  const response = await fetch(url, { headers: { Authorization: `Bearer ${token}` }, cache: "no-store" });
  const data = await response.json();
  if (!response.ok || data.error) throw new Error("Meta API validation failed");
  return data as T;
}

export async function POST(request: NextRequest) {
  // Same-origin only. This endpoint changes workspace/account ownership state.
  if (request.headers.get("origin") !== new URL(getBaseUrl()).origin) return fail("Forbidden origin", 403);
  const config = getSystemUserConfig();
  if (!config) return fail("System User connection is not configured", 409);
  const context = await authorizedOwner(config.ownerEmail);
  if (!context) return fail("Only the configured workspace owner may import this account", 403);
  const body = await request.json().catch(() => null);
  if (!body || typeof body.subscribe !== "boolean") return fail("Invalid request", 400);
  try {
    const result = await debugToken(config.token, `${config.appId}|${config.appSecret}`) as { data?: { expires_at?: number } };
    if (!validateSystemUserToken(result.data, config.appId)) return fail("Token invalid, expired, issued by a different app, or missing required permissions", 400);

    const page = await graphGet<{ id: string; instagram_business_account?: { id: string } }>(config.pageId, config.token, "id,instagram_business_account");
    if (page.id !== config.pageId || page.instagram_business_account?.id !== config.instagramId) return fail("The Page is not linked to the configured Instagram account", 400);
    const profile = await graphGet<{ id: string; username: string }>(config.instagramId, config.token, "id,username");
    if (profile.id !== config.instagramId || !profile.username) return fail("Instagram account validation failed", 400);

    const existing = await prisma.instagramAccount.findUnique({ where: { instagramId: config.instagramId } });
    if (existing && (existing.workspaceId !== context.workspaceId || existing.provider !== "META")) return fail("Instagram account is already connected", 409);
    const expiry = result.data?.expires_at;
    const data = {
      username: profile.username,
      accessToken: encryptToken(config.token),
      tokenExpiresAt: expiry ? new Date(expiry * 1000) : null,
      metaLogin: "UNIFIED" as const,
    };
    // Unified login already routes business System User tokens through
    // graph.facebook.com and does not try Instagram token refresh.
    if (existing) {
      const updated = await prisma.instagramAccount.updateMany({ where: { id: existing.id, workspaceId: context.workspaceId, provider: "META" }, data });
      if (!updated.count) return fail("Account connection changed; try again", 409);
    } else {
      await prisma.instagramAccount.create({ data: { ...data, workspaceId: context.workspaceId, instagramId: config.instagramId, provider: "META", webhookSubscribed: false } });
    }
    let webhookSubscribed = existing?.webhookSubscribed ?? false;
    // Import does not touch the existing app subscription. Only a distinct,
    // explicit request after callback setup may subscribe this account.
    if (body.subscribe) {
      try {
        const result = await subscribeInstagramAccountToWebhooks(config.instagramId, { accessToken: config.token, unifiedLogin: true });
        webhookSubscribed = result.success === true;
      } catch { webhookSubscribed = false; }
      await prisma.instagramAccount.updateMany({ where: { instagramId: config.instagramId, workspaceId: context.workspaceId, provider: "META" }, data: { webhookSubscribed } });
    }
    return NextResponse.json({ success: true, webhookSubscribed });
  } catch {
    // Do not expose API messages, debug URLs, or tokens to the client/logs.
    return fail("Could not validate or import the configured Meta account. Check credentials, app permissions and account assignment.", 400);
  }
}
