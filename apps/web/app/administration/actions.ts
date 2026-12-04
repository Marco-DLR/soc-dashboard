"use server";

import { cookies } from "next/headers";
import { redirect } from "next/navigation";
import { revalidatePath } from "next/cache";
import { apiBase, trustedApiOriginHeader } from "../lib/api";

type Notice = "created" | "updated" | "revoked" | "session_expired" | "forbidden" | "conflict" | "invalid" | "unavailable";

async function send(path: string, method: "POST" | "PATCH", body?: Record<string, unknown>): Promise<Notice> {
  const token = (await cookies()).get("sentinel_session")?.value;
  if (!token) return "session_expired";
  try {
    const response = await fetch(new URL(path, apiBase()), {
      method,
      headers: {
        Cookie: `sentinel_session=${token}`,
        Origin: trustedApiOriginHeader(),
        ...(body ? { "Content-Type": "application/json" } : {}),
      },
      ...(body ? { body: JSON.stringify(body) } : {}),
      cache: "no-store",
      signal: AbortSignal.timeout(12_000),
    });
    if (response.status === 401) return "session_expired";
    if (response.status === 403) return "forbidden";
    if (response.status === 409) return "conflict";
    if (response.status === 422) return "invalid";
    if (!response.ok) return "unavailable";
    return method === "PATCH" ? "updated" : "revoked";
  } catch {
    return "unavailable";
  }
}

function finish(tab: string, notice: Notice): never {
  revalidatePath("/administration");
  redirect(`/administration?tab=${tab}&notice=${notice}`);
}

export async function createUserAction(form: FormData): Promise<void> {
  const username = String(form.get("username") ?? "").trim();
  const password = String(form.get("password") ?? "");
  const role = String(form.get("role") ?? "");
  if (!username || username.length > 320 || password.length < 12 || password.length > 128 ||
      !["viewer", "responder", "admin"].includes(role)) finish("users", "invalid");
  const notice = await send("/api/v1/auth/users", "POST", { username, password, role });
  finish("users", notice === "revoked" ? "created" : notice);
}

export async function updateUserAction(form: FormData): Promise<void> {
  const userId = String(form.get("user_id") ?? "");
  const username = String(form.get("username") ?? "").trim();
  const role = String(form.get("role") ?? "");
  const isActive = form.get("is_active") === "true";
  if (!/^\d+$/.test(userId) || !username || username.length > 320 ||
      !["viewer", "responder", "admin"].includes(role)) finish("users", "invalid");
  const notice = await send(`/api/v1/auth/users/${userId}`, "PATCH", { username, role, is_active: isActive });
  finish("users", notice);
}

export async function revokeSessionAction(form: FormData): Promise<void> {
  const sessionId = String(form.get("session_id") ?? "");
  if (!/^[0-9a-f-]{36}$/i.test(sessionId)) finish("sessions", "invalid");
  const notice = await send(`/api/v1/administration/sessions/${encodeURIComponent(sessionId)}/revoke`, "POST");
  finish("sessions", notice);
}

export async function revokeUserSessionsAction(form: FormData): Promise<void> {
  const userId = String(form.get("user_id") ?? "");
  if (!/^\d+$/.test(userId)) finish("sessions", "invalid");
  const notice = await send(`/api/v1/administration/users/${userId}/revoke-sessions`, "POST");
  finish("sessions", notice);
}
