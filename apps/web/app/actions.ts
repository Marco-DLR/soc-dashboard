"use server";

import { cookies, headers } from "next/headers";
import { redirect } from "next/navigation";
import { apiBase, trustedApiOriginHeader } from "./lib/api";

export type LoginState = { error: string | null };

async function verifyBrowserOrigin(): Promise<void> {
  const requestHeaders = await headers();
  const origin = requestHeaders.get("origin");
  const host = requestHeaders.get("host");
  if (!origin || !host) throw new Error("Origen de navegador no válido.");
  let parsed: URL;
  try {
    parsed = new URL(origin);
  } catch {
    throw new Error("Origen de navegador no válido.");
  }
  const localHttp = parsed.protocol === "http:" && /^(localhost|127\.0\.0\.1)(:\d+)?$/i.test(host);
  if (parsed.host !== host || (parsed.protocol !== "https:" && !localHttp)) {
    throw new Error("Origen de navegador no válido.");
  }
}

export async function loginAction(_state: LoginState, formData: FormData): Promise<LoginState> {
  try {
    await verifyBrowserOrigin();
  } catch {
    return { error: "Origen de navegador no válido." };
  }
  const username = String(formData.get("username") ?? "").trim();
  const password = String(formData.get("password") ?? "");
  if (!username || !password || username.length > 320 || password.length > 128) {
    return { error: "Revisa el usuario y la contraseña." };
  }

  try {
    const response = await fetch(new URL("/api/v1/auth/login", apiBase()), {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Origin: trustedApiOriginHeader(),
      },
      body: JSON.stringify({ username, password }),
      cache: "no-store",
      signal: AbortSignal.timeout(12_000),
    });
    if (!response.ok) return { error: response.status === 429 ? "Demasiados intentos. Espera antes de volver a probar." : "Usuario o contraseña incorrectos." };

    const setCookie = response.headers.get("set-cookie") ?? "";
    const token = /(?:^|[,;]\s*)sentinel_session=([^;,]+)/.exec(setCookie)?.[1];
    const session = (await response.json()) as { expires_at: string };
    const expires = new Date(session.expires_at);
    if (!token || Number.isNaN(expires.getTime())) return { error: "La API devolvió una sesión no válida." };

    const store = await cookies();
    store.set("sentinel_session", token, {
      httpOnly: true,
      secure: true,
      sameSite: "strict",
      path: "/",
      expires,
    });
  } catch {
    return { error: "No se pudo iniciar sesión con Sentinel API." };
  }
  redirect("/");
}

export async function logoutAction(): Promise<void> {
  try {
    await verifyBrowserOrigin();
  } catch {
    const invalidRequestCookies = await cookies();
    invalidRequestCookies.delete("sentinel_session");
    redirect("/");
  }
  const store = await cookies();
  const token = store.get("sentinel_session")?.value;
  if (token) {
    try {
      await fetch(new URL("/api/v1/auth/logout", apiBase()), {
        method: "POST",
        headers: {
          Cookie: `sentinel_session=${token}`,
          Origin: trustedApiOriginHeader(),
        },
        cache: "no-store",
        signal: AbortSignal.timeout(8_000),
      });
    } catch {
      // Always clear the browser session locally, even if the API is unavailable.
    }
  }
  store.delete("sentinel_session");
  redirect("/");
}
