import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { render, screen } from "@testing-library/react";
import { cookies, headers } from "next/headers";
import { redirect } from "next/navigation";
import { LoginForm } from "./components/login-form";
import { loginAction, logoutAction } from "./actions";

vi.mock("next/headers", () => ({ cookies: vi.fn(), headers: vi.fn() }));
vi.mock("next/navigation", () => ({ redirect: vi.fn((path: string) => { throw new Error(`redirect:${path}`); }) }));

const store = { get: vi.fn(() => ({ value: "opaque-session" })), set: vi.fn(), delete: vi.fn() };

describe("human login session flow", () => {
  beforeEach(() => {
    vi.stubEnv("NODE_ENV", "development");
    process.env.SENTINEL_API_INTERNAL_URL = "http://127.0.0.1:8000";
    vi.mocked(headers).mockResolvedValue(new Headers({ origin: "http://localhost:3000", host: "localhost:3000" }) as never);
    vi.mocked(cookies).mockResolvedValue(store as never);
  });
  afterEach(() => { vi.unstubAllGlobals(); vi.unstubAllEnvs(); });

  it("renders the login form", () => {
    render(<LoginForm />);
    expect(screen.getByRole("heading", { name: "Iniciar sesión" })).toBeInTheDocument();
    expect(screen.getByLabelText("Usuario o correo")).toBeInTheDocument();
    expect(screen.getByLabelText("Contraseña")).toHaveAttribute("type", "password");
  });

  it("stores an HttpOnly session after successful login", async () => {
    vi.stubGlobal("fetch", vi.fn().mockResolvedValue(new Response(JSON.stringify({ expires_at: "2027-01-01T00:00:00Z" }), {
      status: 200,
      headers: { "Content-Type": "application/json", "Set-Cookie": "sentinel_session=token-value; HttpOnly; Path=/api/v1" },
    })));
    const form = new FormData(); form.set("username", "viewer"); form.set("password", "passphrase");
    await expect(loginAction({ error: null }, form)).rejects.toThrow("redirect:/");
    expect(store.set).toHaveBeenCalledWith("sentinel_session", "token-value", expect.objectContaining({ httpOnly: true, secure: true, sameSite: "strict" }));
    expect(redirect).toHaveBeenCalledWith("/");
  });

  it("rejects bad credentials without setting a cookie", async () => {
    vi.stubGlobal("fetch", vi.fn().mockResolvedValue(new Response("{}", { status: 401 })));
    const form = new FormData(); form.set("username", "viewer"); form.set("password", "wrong");
    await expect(loginAction({ error: null }, form)).resolves.toEqual({ error: "Usuario o contraseña incorrectos." });
    expect(store.set).not.toHaveBeenCalled();
  });

  it("revokes upstream session and deletes the local cookie on logout", async () => {
    vi.stubGlobal("fetch", vi.fn().mockResolvedValue(new Response(null, { status: 204 })));
    await expect(logoutAction()).rejects.toThrow("redirect:/");
    expect(store.delete).toHaveBeenCalledWith("sentinel_session");
    expect(redirect).toHaveBeenCalledWith("/");
  });
});
