"use client";

import { useActionState } from "react";
import { loginAction, type LoginState } from "../actions";

const initialState: LoginState = { error: null };

export function LoginForm() {
  const [state, action, pending] = useActionState(loginAction, initialState);
  return (
    <main className="login-screen">
      <section className="login-panel" aria-labelledby="login-title">
        <div className="brand-lockup login-brand">
          <span className="brand-mark" aria-hidden="true"><span /></span>
          <span><strong>Sentinel</strong><small>SECURITY PLATFORM</small></span>
        </div>
        <p className="eyebrow">SECURE OPERATIONS</p>
        <h1 id="login-title">Iniciar sesión</h1>
        <p className="login-copy">Accede a la consola de monitoreo de Sentinel Security.</p>
        <form action={action} className="login-form">
          <label htmlFor="username">Usuario o correo</label>
          <input id="username" name="username" type="text" autoComplete="username" required maxLength={320} />
          <label htmlFor="password">Contraseña</label>
          <input id="password" name="password" type="password" autoComplete="current-password" required maxLength={128} />
          {state.error && <p className="form-error" role="alert">{state.error}</p>}
          <button className="button button-primary login-submit" type="submit" disabled={pending}>
            {pending ? "Validando…" : "Entrar a la consola"}
          </button>
        </form>
        <div className="login-foot"><span className="status-dot" /> Sesión protegida · TLS</div>
      </section>
      <aside className="login-aside" aria-label="Información de la plataforma">
        <div className="orbit orbit-one" /><div className="orbit orbit-two" />
        <div className="login-aside-content">
          <span className="eyebrow">SENTINEL SECURITY OPERATIONS</span>
          <h2>Señal clara.<br /><em>Respuesta informada.</em></h2>
          <p>Una vista central para investigar eventos y entender la actividad de tu infraestructura.</p>
          <div className="login-aside-meta"><span>MONITOREO</span><i /> <span>ANÁLISIS</span><i /> <span>VISIBILIDAD</span></div>
        </div>
      </aside>
    </main>
  );
}
