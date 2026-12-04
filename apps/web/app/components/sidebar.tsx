"use client";

import { useState } from "react";
import Link from "next/link";
import { usePathname } from "next/navigation";
import { logoutAction } from "../actions";
import type { User } from "../lib/api";

const links = [
  { label: "Overview", glyph: "◫", href: "/" },
  { label: "Events", glyph: "≋", href: "/events" },
  { label: "Infrastructure", glyph: "⌂", href: "/infrastructure" },
  { label: "Integrations", glyph: "⎇" },
  { label: "Reports", glyph: "▤" },
];

export function Sidebar({ user }: { user: User }) {
  const pathname = usePathname() ?? "";
  const [collapsed, setCollapsed] = useState(false);
  const [mobileOpen, setMobileOpen] = useState(false);
  return (
    <>
      <button className="mobile-menu-button" aria-label="Abrir navegación" onClick={() => { setCollapsed(false); setMobileOpen(true); }}>☰</button>
      {mobileOpen && <button className="sidebar-scrim" aria-label="Cerrar navegación" onClick={() => setMobileOpen(false)} />}
      <aside className={`sidebar${collapsed ? " sidebar-collapsed" : ""}${mobileOpen ? " sidebar-mobile-open" : ""}`}>
        <div className="sidebar-top">
          <a className="brand-lockup" href="/" aria-label="Sentinel Security, Overview">
            <span className="brand-mark" aria-hidden="true"><span /></span>
            {!collapsed && <span><strong>Sentinel</strong><small>SECURITY PLATFORM</small></span>}
          </a>
          <button className="collapse-button" aria-label={collapsed ? "Expandir menú" : "Contraer menú"}
            title={collapsed ? "Expandir menú" : "Contraer menú"} onClick={() => setCollapsed(!collapsed)}>
            {collapsed ? "»" : "«"}
          </button>
          <button className="mobile-close" aria-label="Cerrar navegación" onClick={() => setMobileOpen(false)}>×</button>
        </div>
        {!collapsed && <p className="sidebar-label">WORKSPACE</p>}
        <nav className="primary-nav" aria-label="Navegación principal">
          {links.map((link) => {
            const href = "href" in link ? link.href : undefined;
            return href ? <Link key={link.label} href={href} aria-current={pathname === href ? "page" : undefined}
              className={`nav-item${pathname === href ? " nav-active" : ""}`} title={link.label} onClick={() => setMobileOpen(false)}>
              <span className="nav-glyph" aria-hidden="true">{link.glyph}</span>
              {!collapsed && <span>{link.label}</span>}
              {pathname === href && <span className="active-indicator" />}
            </Link> : <div key={link.label} className="nav-item nav-pending" title={`${link.label} · Próximamente`}>
              <span className="nav-glyph" aria-hidden="true">{link.glyph}</span>
              {!collapsed && <><span>{link.label}</span><small>Próximamente</small></>}
            </div>;
          })}
          {user.role === "admin" && <>
            {!collapsed && <p className="sidebar-label sidebar-label-lower">CONTROL</p>}
            <Link href="/administration" aria-current={pathname.startsWith("/administration") ? "page" : undefined}
              className={`nav-item${pathname.startsWith("/administration") ? " nav-active" : ""}`} title="Administration" onClick={() => setMobileOpen(false)}>
              <span className="nav-glyph" aria-hidden="true">⚙</span>{!collapsed && <span>Administration</span>}
              {pathname.startsWith("/administration") && <span className="active-indicator" />}
            </Link>
          </>}
        </nav>
        {!collapsed && <div className="sidebar-bottom">
          <div className="workspace-card"><span className="workspace-icon">S</span><span><strong>Sentinel SOC</strong><small>Espacio de trabajo</small></span><span className="chevron">⌄</span></div>
        </div>}
        <button className="collapse-mobile-close" onClick={() => setMobileOpen(false)}>Cerrar menú</button>
      </aside>
      <div className="sidebar-footer-mobile">
        <span className="user-avatar">{user.username.slice(0, 1).toUpperCase()}</span>
        <span className="mobile-user-name">{user.username}</span>
        <form action={logoutAction}><button className="icon-button" aria-label="Cerrar sesión" title="Cerrar sesión">↪</button></form>
      </div>
    </>
  );
}
