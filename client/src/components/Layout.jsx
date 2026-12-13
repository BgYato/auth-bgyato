import { useEffect, useState } from 'react';
import { Link, NavLink, Outlet, useLocation } from 'react-router-dom';
import { AppWindow, ChevronDown, Fingerprint, LayoutGrid, LogOut, Menu, ScrollText, Settings, UserRound, Users } from 'lucide-react';
import { useAuth } from '../context/AuthContext.jsx';

/** Estructura del menú. `roles` limita quién ve cada entrada. */
const SECTIONS = [
  {
    title: 'Mi cuenta',
    items: [
      { to: '/my-apps', label: 'Mis aplicaciones', icon: LayoutGrid, roles: ['superadmin', 'user'] },
      { to: '/account', label: 'Perfil y seguridad', icon: UserRound, roles: ['superadmin', 'user'] },
    ],
  },
  {
    title: 'Administración',
    items: [
      { to: '/users', label: 'Usuarios', icon: Users, roles: ['superadmin'] },
      { to: '/apps', label: 'Aplicaciones', icon: AppWindow, roles: ['superadmin'] },
      { to: '/activity', label: 'Actividad', icon: ScrollText, roles: ['superadmin'] },
      {
        to: '/settings',
        label: 'Configuración',
        icon: Settings,
        roles: ['superadmin'],
        children: [
          { to: '/settings/general', label: 'General', roles: ['superadmin'] },
          { to: '/settings/security', label: 'Seguridad y registro', roles: ['superadmin'] },
          { to: '/settings/email', label: 'Correo (SMTP)', roles: ['superadmin'] },
          { to: '/settings/templates', label: 'Plantillas', roles: ['superadmin'] },
        ],
      },
    ],
  },
];

export function visibleSections(role) {
  return SECTIONS
    .map((s) => ({
      ...s,
      items: s.items
        .filter((i) => i.roles.includes(role))
        .map((i) => (i.children ? { ...i, children: i.children.filter((c) => c.roles.includes(role)) } : i)),
    }))
    .filter((s) => s.items.length);
}

function NavGroup({ item, onNavigate }) {
  const location = useLocation();
  const inside = location.pathname.startsWith(item.to);
  const [open, setOpen] = useState(inside);
  useEffect(() => { if (inside) setOpen(true); }, [inside]);
  const Icon = item.icon;

  return (
    <div className={`nav-group ${open ? 'open' : ''}`}>
      <button type="button" className={`nav-link ${inside ? 'active-parent' : ''}`} onClick={() => setOpen((o) => !o)} aria-expanded={open}>
        <Icon size={18} />
        <span>{item.label}</span>
        <ChevronDown size={16} className="nav-chevron" />
      </button>
      {open && (
        <div className="nav-children">
          {item.children.map((c) => (
            <NavLink key={c.to} to={c.to} className="nav-sublink" onClick={onNavigate}>{c.label}</NavLink>
          ))}
        </div>
      )}
    </div>
  );
}

export default function Layout() {
  const { session, logout } = useAuth();
  const [open, setOpen] = useState(false);
  const location = useLocation();
  const sections = visibleSections(session.role);
  const all = sections.flatMap((s) => s.items.flatMap((i) => [i, ...(i.children ?? [])]));
  const current = all
    .filter((n) => (n.end ? location.pathname === n.to : location.pathname.startsWith(n.to)))
    .sort((a, b) => b.to.length - a.to.length)[0];
  const close = () => setOpen(false);

  return (
    <div className={`shell ${open ? 'nav-open' : ''}`}>
      <aside className="sidebar">
        <div className="brand">
          <div className="brand-logo"><Fingerprint size={19} /></div>
          <div className="min-w-0">
            <div className="brand-name">{session.appName}</div>
            <div className="brand-sub">Identidad centralizada</div>
          </div>
        </div>
        <nav className="nav">
          {sections.map((section, i) => (
            <div key={section.title ?? i} className="nav-section">
              {section.title && <div className="nav-title">{section.title}</div>}
              {section.items.map((item) => (item.children ? (
                <NavGroup key={item.to} item={item} onNavigate={close} />
              ) : (
                <NavLink key={item.to} to={item.to} end={item.end} className="nav-link" onClick={close}>
                  <item.icon size={18} />
                  <span>{item.label}</span>
                </NavLink>
              )))}
            </div>
          ))}
        </nav>
        <div className="sidebar-footer">
          <div className="user">
            <Link to="/account" className="user-link" onClick={close} title="Mi cuenta">
              <div className="avatar">{(session.name || session.username || '?').slice(0, 1).toUpperCase()}</div>
              <div className="user-meta">
                <span className="user-name">{session.name || session.username || 'Usuario'}</span>
                <span className="user-role">{session.role === 'superadmin' ? 'Superadministrador' : 'Usuario'}</span>
              </div>
            </Link>
            <button className="icon-btn" onClick={logout} title="Cerrar sesión" aria-label="Cerrar sesión">
              <LogOut size={17} />
            </button>
          </div>
        </div>
      </aside>
      <div className="sidebar-scrim" onClick={close} />

      <div className="main">
        <header className="topbar">
          <button className="icon-btn menu-btn" onClick={() => setOpen(true)} aria-label="Abrir menú"><Menu size={20} /></button>
          <span className="topbar-title">{current?.label}</span>
          <span className="topbar-tz text-muted text-sm">Zona horaria: {session.timezone}</span>
        </header>
        <main className="content">
          <Outlet />
        </main>
      </div>
    </div>
  );
}
