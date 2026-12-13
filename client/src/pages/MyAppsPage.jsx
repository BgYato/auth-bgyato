import { ArrowUpRight, LayoutGrid } from 'lucide-react';
import { Card, EmptyState, ErrorState, Loading, PageHeader } from '../components/ui.jsx';
import { useAuth } from '../context/AuthContext.jsx';
import { useResource } from '../hooks/useResource.js';

/** Portal: aplicaciones a las que el usuario actual tiene acceso. */
export default function MyAppsPage() {
  const { session } = useAuth();
  const { data, error, loading, reload } = useResource('/apps/mine');

  if (loading && !data) return <Loading />;
  if (error && !data) return <ErrorState error={error} onRetry={reload} />;

  return (
    <>
      <PageHeader
        title={`Hola, ${session.name || session.username}`}
        description="Estas son las aplicaciones a las que puedes entrar con tu cuenta."
      />
      {data.length === 0 ? (
        <Card>
          <EmptyState icon={LayoutGrid} title="Aún no tienes aplicaciones" description="Pide a un administrador que te dé acceso." />
        </Card>
      ) : (
        <div className="app-grid">
          {data.map((app) => {
            const Tag = app.homeUrl ? 'a' : 'div';
            return (
              <Tag key={app.id} className="card app-card app-launch" {...(app.homeUrl ? { href: app.homeUrl, target: '_blank', rel: 'noreferrer' } : {})}>
                <div className="app-card-head">
                  <div className="app-icon" style={app.brandColor ? { background: app.brandColor } : undefined}>{app.name[0].toUpperCase()}</div>
                  <div className="min-w-0">
                    <h3 className="truncate">{app.name}</h3>
                    {app.roles?.map((r) => <span key={r} className="tag tag-accent">{r}</span>)}
                  </div>
                  {app.homeUrl && <ArrowUpRight size={18} className="text-muted" />}
                </div>
                {app.description && <p className="text-muted text-sm">{app.description}</p>}
              </Tag>
            );
          })}
        </div>
      )}
    </>
  );
}
