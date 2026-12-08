import { Link } from "react-router-dom";
import type { ReactNode } from "react";

export function PageHeader({
  kicker,
  title,
  lede,
  children,
}: {
  kicker?: string;
  title: string;
  lede?: string;
  children?: ReactNode;
}) {
  return (
    <header className="page-head">
      <div>
        {kicker && <p className="kicker">{kicker}</p>}
        <h1>{title}</h1>
        {lede && <p className="lede">{lede}</p>}
      </div>
      {children ? <div className="page-actions">{children}</div> : null}
    </header>
  );
}

export function Pill({ tone, children }: { tone: string; children: ReactNode }) {
  return <span className={`pill tone-${tone}`}>{children}</span>;
}

export function Alert({ tone, children }: { tone?: "bad" | "ok" | "info"; children: ReactNode }) {
  return (
    <div className={`alert ${tone || "info"}`} role="alert">
      {children}
    </div>
  );
}

export function Empty({ children }: { children: ReactNode }) {
  return <p className="empty">{children}</p>;
}

export function HttpsLink({ href }: { href: string }) {
  if (!href.startsWith("https://")) return null;
  return (
    <a href={href} target="_blank" rel="noreferrer">
      {href.replace("https://", "")}
    </a>
  );
}

export function JobLink({ id }: { id: string }) {
  if (!id) return <span>—</span>;
  return <Link to={`/jobs/${id}`}>{id}</Link>;
}
