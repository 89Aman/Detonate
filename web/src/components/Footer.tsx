import { Link } from "react-router-dom";

export function Footer() {
  return (
    <footer
      className="mt-16 border-t px-4 py-6 sm:px-6"
      style={{
        borderColor: "var(--border-hairline)",
        color: "var(--ink-muted)",
      }}
    >
      <div className="mx-auto flex max-w-5xl flex-col items-start justify-between gap-4 text-xs sm:flex-row sm:items-center">
        <span>PatchPilot × Detonate · MIT License</span>
        <nav aria-label="Legal and crawler links" className="flex flex-wrap items-center gap-4">
          <Link to="/privacy" className="hover:underline" style={{ color: "var(--ink-secondary)" }}>
            Privacy
          </Link>
          <Link to="/terms" className="hover:underline" style={{ color: "var(--ink-secondary)" }}>
            Terms
          </Link>
          <Link
            to="/acceptable-use"
            className="hover:underline"
            style={{ color: "var(--ink-secondary)" }}
          >
            Acceptable Use
          </Link>
          <Link to="/security" className="hover:underline" style={{ color: "var(--ink-secondary)" }}>
            Security
          </Link>
          <a
            href="/llms.txt"
            className="hover:underline"
            style={{ color: "var(--ink-secondary)" }}
          >
            llms.txt
          </a>
          <a
            href="/sitemap.xml"
            className="hover:underline"
            style={{ color: "var(--ink-secondary)" }}
          >
            Sitemap
          </a>
        </nav>
      </div>
    </footer>
  );
}
