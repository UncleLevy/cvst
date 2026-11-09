import type { ReactNode } from "react";
import { useLocation } from "react-router-dom";

/**
 * Replays an enter animation whenever the route changes: the page's top-level
 * blocks fade and rise in with a short stagger (see `.page-stagger` in index.css).
 * Motion is disabled automatically for users who prefer reduced motion.
 */
export default function PageTransition({ children }: { children: ReactNode }) {
  const { pathname } = useLocation();
  return (
    <div key={pathname} className="page-stagger">
      {children}
    </div>
  );
}
