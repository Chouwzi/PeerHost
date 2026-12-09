import { useCallback, useEffect, useState } from "preact/hooks";

export type RouteId =
  | "overview"
  | "failover"
  | "snapshots"
  | "files"
  | "addons"
  | "players"
  | "settings"
  | "console";

export const ROUTE_PATHS: Record<RouteId, string> = {
  overview: "/admin",
  failover: "/admin/failover",
  snapshots: "/admin/snapshots",
  files: "/admin/files",
  addons: "/admin/addons",
  players: "/admin/players",
  settings: "/admin/settings",
  console: "/admin/console",
};

export function parseRoute(pathname: string): RouteId {
  const clean = pathname.replace(/\/+$/, "") || "/admin";
  if (clean === "/admin" || clean === "") return "overview";
  if (clean.startsWith("/admin/failover")) return "failover";
  if (clean.startsWith("/admin/snapshots")) return "snapshots";
  if (clean.startsWith("/admin/files")) return "files";
  if (clean.startsWith("/admin/addons")) return "addons";
  if (clean.startsWith("/admin/players")) return "players";
  if (clean.startsWith("/admin/settings")) return "settings";
  if (clean.startsWith("/admin/console")) return "console";
  return "overview";
}

export function useAdminRouter(): {
  route: RouteId;
  navigate: (next: RouteId, replace?: boolean) => void;
} {
  const [route, setRoute] = useState<RouteId>(() => parseRoute(window.location.pathname));

  useEffect(() => {
    const onPop = () => {
      setRoute(parseRoute(window.location.pathname));
    };
    window.addEventListener("popstate", onPop);
    return () => window.removeEventListener("popstate", onPop);
  }, []);

  const navigate = useCallback((next: RouteId, replace = false) => {
    const target = ROUTE_PATHS[next];
    if (window.location.pathname !== target) {
      if (replace) {
        window.history.replaceState(null, "", target);
      } else {
        window.history.pushState(null, "", target);
      }
    }
    setRoute(next);
  }, []);

  return { route, navigate };
}
