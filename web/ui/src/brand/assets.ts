/**
 * Brand files shipped in the package under `assets/` (copied from docs/prd/assets/brand).
 *
 * Each value is an import specifier. In a Vite app:
 *
 *   import logoUrl from "@kestiro/ui/assets/logo/kestiro-logo-light.svg";
 *
 * gives a hashed URL. For favicons, copy `node_modules/@kestiro/ui/assets/favicon/*` into the
 * app's `public/` folder (or point Vite's publicDir at it) and render `faviconLinks()` in <head>.
 */
export const brandAssetPaths = {
  logoLight: "@kestiro/ui/assets/logo/kestiro-logo-light.svg",
  logoDark: "@kestiro/ui/assets/logo/kestiro-logo-dark.svg",
  logoLightPng: "@kestiro/ui/assets/logo/kestiro-logo-light.png",
  logoDarkPng: "@kestiro/ui/assets/logo/kestiro-logo-dark.png",
  logoOnWhitePng: "@kestiro/ui/assets/logo/kestiro-logo-on-white.png",
  logoOnDarkPng: "@kestiro/ui/assets/logo/kestiro-logo-on-dark.png",
  mark: "@kestiro/ui/assets/logo/kestiro-mark.svg",
  markOnDark: "@kestiro/ui/assets/logo/kestiro-mark-on-dark.svg",
  markMono: "@kestiro/ui/assets/logo/kestiro-mark-mono.svg",
  markPng1024: "@kestiro/ui/assets/logo/kestiro-mark-1024.png",
  markOnDarkPng1024: "@kestiro/ui/assets/logo/kestiro-mark-on-dark-1024.png",
  icon: "@kestiro/ui/assets/logo/kestiro-icon.svg",
  iconPng1024: "@kestiro/ui/assets/logo/kestiro-icon-1024.png",
  appIcon1024: "@kestiro/ui/assets/app-icons/app-icon-1024.png",
  appIcon192: "@kestiro/ui/assets/app-icons/icon-192.png",
  appIcon512: "@kestiro/ui/assets/app-icons/icon-512.png",
  maskable192: "@kestiro/ui/assets/app-icons/maskable-192.png",
  maskable512: "@kestiro/ui/assets/app-icons/maskable-512.png",
  faviconIco: "@kestiro/ui/assets/favicon/favicon.ico",
  faviconSvg: "@kestiro/ui/assets/favicon/favicon.svg",
  appleTouchIcon: "@kestiro/ui/assets/favicon/apple-touch-icon.png",
  webManifest: "@kestiro/ui/assets/favicon/site.webmanifest",
  ogCard: "@kestiro/ui/assets/social/og-card-1200x630.png",
} as const;

export interface FaviconLink {
  rel: string;
  href: string;
  type?: string;
  sizes?: string;
}

/** The favicon <link> set from the brand pack, for files served at `basePath`. */
export function faviconLinks(basePath = "/"): FaviconLink[] {
  const b = basePath.endsWith("/") ? basePath : `${basePath}/`;
  return [
    { rel: "icon", href: `${b}favicon.ico`, sizes: "any" },
    { rel: "icon", href: `${b}favicon.svg`, type: "image/svg+xml" },
    { rel: "icon", href: `${b}favicon-32x32.png`, sizes: "32x32", type: "image/png" },
    { rel: "icon", href: `${b}favicon-16x16.png`, sizes: "16x16", type: "image/png" },
    { rel: "apple-touch-icon", href: `${b}apple-touch-icon.png` },
    { rel: "manifest", href: `${b}site.webmanifest` },
  ];
}

/** Theme colors for the <meta name="theme-color"> tags and the PWA manifest. */
export const webManifest = {
  name: "Kestiro",
  shortName: "Kestiro",
  themeColorDark: "#0B0E15",
  themeColorLight: "#F5F6F8",
  backgroundColor: "#0B0E15",
} as const;
