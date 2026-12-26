import * as React from "react";
import { cn } from "../../lib/cn";
import type { CodeFieldProps } from "../CodeField/CodeField";

// The background is its own chunk: the form shows first. If the chunk cannot load (offline, or an
// update since this tab opened), the page stays plain: decoration never stands between a person and signing in.
const CodeField = React.lazy<React.ComponentType<CodeFieldProps>>(() => import("../CodeField/CodeField").catch(() => ({ default: () => null })));

export interface AuthFrameProps {
  title: React.ReactNode;
  description?: React.ReactNode;
  /** The form or message itself. */
  children: React.ReactNode;
  /** Top left: the logo, usually as a link. */
  logo?: React.ReactNode;
  /** Top right: a few links and the theme switch. */
  actions?: React.ReactNode;
  /** One line under the form: "New to Kestiro? Create an account". */
  footer?: React.ReactNode;
  /** Small links at the bottom of the page. */
  links?: React.ReactNode;
  /** Above the form, full width: "You are offline". */
  notice?: React.ReactNode;
  /** 560px instead of 380px, for text and settings. */
  wide?: boolean;
}

/**
 * The page around signing in, signing up and everything on the way there: one centred column on a
 * live background of code (CodeField), with nothing else on the page asking for attention.
 */
export function AuthFrame({ title, description, children, logo, actions, footer, links, notice, wide }: AuthFrameProps) {
  const content = React.useRef<HTMLElement>(null);
  const titleId = React.useId();
  return (
    <div className="k-auth relative isolate flex min-h-dvh flex-col bg-bg text-text">
      <React.Suspense fallback={null}>
        <CodeField clear={content} className="fixed inset-0 -z-10" />
      </React.Suspense>
      <header className="flex min-h-16 items-center justify-between gap-4 px-5 py-4 sm:px-8">
        {logo ?? <span />}
        {actions ? <div className="flex items-center gap-4">{actions}</div> : null}
      </header>
      {notice ? <div className="px-5 sm:px-8">{notice}</div> : null}
      <main className="flex flex-1 items-center justify-center px-5 py-8 sm:px-8">
        <section ref={content} aria-labelledby={titleId} className={cn("w-full", wide ? "max-w-[560px]" : "max-w-[380px]")}>
          <h1 id={titleId} className="text-center font-display text-title text-balance sm:text-[28px] sm:leading-[34px]">
            {title}
          </h1>
          {description ? <div className="mx-auto mt-2.5 max-w-[440px] text-center text-body text-balance text-text-2">{description}</div> : null}
          <div className="mt-7 flex flex-col gap-4">{children}</div>
          {footer ? <div className="mt-6 text-center text-body text-text-2">{footer}</div> : null}
        </section>
      </main>
      {links ? <footer className="flex flex-wrap justify-center gap-x-6 gap-y-2 px-5 py-5 text-label text-text-3">{links}</footer> : null}
    </div>
  );
}
