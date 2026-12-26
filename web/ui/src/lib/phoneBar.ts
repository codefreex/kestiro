import * as React from "react";

/**
 * Height of the phone bottom bar (Findings, Threads, Stop agents, Approvals, More), including the
 * home-indicator inset. AppShell and the console's workspace shell both use it.
 */
export const PHONE_BAR_HEIGHT = "calc(64px + env(safe-area-inset-bottom, 0px))";

/**
 * True inside a shell that shows the phone bottom bar. Sheets read it and stop above the bar, so
 * Stop agents stays visible and usable while a sheet is open (ADR 0003 R5). Provide it from any
 * shell that renders its own bottom bar.
 */
export const PhoneBarContext = React.createContext<boolean>(false);

/** Whether a phone bottom bar is on screen below this component. */
export function usePhoneBar(): boolean {
  return React.useContext(PhoneBarContext);
}
