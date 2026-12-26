import * as React from "react";
import { Button, ErrorState } from "@kestiro/ui";

interface State {
  error: Error | null;
}

/**
 * Catches a page that fails to render or whose code fails to load (for example after Kestiro was
 * updated while the tab stayed open). The rest of the console, the kill switch included, keeps working.
 */
export class RouteErrorBoundary extends React.Component<{ children: React.ReactNode; resetKey?: string }, State> {
  override state: State = { error: null };

  static getDerivedStateFromError(error: Error): State {
    return { error };
  }

  override componentDidUpdate(prev: { resetKey?: string }) {
    if (prev.resetKey !== this.props.resetKey && this.state.error) this.setState({ error: null });
  }

  override render() {
    if (!this.state.error) return this.props.children;
    const chunk = /dynamically imported module|Loading chunk|Importing a module script failed/i.test(this.state.error.message);
    return (
      <ErrorState
        title="This page could not load"
        description={
          chunk
            ? "Kestiro may have been updated while this tab was open. Reload to get the new version."
            : "Something in this page failed. The rest of the console still works. Reload to try again."
        }
        secondaryAction={
          <Button variant="secondary" onClick={() => window.location.reload()}>
            Reload the page
          </Button>
        }
        onRetry={() => this.setState({ error: null })}
      />
    );
  }
}
