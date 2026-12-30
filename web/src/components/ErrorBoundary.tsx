import React from 'react';
import { BRAND } from '../brand';

interface ErrorBoundaryState {
  error: Error | null;
}

export class ErrorBoundary extends React.Component<
  { children: React.ReactNode },
  ErrorBoundaryState
> {
  state: ErrorBoundaryState = { error: null };

  static getDerivedStateFromError(error: Error): ErrorBoundaryState {
    return { error };
  }

  render() {
    if (!this.state.error) return this.props.children;
    return (
      <div className="min-h-dvh flex items-center justify-center p-6 bg-[var(--bg-canvas)] text-[var(--ink-1)]">
        <div className="liquid-glass max-w-md w-full rounded-2xl p-6 space-y-3">
          <h1 className="text-base font-semibold">{BRAND.name} encountered a rendering error</h1>
          <p className="text-xs font-mono ink-2 break-words">{this.state.error.message}</p>
          <button
            type="button"
            onClick={() => window.location.reload()}
            className="liquid-pill inline-flex min-h-[36px] items-center rounded-full px-4 text-xs font-medium cursor-pointer"
          >
            Reload
          </button>
        </div>
      </div>
    );
  }
}
