import { render, screen } from '@testing-library/react';
import { describe, expect, it, vi } from 'vitest';
import { ErrorBoundary } from './ErrorBoundary';

function Boom(): never {
  throw new Error('synthetic render crash');
}

describe('ErrorBoundary', () => {
  it('catches render errors and displays fallback message with Reload button', () => {
    const spy = vi.spyOn(console, 'error').mockImplementation(() => {});
    try {
      render(
        <ErrorBoundary>
          <Boom />
        </ErrorBoundary>,
      );
      expect(screen.getByText(/encountered a rendering error/i)).toBeInTheDocument();
      expect(screen.getByText('synthetic render crash')).toBeInTheDocument();
      expect(screen.getByRole('button', { name: 'Reload' })).toBeInTheDocument();
    } finally {
      spy.mockRestore();
    }
  });
});
