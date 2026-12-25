import type { NextFunction, Request, Response } from 'express';
import { ZodError } from 'zod';

export class AppError extends Error {
  readonly status: number;
  readonly code: string;
  readonly details?: Record<string, unknown>;
  readonly headers?: Record<string, string>;

  constructor(
    status: number,
    code: string,
    message?: string,
    options?: { details?: Record<string, unknown>; headers?: Record<string, string> },
  ) {
    super(message ?? code);
    this.name = 'AppError';
    this.status = status;
    this.code = code;
    this.details = options?.details;
    this.headers = options?.headers;
  }
}

export function notFoundHandler(_req: Request, res: Response): void {
  res.status(404).json({ error: 'not_found', message: 'Route not found' });
}

export function errorHandler(
  err: unknown,
  _req: Request,
  res: Response,
  _next: NextFunction,
): void {
  if (res.headersSent) return;

  if (err instanceof AppError) {
    if (err.headers) {
      for (const [k, v] of Object.entries(err.headers)) res.setHeader(k, v);
    }
    res.status(err.status).json({
      error: err.code,
      message: err.message,
      ...(err.details ?? {}),
    });
    return;
  }

  if (err instanceof ZodError) {
    res.status(400).json({
      error: 'validation_error',
      message: 'Invalid request input',
      issues: err.issues.map((issue) => ({
        path: issue.path.join('.'),
        message: issue.message,
      })),
    });
    return;
  }

  const anyErr = err as { status?: number; type?: string; message?: string; code?: string };
  if (anyErr?.type === 'entity.parse.failed' || (err instanceof SyntaxError && anyErr?.status === 400)) {
    res.status(400).json({ error: 'invalid_json', message: 'Request body is not valid JSON' });
    return;
  }
  if (anyErr?.type === 'entity.too.large' || anyErr?.status === 413) {
    res.status(413).json({ error: 'payload_too_large', message: 'Request body is too large' });
    return;
  }
  if (anyErr?.code === '22P02') {
    // PostgreSQL invalid_text_representation, e.g. a malformed UUID in a path or query.
    res.status(400).json({ error: 'invalid_identifier', message: 'One or more identifiers are malformed' });
    return;
  }

  // Never log request bodies, tokens or passwords.
  console.error('[sentinel-iam] unhandled error:', err instanceof Error ? err.message : 'unknown');
  res.status(500).json({ error: 'internal_error', message: 'Internal server error' });
}

export function asyncHandler<T extends Request>(
  fn: (req: T, res: Response, next: NextFunction) => Promise<unknown>,
) {
  return (req: T, res: Response, next: NextFunction): void => {
    void fn(req, res, next).catch(next);
  };
}
