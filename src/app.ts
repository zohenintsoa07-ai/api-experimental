// src/app.ts
// Fabrique d'application — sélectionne la configuration selon APP_MODE

import express, { Application, Request, Response } from 'express';
import cors          from 'cors';
import helmet        from 'helmet';
import cookieParser  from 'cookie-parser';
import { createAuthRoutes }  from './routes/auth.routes';
import { createOrderRoutes } from './routes/orders.routes';

export type AppMode = 'vulnerable' | 'secure';

export function createApp(mode: AppMode): Application {
  const app = express();
  app.use(express.json());
  app.use(cookieParser());

  // ── Configuration CORS ───────────────────────────────────────────────────

  if (mode === 'vulnerable') {
    // FAILLE : le serveur reflète n'importe quelle origine avec credentials
    // origin:true = "Access-Control-Allow-Origin: <origin_de_la_requête>" pour toute origine
    // Plus dangereux que '*' car contourne aussi la restriction navigateur sur credentials
    app.use(cors({ origin: true, credentials: true }));
  } else {
    const ALLOWED = new Set([
      process.env['CLIENT_URL'] ?? 'http://localhost:4000',
    ]);
    app.use(cors({
      origin: (origin, cb) => {
        if (!origin || ALLOWED.has(origin)) cb(null, true);
        else cb(new Error(`CORS : origine non autorisée — ${origin}`));
      },
      credentials:    true,
      allowedHeaders: ['Authorization', 'Content-Type'],
      maxAge:         600,
    }));
    // En-têtes de sécurité HTTP
    app.use(helmet({
      contentSecurityPolicy: { directives: { defaultSrc: ["'self'"] } },
      hsts:                  { maxAge: 31_536_000 },
    }));
  }

  // ── Routes ───────────────────────────────────────────────────────────────

  app.use('/auth',   createAuthRoutes(mode));
  app.use('/orders', createOrderRoutes(mode));

  // ── Santé ────────────────────────────────────────────────────────────────

  app.get('/health', (_req: Request, res: Response) => {
    res.json({ status: 'ok', mode, timestamp: new Date().toISOString() });
  });

  // ── 404 ──────────────────────────────────────────────────────────────────

  app.use((_req: Request, res: Response) => {
    res.status(404).json({ error: 'Route introuvable' });
  });

  return app;
}
