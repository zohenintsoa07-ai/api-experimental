// src/routes/auth.routes.ts
import { Router }      from 'express';
import * as authCtrl   from '../controllers/auth.controller';
import { authenticateSecure } from '../middlewares/auth.secure';

export function createAuthRoutes(mode: 'vulnerable' | 'secure'): Router {
  const router = Router();

  // Commun
  router.post('/register', authCtrl.register);

  if (mode === 'vulnerable') {
    router.post('/login', authCtrl.loginVulnerable);
  } else {
    router.post('/login',     authCtrl.loginSecure);
    router.get( '/authorize', authenticateSecure, authCtrl.authorize);
    router.post('/token',     authCtrl.token);
  }

  return router;
}
