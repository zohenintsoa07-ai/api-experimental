// src/routes/orders.routes.ts
import { Router }      from 'express';
import * as ordCtrl    from '../controllers/orders.controller';
import { authenticateVulnerable } from '../middlewares/auth.vulnerable';
import { authenticateSecure, requireRole } from '../middlewares/auth.secure';

export function createOrderRoutes(mode: 'vulnerable' | 'secure'): Router {
  const router = Router();

  if (mode === 'vulnerable') {
    const auth = authenticateVulnerable;
    router.get('/',    auth, ordCtrl.getOrdersVulnerable);
    router.get('/:orderId', auth, ordCtrl.getOrderVulnerable);  // BOLA ici
  } else {
    const auth = authenticateSecure;
    router.get('/',         auth, ordCtrl.getOrdersSecure);
    router.get('/:orderId', auth, ordCtrl.getOrderSecure);
    router.get('/admin/all',auth, requireRole('ADMIN'), ordCtrl.getAllOrdersAdmin);
  }

  return router;
}
