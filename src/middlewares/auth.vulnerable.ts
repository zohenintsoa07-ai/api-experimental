// src/middlewares/auth.vulnerable.ts
// ⚠️  Middleware vulnérable — pas de vérification d'algorithme ni de claims

import { Request, Response, NextFunction } from 'express';
import { VulnerableJwtService } from '../services/jwt.vulnerable';

const jwtService = new VulnerableJwtService();

export function authenticateVulnerable(
  req: Request,
  res: Response,
  next: NextFunction
): void {
  const authHeader = req.headers['authorization'];

  if (!authHeader?.startsWith('Bearer ')) {
    res.status(401).json({ error: 'Token manquant ou format invalide' });
    return;
  }

  const token = authHeader.slice(7);

  try {
    // FAILLE : aucune liste blanche d'algorithmes acceptés
    // FAILLE : aucune vérification des claims iss / aud
    req.user = jwtService.verify(token);
    next();
  } catch {
    res.status(401).json({ error: 'Token invalide ou expiré' });
  }
}
