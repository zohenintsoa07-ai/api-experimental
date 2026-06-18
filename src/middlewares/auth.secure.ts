// src/middlewares/auth.secure.ts
// Middleware sécurisé — RS256 uniquement, cookie httpOnly, claims stricts

import { Request, Response, NextFunction } from 'express';
import { SecureJwtService } from '../services/jwt.secure';

const jwtService = new SecureJwtService();

export function authenticateSecure(
  req: Request,
  res: Response,
  next: NextFunction
): void {
  // Lecture prioritaire depuis le cookie httpOnly (XSS-safe)
  // Fallback sur Authorization header pour les clients API natifs
  const token: string | undefined =
    (req.cookies as Record<string, string | undefined>)['access_token'] ??
    req.headers['authorization']?.replace('Bearer ', '');

  if (!token) {
    res.status(401).json({ error: 'Token manquant' });
    return;
  }

  try {
    // RS256 uniquement, iss et aud vérifiés dans SecureJwtService.verify()
    req.user = jwtService.verify(token);
    next();
  } catch (err) {
    const message = err instanceof Error ? err.message : 'Token invalide';
    res.status(401).json({ error: message });
  }
}

/**
 * Middleware de vérification du rôle.
 * À utiliser après authenticateSecure.
 */
export function requireRole(role: string) {
  return (req: Request, res: Response, next: NextFunction): void => {
    if (!req.user || req.user.role !== role) {
      res.status(403).json({ error: 'Accès interdit : rôle insuffisant' });
      return;
    }
    next();
  };
}
