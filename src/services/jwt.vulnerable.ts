// src/services/jwt.vulnerable.ts
// ⚠️  CONFIGURATION DÉLIBÉRÉMENT VULNÉRABLE — usage expérimental uniquement
// Failles : secret faible (H=35.73 bits), TTL excessif, pas de claims iss/aud

import jwt from 'jsonwebtoken';
import { AuthUser } from '../types/express';

// FAILLE 1 : secret à faible entropie — H = 6 × log₂(62) = 35.73 bits < 128 bits
// Compromissible par brute-force en ≈ 3.7 secondes (GPU, hashcat HMAC-SHA256)
const WEAK_SECRET = process.env['VULNERABLE_JWT_SECRET'] ?? 'secret';

// FAILLE 2 : TTL de 24 heures — fenêtre d'exploitation de 1440 minutes
const EXCESSIVE_TTL = '24h';

export class VulnerableJwtService {
  sign(payload: AuthUser): string {
    return jwt.sign(
      { sub: payload.sub, role: payload.role, email: payload.email },
      WEAK_SECRET,
      {
        algorithm: 'HS256',
        expiresIn: EXCESSIVE_TTL,
        // FAILLE 3 : absence des claims iss et aud — pas de vérification d'origine
      }
    );
  }

  verify(token: string): AuthUser {
    // FAILLE 4 : algorithme non contraint — accepte implicitement tout
    // algorithme présent dans le header, y compris 'none' selon les versions
    const decoded = jwt.verify(token, WEAK_SECRET) as jwt.JwtPayload;
    return {
      sub:   decoded['sub'] as unknown as number,
      role:  decoded['role'] as string,
      email: decoded['email'] as string,
    };
  }
}
