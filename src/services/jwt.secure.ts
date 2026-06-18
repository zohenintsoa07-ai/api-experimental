// src/services/jwt.secure.ts
// Configuration sécurisée — RS256, TTL minimal, claims stricts, refresh tokens

import jwt   from 'jsonwebtoken';
import crypto from 'crypto';
import { readFileSync, existsSync } from 'fs';
import { join } from 'path';
import { AuthUser } from '../types/express';

const KEYS_DIR   = join(process.cwd(), 'keys');
const ISSUER     = process.env['JWT_ISSUER']   ?? 'api-experimental';
const AUDIENCE   = process.env['JWT_AUDIENCE'] ?? 'api-client';

function loadKey(filename: string): Buffer {
  const path = join(KEYS_DIR, filename);
  if (!existsSync(path)) {
    throw new Error(
      `Clé introuvable : ${path}\n` +
      'Exécutez : npm run keys:generate'
    );
  }
  return readFileSync(path);
}

export class SecureJwtService {
  private readonly privateKey: Buffer;
  private readonly publicKey:  Buffer;

  constructor() {
    this.privateKey = loadKey('private.pem');
    this.publicKey  = loadKey('public.pem');
  }

  sign(payload: AuthUser): string {
    return jwt.sign(
      { sub: payload.sub, role: payload.role, email: payload.email },
      this.privateKey,
      {
        algorithm: 'RS256',    // Asymétrique — la clé privée ne quitte jamais le serveur
        expiresIn: '15m',      // TTL minimal — fenêtre d'exploitation de 15 minutes
        issuer:    ISSUER,     // Claim iss vérifié à chaque requête
        audience:  AUDIENCE,   // Claim aud vérifié à chaque requête
      }
    );
  }

  verify(token: string): AuthUser {
    const decoded = jwt.verify(token, this.publicKey, {
      algorithms: ['RS256'],  // Liste blanche stricte — rejette HS256, 'none', etc.
      issuer:     ISSUER,
      audience:   AUDIENCE,
      complete:   false,
    }) as jwt.JwtPayload;

    return {
      sub:   decoded['sub'] as unknown as number,
      role:  decoded['role'] as string,
      email: decoded['email'] as string,
    };
  }

  /**
   * Génère un refresh token opaque de 256 bits.
   * Stocké haché (SHA-256) en base de données, jamais en clair.
   */
  generateRefreshToken(): { raw: string; hash: string } {
    const raw  = crypto.randomBytes(32).toString('hex');
    const hash = crypto.createHash('sha256').update(raw).digest('hex');
    return { raw, hash };
  }
}
