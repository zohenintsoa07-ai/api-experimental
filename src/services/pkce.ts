// src/services/pkce.ts
// Implémentation PKCE (Proof Key for Code Exchange) — RFC 7636
// Protection du flux Authorization Code contre l'interception

import crypto from 'crypto';

export interface PkceChallenge {
  codeVerifier:  string;   // Secret côté client — 256 bits d'entropie
  codeChallenge: string;   // SHA-256(codeVerifier) envoyé au serveur
  method:        'S256';
}

export class PkceService {
  /**
   * Génère la paire (codeVerifier, codeChallenge) côté client.
   * RFC 7636 Section 4.1 : code_verifier = 32 octets aléatoires encodés BASE64URL
   * RFC 7636 Section 4.2 : code_challenge = BASE64URL(SHA256(code_verifier))
   */
  generate(): PkceChallenge {
    const codeVerifier = crypto
      .randomBytes(32)
      .toString('base64url');

    const codeChallenge = crypto
      .createHash('sha256')
      .update(codeVerifier)
      .digest('base64url');

    return { codeVerifier, codeChallenge, method: 'S256' };
  }

  /**
   * Vérifie côté serveur que le codeVerifier reçu correspond
   * au codeChallenge stocké lors de la demande d'autorisation.
   * Utilise une comparaison à temps constant pour éviter les timing attacks.
   */
  verify(codeVerifier: string, storedChallenge: string): boolean {
    const computed = crypto
      .createHash('sha256')
      .update(codeVerifier)
      .digest('base64url');

    try {
      return crypto.timingSafeEqual(
        Buffer.from(computed,       'utf8'),
        Buffer.from(storedChallenge,'utf8')
      );
    } catch {
      return false;
    }
  }
}
