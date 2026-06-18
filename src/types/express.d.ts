// src/types/express.d.ts
// Extension du type Request d'Express pour inclure l'utilisateur authentifié

export interface AuthUser {
  sub:   number;
  role:  string;
  email: string;
}

declare global {
  namespace Express {
    interface Request {
      user?: AuthUser;
    }
  }
}
