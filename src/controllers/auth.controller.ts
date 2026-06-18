// src/controllers/auth.controller.ts

import { Request, Response } from 'express';
import { PrismaClient }      from '@prisma/client';
import bcrypt                from 'bcryptjs';
import crypto                from 'crypto';
import { VulnerableJwtService } from '../services/jwt.vulnerable';
import { SecureJwtService }     from '../services/jwt.secure';
import { PkceService }          from '../services/pkce';

const prisma        = new PrismaClient();
const vulnJwt       = new VulnerableJwtService();
const secureJwt     = new SecureJwtService();
const pkceService   = new PkceService();

// Stockage en mémoire des codes d'autorisation PKCE (en prod : Redis)
const authCodes = new Map<string, {
  userId:        number;
  codeChallenge: string;
  expiresAt:     Date;
}>();

// ── Enregistrement (commun vulnérable / sécurisé) ─────────────────────────

export async function register(req: Request, res: Response): Promise<void> {
  const { email, password } = req.body as { email?: string; password?: string };

  if (!email || !password) {
    res.status(400).json({ error: 'email et password requis' });
    return;
  }

  try {
    const hashed = await bcrypt.hash(password, 12);
    const user   = await prisma.user.create({
      data:   { email, password: hashed },
      select: { id: true, email: true, role: true },
    });
    res.status(201).json({ message: 'Utilisateur créé', user });
  } catch {
    res.status(409).json({ error: 'Email déjà utilisé' });
  }
}

// ── Login vulnérable : token retourné dans le body (XSS exposé) ───────────

export async function loginVulnerable(req: Request, res: Response): Promise<void> {
  const { email, password } = req.body as { email?: string; password?: string };

  if (!email || !password) {
    res.status(400).json({ error: 'email et password requis' });
    return;
  }

  const user = await prisma.user.findUnique({ where: { email } });
  if (!user || !(await bcrypt.compare(password, user.password))) {
    res.status(401).json({ error: 'Identifiants invalides' });
    return;
  }

  // FAILLE : token retourné dans le body → stocké dans localStorage côté client
  // → accessible via XSS
  const token = vulnJwt.sign({ sub: user.id, role: user.role, email: user.email });
  res.json({
    message:      'Authentification réussie',
    access_token: token,   // Token en clair dans la réponse JSON
    token_type:   'Bearer',
    expires_in:   86400,   // 24 heures
  });
}

// ── Login sécurisé : token dans cookie httpOnly ────────────────────────────

export async function loginSecure(req: Request, res: Response): Promise<void> {
  const { email, password } = req.body as { email?: string; password?: string };

  if (!email || !password) {
    res.status(400).json({ error: 'email et password requis' });
    return;
  }

  const user = await prisma.user.findUnique({ where: { email } });
  if (!user || !(await bcrypt.compare(password, user.password))) {
    res.status(401).json({ error: 'Identifiants invalides' });
    return;
  }

  const accessToken          = secureJwt.sign({ sub: user.id, role: user.role, email });
  const { raw, hash }        = secureJwt.generateRefreshToken();
  const expiresAt            = new Date(Date.now() + 7 * 24 * 60 * 60 * 1000); // 7 jours

  await prisma.refreshToken.create({
    data: { tokenHash: hash, userId: user.id, expiresAt },
  });

  // Token dans cookie httpOnly — inaccessible via JavaScript (XSS-safe)
  res.cookie('access_token', accessToken, {
    httpOnly: true,
    secure:   process.env['NODE_ENV'] === 'production',
    sameSite: 'strict',
    maxAge:   15 * 60 * 1000,   // 15 minutes
  });

  res.cookie('refresh_token', raw, {
    httpOnly: true,
    secure:   process.env['NODE_ENV'] === 'production',
    sameSite: 'strict',
    path:     '/auth/refresh',  // Cookie limité à l'endpoint de refresh
    maxAge:   7 * 24 * 60 * 60 * 1000,
  });

  res.json({ message: 'Authentification réussie' });
  // Aucun token dans le body
}

// ── Endpoint OAuth 2.0 Authorization (avec PKCE) ──────────────────────────

export async function authorize(req: Request, res: Response): Promise<void> {
  const { client_id, code_challenge, code_challenge_method, redirect_uri } =
    req.query as Record<string, string | undefined>;

  if (!client_id || !code_challenge || code_challenge_method !== 'S256') {
    res.status(400).json({ error: 'Paramètres PKCE manquants ou invalides' });
    return;
  }

  if (!req.user) {
    res.status(401).json({ error: 'Utilisateur non authentifié' });
    return;
  }

  const code      = crypto.randomBytes(16).toString('hex');
  const expiresAt = new Date(Date.now() + 10 * 60 * 1000); // 10 minutes

  authCodes.set(code, {
    userId:        req.user.sub,
    codeChallenge: code_challenge,
    expiresAt,
  });

  const callbackUrl = new URL(redirect_uri ?? 'http://localhost:4000/callback');
  callbackUrl.searchParams.set('code', code);
  res.redirect(callbackUrl.toString());
}

// ── Endpoint OAuth 2.0 Token Exchange (avec vérification PKCE) ───────────

export async function token(req: Request, res: Response): Promise<void> {
  const { code, code_verifier, grant_type } =
    req.body as Record<string, string | undefined>;

  if (grant_type !== 'authorization_code' || !code || !code_verifier) {
    res.status(400).json({ error: 'Paramètres manquants' });
    return;
  }

  const entry = authCodes.get(code);
  if (!entry || entry.expiresAt < new Date()) {
    authCodes.delete(code);
    res.status(401).json({ error: 'Code invalide ou expiré' });
    return;
  }

  // Vérification PKCE : code_verifier → SHA256 → doit correspondre au challenge
  if (!pkceService.verify(code_verifier, entry.codeChallenge)) {
    authCodes.delete(code);
    res.status(401).json({ error: 'PKCE : code_verifier invalide' });
    return;
  }

  authCodes.delete(code);

  const user = await prisma.user.findUnique({ where: { id: entry.userId } });
  if (!user) {
    res.status(404).json({ error: 'Utilisateur introuvable' });
    return;
  }

  const accessToken = secureJwt.sign({
    sub: user.id, role: user.role, email: user.email,
  });

  res.json({ access_token: accessToken, token_type: 'Bearer', expires_in: 900 });
}
