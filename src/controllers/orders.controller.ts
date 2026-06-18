// src/controllers/orders.controller.ts
// Démontre la vulnérabilité BOLA (API1/CWE-862) et sa correction

import { Request, Response } from 'express';
import { PrismaClient }      from '@prisma/client';

const prisma = new PrismaClient();

// ── Version vulnérable : BOLA (Broken Object Level Authorization) ─────────
// Aucune vérification que la ressource appartient à l'utilisateur authentifié

export async function getOrderVulnerable(req: Request, res: Response): Promise<void> {
  const orderId = parseInt(req.params['orderId'] ?? '0', 10);

  if (isNaN(orderId) || orderId <= 0) {
    res.status(400).json({ error: 'orderId invalide' });
    return;
  }

  // FAILLE BOLA : accès à n'importe quelle commande par id
  // Alice (id=1) peut accéder aux commandes de Bob (id=2) en changeant orderId
  const order = await prisma.order.findUnique({
    where: { id: orderId },
  });

  if (!order) {
    res.status(404).json({ error: 'Commande introuvable' });
    return;
  }

  res.json(order);
}

export async function getOrdersVulnerable(req: Request, res: Response): Promise<void> {
  if (!req.user) { res.status(401).json({ error: 'Non authentifié' }); return; }

  // FAILLE : retourne TOUTES les commandes, pas seulement celles de l'utilisateur
  const orders = await prisma.order.findMany();
  res.json(orders);
}

// ── Version sécurisée : vérification stricte du propriétaire ─────────────

export async function getOrderSecure(req: Request, res: Response): Promise<void> {
  if (!req.user) { res.status(401).json({ error: 'Non authentifié' }); return; }

  const orderId = parseInt(req.params['orderId'] ?? '0', 10);

  if (isNaN(orderId) || orderId <= 0) {
    res.status(400).json({ error: 'orderId invalide' });
    return;
  }

  // Correction BOLA : filtre sur (id ET userId) — ownership vérifié en base
  const order = await prisma.order.findFirst({
    where: {
      id:     orderId,
      userId: req.user.sub,   // La commande DOIT appartenir à l'utilisateur courant
    },
  });

  if (!order) {
    // 403 Forbidden — on ne révèle pas si la ressource existe pour un autre user
    res.status(403).json({ error: 'Accès interdit à cette ressource' });
    return;
  }

  res.json(order);
}

export async function getOrdersSecure(req: Request, res: Response): Promise<void> {
  if (!req.user) { res.status(401).json({ error: 'Non authentifié' }); return; }

  // Retourne uniquement les commandes appartenant à l'utilisateur authentifié
  const orders = await prisma.order.findMany({
    where:   { userId: req.user.sub },
    orderBy: { createdAt: 'desc' },
  });

  res.json(orders);
}

// ── Admin uniquement ───────────────────────────────────────────────────────

export async function getAllOrdersAdmin(req: Request, res: Response): Promise<void> {
  if (!req.user || req.user.role !== 'ADMIN') {
    res.status(403).json({ error: 'Réservé aux administrateurs' });
    return;
  }

  const orders = await prisma.order.findMany({
    include: { user: { select: { email: true } } },
    orderBy: { createdAt: 'desc' },
  });

  res.json(orders);
}
