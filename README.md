# API Expérimentale — OAuth 2.0 / JWT Security
## Mémoire M2 MISS — Université de Fianarantsoa

API expérimentale démonttrant les vulnérabilités OWASP API Security Top 10
pour les mécanismes OAuth 2.0 et JWT, et leurs contre-mesures.

---

## Installation

```bash
npm install
cp .env.example .env
npm run db:push
npm run db:seed
```

---

## Démarrage

### Mode vulnérable (Chapitre 3 — avant sécurisation)
```bash
npm run dev:vulnerable
# → http://localhost:3000  |  ⚠️ Configuration délibérément vulnérable
```

### Mode sécurisé (Chapitre 3 — après sécurisation)
```bash
# Générer les clés RSA d'abord
npm run keys:generate

# Démarrer
npm run dev:secure
# → http://localhost:3000  |  ✅ Configuration sécurisée
```

---

## Endpoints

### Authentification
| Méthode | Route | Description |
|---------|-------|-------------|
| POST | /auth/register | Créer un compte |
| POST | /auth/login | Connexion (vulnérable : token dans body / sécurisé : cookie httpOnly) |
| GET  | /auth/authorize | Flux OAuth 2.0 avec PKCE (mode sécurisé uniquement) |
| POST | /auth/token | Échange du code d'autorisation (mode sécurisé uniquement) |

### Commandes
| Méthode | Route | Description |
|---------|-------|-------------|
| GET | /orders | Liste des commandes |
| GET | /orders/:id | Commande par ID (BOLA en mode vulnérable) |
| GET | /orders/admin/all | Toutes les commandes (ADMIN uniqueme
nt, mode sécurisé) |

---

## Scénarios d'attaque

Démarrez le serveur en mode vulnérable, puis dans un autre terminal :

```bash
# Scénario 1 : Algorithm Confusion Attack (OWASP API2)
npm run attack:1

# Scénario 2 : Brute-Force du secret JWT (OWASP API2)
npm run attack:2

# Scénario 3 : BOLA — accès aux données d'un autre utilisateur (OWASP API1)
npm run attack:3

# Scénario 4 : Vérification CORS misconfiguration (OWASP API8)
npm run attack:4
```

Redémarrez en mode sécurisé (`npm run dev:secure`) et relancez les mêmes scripts
pour observer le rejet des attaques.

---

## Analyse quantitative (Chapitre 3)

| Paramètre | Vulnérable | Sécurisé |
|-----------|-----------|---------|
| Algorithme JWT | HS256 | RS256 |
| Secret | `secret` (6 chars) | RSA 2048 bits |
| Entropie H | 35.73 bits | 2048 bits |
| TTL | 24 heures | 15 minutes |
| Stockage token | body JSON → localStorage | cookie httpOnly |
| Temps brute-force GPU | ≈ 7.4 secondes | impraticable |
| CORS | `*` + credentials | liste blanche |
| PKCE | non | RFC 7636 |

---

## Structure du projet

```
api-experimental/
├── prisma/
│   ├── schema.prisma     Modèle de données (User, Order, RefreshToken)
│   └── seed.ts           Données initiales (Alice, Bob, Admin)
├── keys/                 Clés RSA (générées par npm run keys:generate)
├── src/
│   ├── types/            Extensions de types Express
│   ├── services/         JWT (vulnérable + sécurisé), PKCE
│   ├── middlewares/      Authentification (vulnérable + sécurisé)
│   ├── controllers/      Auth, Orders
│   ├── routes/           Routeurs (mode-aware)
│   ├── app.ts            Fabrique d'application
│   └── server.ts         Point d'entrée
└── scripts/
    ├── generate-keys.ts  Génération RSA
    └── attacks/          Scripts de démonstration des 4 scénarios
```

---

## Stack technique

- **Node.js** 20 LTS
- **Express** 4.x
- **TypeScript** 5.x (`strict: true`)
- **Prisma ORM** 5.x — SQLite
- **jsonwebtoken** 9.x
- **bcrypt** 5.x
- **helmet** 7.x
