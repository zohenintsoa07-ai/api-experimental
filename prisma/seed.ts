// prisma/seed.ts
import { PrismaClient } from '@prisma/client';
import bcrypt from 'bcryptjs';

const prisma = new PrismaClient();

async function main(): Promise<void> {
  console.log('Seeding database...');

  // Création de deux utilisateurs
  const alice = await prisma.user.upsert({
    where:  { email: 'alice@example.com' },
    update: {},
    create: {
      email:    'alice@example.com',
      password: await bcrypt.hash('password123', 12),
      role:     'USER',
    },
  });

  const bob = await prisma.user.upsert({
    where:  { email: 'bob@example.com' },
    update: {},
    create: {
      email:    'bob@example.com',
      password: await bcrypt.hash('password456', 12),
      role:     'USER',
    },
  });

  const admin = await prisma.user.upsert({
    where:  { email: 'admin@example.com' },
    update: {},
    create: {
      email:    'admin@example.com',
      password: await bcrypt.hash('adminpass', 12),
      role:     'ADMIN',
    },
  });

  // Commandes pour Alice (données privées)
  await prisma.order.createMany({
    data: [
      { userId: alice.id, amount: 150.00, status: 'completed' },
      { userId: alice.id, amount: 89.99,  status: 'pending'   },
    ],
    skipDuplicates: true,
  });

  // Commandes pour Bob (données privées)
  await prisma.order.createMany({
    data: [
      { userId: bob.id, amount: 299.00, status: 'completed' },
      { userId: bob.id, amount: 45.50,  status: 'shipped'   },
    ],
    skipDuplicates: true,
  });

  console.log(`Créé : Alice (id=${alice.id}), Bob (id=${bob.id}), Admin (id=${admin.id})`);
  console.log('Seed terminé.');
}

main()
  .catch((e) => { console.error(e); process.exit(1); })
  .finally(async () => { await prisma.$disconnect(); });
