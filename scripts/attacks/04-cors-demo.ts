// scripts/attacks/04-cors-demo.ts
// Scénario 4 — Security Misconfiguration CORS (OWASP API8 / CWE-287)
// Vérifie les en-têtes CORS retournés par le serveur

const API_BASE = process.env['API_BASE'] ?? 'http://localhost:3000';

async function attackCorsMisconfiguration(): Promise<void> {
  console.log('\n=== SCÉNARIO 4 : CORS Misconfiguration ===\n');

  // Simulation d'une requête cross-origin depuis un site malveillant
  const MALICIOUS_ORIGIN = 'https://evil-attacker.com';

  const res = await fetch(`${API_BASE}/health`, {
    method:  'GET',
    headers: { Origin: MALICIOUS_ORIGIN },
  });

  const acao  = res.headers.get('access-control-allow-origin');
  const acac  = res.headers.get('access-control-allow-credentials');

  console.log('[1] Requête depuis une origine malveillante :');
  console.log(`    Origin envoyé : ${MALICIOUS_ORIGIN}`);
  console.log(`    Access-Control-Allow-Origin      : ${acao ?? '(absent)'}`);
  console.log(`    Access-Control-Allow-Credentials : ${acac ?? '(absent)'}`);

  const vulnerable = acao === '*' || acao === MALICIOUS_ORIGIN;

  if (vulnerable && acac === 'true') {
    console.log('\n❌  CONFIGURATION VULNÉRABLE :');
    console.log('    origin="*" avec credentials=true permet à un site');
    console.log('    malveillant d\'effectuer des requêtes authentifiées');
    console.log('    et de récupérer les tokens JWT en transit.');
    console.log('\n    Scénario d\'attaque :');
    console.log('    <script>fetch("http://localhost:3000/orders",');
    console.log('      {credentials:"include"}).then(r=>r.json())');
    console.log('      .then(d=>exfiltrate(d))</script>');
  } else if (acao === null) {
    console.log('\n✅  Requête cross-origin bloquée — aucun en-tête CORS retourné');
  } else {
    console.log('\n✅  Configuration CORS restrictive — origine malveillante rejetée');
  }

  // Vérification des en-têtes de sécurité (mode secure uniquement)
  console.log('\n[2] En-têtes de sécurité HTTP :');
  const securityHeaders = [
    'x-frame-options',
    'x-content-type-options',
    'strict-transport-security',
    'content-security-policy',
  ];
  for (const h of securityHeaders) {
    const val = res.headers.get(h);
    console.log(`    ${h}: ${val ?? '❌ absent'}`);
  }

  console.log('\nCatégorie : OWASP API8 — Security Misconfiguration');
  console.log('Correction : liste blanche d\'origines + SameSite=Strict + Helmet');
}

attackCorsMisconfiguration().catch(console.error);
