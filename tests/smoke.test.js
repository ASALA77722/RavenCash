'use strict';
/* Tests de publication RavenCash : serveur réel sur base temporaire, aucun cookie
   (jeton Bearer uniquement, comme sur mobile dans une iframe). */
const { test } = require('node:test');
const assert = require('node:assert/strict');
const http = require('node:http');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { spawn } = require('node:child_process');

const ROOT = path.join(__dirname, '..');

async function startServer(port, extraEnv = {}) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'ravencash-test-'));
  const dbPath = path.join(dir, 'test.db');
  const env = { ...process.env, PORT: String(port), DATABASE_PATH: dbPath, APP_URL: `http://127.0.0.1:${port}` };
  for (const k of ['ADMIN_EMAIL', 'ADMIN_PASSWORD', 'ADMIN_NAME', 'ADMIN_DOB', 'SMTP_HOST', 'MAIL_WEBHOOK_URL', 'TRUST_PROXY']) delete env[k];
  Object.assign(env, extraEnv);
  const proc = spawn(process.execPath, ['server.js'], { cwd: ROOT, env, stdio: ['ignore', 'pipe', 'pipe'] });
  let logs = '';
  proc.stdout.on('data', d => { logs += d; });
  proc.stderr.on('data', d => { logs += d; });
  const base = `http://127.0.0.1:${port}`;
  const deadline = Date.now() + 15000;
  for (;;) {
    try { const r = await fetch(base + '/health'); if (r.ok) break; } catch {}
    if (Date.now() > deadline) { proc.kill(); throw new Error('Serveur non démarré. Logs:\n' + logs); }
    await new Promise(r => setTimeout(r, 200));
  }
  return { proc, base, dbPath, logs: () => logs };
}

async function req(base, p, { method = 'GET', body, token } = {}) {
  const headers = { 'Content-Type': 'application/json' };
  if (method === 'POST') headers['X-Takecash'] = '1';
  if (token) headers.Authorization = 'Bearer ' + token;
  const r = await fetch(base + p, { method, headers, body: body === undefined ? undefined : JSON.stringify(body) });
  const text = await r.text();
  let json = {};
  try { json = JSON.parse(text); } catch {}
  return { status: r.status, body: json, headers: r.headers, text };
}

test('parcours complet de publication', async () => {
  // Relais email factice local pour capturer les vrais liens envoyés (vérification / réinitialisation)
  const mails = [];
  const mailServer = http.createServer((rq, rs) => {
    let d = ''; rq.on('data', c => { d += c; }); rq.on('end', () => {
      try { mails.push(JSON.parse(d)); } catch {}
      rs.writeHead(200, { 'Content-Type': 'application/json' }); rs.end('{}');
    });
  });
  await new Promise(r => mailServer.listen(3198, '127.0.0.1', r));
  const waitMail = async (frag, to) => {
    const deadline = Date.now() + 8000;
    while (Date.now() < deadline) {
      const m = mails.find(x => (!to || x.to === to) && (x.text || '').includes(frag));
      if (m) return m;
      await new Promise(r => setTimeout(r, 100));
    }
    throw new Error('Email non reçu: ' + frag);
  };

  const { proc, base } = await startServer(3196, { MAIL_WEBHOOK_URL: 'http://127.0.0.1:3198/mail' });
  try {
    // 1) Premier compte = administrateur, session par jeton sans cookie
    let r = await req(base, '/api/auth/register', { method: 'POST', body: { name: 'Admin Test', email: 'admin@test.fr', password: 'RecetteForte42!', dob: '1990-01-01', accept_terms: true } });
    assert.equal(r.status, 201, JSON.stringify(r.body));
    assert.equal(r.body.user.role, 'admin');
    const adminTok = r.body.token; assert.ok(adminTok);
    const adminId = r.body.user.id;
    r = await req(base, '/api/me', { token: adminTok });
    assert.equal(r.body.user.email, 'admin@test.fr');
    assert.ok(!JSON.stringify(r.body.palier).includes('palier_reward_cents'), 'le montant du palier ne doit jamais fuiter côté utilisateur');
    r = await req(base, '/api/public');
    assert.ok(!JSON.stringify(r.body.settings).includes('palier_reward_cents'));

    // Inscription refusée : date invalide / futur (contournement API)
    r = await req(base, '/api/auth/register', { method: 'POST', body: { name: 'X', email: 'bad-date@test.fr', password: 'RecetteForte42!', dob: 'garbage', accept_terms: true } });
    assert.equal(r.status, 400);
    r = await req(base, '/api/auth/register', { method: 'POST', body: { name: 'X', email: 'future@test.fr', password: 'RecetteForte42!', dob: '2099-01-01', accept_terms: true } });
    assert.equal(r.status, 400);
    // Utilisatrice Alice
    r = await req(base, '/api/auth/register', { method: 'POST', body: { name: 'Alice', email: 'alice@test.fr', password: 'RecetteForte42!', dob: '1995-05-05', accept_terms: true } });
    assert.equal(r.status, 201);
    let aliceTok = r.body.token; const aliceId = r.body.user.id;
    r = await req(base, '/api/admin/overview', { token: aliceTok });
    assert.equal(r.status, 403, 'un non-admin ne doit pas accéder à l’administration');

    // 2) Fournisseur manuel : slug validé, doublon = 409 (pas 500)
    r = await req(base, '/api/admin/providers', { method: 'POST', token: adminTok, body: { slug: 'Bad Slug!', name: 'B', requires_cash_rewards: true } });
    assert.equal(r.status, 400);
    r = await req(base, '/api/admin/providers', { method: 'POST', token: adminTok, body: { slug: 'manuel-test', name: 'Partenaire manuel', requires_cash_rewards: true, enabled: true, validation_mode: 'manuel', payout_cents: 100 } });
    assert.equal(r.status, 201, JSON.stringify(r.body));
    const provId = r.body.id;
    r = await req(base, '/api/admin/providers', { method: 'POST', token: adminTok, body: { slug: 'manuel-test', name: 'Doublon', requires_cash_rewards: true } });
    assert.equal(r.status, 409);
    // Anti-SSRF : une synchro vers une adresse privée/loopback est refusée avant tout appel réseau
    r = await req(base, '/api/admin/providers', { method: 'POST', token: adminTok, body: { slug: 'ssrf-test', name: 'Fournisseur SSRF', requires_cash_rewards: true, enabled: true, integration_type: 'api', api_url: 'http://127.0.0.1:9/offres' } });
    assert.equal(r.status, 201, JSON.stringify(r.body));
    r = await req(base, `/api/admin/providers/${r.body.id}/sync`, { method: 'POST', token: adminTok, body: {} });
    assert.equal(r.status, 400, JSON.stringify(r.body));
    assert.match(r.body.error, /privée|loopback/, 'SSRF refusée explicitement');
    // Anti-SSRF par nom : 'localhost' (résolu en loopback) et hôte irresolvable refusés aussi
    r = await req(base, '/api/admin/providers', { method: 'POST', token: adminTok, body: { slug: 'ssrf-dns', name: 'Fournisseur DNS', requires_cash_rewards: true, enabled: true, integration_type: 'api', api_url: 'http://localhost:9/offres' } });
    assert.equal(r.status, 201, JSON.stringify(r.body));
    r = await req(base, `/api/admin/providers/${r.body.id}/sync`, { method: 'POST', token: adminTok, body: {} });
    assert.equal(r.status, 400, JSON.stringify(r.body));
    assert.match(r.body.error, /privée|loopback/, 'nom résolu en adresse privée refusé');
    r = await req(base, '/api/admin/providers', { method: 'POST', token: adminTok, body: { slug: 'ssrf-nx', name: 'Fournisseur NX', requires_cash_rewards: true, enabled: true, integration_type: 'api', api_url: 'http://hote-inconnu-inexistant.invalid/offres' } });
    assert.equal(r.status, 201, JSON.stringify(r.body));
    r = await req(base, `/api/admin/providers/${r.body.id}/sync`, { method: 'POST', token: adminTok, body: {} });
    assert.equal(r.status, 400, JSON.stringify(r.body));
    assert.match(r.body.error, /refusée/, 'hôte irresolvable refusé');

    // Catégorie en doublon = 409 ; mission à 0 € = 400 ; mission valide
    r = await req(base, '/api/admin/categories', { method: 'POST', token: adminTok, body: { slug: 'videos', name: 'Doublon' } });
    assert.equal(r.status, 409);
    const pub = (await req(base, '/api/public')).body;
    assert.equal(typeof pub.settings.mail_configured, 'boolean', 'le frontend sait si le renvoi d’email est possible');
    const catVideos = pub.categories.find(c => c.slug === 'videos').id;
    r = await req(base, '/api/admin/missions', { method: 'POST', token: adminTok, body: { title: 'Gratuite', provider_id: provId, category_id: catVideos, reward_cents: 0 } });
    assert.equal(r.status, 400);
    r = await req(base, '/api/admin/missions', { method: 'POST', token: adminTok, body: { title: 'Mission test', provider_id: provId, category_id: catVideos, reward_cents: 250 } });
    assert.equal(r.status, 201, JSON.stringify(r.body));
    const missionId = r.body.id;

    // 3) Email non vérifié : mission refusée. Vérification via le lien reçu par email, puis démarrage OK
    r = await req(base, '/api/missions/start', { method: 'POST', token: aliceTok, body: { mission_id: missionId } });
    assert.equal(r.status, 403, 'mission refusée tant que l’email n’est pas vérifié');
    const amail = await waitMail('/#/verify/', 'alice@test.fr');
    const atok = (amail.text.match(/#\/verify\/([a-f0-9]+)/) || [])[1];
    assert.ok(atok, 'lien de vérification reçu par email');
    r = await req(base, '/api/auth/verify', { method: 'POST', body: { token: atok } });
    assert.equal(r.status, 200, JSON.stringify(r.body));
    // Démarrage par jeton seul, anti-doublon pending, complétion manuelle, validation admin
    r = await req(base, '/api/missions/start', { method: 'POST', token: aliceTok, body: { mission_id: missionId } });
    assert.equal(r.status, 201, JSON.stringify(r.body));
    const convId = r.body.conversion_id;
    r = await req(base, '/api/missions/start', { method: 'POST', token: aliceTok, body: { mission_id: missionId } });
    assert.equal(r.status, 409, 'double démarrage de la même mission refusé');
    r = await req(base, `/api/conversions/${convId}/complete`, { method: 'POST', token: aliceTok, body: {} });
    assert.equal(r.status, 200);
    r = await req(base, '/api/admin/settings', { method: 'POST', token: adminTok, body: { treasury_cents: 1000 } });
    assert.equal(r.status, 200);
    r = await req(base, `/api/admin/conversions/${convId}`, { method: 'POST', token: adminTok, body: { action: 'validate', revenue_cents: 400 } });
    assert.equal(r.status, 200, JSON.stringify(r.body));
    r = await req(base, '/api/wallet', { token: aliceTok });
    assert.equal(r.body.user.balance_cents, 0, 'la mission validée ne paie aucun euro');
    assert.equal(r.body.user.pending_cents, 0);
    r = await req(base, '/api/me', { token: aliceTok });
    assert.equal(r.body.user.points, 138, '138 pts (mission 250¢ × 55/100) comptés au classement');

    // 4) C'est le classement qui paie : bonus hebdomadaire du 1er rang (300 c) depuis la trésorerie
    await req(base, '/api/admin/settings', { method: 'POST', token: adminTok, body: { bonus_weekly_1: 300 } });
    r = await req(base, '/api/admin/distribute-bonuses', { method: 'POST', token: adminTok, body: { period_type: 'weekly' } });
    assert.equal(r.body.paid, 1, JSON.stringify(r.body));
    r = await req(base, '/api/wallet', { token: aliceTok });
    assert.equal(r.body.user.balance_cents, 300, 'payée par le classement, pas par la mission');

    // 5) Retraits : montant nul refusé, puis retrait réel payé par l'admin
    await req(base, '/api/admin/settings', { method: 'POST', token: adminTok, body: { withdraw_min_cents: 200 } });
    r = await req(base, '/api/withdrawals', { method: 'POST', token: aliceTok, body: { amount_cents: 0, method: 'PayPal', method_detail: 'alice@test.fr' } });
    assert.equal(r.status, 400);
    r = await req(base, '/api/withdrawals', { method: 'POST', token: aliceTok, body: { amount_cents: 200, method: 'PayPal', method_detail: 'alice@test.fr' } });
    assert.equal(r.status, 201, JSON.stringify(r.body));
    const wid = r.body.id;
    r = await req(base, `/api/admin/withdrawals/${wid}`, { method: 'POST', token: adminTok, body: { action: 'pay' } });
    assert.equal(r.status, 200, JSON.stringify(r.body));

    // 5) Paramètres : clé inconnue ignorée (liste blanche)
    r = await req(base, '/api/admin/settings', { method: 'POST', token: adminTok, body: { evil_key: 'x', treasury_cents: 150 } });
    assert.equal(r.status, 200);
    r = await req(base, '/api/admin/settings', { token: adminTok });
    assert.equal(r.body.raw.evil_key, undefined);
    assert.equal(r.body.raw.treasury_cents, '150');
    // Email de test admin : réservé à l'admin, réellement envoyé via la messagerie configurée
    r = await req(base, '/api/admin/test-mail', { method: 'POST', token: aliceTok, body: { email: 'alice@test.fr' } });
    assert.equal(r.status, 403, 'email de test refusé pour un non-admin');
    r = await req(base, '/api/admin/test-mail', { method: 'POST', token: adminTok, body: { email: 'alice@test.fr' } });
    assert.equal(r.status, 200, JSON.stringify(r.body));
    const tmail = await waitMail('email de test', 'alice@test.fr');
    assert.ok(tmail.subject.includes('RavenCash'), 'email de test bien parti via la messagerie');

    // 6) Bonus mensuel différé faute de trésorerie puis versé au second essai (non perdu)
    await req(base, '/api/admin/settings', { method: 'POST', token: adminTok, body: { bonus_monthly_1: 300 } });
    r = await req(base, '/api/admin/distribute-bonuses', { method: 'POST', token: adminTok, body: { period_type: 'monthly' } });
    assert.equal(r.body.paid, 0); assert.equal(r.body.deferred, 1);
    await req(base, '/api/admin/settings', { method: 'POST', token: adminTok, body: { treasury_cents: 1000 } });
    r = await req(base, '/api/admin/distribute-bonuses', { method: 'POST', token: adminTok, body: { period_type: 'monthly' } });
    assert.equal(r.body.paid, 1, JSON.stringify(r.body));
    r = await req(base, '/api/wallet', { token: aliceTok });
    assert.equal(r.body.user.balance_cents, 400, '100 restants (300 - 200 retirés) + 300 de bonus mensuel');

    // 7) Anti-verrouillage : le dernier admin ne peut pas se rétrograder
    r = await req(base, `/api/admin/users/${adminId}`, { method: 'POST', token: adminTok, body: { role: 'user' } });
    assert.equal(r.status, 400);

    // 8) Le mot de passe défini par l'admin n'apparaît jamais dans le journal d'audit
    r = await req(base, `/api/admin/users/${aliceId}`, { method: 'POST', token: adminTok, body: { reset_password: 'NouveauMotDePasse42' } });
    assert.equal(r.status, 200);
    r = await req(base, '/api/admin/audit', { token: adminTok });
    assert.ok(!JSON.stringify(r.body.items).includes('NouveauMotDePasse42'));
    r = await req(base, '/api/auth/login', { method: 'POST', body: { email: 'alice@test.fr', password: 'NouveauMotDePasse42' } });
    assert.equal(r.status, 200);
    aliceTok = r.body.token; // nouvelle session (l'admin a révoqué les anciennes)

    // 9) Postback token : mauvais token refusé, bon token enregistre les points une fois, rejeu ignoré
    r = await req(base, '/api/admin/providers', { method: 'POST', token: adminTok, body: { slug: 'jeton-test', name: 'Réseau jeton', requires_cash_rewards: true, enabled: true, postback_auth: 'token', postback_secret: 'secret-test', payout_cents: 50 } });
    assert.equal(r.status, 201, JSON.stringify(r.body));
    const pb = (body) => fetch(base + '/api/postback/jeton-test', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body) });
    let pr = await pb({ external_id: 'tx1', user_id: aliceId, status: 'validated', reward_cents: 120, token: 'mauvais' });
    assert.equal(pr.status, 401);
    pr = await pb({ external_id: 'tx1', user_id: aliceId, status: 'validated', reward_cents: 120, token: 'secret-test' });
    assert.equal(pr.status, 200);
    pr = await pb({ external_id: 'tx1', user_id: aliceId, status: 'validated', reward_cents: 120, token: 'secret-test' });
    const pb2 = await pr.json();
    assert.equal(pb2.duplicate, true);
    r = await req(base, '/api/wallet', { token: aliceTok });
    assert.equal(r.body.user.balance_cents, 400, 'postback = points seulement, solde inchangé');

    // 10) Emails réels via relais : vérification puis réinitialisation qui révoque les sessions
    r = await req(base, '/api/auth/register', { method: 'POST', body: { name: 'Bob', email: 'bob@test.fr', password: 'RecetteForte42!', dob: '1988-03-03', accept_terms: true } });
    assert.equal(r.status, 201);
    const bobTok = r.body.token;
    const vmail = await waitMail('/#/verify/', 'bob@test.fr');
    const vtok = (vmail.text.match(/#\/verify\/([a-f0-9]+)/) || [])[1];
    assert.ok(vtok);
    r = await req(base, '/api/auth/verify', { method: 'POST', body: { token: vtok } });
    assert.equal(r.status, 200);
    r = await req(base, '/api/me', { token: bobTok });
    assert.equal(r.body.user.email_verified, true);
    r = await req(base, '/api/auth/verify', { method: 'POST', body: { token: vtok } });
    assert.equal(r.status, 400, 'lien de vérification à usage unique');

    r = await req(base, '/api/auth/forgot', { method: 'POST', body: { email: 'bob@test.fr' } });
    assert.equal(r.status, 200);
    assert.ok(!('mail_sent' in r.body), 'réponse générique : pas d’énumération de comptes');
    const rmail = await waitMail('/#/reset/', 'bob@test.fr');
    const rtok = (rmail.text.match(/#\/reset\/([a-f0-9]+)/) || [])[1];
    assert.ok(rtok);
    r = await req(base, '/api/auth/reset', { method: 'POST', body: { token: rtok, password: 'BobNouveauMotDePasse1' } });
    assert.equal(r.status, 200);
    r = await req(base, '/api/me', { token: bobTok });
    assert.equal(r.body.user, null, 'l’ancienne session de Bob doit être révoquée après réinitialisation');
    r = await req(base, '/api/auth/login', { method: 'POST', body: { email: 'bob@test.fr', password: 'BobNouveauMotDePasse1' } });
    assert.equal(r.status, 200);
    const bobTok2 = r.body.token;

    // 11) RGPD : export puis suppression (mot de passe requis)
    r = await req(base, '/api/account/export', { token: bobTok2 });
    assert.equal(r.status, 200);
    assert.equal(r.body.user.email, 'bob@test.fr');
    r = await req(base, '/api/account/delete', { method: 'POST', token: bobTok2, body: { password: 'mauvais-mot-de-passe' } });
    assert.equal(r.status, 401);
    r = await req(base, '/api/account/delete', { method: 'POST', token: bobTok2, body: { password: 'BobNouveauMotDePasse1' } });
    assert.equal(r.status, 200);
    r = await req(base, '/api/me', { token: bobTok2 });
    assert.equal(r.body.user, null);

    // 12) Coordonnées légales : validées et publiées via /api/public
    r = await req(base, '/api/admin/settings', { method: 'POST', token: adminTok, body: { legal_email: 'pas-un-email' } });
    assert.equal(r.status, 400);
    r = await req(base, '/api/admin/settings', { method: 'POST', token: adminTok, body: { legal_editor: 'RavenCash Test', legal_email: 'contact@test.fr' } });
    assert.equal(r.status, 200);
    r = await req(base, '/api/public');
    assert.equal(r.body.settings.legal_editor, 'RavenCash Test');
    assert.equal(r.body.settings.legal_email, 'contact@test.fr');
  } finally {
    proc.kill();
    mailServer.close();
  }
});

test('headers de sécurité et fichiers statiques', async () => {
  const { proc, base } = await startServer(3197);
  try {
    let r = await fetch(base + '/');
    const html = await r.text();
    assert.equal(r.headers.get('x-content-type-options'), 'nosniff');
    const csp = r.headers.get('content-security-policy') || '';
    assert.ok(csp.includes("script-src 'self'"), csp);
    assert.ok(csp.includes('frame-src'), 'le mur d’offres partenaire doit rester intégrable');
    assert.ok(html.includes('RavenCash'));
    assert.ok(html.includes('id="splash"'), 'écran de chargement professionnel présent');
    r = await fetch(base + '/%2e%2e/server.js');
    const t = await r.text();
    assert.ok(!t.includes('DatabaseSync'), 'aucune traversée vers le code serveur');
    r = await fetch(base + '/app.js');
    assert.equal(r.status, 200);
    const appJs = await r.text();
    assert.ok(appJs.includes('tc_token'));
    assert.ok(appJs.includes('hideSplash'), 'sortie de l’écran de chargement branchée sur le démarrage');
    assert.ok(appJs.includes('https?:'), 'lien partenaire ouvert uniquement en http/https');
    r = await fetch(base + '/', { method: 'HEAD' });
    assert.equal(r.status, 200);
    assert.equal(await r.text(), '');
    // Jeton aussi accepté via l'en-tête de secours X-Session-Token (navigateurs mobiles intégrés)
    const noCsrf = await fetch(base + '/api/auth/register', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ name: 'Sans En-tête', email: 'sans-tete@test.fr', password: 'RecetteForte42!', dob: '1995-01-01', accept_terms: true }) });
    assert.equal(noCsrf.status, 403, 'POST sans en-tête CSRF refusé, y compris l’inscription');
    const regRes = await fetch(base + '/api/auth/register', { method: 'POST', headers: { 'Content-Type': 'application/json', 'X-Takecash': '1' }, body: JSON.stringify({ name: 'Mobile Test', email: 'mobile@test.fr', password: 'RecetteForte42!', dob: '1995-01-01', accept_terms: true }) });
    assert.equal(regRes.status, 201);
    const reg = await regRes.json();
    const meRes = await fetch(base + '/api/me', { headers: { 'X-Session-Token': reg.token } });
    assert.equal(meRes.status, 200);
    assert.equal((await meRes.json()).user.email, 'mobile@test.fr');
    // Sans messagerie branchée : aucun raccourci — on ne peut pas se vérifier sans recevoir l'email
    const pubNoMail = (await req(base, '/api/public')).body;
    assert.equal(pubNoMail.settings.mail_configured, false);
    const vs = await req(base, '/api/auth/verify-self', { method: 'POST', token: reg.token, body: {} });
    assert.equal(vs.status, 404, 'route de vérification sans email supprimée');
    const meNotVerified = await fetch(base + '/api/me', { headers: { 'X-Session-Token': reg.token } });
    assert.equal((await meNotVerified.json()).user.email_verified, false, 'toujours non vérifié sans email reçu');
    const wRes = await fetch(base + '/api/wallet', { headers: { 'X-Session-Token': reg.token } });
    assert.equal(wRes.status, 200, 'portefeuille via X-Session-Token');
    // Compte verrouillé après 6 mots de passe faux — même le bon mot de passe est refusé pendant le verrou
    for (let i = 0; i < 6; i++) {
      const bad = await req(base, '/api/auth/login', { method: 'POST', body: { email: 'mobile@test.fr', password: 'mauvais-mot-de-passe' } });
      assert.equal(bad.status, 401);
    }
    const lockedR = await req(base, '/api/auth/login', { method: 'POST', body: { email: 'mobile@test.fr', password: 'RecetteForte42!' } });
    assert.equal(lockedR.status, 429, 'compte verrouillé après 6 échecs');
    r = await fetch(base + '/api/inconnu');
    assert.equal(r.status, 401); // non connecté et route inconnue : refus explicite
  } finally { proc.kill(); }
});

test('classement collectif mensuel : objectif, séquestre, déblocage, distribution', async () => {
  const { proc, base } = await startServer(3200);
  try {
    let r = await req(base, '/api/auth/register', { method: 'POST', body: { name: 'Admin Coll', email: 'admin-coll@test.fr', password: 'RecetteForte42!', dob: '1990-01-01', accept_terms: true } });
    assert.equal(r.status, 201);
    const adminTok = r.body.token;
    // Âge minimum 16 ans : moins de 16 refusé, 17 accepté
    const yr = new Date().getFullYear();
    r = await req(base, '/api/auth/register', { method: 'POST', body: { name: 'Trop Jeune', email: 'trop-jeune@test.fr', password: 'RecetteForte42!', dob: `${yr - 15}-06-15`, accept_terms: true } });
    assert.equal(r.status, 400, 'moins de 16 ans refusé');
    r = await req(base, '/api/auth/register', { method: 'POST', body: { name: 'Dix-Sept', email: 'dix-sept@test.fr', password: 'RecetteForte42!', dob: `${yr - 17}-06-15`, accept_terms: true } });
    assert.equal(r.status, 201, '17 ans accepté (seuil 16+) : ' + JSON.stringify(r.body));

    r = await req(base, '/api/auth/register', { method: 'POST', body: { name: 'Alice Coll', email: 'alice-coll@test.fr', password: 'RecetteForte42!', dob: '1995-01-01', accept_terms: true } });
    assert.equal(r.status, 201);
    const aliceTok = r.body.token;

    // Objectif collectif réduit pour le test (138 points = mission 250¢ au taux 55/100) + trésorerie réelle de test
    r = await req(base, '/api/admin/settings', { method: 'POST', token: adminTok, body: { treasury_cents: 600000, collective_goal_points: 138, require_verified: '0' } });
    assert.equal(r.status, 200);
    r = await req(base, '/api/admin/settings', { method: 'POST', token: adminTok, body: { collective_goal_points: -5 } });
    assert.equal(r.status, 400, 'objectif négatif refusé');

    // Mission manuelle validée -> 138 points collectifs (250¢ × 55/100)
    r = await req(base, '/api/admin/providers', { method: 'POST', token: adminTok, body: { slug: 'manuel-coll', name: 'Partenaire collectif', requires_cash_rewards: true, enabled: true, validation_mode: 'manuel', payout_cents: 100 } });
    assert.equal(r.status, 201);
    const provId = r.body.id;
    const pub = (await req(base, '/api/public')).body;
    const catId = pub.categories.find(c => c.slug === 'videos').id;
    r = await req(base, '/api/admin/missions', { method: 'POST', token: adminTok, body: { title: 'Mission collective', provider_id: provId, category_id: catId, reward_cents: 250 } });
    assert.equal(r.status, 201);
    const missionId = r.body.id;
    r = await req(base, '/api/missions/start', { method: 'POST', token: aliceTok, body: { mission_id: missionId } });
    assert.equal(r.status, 201);
    const convId = r.body.conversion_id;
    await req(base, `/api/conversions/${convId}/complete`, { method: 'POST', token: aliceTok, body: {} });
    r = await req(base, `/api/admin/conversions/${convId}`, { method: 'POST', token: adminTok, body: { action: 'validate', revenue_cents: 400 } });
    assert.equal(r.status, 200);

    // Objectif atteint mais budget NON financé : verrouillé, aucune ligne de classement
    r = await req(base, '/api/collective');
    assert.equal(r.body.points, 138);
    assert.equal(r.body.participants, 1);
    assert.equal(r.body.goal_reached, true);
    assert.equal(r.body.funded, false);
    assert.equal(r.body.unlocked, false);
    assert.equal(r.body.rows.length, 0);
    assert.equal(r.body.budget_cents, undefined, 'budget total jamais exposé aux utilisateurs');
    assert.equal(r.body.tiers.reduce((t, x) => t + (x.to - x.from + 1) * x.amount_cents, 0), 580000, 'barème = 5 800 €');

    // Notification de franchissement pour la participante
    r = await req(base, '/api/notifications', { token: aliceTok });
    assert.ok(r.body.items.some(n => n.title.includes('Objectif collectif atteint')));

    // Distribution impossible avant financement
    r = await req(base, '/api/admin/collective/distribute', { method: 'POST', token: adminTok, body: {} });
    assert.equal(r.status, 400);

    // Financement : séquestre intégral depuis la trésorerie, puis déblocage
    r = await req(base, '/api/admin/collective/fund', { method: 'POST', token: adminTok, body: {} });
    assert.equal(r.status, 200, JSON.stringify(r.body));
    assert.equal(r.body.escrow_cents, 580000);
    r = await req(base, '/api/collective', { token: aliceTok });
    assert.equal(r.body.unlocked, true);
    assert.equal(r.body.rows.length, 1);
    assert.equal(r.body.rows[0].reward_cents, 100000, '1er = 1 000 €');
    assert.equal(r.body.mine.rank, 1);
    assert.equal(r.body.mine.reward_cents, 100000);

    // Reference du financement : un second financement sans trésorerie suffisante échoue proprement
    // (après distribution il manquera 100 000 centimes de séquestre, trésorerie libre < besoin)
    r = await req(base, '/api/admin/collective/distribute', { method: 'POST', token: adminTok, body: {} });
    assert.equal(r.body.paid, 1, JSON.stringify(r.body));
    r = await req(base, '/api/wallet', { token: aliceTok });
    assert.equal(r.body.user.balance_cents, 100000, 'prix collectif seul : la mission ne paie pas en euros');
    r = await req(base, '/api/admin/collective/distribute', { method: 'POST', token: adminTok, body: {} });
    assert.equal(r.body.paid, 0);
    assert.equal(r.body.skipped, 1, 'idempotent : pas de double paiement');
    r = await req(base, '/api/admin/collective/fund', { method: 'POST', token: adminTok, body: {} });
    assert.equal(r.status, 400, 'trésorerie insuffisante pour re-séquestrer');

    // Accueil : même état collectif dans /api/public
    r = await req(base, '/api/public');
    assert.equal(r.body.collective.unlocked, true);
    assert.equal(r.body.collective.points, 138);
  } finally { proc.kill(); }
});

test('parrainage : bonus à la première mission validée, sans doublon', async () => {
  const { proc, base } = await startServer(3201);
  try {
    let r = await req(base, '/api/auth/register', { method: 'POST', body: { name: 'Admin Ref', email: 'admin-ref@test.fr', password: 'RecetteForte42!', dob: '1990-01-01', accept_terms: true } });
    assert.equal(r.status, 201);
    const adminTok = r.body.token;
    await req(base, '/api/admin/settings', { method: 'POST', token: adminTok, body: { treasury_cents: 100000, require_verified: '0' } });

    // Parrain
    r = await req(base, '/api/auth/register', { method: 'POST', body: { name: 'Parrain', email: 'parrain@test.fr', password: 'RecetteForte42!', dob: '1992-01-01', accept_terms: true, device_id: 'dev-parrain' } });
    assert.equal(r.status, 201);
    const parrainTok = r.body.token, parrainId = r.body.user.id, code = r.body.user.referral_code;
    assert.match(code, /^[A-Z0-9]{8}$/);

    // Filleul inscrit via le code du parrain (en minuscules : normalisé)
    r = await req(base, '/api/auth/register', { method: 'POST', body: { name: 'Filleule', email: 'filleule@test.fr', password: 'RecetteForte42!', dob: '1996-01-01', accept_terms: true, device_id: 'dev-filleule', referral_code: code.toLowerCase() } });
    assert.equal(r.status, 201);
    assert.equal(r.body.user.referred_by, parrainId);
    assert.match(r.body.user.referral_code, /^[A-Z0-9]{8}$/);
    const filleuleTok = r.body.token;

    // Code invalide : inscription normale mais aucun parrain
    r = await req(base, '/api/auth/register', { method: 'POST', body: { name: 'Sans Parrain', email: 'sansparrain@test.fr', password: 'RecetteForte42!', dob: '1999-01-01', accept_terms: true, referral_code: 'ZZZZZZZZ' } });
    assert.equal(r.status, 201);
    assert.equal(r.body.user.referred_by, 0);

    // Vue parrain avant toute mission : filleul listée, aucun gain
    r = await req(base, '/api/referral', { token: parrainTok });
    assert.equal(r.body.code, code);
    assert.equal(r.body.filleuls_count, 1);
    assert.equal(r.body.total_earned_cents, 0);
    assert.equal(r.body.filleuls[0].bonus_paid, false);

    // Première mission validée du filleul -> filleul +50c, parrain +50c
    r = await req(base, '/api/admin/providers', { method: 'POST', token: adminTok, body: { slug: 'manuel-ref', name: 'Partenaire ref', requires_cash_rewards: true, enabled: true, validation_mode: 'manuel', payout_cents: 100 } });
    const provId = r.body.id;
    const pub = (await req(base, '/api/public')).body;
    const catId = pub.categories.find(c => c.slug === 'videos').id;
    r = await req(base, '/api/admin/missions', { method: 'POST', token: adminTok, body: { title: 'Mission filleule', provider_id: provId, category_id: catId, reward_cents: 250 } });
    const missionId = r.body.id;
    const validateOnce = async () => {
      let s = await req(base, '/api/missions/start', { method: 'POST', token: filleuleTok, body: { mission_id: missionId } });
      assert.equal(s.status, 201, JSON.stringify(s.body));
      await req(base, `/api/conversions/${s.body.conversion_id}/complete`, { method: 'POST', token: filleuleTok, body: {} });
      s = await req(base, `/api/admin/conversions/${s.body.conversion_id}`, { method: 'POST', token: adminTok, body: { action: 'validate', revenue_cents: 400 } });
      assert.equal(s.status, 200);
    };
    await validateOnce();
    r = await req(base, '/api/wallet', { token: filleuleTok });
    assert.equal(r.body.user.balance_cents, 50, 'bonus filleul seul (la mission donne des points)');
    r = await req(base, '/api/wallet', { token: parrainTok });
    assert.equal(r.body.user.balance_cents, 50, 'bonus parrain crédité une fois');

    // Deuxième mission du filleul : aucun nouveau bonus parrainage
    await validateOnce();
    r = await req(base, '/api/wallet', { token: filleuleTok });
    assert.equal(r.body.user.balance_cents, 50, '2e mission : aucun euro de plus, aucun nouveau bonus');
    r = await req(base, '/api/referral', { token: parrainTok });
    assert.equal(r.body.total_earned_cents, 50);
    assert.equal(r.body.filleuls[0].bonus_paid, true);
    assert.equal(r.body.filleuls[0].validated_count, 2);
    r = await req(base, '/api/notifications', { token: parrainTok });
    assert.ok(r.body.items.some(n => n.title.toLowerCase().includes('parrainage')));
  } finally { proc.kill(); }
});

test('connexion sociale (OAuth) : redirection prestataires et callback', async () => {
  const { proc, base } = await startServer(3194, { GOOGLE_CLIENT_ID: 'google-client-test', GOOGLE_CLIENT_SECRET: 'secret-test', DISCORD_CLIENT_ID: 'discord-id-test', DISCORD_CLIENT_SECRET: 'secret-test' });
  try {
    // Apple retiré du site : prestataire inconnu -> retour propre avec erreur
    let r = await fetch(base + '/api/auth/oauth/apple', { redirect: 'manual' });
    assert.equal(r.status, 302);
    assert.ok((r.headers.get('location') || '').includes('oauth_error=provider'), r.headers.get('location'));
    // Google configuré -> redirection vers l'autorisation Google avec state + callback attendu
    r = await fetch(base + '/api/auth/oauth/google', { redirect: 'manual' });
    assert.equal(r.status, 302);
    let loc = r.headers.get('location') || '';
    assert.ok(loc.startsWith('https://accounts.google.com/'), loc);
    assert.ok(loc.includes('client_id=google-client-test'), loc);
    assert.ok(loc.includes('state='), loc);
    assert.ok(decodeURIComponent(loc).includes('/api/auth/oauth/callback/google'), loc);
    // Discord configuré -> redirection Discord
    r = await fetch(base + '/api/auth/oauth/discord', { redirect: 'manual' });
    assert.equal(r.status, 302);
    loc = r.headers.get('location') || '';
    assert.ok(loc.startsWith('https://discord.com/oauth2/authorize'), loc);
    assert.ok(loc.includes('client_id=discord-id-test'), loc);
    // Callback avec code/state bidon -> refus propre, aucune session
    r = await fetch(base + '/api/auth/oauth/callback/google?code=fake&state=invalid', { redirect: 'manual' });
    assert.equal(r.status, 302);
    assert.ok((r.headers.get('location') || '').includes('oauth_error=state'), r.headers.get('location'));
    // Se souvenir de moi : session 30 jours par défaut, 1 jour décoché
    r = await req(base, '/api/auth/register', { method: 'POST', body: { name: 'Remb', email: 'remb@test.fr', password: 'RecetteForte42!', dob: '1995-01-01', accept_terms: true } });
    assert.equal(r.status, 201, JSON.stringify(r.body));
    assert.ok((r.headers.get('set-cookie') || '').includes('Max-Age=2592000'), 'inscription : session 30 jours');
    let q = await req(base, '/api/auth/login', { method: 'POST', body: { email: 'remb@test.fr', password: 'RecetteForte42!', remember: false } });
    assert.equal(q.status, 200);
    assert.ok((q.headers.get('set-cookie') || '').includes('Max-Age=86400'), 'connexion sans souvenir : 1 jour');
    q = await req(base, '/api/auth/login', { method: 'POST', body: { email: 'remb@test.fr', password: 'RecetteForte42!', remember: true } });
    assert.equal(q.status, 200);
    assert.ok((q.headers.get('set-cookie') || '').includes('Max-Age=2592000'), 'connexion avec souvenir : 30 jours');
  } finally { proc.kill(); }
});

test('mission validée (postback) : revenu propriétaire, paiement + points utilisatrice, classements et objectif collectif', async () => {
  const { proc, base } = await startServer(3193);
  try {
    let r = await req(base, '/api/auth/register', { method: 'POST', body: { name: 'Admin Pts', email: 'admin-pts@test.fr', password: 'RecetteForte42!', dob: '1990-01-01', accept_terms: true } });
    assert.equal(r.status, 201, JSON.stringify(r.body));
    const adminTok = r.body.token;
    // Fournisseur automatique : il paie 100 c par mission, la mission récompense 80 c (= 80 pts)
    r = await req(base, '/api/admin/providers', { method: 'POST', token: adminTok, body: { slug: 'partenaire-pts', name: 'Partenaire Points', requires_cash_rewards: true, enabled: true, validation_mode: 'postback', integration_type: 'missions', postback_auth: 'token', postback_secret: 'secret-pts-test', payout_cents: 100 } });
    assert.equal(r.status, 201, JSON.stringify(r.body));
    const provId = r.body.id;
    const pub = (await req(base, '/api/public')).body;
    assert.equal(pub.settings.palier_points, 550000, 'palier par défaut : 550 000 pts');
    assert.ok(!('budget_cents' in pub.collective), 'le montant du budget collectif ne doit jamais partir aux utilisateurs');
    const catId = pub.categories.find(c => c.slug === 'videos').id;
    r = await req(base, '/api/admin/missions', { method: 'POST', token: adminTok, body: { title: 'Mission points', description: 'Chaîne complète', reward_cents: 80, conditions: 'Validation postback', provider_id: provId, category_id: catId } });
    assert.equal(r.status, 201, JSON.stringify(r.body));
    const missionId = r.body.id;
    // Trésorerie à 0 au départ : aucun euro promis à l'utilisatrice, seuls des points
    const st0 = await req(base, '/api/admin/settings', { method: 'GET', token: adminTok });
    assert.equal(st0.body.treasury_cents, 0);
    // Le bot vérifie les emails dès l'inscription : adresses jetables refusées
    r = await req(base, '/api/auth/register', { method: 'POST', body: { name: 'Jetable', email: 'jetable@mailinator.com', password: 'RecetteForte42!', dob: '1995-05-05', accept_terms: true } });
    assert.equal(r.status, 400, 'email jetable refusé');
    r = await req(base, '/api/auth/register', { method: 'POST', body: { name: 'Joueuse Pts', email: 'joueuse@test.fr', password: 'RecetteForte42!', dob: '1995-05-05', accept_terms: true } });
    assert.equal(r.status, 201, JSON.stringify(r.body));
    const userTok = r.body.token, userId = r.body.user.id;
    r = await req(base, '/api/missions/start', { method: 'POST', token: userTok, body: { mission_id: missionId } });
    assert.equal(r.status, 403, 'mission refusée sans email vérifié');
    r = await req(base, `/api/admin/users/${userId}`, { method: 'POST', token: adminTok, body: { verify_email: true } });
    assert.equal(r.status, 200, JSON.stringify(r.body));
    r = await req(base, '/api/missions/start', { method: 'POST', token: userTok, body: { mission_id: missionId } });
    assert.equal(r.status, 201, JSON.stringify(r.body));
    const ext = r.body.external_id; assert.ok(ext);
    // Avant validation : aucun point, classement vide
    let lb = await req(base, '/api/leaderboard?type=weekly', { token: userTok });
    assert.equal(lb.body.rows.length, 0);
    let me = await req(base, '/api/me', { token: userTok });
    assert.equal(me.body.user.points, 0);
    // Le partenaire valide (postback signé par token)
    const pbBody = JSON.stringify({ external_id: ext, user_id: userId, status: 'validated', token: 'secret-pts-test' });
    let pb = await fetch(base + '/api/postback/partenaire-pts', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: pbBody });
    assert.equal(pb.status, 200, await pb.text());
    // Rejeu du postback : aucun double crédit, aucuns points en double
    pb = await fetch(base + '/api/postback/partenaire-pts', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: pbBody });
    assert.equal((await pb.json()).duplicate, true);
    // Utilisatrice : 0 € (économie points seuls) et 44 points (80¢ × 55/100)
    me = await req(base, '/api/me', { token: userTok });
    assert.equal(me.body.user.points, 44, JSON.stringify(me.body.user));
    assert.equal(me.body.user.balance_cents, 0, 'la mission ne paie aucun euro');
    assert.equal(me.body.user.total_earned_cents, 0);
    // Renvoi de vérification sur un compte déjà vérifié (par l'admin ci-dessus) : réponse propre, rien à renvoyer
    const rv = await req(base, '/api/auth/resend-verify', { method: 'POST', token: userTok, body: {} });
    assert.equal(rv.status, 200, JSON.stringify(rv.body));
    // Classements hebdomadaire et mensuel : 1re avec 80 pts
    lb = await req(base, '/api/leaderboard?type=weekly', { token: userTok });
    assert.equal(lb.body.rows[0].points, 44);
    assert.equal(lb.body.mine.rank, 1);
    lb = await req(base, '/api/leaderboard?type=monthly', { token: userTok });
    assert.equal(lb.body.mine.points, 44);
    // Objectif collectif : +80 pts, 1 participante
    const coll = await req(base, '/api/collective', { token: userTok });
    assert.equal(coll.body.points, 44);
    assert.equal(coll.body.participants, 1);
    assert.ok(!('budget_cents' in coll.body), 'aucun montant de budget total dans /api/collective');
    // C'est le classement qui paie : bonus hebdomadaire de la 1re (50 c) depuis la trésorerie
    await req(base, '/api/admin/settings', { method: 'POST', token: adminTok, body: { bonus_weekly_1: 50 } });
    const dist = await req(base, '/api/admin/distribute-bonuses', { method: 'POST', token: adminTok, body: { period_type: 'weekly' } });
    assert.equal(dist.body.paid, 1, JSON.stringify(dist.body));
    me = await req(base, '/api/me', { token: userTok });
    assert.equal(me.body.user.balance_cents, 50, 'payée par le classement, pas par la mission');
    assert.equal(me.body.user.total_earned_cents, 50);
    // Propriétaire : revenu partenaire 100 c conservé en trésorerie, moins le prix du classement (50 c)
    const st = await req(base, '/api/admin/settings', { method: 'GET', token: adminTok });
    assert.equal(st.body.treasury_cents, 50, JSON.stringify(st.body.treasury_cents));
    assert.equal(st.body.raw.revenue_total_cents, '100');
    assert.equal(st.body.raw.treasury_cents, '50');
    assert.equal(st.body.raw.collective_budget_cents, '580000', 'le budget reste visible par l’admin uniquement');
    // Mission postback d'une utilisatrice non vérifiée : bloquée, puis débloquée à la vérification
    r = await req(base, '/api/auth/register', { method: 'POST', body: { name: 'Bloquee', email: 'bloquee@test.fr', password: 'RecetteForte42!', dob: '1996-01-01', accept_terms: true } });
    assert.equal(r.status, 201, JSON.stringify(r.body));
    const blockedTok = r.body.token, blockedId = r.body.user.id;
    pb = await fetch(base + '/api/postback/partenaire-pts', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ external_id: 'tx-bloquee', user_id: blockedId, status: 'validated', reward_cents: 50, token: 'secret-pts-test' }) });
    assert.equal(pb.status, 200);
    let bm = await req(base, '/api/me', { token: blockedTok });
    assert.equal(bm.body.user.points, 0, 'points bloqués avant vérification email');
    r = await req(base, `/api/admin/users/${blockedId}`, { method: 'POST', token: adminTok, body: { verify_email: true } });
    assert.equal(r.status, 200, JSON.stringify(r.body));
    bm = await req(base, '/api/me', { token: blockedTok });
    assert.equal(bm.body.user.points, 28, 'points débloqués après vérification (50¢ × 55/100)');
  } finally { proc.kill(); }
});

test('R2 : politique de mots de passe stricte (longueur, listes noires, motifs)', async () => {
  const { proc, base } = await startServer(3202);
  try {
    const faibles = [
      ['court@test.fr', 'court12', 'trop court'],
      ['seq@test.fr', 'MotDePasse123456', 'suite prévisible'],
      ['rep@test.fr', 'aaaaaaaaaaaaB1', 'répétitif'],
      ['courant@test.fr', 'password1234', 'mot de passe courant'],
    ];
    for (const [email, password] of faibles) {
      const r = await req(base, '/api/auth/register', { method: 'POST', body: { name: 'F', email, password, dob: '1995-01-01', accept_terms: true } });
      assert.equal(r.status, 400, email + ' : ' + JSON.stringify(r.body));
    }
    const ok = await req(base, '/api/auth/register', { method: 'POST', body: { name: 'Puissant', email: 'puissant@test.fr', password: 'RecetteForte42!', dob: '1995-01-01', accept_terms: true } });
    assert.equal(ok.status, 201, JSON.stringify(ok.body));
  } finally { proc.kill(); }
});

test('R2 : verrouillage de compte persistant en base après redémarrage', async () => {
  const a = await startServer(3203);
  let procB = null;
  try {
    let r = await req(a.base, '/api/auth/register', { method: 'POST', body: { name: 'Marque', email: 'marca@test.fr', password: 'RavenCash2026!!', dob: '1995-01-01', accept_terms: true } });
    assert.equal(r.status, 400, 'mot de passe avec le nom de marque refusé : ' + JSON.stringify(r.body));
    r = await req(a.base, '/api/auth/register', { method: 'POST', body: { name: 'Cible', email: 'cible@test.fr', password: 'RecetteForte42!', dob: '1995-01-01', accept_terms: true } });
    assert.equal(r.status, 201, JSON.stringify(r.body));
    for (let i = 0; i < 6; i++) {
      r = await req(a.base, '/api/auth/login', { method: 'POST', body: { email: 'cible@test.fr', password: 'mauvais-mot-de-passe' } });
      assert.equal(r.status, 401, 'échec ' + i + ' : ' + JSON.stringify(r.body));
    }
    r = await req(a.base, '/api/auth/login', { method: 'POST', body: { email: 'cible@test.fr', password: 'RecetteForte42!' } });
    assert.equal(r.status, 429, 'verrouillé avant redémarrage : ' + JSON.stringify(r.body));
    a.proc.kill();
    await new Promise(res => setTimeout(res, 500));
    const b = await startServer(3204, { DATABASE_PATH: a.dbPath });
    procB = b.proc;
    r = await req(b.base, '/api/auth/login', { method: 'POST', body: { email: 'cible@test.fr', password: 'RecetteForte42!' } });
    assert.equal(r.status, 429, 'toujours verrouillé après redémarrage (base) : ' + JSON.stringify(r.body));
  } finally { a.proc.kill(); if (procB) procB.kill(); }
});

test('R2 : 2FA TOTP admin, chaîne d’audit, security.txt, CSP production', async () => {
  const crypto = require('node:crypto');
  const { proc, base } = await startServer(3205);
  try {
    const pub = await req(base, '/api/public');
    assert.match(pub.headers.get('content-security-policy') || '', /frame-ancestors 'self'/, 'frame-ancestors présent en production (APP_URL défini)');
    let r = await req(base, '/api/auth/register', { method: 'POST', body: { name: 'Admin R2', email: 'adminr2@test.fr', password: 'RecetteForte42!', dob: '1990-01-01', accept_terms: true } });
    assert.equal(r.status, 201, JSON.stringify(r.body));
    const adminTok = r.body.token;
    r = await req(base, '/api/profile/totp/setup', { method: 'POST', token: adminTok, body: {} });
    assert.equal(r.status, 200, JSON.stringify(r.body));
    const secret = r.body.secret;
    assert.match(secret, /^[A-Z2-7]{32}$/, 'secret base32 de 20 octets');
    const B32A = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
    const b32dec = (str2) => { let val = 0, bits = 0; const out = []; for (const ch of str2) { val = (val << 5) | B32A.indexOf(ch); bits += 5; if (bits >= 8) { out.push((val >> (bits - 8)) & 255); bits -= 8; } } return Buffer.from(out); };
    const codeAt = (counter) => {
      const msg = Buffer.alloc(8); msg.writeBigUInt64BE(BigInt(counter));
      const h = crypto.createHmac('sha1', b32dec(secret)).update(msg).digest();
      const o = h[h.length - 1] & 15;
      const bin = (((h[o] & 127) << 24) | ((h[o + 1] & 255) << 16) | ((h[o + 2] & 255) << 8) | (h[o + 3] & 255)) >>> 0;
      return String(bin % 1000000).padStart(6, '0');
    };
    const nowCode = () => codeAt(Math.floor(Date.now() / 30000));
    r = await req(base, '/api/profile/totp/enable', { method: 'POST', token: adminTok, body: { code: '000000' } });
    assert.equal(r.status, 400, 'mauvais code refusé à l’activation : ' + JSON.stringify(r.body));
    r = await req(base, '/api/profile/totp/enable', { method: 'POST', token: adminTok, body: { code: nowCode() } });
    assert.equal(r.status, 200, JSON.stringify(r.body));
    assert.equal(r.body.backup_codes.length, 10, '10 codes de secours générés');
    const backup = r.body.backup_codes[0];
    r = await req(base, '/api/auth/login', { method: 'POST', body: { email: 'adminr2@test.fr', password: 'RecetteForte42!' } });
    assert.equal(r.status, 200);
    assert.equal(r.body.mfa_required, true, 'session refusée sans le code 2FA');
    assert.equal(r.body.token, undefined);
    r = await req(base, '/api/auth/login', { method: 'POST', body: { email: 'adminr2@test.fr', password: 'RecetteForte42!', totp_code: '000000' } });
    assert.equal(r.status, 401, 'mauvais code 2FA refusé');
    r = await req(base, '/api/auth/login', { method: 'POST', body: { email: 'adminr2@test.fr', password: 'RecetteForte42!', totp_code: backup } });
    assert.equal(r.status, 200, 'code de secours accepté : ' + JSON.stringify(r.body));
    assert.ok(r.body.token);
    r = await req(base, '/api/auth/login', { method: 'POST', body: { email: 'adminr2@test.fr', password: 'RecetteForte42!', totp_code: backup } });
    assert.equal(r.status, 401, 'code de secours à usage unique');
    r = await req(base, '/api/auth/login', { method: 'POST', body: { email: 'adminr2@test.fr', password: 'RecetteForte42!', totp_code: nowCode() } });
    assert.equal(r.status, 200, 'code TOTP accepté : ' + JSON.stringify(r.body));
    const tok2 = r.body.token;
    r = await req(base, '/api/admin/audit/verify', { method: 'POST', token: tok2, body: {} });
    assert.equal(r.status, 200, JSON.stringify(r.body));
    assert.equal(r.body.ok, true, 'chaîne d’audit intègre : ' + JSON.stringify(r.body));
    assert.ok(r.body.checked >= 1);
    r = await req(base, '/api/admin/settings', { method: 'POST', token: tok2, body: { legal_email: 'securite@test.fr' } });
    assert.equal(r.status, 200, JSON.stringify(r.body));
    const sec = await fetch(base + '/.well-known/security.txt');
    assert.equal(sec.status, 200);
    const secText = await sec.text();
    assert.match(secText, /Contact: mailto:securite@test\.fr/);
    assert.match(secText, /Expires:/);
    r = await req(base, '/api/profile/totp/disable', { method: 'POST', token: tok2, body: { password: 'RecetteForte42!', code: nowCode() } });
    assert.equal(r.status, 200, JSON.stringify(r.body));
    r = await req(base, '/api/me', { token: tok2 });
    assert.equal(r.body.user.totp_enabled, false, '2FA désactivée');
  } finally { proc.kill(); }
});

test('pack juridique : CGU « donations », version publique, preuve d’acceptation datée', async () => {
  const { proc, base } = await startServer(3206);
  try {
    const pub = await req(base, '/api/public');
    assert.equal(pub.body.settings.legal_version, '24 décembre 2026', 'version légale exposée publiquement');
    const appJs = await (await fetch(base + '/app.js')).text();
    assert.match(appJs, /donations volontaires/i, 'les gains sont définis comme des donations dans les CGU');
    assert.match(appJs, /bénévol/i, 'activité définie comme bénévole et gratuite dans les CGU');
    assert.match(appJs, /renonce expressément à réclamer/i, 'renonciation à toute rémunération des bénévoles');
    assert.match(appJs, /Aucun droit acquis|aucun droit sur une somme/i, 'clause aucun droit acquis avant versement');
    assert.match(appJs, /openLegal\(/, 'lecture des textes en modale à l’inscription');
    let r = await req(base, '/api/auth/register', { method: 'POST', body: { name: 'Sans Accord', email: 'sans-accord@test.fr', password: 'RecetteForte42!', dob: '1995-01-01', accept_terms: false } });
    assert.equal(r.status, 400, 'inscription sans acceptation refusée : ' + JSON.stringify(r.body));
    r = await req(base, '/api/auth/register', { method: 'POST', body: { name: 'Juridique', email: 'juridique@test.fr', password: 'RecetteForte42!', dob: '1995-01-01', accept_terms: true } });
    assert.equal(r.status, 201, JSON.stringify(r.body));
    const tok = r.body.token;
    const ex = await req(base, '/api/account/export', { token: tok });
    assert.equal(ex.status, 200);
    assert.equal(ex.body.user.terms_version, '24 décembre 2026');
    assert.ok(ex.body.user.terms_accepted_at > 1000000000000, 'date d’acceptation conservée : ' + ex.body.user.terms_accepted_at);
  } finally { proc.kill(); }
});

test('R3 : réacceptation bloquante, statut protection, SIRET, limitations sensibles, effacement paiement', async () => {
  const { DatabaseSync } = require('node:sqlite');
  const { proc, base, dbPath } = await startServer(3207);
  try {
    const appJs = await (await fetch(base + '/app.js')).text();
    assert.match(appJs, /termsOverlay/, 'porte de réacceptation présente dans le frontend');
    assert.ok(appJs.includes('/api/profile/accept-terms'), 'endpoint d’acceptation appelé par le frontend');
    assert.doesNotMatch(appJs, /Le classement paie les meilleurs en euros/, 'plus de promesse de paiement dans le hero');

    let r = await req(base, '/api/auth/register', { method: 'POST', body: { name: 'Admin R3', email: 'adminr3@test.fr', password: 'RecetteForte42!', dob: '1990-01-01', accept_terms: true } });
    assert.equal(r.status, 201, JSON.stringify(r.body));
    const adminTok = r.body.token;

    let st = await req(base, '/api/admin/settings', { token: adminTok });
    assert.equal(st.status, 200, JSON.stringify(st.body));
    assert.equal(st.body.legal_status.complete, false, 'mentions incomplètes au départ');
    assert.ok(st.body.legal_status.missing.some(x => x.key === 'legal_editor'), 'éditeur manquant signalé');

    r = await req(base, '/api/admin/settings', { method: 'POST', token: adminTok, body: { legal_siret: '123' } });
    assert.equal(r.status, 400, 'SIRET invalide refusé : ' + JSON.stringify(r.body));

    r = await req(base, '/api/admin/settings', { method: 'POST', token: adminTok, body: { legal_editor: 'RavenCash Test', legal_address: '1 rue de Test, 75001 Paris', legal_email: 'contact@test.fr', legal_siret: '123 456 789 000 12', legal_host: 'Hébergeur Test, adresse de test', treasury_cents: 100000 } });
    assert.equal(r.status, 200, JSON.stringify(r.body));
    st = await req(base, '/api/admin/settings', { token: adminTok });
    assert.equal(st.body.legal_status.complete, true, 'mentions complètes après remplissage');
    const pub = await req(base, '/api/public');
    assert.equal(pub.body.settings.legal_siret, '12345678900012', 'SIRET normalisé exposé publiquement');
    const ov = await req(base, '/api/admin/overview', { token: adminTok });
    assert.equal(ov.body.protection.legal.complete, true);
    assert.equal(ov.body.protection.admin_2fa_enabled, false, '2FA admin non activée signalée');

    r = await req(base, '/api/auth/register', { method: 'POST', body: { name: 'Victime R3', email: 'victime@test.fr', password: 'RecetteForte42!', dob: '1995-01-01', accept_terms: true } });
    assert.equal(r.status, 201, JSON.stringify(r.body));
    const tok = r.body.token, uidv = r.body.user.id;

    r = await req(base, '/api/admin/wallet-transfer', { method: 'POST', token: adminTok, body: { user_id: uidv, amount_cents: 1000, note: 'Test R3' } });
    assert.equal(r.status, 200, JSON.stringify(r.body));
    r = await req(base, '/api/withdrawals', { method: 'POST', token: tok, body: { amount_cents: 500, method: 'PayPal', method_detail: 'secret-paiement@example.fr' } });
    assert.equal(r.status, 201, JSON.stringify(r.body));
    const wid = r.body.id;
    r = await req(base, `/api/admin/withdrawals/${wid}`, { method: 'POST', token: adminTok, body: { action: 'reject' } });
    assert.equal(r.status, 200, JSON.stringify(r.body));

    // Ancienne version / compte OAuth : on simule une preuve d’acceptation absente en base.
    const db1 = new DatabaseSync(dbPath);
    db1.prepare("UPDATE users SET terms_version='', terms_accepted_at=0 WHERE id=?").run(uidv);
    db1.close();

    r = await req(base, '/api/missions/start', { method: 'POST', token: tok, body: { mission_id: 999999 } });
    assert.equal(r.status, 428, 'mission bloquée sans acceptation à jour : ' + JSON.stringify(r.body));
    assert.equal(r.body.code, 'terms_reaccept_required');
    r = await req(base, '/api/withdrawals', { method: 'POST', token: tok, body: { amount_cents: 500, method: 'PayPal' } });
    assert.equal(r.status, 428, 'retrait bloqué sans acceptation à jour');

    r = await req(base, '/api/profile/accept-terms', { method: 'POST', token: tok, body: { accept_terms: false } });
    assert.equal(r.status, 400, 'acceptation explicite requise');
    r = await req(base, '/api/profile/accept-terms', { method: 'POST', token: tok, body: { accept_terms: true } });
    assert.equal(r.status, 200, JSON.stringify(r.body));
    assert.equal(r.body.user.terms_version, '24 décembre 2026');
    assert.ok(r.body.user.terms_accepted_at > 0);

    r = await req(base, '/api/missions/start', { method: 'POST', token: tok, body: { mission_id: 999999 } });
    r = await req(base, `/api/admin/users/${uidv}`, { method: 'POST', token: adminTok, body: { verify_email: true } });
    assert.equal(r.status, 200, 'vérification manuelle pour la suite du test : ' + JSON.stringify(r.body));
    r = await req(base, '/api/missions/start', { method: 'POST', token: tok, body: { mission_id: 999999 } });
    assert.equal(r.status, 404, 'après acceptation, la porte ne bloque plus (mission introuvable seulement)');

    for (let i = 0; i < 5; i++) {
      r = await req(base, '/api/change-password', { method: 'POST', token: tok, body: { current: 'mauvais-mot-de-passe', password: 'NouveauMotDePasse42' } });
      assert.equal(r.status, 401, 'mauvais mot de passe actuel #' + i);
    }
    r = await req(base, '/api/change-password', { method: 'POST', token: tok, body: { current: 'mauvais-mot-de-passe', password: 'NouveauMotDePasse42' } });
    assert.equal(r.status, 429, 'changement de mot de passe limité après 5 échecs');

    r = await req(base, '/api/account/delete', { method: 'POST', token: tok, body: { password: 'RecetteForte42!' } });
    assert.equal(r.status, 200, JSON.stringify(r.body));
    const db2 = new DatabaseSync(dbPath, { readOnly: true });
    const wrow = db2.prepare('SELECT method_detail FROM withdrawals WHERE user_id=?').get(uidv);
    const urow = db2.prepare('SELECT totp_secret, provider_id FROM users WHERE id=?').get(uidv);
    db2.close();
    assert.equal(wrow.method_detail, '', 'coordonnées de paiement effacées à la suppression');
    assert.equal(urow.totp_secret, '', 'secret 2FA effacé à la suppression');
    assert.equal(urow.provider_id, '', 'identifiant OAuth effacé à la suppression');
  } finally { proc.kill(); }
});

test('R4 : classements actifs seulement, suppression bloquée par retrait approuvé, seed production, 401 frontend', async () => {
  const { proc, base } = await startServer(3208);
  try {
    const appJs = await (await fetch(base + '/app.js')).text();
    assert.ok(appJs.includes("'/api/change-password'") && appJs.includes("'/api/account/delete'"), 'les 401 « mauvais mot de passe » ne déconnectent plus le navigateur');

    let r = await req(base, '/api/auth/register', { method: 'POST', body: { name: 'Admin R4', email: 'adminr4@test.fr', password: 'RecetteForte42!', dob: '1990-01-01', accept_terms: true } });
    assert.equal(r.status, 201, JSON.stringify(r.body));
    const adminTok = r.body.token;
    const catId = (await req(base, '/api/public')).body.categories[0].id;
    r = await req(base, '/api/admin/providers', { method: 'POST', token: adminTok, body: { slug: 'r4-prov', name: 'R4', requires_cash_rewards: true, enabled: true, integration_type: 'missions', validation_mode: 'manuel' } });
    assert.equal(r.status, 201, JSON.stringify(r.body));
    const provId = r.body.id;
    r = await req(base, '/api/admin/missions', { method: 'POST', token: adminTok, body: { title: 'Mission R4', provider_id: provId, category_id: catId, reward_cents: 100, conditions: '', external_url: 'https://partenaire.example/mission' } });
    assert.equal(r.status, 201, JSON.stringify(r.body));
    const missionId = r.body.id;

    r = await req(base, '/api/auth/register', { method: 'POST', body: { name: 'Joueuse R4', email: 'joueuse-r4@test.fr', password: 'RecetteForte42!', dob: '1995-01-01', accept_terms: true } });
    assert.equal(r.status, 201, JSON.stringify(r.body));
    const tokA = r.body.token, uidA = r.body.user.id;
    r = await req(base, '/api/admin/users/' + uidA, { method: 'POST', token: adminTok, body: { verify_email: true } });
    assert.equal(r.status, 200, JSON.stringify(r.body));
    r = await req(base, '/api/missions/start', { method: 'POST', token: tokA, body: { mission_id: missionId } });
    assert.equal(r.status, 201, JSON.stringify(r.body));
    const convId = r.body.conversion_id;
    r = await req(base, '/api/admin/conversions/' + convId, { method: 'POST', token: adminTok, body: { action: 'validate', revenue_cents: 100 } });
    assert.equal(r.status, 200, JSON.stringify(r.body));

    let lb = await req(base, '/api/leaderboard?type=weekly');
    assert.equal(lb.status, 200);
    const rowA = lb.body.rows.find(x => x.user_id === uidA);
    assert.ok(rowA && rowA.points > 0, 'la joueuse active est au classement');
    assert.ok(!('earned_cents' in rowA), 'les montants gagnés ne sont plus exposés dans le classement public');

    r = await req(base, '/api/admin/users/' + uidA, { method: 'POST', token: adminTok, body: { status: 'banned' } });
    assert.equal(r.status, 200, JSON.stringify(r.body));
    lb = await req(base, '/api/leaderboard?type=weekly');
    assert.ok(!lb.body.rows.some(x => x.user_id === uidA), 'compte suspendu retiré du classement');
    const coll = await req(base, '/api/collective');
    assert.equal(coll.body.participants, 0, 'compte suspendu exclu des participants du collectif');

    r = await req(base, '/api/auth/register', { method: 'POST', body: { name: 'Retrait R4', email: 'retrait-r4@test.fr', password: 'RecetteForte42!', dob: '1995-01-01', accept_terms: true } });
    assert.equal(r.status, 201, JSON.stringify(r.body));
    const tokB = r.body.token, uidB = r.body.user.id;
    r = await req(base, '/api/admin/settings', { method: 'POST', token: adminTok, body: { treasury_cents: 100000 } });
    assert.equal(r.status, 200, JSON.stringify(r.body));
    r = await req(base, '/api/admin/wallet-transfer', { method: 'POST', token: adminTok, body: { user_id: uidB, amount_cents: 1000, note: 'Test R4' } });
    assert.equal(r.status, 200, JSON.stringify(r.body));
    r = await req(base, '/api/withdrawals', { method: 'POST', token: tokB, body: { amount_cents: 500, method: 'PayPal', method_detail: 'r4@example.fr' } });
    assert.equal(r.status, 201, JSON.stringify(r.body));
    const wid = r.body.id;
    r = await req(base, '/api/admin/withdrawals/' + wid, { method: 'POST', token: adminTok, body: { action: 'approve' } });
    assert.equal(r.status, 200, JSON.stringify(r.body));
    r = await req(base, '/api/account/delete', { method: 'POST', token: tokB, body: { password: 'RecetteForte42!' } });
    assert.equal(r.status, 400, 'suppression bloquée tant qu’un retrait approuvé est en attente : ' + JSON.stringify(r.body));
    r = await req(base, '/api/admin/withdrawals/' + wid, { method: 'POST', token: adminTok, body: { action: 'reject' } });
    assert.equal(r.status, 200, JSON.stringify(r.body));
    r = await req(base, '/api/account/delete', { method: 'POST', token: tokB, body: { password: 'RecetteForte42!' } });
    assert.equal(r.status, 200, 'suppression possible après refus du retrait : ' + JSON.stringify(r.body));
  } finally { proc.kill(); }

  const s2 = await startServer(3209, { NODE_ENV: 'production', ADMIN_EMAIL: 'seed@test.fr', ADMIN_PASSWORD: 'court', ADMIN_NAME: 'Seed Faible' });
  try {
    assert.ok(s2.logs().includes('NON créé'), 'seed avec mot de passe faible refusé en production. Logs: ' + s2.logs());
    const rr = await req(s2.base, '/api/auth/register', { method: 'POST', body: { name: 'Premier', email: 'premier@test.fr', password: 'RecetteForte42!', dob: '1995-01-01', accept_terms: true } });
    assert.equal(rr.status, 201, JSON.stringify(rr.body));
    assert.equal(rr.body.is_first_admin, true, 'aucun admin seedé : le premier inscrit reste le filet de secours');
  } finally { s2.proc.kill(); }
});

test('Cloudflare : configuration Workers + Durable Object présente et cohérente', async () => {
  const toml = fs.readFileSync(path.join(__dirname, '..', 'wrangler.toml'), 'utf8');
  const worker = fs.readFileSync(path.join(__dirname, '..', 'cloudflare', 'worker.mjs'), 'utf8');
  const server = fs.readFileSync(path.join(__dirname, '..', 'server.js'), 'utf8');
  assert.ok(toml.includes('main = "cloudflare/worker.mjs"'), 'wrangler.toml pointe sur le point d\'entrée worker');
  assert.ok(toml.includes('class_name = "RavenCashApp"') && toml.includes('new_sqlite_classes = ["RavenCashApp"]'), 'Durable Object SQLite déclaré (bindings + migration)');
  assert.ok(toml.includes('run_worker_first') && toml.includes('directory = "./public"'), 'assets statiques + worker-first sur /api');
  assert.ok(toml.includes('RAVENCORE_CF = "1"'), 'mode Cloudflare activé dans les variables');
  assert.ok(worker.includes('RavenCashApp') && worker.includes('ravencash-main'), 'le worker route vers l\'unique Durable Object');
  assert.ok(server.includes('cfDbAdapter') && server.includes('ctx.storage.sql'), 'adaptateur SQLite DO branché sur storage.sql');
  assert.ok(server.includes('handleCfFetch') && server.includes('module.exports = { RavenCashApp }'), 'shim Fetch et export de la classe DO');
  // Garde-fous Node : le chemin classique doit rester intact
  assert.ok(server.includes('new DatabaseSync(DB_PATH)'), 'chemin Node/SQLite fichier conservé');
  assert.ok(server.includes('PBKDF2') && server.includes("v3$100000$"), 'hachage PBKDF2 v3 pour Cloudflare (CPU gratuit)');
  assert.ok(!server.includes('const hashPw = (pw)'), 'hashPw n’est plus synchrone (scrypt bloquant interdit sur Workers)');
  assert.ok(server.includes('http.createServer(handleRequest)'), 'serveur HTTP Node conservé');
});

test('Taux points : 55 points pour 1 € (550 000 pts = 10 000 € de revenus), réglable admin', async () => {
  const { proc, base } = await startServer(3211);
  try {
    let r = await req(base, '/api/auth/register', { method: 'POST', body: { name: 'Admin Taux', email: 'admin-taux@test.fr', password: 'RecetteForte42!', dob: '1990-01-01', accept_terms: true } });
    assert.equal(r.status, 201, JSON.stringify(r.body));
    const adminTok = r.body.token;
    const catId = (await req(base, '/api/public')).body.categories[0].id;
    r = await req(base, '/api/admin/providers', { method: 'POST', token: adminTok, body: { slug: 'taux-prov', name: 'Taux', requires_cash_rewards: true, enabled: true, integration_type: 'missions', validation_mode: 'manuel' } });
    assert.equal(r.status, 201, JSON.stringify(r.body));
    const provId = r.body.id;
    const mkMission = async (title) => {
      const rr = await req(base, '/api/admin/missions', { method: 'POST', token: adminTok, body: { title, provider_id: provId, category_id: catId, reward_cents: 1000, conditions: '', external_url: 'https://partenaire.example/m' } });
      assert.equal(rr.status, 201, JSON.stringify(rr.body));
      const pub = await req(base, '/api/public');
      return pub.body.categories.flatMap(c => c.missions).find(m => m.id === rr.body.id);
    };
    const m1 = await mkMission('Mission 10 euros A');
    assert.equal(m1.reward_cents, 1000);
    assert.equal(m1.points, 550, 'défaut : une mission de 10 € rapporte 550 points (55 pts/€)');
    r = await req(base, '/api/admin/settings', { method: 'POST', token: adminTok, body: { points_per_euro: 100 } });
    assert.equal(r.status, 200, JSON.stringify(r.body));
    const m2 = await mkMission('Mission 10 euros B');
    assert.equal(m2.points, 1000, 'taux admin 100 pts/€ appliqué aux nouvelles missions');
    assert.equal(m1.points, 550, 'les missions existantes gardent leurs points');
    r = await req(base, '/api/admin/settings', { method: 'POST', token: adminTok, body: { points_per_euro: 0 } });
    assert.equal(r.status, 200, JSON.stringify(r.body));
    const m3 = await mkMission('Mission 10 euros C');
    assert.equal(m3.points, 550, 'taux 0 = retour au défaut 55 pts/€ (jamais de division par zéro)');
    const appJs = await (await fetch(base + '/app.js')).text();
    assert.ok(appJs.includes('points_per_euro'), 'champ admin du taux présent dans l’interface');
  } finally { proc.kill(); }
});

test('Postback CPX Research (GET) : amount_local/amount_usd, hash MD5, rejeu idempotent, annulation statut 2', async () => {
  const crypto = require('node:crypto');
  const { proc, base } = await startServer(3212);
  try {
    let r = await req(base, '/api/auth/register', { method: 'POST', body: { name: 'Admin CPX', email: 'admin-cpx@test.fr', password: 'RecetteForte42!', dob: '1990-01-01', accept_terms: true } });
    assert.equal(r.status, 201, JSON.stringify(r.body));
    const adminTok = r.body.token;
    r = await req(base, '/api/auth/register', { method: 'POST', body: { name: 'Joueuse CPX', email: 'joueuse-cpx@test.fr', password: 'RecetteForte42!', dob: '1995-01-01', accept_terms: true } });
    assert.equal(r.status, 201, JSON.stringify(r.body));
    const uid = r.body.user.id;
    r = await req(base, '/api/admin/users/' + uid, { method: 'POST', token: adminTok, body: { verify_email: true } });
    assert.equal(r.status, 200, JSON.stringify(r.body));
    r = await req(base, '/api/admin/providers', { method: 'POST', token: adminTok, body: { slug: 'cpx-test', name: 'CPX Test', requires_cash_rewards: true, enabled: true, integration_type: 'offerwall', validation_mode: 'postback', postback_auth: 'cpx', postback_secret: 'secret-cpx-test', wall_url: 'https://offerwall.example/wall' } });
    assert.equal(r.status, 201, JSON.stringify(r.body));

    const hash = crypto.createHash('md5').update('tx-cpx-1-secret-cpx-test').digest('hex');
    const pb = (status, h) => fetch(base + '/api/postback/cpx-test?status=' + status + '&trans_id=tx-cpx-1&user_id=' + uid + '&amount_local=20&amount_usd=0.37&hash=' + h).then(x => x.json().then(b => ({ s: x.status, b })));

    let res = await pb('1', 'mauvais-hash');
    assert.equal(res.s, 401, 'mauvais hash refusé : ' + JSON.stringify(res.b));
    res = await pb('1', hash);
    assert.equal(res.s, 200, JSON.stringify(res.b));
    assert.equal(res.b.ok, true);
    let me = await req(base, '/api/me', { token: (await req(base, '/api/auth/login', { method: 'POST', body: { email: 'joueuse-cpx@test.fr', password: 'RecetteForte42!' } })).body.token });
    assert.equal(me.body.user.points, 20, 'amount_local crédité en points');
    let ov = await req(base, '/api/admin/overview', { token: adminTok });
    assert.equal(ov.body.treasury_cents, 37, 'amount_usd crédité en trésorerie (37¢)');

    res = await pb('1', hash);
    assert.equal(res.s, 200);
    assert.equal(res.b.duplicate, true, 'rejeu idempotent');
    me = await req(base, '/api/me', { token: (await req(base, '/api/auth/login', { method: 'POST', body: { email: 'joueuse-cpx@test.fr', password: 'RecetteForte42!' } })).body.token });
    assert.equal(me.body.user.points, 20, 'pas de double crédit au rejeu');

    res = await pb('2', hash);
    assert.equal(res.s, 200, JSON.stringify(res.b));
    assert.equal(res.b.reversed, true, 'statut 2 = annulation CPX traitée');
    me = await req(base, '/api/me', { token: (await req(base, '/api/auth/login', { method: 'POST', body: { email: 'joueuse-cpx@test.fr', password: 'RecetteForte42!' } })).body.token });
    assert.equal(me.body.user.points, 0, 'points retirés après annulation');
    ov = await req(base, '/api/admin/overview', { token: adminTok });
    assert.equal(ov.body.treasury_cents, 0, 'revenu retiré de la trésorerie après annulation');

    const appJs = await (await fetch(base + '/app.js')).text();
    assert.ok(appJs.includes('value="cpx"'), 'option CPX présente dans le formulaire fournisseur');
    assert.ok(appJs.includes('name="postback_secret"'), 'champ secret postback présent (saisie du secure hash CPX)');
  } finally { proc.kill(); }
});

test('Code administrateur : ADMIN_CODE crée un admin vérifié à l’inscription, code faux refusé', async () => {
  const { proc, base } = await startServer(3213, { ADMIN_CODE: 'code-admin-test-123456' });
  try {
    let r = await req(base, '/api/auth/register', { method: 'POST', body: { name: 'Normale', email: 'normale@test.fr', password: 'RecetteForte42!', dob: '1995-01-01', accept_terms: true } });
    assert.equal(r.status, 201, JSON.stringify(r.body));
    assert.equal(r.body.user.role, 'admin', 'premier compte = admin (comportement historique conservé)');
    r = await req(base, '/api/auth/register', { method: 'POST', body: { name: 'Faux Code', email: 'faux-code@test.fr', password: 'RecetteForte42!', dob: '1995-01-01', accept_terms: true, admin_code: 'mauvais-code' } });
    assert.equal(r.status, 400, 'mauvais code refusé : ' + JSON.stringify(r.body));
    r = await req(base, '/api/auth/register', { method: 'POST', body: { name: 'Boss', email: 'boss@test.fr', password: 'RecetteForte42!', dob: '1990-01-01', accept_terms: true, admin_code: 'code-admin-test-123456' } });
    assert.equal(r.status, 201, JSON.stringify(r.body));
    assert.equal(r.body.user.role, 'admin', 'bon code = administrateur même si pas le premier');
    assert.equal(r.body.user.email_verified, true, 'admin par code : email vérifié immédiatement (pas d’attente d’email)');
    const appJs = await (await fetch(base + '/app.js')).text();
    assert.ok(appJs.includes('name="admin_code"'), 'champ code administrateur dans le formulaire');
  } finally { proc.kill(); }

  const s2 = await startServer(3214); // sans ADMIN_CODE configuré
  try {
    const rr = await req(s2.base, '/api/auth/register', { method: 'POST', body: { name: 'Sans Code', email: 'sans-code@test.fr', password: 'RecetteForte42!', dob: '1995-01-01', accept_terms: true, admin_code: 'nimporte-quel-code' } });
    assert.equal(rr.status, 400, 'code fourni mais aucun ADMIN_CODE configuré : refusé');
  } finally { s2.proc.kill(); }
});

test('Mur d’offres CPX : URL résolue côté serveur ({secure_hash} MD5 sans fuite du secret)', async () => {
  const crypto = require('node:crypto');
  const { proc, base } = await startServer(3215);
  try {
    let r = await req(base, '/api/auth/register', { method: 'POST', body: { name: 'Admin Mur', email: 'admin-mur@test.fr', password: 'RecetteForte42!', dob: '1990-01-01', accept_terms: true } });
    assert.equal(r.status, 201, JSON.stringify(r.body));
    const adminTok = r.body.token;
    r = await req(base, '/api/admin/providers', { method: 'POST', token: adminTok, body: { slug: 'cpx-mur', name: 'CPX Mur', requires_cash_rewards: true, enabled: true, integration_type: 'offerwall', validation_mode: 'postback', postback_auth: 'cpx', postback_secret: 'secret-mur-test', wall_url: 'https://offer.cpx-research.com/index.php?app_id=999&ext_user_id={user_id}&secure_hash={secure_hash}' } });
    assert.equal(r.status, 201, JSON.stringify(r.body));
    r = await req(base, '/api/auth/register', { method: 'POST', body: { name: 'Joueuse Mur', email: 'joueuse-mur@test.fr', password: 'RecetteForte42!', dob: '1995-01-01', accept_terms: true } });
    assert.equal(r.status, 201, JSON.stringify(r.body));
    const utok = r.body.token, uid = r.body.user.id;
    r = await req(base, '/api/offerwall/cpx-mur/url', { token: utok });
    assert.equal(r.status, 200, JSON.stringify(r.body));
    const expectedHash = crypto.createHash('md5').update(uid + '-secret-mur-test').digest('hex');
    assert.ok(r.body.url.includes('ext_user_id=' + uid), 'user_id remplacé : ' + r.body.url);
    assert.ok(r.body.url.includes('secure_hash=' + expectedHash), 'secure_hash CPX = MD5(uid-secret)');
    assert.ok(!r.body.url.includes('secret-mur-test'), 'le secret ne fuit jamais dans l’URL');
    r = await req(base, '/api/offerwall/cpx-mur/url');
    assert.equal(r.status, 401, 'mur réservé aux utilisateurs connectés');
    r = await req(base, '/api/offerwall/inconnu/url', { token: utok });
    assert.equal(r.status, 404);
    const appJs = await (await fetch(base + '/app.js')).text();
    assert.ok(appJs.includes('/api/offerwall/') && appJs.includes('data-wall'), 'le frontend résout l’URL du mur via le serveur');
  } finally { proc.kill(); }
});

test('Moonetix : lien signé HMAC (link salt) + postback HMAC tx:user:reward:status, payout en trésorerie, doublon et annulation', async () => {
  const crypto = require('node:crypto');
  const { proc, base } = await startServer(3216);
  try {
    let r = await req(base, '/api/auth/register', { method: 'POST', body: { name: 'Admin Moonetix', email: 'admin-mx@test.fr', password: 'RecetteForte42!', dob: '1990-01-01', accept_terms: true } });
    assert.equal(r.status, 201, JSON.stringify(r.body));
    const adminTok = r.body.token;
    r = await req(base, '/api/auth/register', { method: 'POST', body: { name: 'Joueuse Moonetix', email: 'joueuse-mx@test.fr', password: 'RecetteForte42!', dob: '1995-01-01', accept_terms: true } });
    assert.equal(r.status, 201, JSON.stringify(r.body));
    const uid = r.body.user.id, utok = r.body.token;
    r = await req(base, '/api/admin/users/' + uid, { method: 'POST', token: adminTok, body: { verify_email: true } });
    assert.equal(r.status, 200, JSON.stringify(r.body));
    r = await req(base, '/api/admin/providers', { method: 'POST', token: adminTok, body: { slug: 'moonetix-test', name: 'Moonetix Test', requires_cash_rewards: true, enabled: true, integration_type: 'offerwall', validation_mode: 'postback', postback_auth: 'moonetix', postback_secret: 'cle-postback-mx', api_key: 'sel-lien-mx', wall_url: 'https://wall.moonetix.com/abc123?user_id={USER_ID}&hash={HASH}' } });
    assert.equal(r.status, 201, JSON.stringify(r.body));

    r = await req(base, '/api/offerwall/moonetix-test/url', { token: utok });
    assert.equal(r.status, 200, JSON.stringify(r.body));
    const linkHash = crypto.createHmac('sha256', 'sel-lien-mx').update(String(uid)).digest('hex');
    assert.ok(r.body.url.includes('user_id=' + uid) && r.body.url.includes('hash=' + linkHash), 'lien Moonetix signé HMAC(sel, uid) : ' + r.body.url);
    assert.ok(!r.body.url.includes('sel-lien-mx') && !r.body.url.includes('cle-postback-mx'), 'aucun secret dans le lien');

    const pbHash = (tx, reward, status) => crypto.createHmac('sha256', 'cle-postback-mx').update(tx + ':' + uid + ':' + reward + ':' + status).digest('hex');
    const pb = (status, h) => fetch(base + '/api/postback/moonetix-test?tx=tx-mx-1&user=' + uid + '&reward=55&status=' + status + '&payout=1.00&hash=' + h).then(x => x.json().then(b => ({ s: x.status, b })));
    let res = await pb('1', 'mauvais');
    assert.equal(res.s, 401, 'mauvais HMAC refusé');
    res = await pb('1', pbHash('tx-mx-1', '55', '1'));
    assert.equal(res.s, 200, JSON.stringify(res.b));
    let me = await req(base, '/api/me', { token: utok });
    assert.equal(me.body.user.points, 55, 'reward Moonetix crédité en points');
    let ov = await req(base, '/api/admin/overview', { token: adminTok });
    assert.equal(ov.body.treasury_cents, 100, 'payout USD crédité en trésorerie');
    res = await pb('1', pbHash('tx-mx-1', '55', '1'));
    assert.equal(res.b.duplicate, true, 'rejeu idempotent');
    res = await pb('2', pbHash('tx-mx-1', '55', '2'));
    assert.equal(res.b.reversed, true, 'statut 2 = annulation Moonetix');
    me = await req(base, '/api/me', { token: utok });
    assert.equal(me.body.user.points, 0, 'points retirés après annulation');
    ov = await req(base, '/api/admin/overview', { token: adminTok });
    assert.equal(ov.body.treasury_cents, 0, 'revenu retiré après annulation');

    // Variante du template Moonetix lui-même : amount={reward} au lieu de reward=
    const pbAmount = fetch(base + '/api/postback/moonetix-test?tx=tx-mx-2&user=' + uid + '&amount=33&status=1&payout=0.60&hash=' + pbHash('tx-mx-2', '33', '1')).then(x => x.json().then(b => ({ s: x.status, b })));
    res = await pbAmount;
    assert.equal(res.s, 200, JSON.stringify(res.b));
    me = await req(base, '/api/me', { token: utok });
    assert.equal(me.body.user.points, 33, 'amount= (template dashboard Moonetix) crédité en points');
    ov = await req(base, '/api/admin/overview', { token: adminTok });
    assert.equal(ov.body.treasury_cents, 60, 'payout crédité en trésorerie (variante amount)');

    const appJs = await (await fetch(base + '/app.js')).text();
    assert.ok(appJs.includes('value="moonetix"') && appJs.includes('name="link_salt"') && appJs.includes('data-e=') && appJs.includes('Modifier le fournisseur') && appJs.includes('data-sfid') && appJs.includes('Colle d’abord ton link salt') && appJs.includes('native-offers') && appJs.includes("x.postback_auth==='moonetix'") && !appJs.includes('data-wall-link') && !appJs.includes('Offres partenaires') && !appJs.includes('<h2>🎁 ${esc(p.name)}</h2>') && !appJs.includes('sandbox="allow-scripts allow-same-origin'), 'UI Moonetix : offres natives, formulaire réservé à Moonetix, plus de bouton');
  } finally { proc.kill(); }
});

test('Moonetix Offers API : offres natives catégorisées, points depuis payout_usd, clé jamais exposée', async () => {
  const http = require('node:http');
  let lastQuery = '';
  const stub = http.createServer((req, res) => {
    lastQuery = req.url || '';
    res.writeHead(200, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify({ ok: true, currency: 'Coins', offers: [
      { id: 58, title: 'Nova Quest', category: 'game', description: 'Atteins le niveau 10.', reward: 975, payout_usd: 1.5, payout_type: 'fixed', thumbnail_url: 'https://img.test/nova.webp', start_url: 'https://start.test/58', devices: ['android'], goals: [{ id: 1, name: 'Créer un compte', reward: 325, payout_usd: 0.5, time_limit_hours: null }] },
      { id: 59, title: 'Sondage rapide', category: 'survey', description: 'Réponds aux questions.', reward: 110, payout_usd: 2, payout_type: 'fixed', thumbnail_url: '', start_url: 'https://start.test/59', devices: [], goals: [] },
    ] }));
  });
  await new Promise(r => stub.listen(0, '127.0.0.1', r));
  const stubPort = stub.address().port;
  const { proc, base } = await startServer(3217);
  try {
    let r = await req(base, '/api/auth/register', { method: 'POST', body: { name: 'Admin API', email: 'admin-api@test.fr', password: 'RecetteForte42!', dob: '1990-01-01', accept_terms: true } });
    assert.equal(r.status, 201, JSON.stringify(r.body));
    const adminTok = r.body.token;
    r = await req(base, '/api/auth/register', { method: 'POST', body: { name: 'Joueuse API', email: 'joueuse-api@test.fr', password: 'RecetteForte42!', dob: '1995-01-01', accept_terms: true } });
    assert.equal(r.status, 201, JSON.stringify(r.body));
    const uid = r.body.user.id, utok = r.body.token;
    r = await req(base, '/api/admin/users/' + uid, { method: 'POST', token: adminTok, body: { verify_email: true } });
    assert.equal(r.status, 200, JSON.stringify(r.body));
    r = await req(base, '/api/admin/providers', { method: 'POST', token: adminTok, body: { slug: 'moonetix', name: 'Moonetix', requires_cash_rewards: true, enabled: true, integration_type: 'offerwall', validation_mode: 'postback', postback_auth: 'moonetix', postback_secret: 'cle-postback-api', wall_url: 'https://wall.moonetix.com/app?user_id={USER_ID}&hash={HASH}', api_url: 'http://127.0.0.1:' + stubPort + '/v1/offers', offers_api_key: 'cle-api-test-mx' } });
    assert.equal(r.status, 201, JSON.stringify(r.body));
    r = await req(base, '/api/offers', {});
    assert.equal(r.status, 401, 'offres API réservées aux comptes connectés');
    r = await req(base, '/api/offers', { token: utok });
    assert.equal(r.status, 200, JSON.stringify(r.body));
    assert.equal(r.body.configured, true);
    assert.equal(r.body.offers.length, 2);
    const g = r.body.offers.find(o => o.id === 58), s2 = r.body.offers.find(o => o.id === 59);
    assert.equal(g.category, 'jeux');
    assert.equal(g.points, 83, 'points = payout 1,50 $ -> 150c -> 83 pts à 55/€');
    assert.equal(g.thumbnail_url, 'https://img.test/nova.webp');
    assert.equal(g.start_url, 'https://start.test/58');
    assert.equal(g.goals[0].points, 28, 'goal 0,50 $ -> 50c -> 28 pts');
    assert.equal(s2.category, 'sondages');
    assert.equal(s2.points, 110, 'payout 2 $ -> 200c -> 110 pts');
    assert.ok(!JSON.stringify(r.body).includes('cle-api-test-mx'), 'la clé API ne doit jamais fuiter');
    assert.ok(lastQuery.includes('user_id=' + uid), 'user_id transmis à Moonetix : ' + lastQuery);
    const appJs = await (await fetch(base + '/app.js')).text();
    assert.ok(appJs.includes('native-offers') && appJs.includes('offers_api_key') && !appJs.includes('Mission validée par le partenaire') && !appJs.includes('Offres partenaires'), 'UI : offres natives catégorisées, sans le mot partenaire');
  } finally { proc.kill(); stub.close(); }
});

test('ajout rapide : lien seul + points + catégorie par slug, photo, validation manuelle', async () => {
  const { proc, base } = await startServer(3218);
  try {
    let r = await req(base, '/api/auth/register', { method: 'POST', body: { name: 'Admin Rapide', email: 'admin-rapide@test.fr', password: 'RecetteForte42!', dob: '1990-01-01', accept_terms: true } });
    assert.equal(r.status, 201, JSON.stringify(r.body));
    const adminTok = r.body.token;
    // Fournisseur manuel prêt à l'emploi (créé au démarrage)
    r = await req(base, '/api/admin/providers', { token: adminTok });
    const prov = r.body.items.find(x => x.slug === 'ravencash-direct');
    assert.ok(prov && prov.enabled && prov.validation_mode === 'manuel', 'fournisseur ajout direct présent et actif');
    // Ajout rapide : lien seul, points, slug catégorie, photo
    r = await req(base, '/api/admin/missions', { method: 'POST', token: adminTok, body: { url: 'https://example.com/jeu-test', points: 110, category_slug: 'jeux', image_url: 'https://example.com/jeu.png', conditions: 'Atteindre le niveau 5' } });
    assert.equal(r.status, 201, JSON.stringify(r.body));
    assert.equal(r.body.points, 110);
    assert.equal(r.body.reward_cents, 200, '110 pts = 2,00 € au taux 55/€');
    const mid = r.body.id;
    // Visible dans le site, dans Jeux, avec sa photo et son nom détecté
    r = await req(base, '/api/public');
    const cat = r.body.categories.find(c => c.slug === 'jeux');
    const m = cat && cat.missions.find(x => x.id === mid);
    assert.ok(m, 'mission visible publiquement dans Jeux');
    assert.equal(m.title, 'example.com');
    assert.equal(m.image_url, 'https://example.com/jeu.png');
    assert.equal(m.points, 110);
    // Doublon : même lien = même mission, pas de copie
    r = await req(base, '/api/admin/missions', { method: 'POST', token: adminTok, body: { url: 'https://example.com/jeu-test', points: 110, category: 'jeux' } });
    assert.equal(r.status, 200); assert.equal(r.body.id, mid); assert.equal(r.body.duplicate, true);
    // Parcours joueur : démarrer -> terminé -> validation admin (revenu = valeur de la mission)
    r = await req(base, '/api/auth/register', { method: 'POST', body: { name: 'Joueur Rapide', email: 'joueur-rapide@test.fr', password: 'RecetteForte42!', dob: '1995-01-01', accept_terms: true } });
    assert.equal(r.status, 201, JSON.stringify(r.body));
    const utok = r.body.token, uid = r.body.user.id;
    r = await req(base, '/api/admin/users/' + uid, { method: 'POST', token: adminTok, body: { verify_email: true } });
    assert.equal(r.status, 200, JSON.stringify(r.body));
    const treas0 = +(await req(base, '/api/admin/settings', { token: adminTok })).body.treasury_cents;
    r = await req(base, '/api/missions/start', { method: 'POST', token: utok, body: { mission_id: mid } });
    assert.equal(r.status, 201, JSON.stringify(r.body));
    assert.equal(r.body.url, 'https://example.com/jeu-test');
    const convId = r.body.conversion_id;
    r = await req(base, `/api/conversions/${convId}/complete`, { method: 'POST', token: utok, body: {} });
    assert.equal(r.status, 200, JSON.stringify(r.body));
    r = await req(base, `/api/admin/conversions/${convId}`, { method: 'POST', token: adminTok, body: { action: 'validate' } });
    assert.equal(r.status, 200, JSON.stringify(r.body));
    r = await req(base, '/api/me', { token: utok });
    assert.equal(r.body.user.points, 110, 'les 110 pts sont crédités après validation');
    const treas1 = +(await req(base, '/api/admin/settings', { token: adminTok })).body.treasury_cents;
    assert.equal(treas1 - treas0, 200, 'trésorerie +2,00 € (revenu de la mission)');
    const appJs = await (await fetch(base + '/app.js')).text();
    assert.ok(appJs.includes('Ajout rapide') && appJs.includes('Points donnés') && appJs.includes('image_url') && appJs.includes('CAT_LABELS'), 'UI ajout rapide + photos + catégories courtes');
  } finally { proc.kill(); }
});

test('lien Moonetix manuel : {USER_ID}/{HASH} signés par joueur au démarrage', async () => {
  const crypto = require('node:crypto');
  const { proc, base } = await startServer(3219);
  try {
    let r = await req(base, '/api/auth/register', { method: 'POST', body: { name: 'Admin Signee', email: 'admin-signee@test.fr', password: 'RecetteForte42!', dob: '1990-01-01', accept_terms: true } });
    assert.equal(r.status, 201, JSON.stringify(r.body));
    const adminTok = r.body.token;
    r = await req(base, '/api/admin/providers', { method: 'POST', token: adminTok, body: { slug: 'moonetix', name: 'Moonetix', requires_cash_rewards: true, enabled: true, integration_type: 'missions', validation_mode: 'postback', postback_auth: 'moonetix', api_key: 'sel-test-r23' } });
    assert.equal(r.status, 201, JSON.stringify(r.body));
    r = await req(base, '/api/admin/missions', { method: 'POST', token: adminTok, body: { title: 'Offre signee test', url: 'https://wall.moonetix.com/app123/offer/8895243?user_id={USER_ID}&hash={HASH}', points: 55, category_slug: 'offres' } });
    assert.equal(r.status, 201, JSON.stringify(r.body));
    const mid = r.body.id;
    r = await req(base, '/api/auth/register', { method: 'POST', body: { name: 'Joueur Signe', email: 'joueur-signe@test.fr', password: 'RecetteForte42!', dob: '1995-01-01', accept_terms: true } });
    assert.equal(r.status, 201, JSON.stringify(r.body));
    const utok = r.body.token, uid = r.body.user.id;
    r = await req(base, '/api/admin/users/' + uid, { method: 'POST', token: adminTok, body: { verify_email: true } });
    assert.equal(r.status, 200, JSON.stringify(r.body));
    r = await req(base, '/api/missions/start', { method: 'POST', token: utok, body: { mission_id: mid } });
    assert.equal(r.status, 201, JSON.stringify(r.body));
    const expected = crypto.createHmac('sha256', 'sel-test-r23').update(String(uid)).digest('hex');
    assert.equal(r.body.url, 'https://wall.moonetix.com/app123/offer/8895243?user_id=' + uid + '&hash=' + expected, 'lien signé pour ce joueur, sel jamais exposé');
    assert.ok(!r.body.url.includes('{'), 'plus aucune macro dans le lien démarré');
  } finally { proc.kill(); }
});

test('admin rapide : titre d’offre Moonetix deviné + catégorie devinée', async () => {
  const { proc, base } = await startServer(3220);
  try {
    let r = await req(base, '/api/auth/register', { method: 'POST', body: { name: 'Admin Devine', email: 'admin-devine@test.fr', password: 'RecetteForte42!', dob: '1990-01-01', accept_terms: true } });
    assert.equal(r.status, 201, JSON.stringify(r.body));
    const adminTok = r.body.token;
    // Lien Moonetix seul (comme collé dans l’admin) : nom deviné, catégorie Offres par défaut
    r = await req(base, '/api/admin/missions', { method: 'POST', token: adminTok, body: { url: 'https://wall.moonetix.com/app123/offer/8895243?user_id={USER_ID}&hash={HASH}', points: 55 } });
    assert.equal(r.status, 201, JSON.stringify(r.body));
    let pub = (await req(base, '/api/public')).body;
    let m = pub.categories.find(c => c.slug === 'offres').missions.find(x => x.id === r.body.id);
    assert.ok(m, 'mission Moonetix visible dans Offres');
    assert.equal(m.title, 'Offre n°8895243', 'nom deviné depuis le lien');
    // Nom qui parle de sondage, sans catégorie choisie : catégorie devinée
    r = await req(base, '/api/admin/missions', { method: 'POST', token: adminTok, body: { title: 'Super sondage rémunéré', url: 'https://example.com/sondage-x', points: 55 } });
    assert.equal(r.status, 201, JSON.stringify(r.body));
    pub = (await req(base, '/api/public')).body;
    m = pub.categories.find(c => c.slug === 'sondages').missions.find(x => x.id === r.body.id);
    assert.ok(m, 'catégorie Sondages devinée depuis le nom');
    const appJs = await (await fetch(base + '/app.js')).text();
    assert.ok(appJs.includes('deviner') && appJs.includes('Raven') && appJs.includes('se signent tout seuls'), 'UI admin : catégorie auto + astuce Raven + signature expliquée');
  } finally { proc.kill(); }
});

test('lecture auto du lien Moonetix dans l’admin : repli propre sans réseau', async () => {
  const { proc, base } = await startServer(3221);
  try {
    let r = await req(base, '/api/auth/register', { method: 'POST', body: { name: 'Admin Lecture', email: 'admin-lecture@test.fr', password: 'RecetteForte42!', dob: '1990-01-01', accept_terms: true } });
    assert.equal(r.status, 201, JSON.stringify(r.body));
    const adminTok = r.body.token;
    // Lien sans /offer/<id> : refus clair
    r = await req(base, '/api/admin/missions/resolve', { method: 'POST', token: adminTok, body: { url: 'https://example.com/quelque-chose' } });
    assert.equal(r.status, 400, JSON.stringify(r.body));
    // Lien Moonetix sans fournisseur Moonetix configuré dans cette base : repli deviné, pas de crash
    r = await req(base, '/api/admin/missions/resolve', { method: 'POST', token: adminTok, body: { url: 'https://wall.moonetix.com/app123/offer/8895243?user_id={USER_ID}&hash={HASH}' } });
    assert.equal(r.status, 200, JSON.stringify(r.body));
    assert.equal(r.body.ok, false);
    assert.equal(r.body.title, 'Offre n°8895243');
    // Sans connexion : refusé
    r = await req(base, '/api/admin/missions/resolve', { method: 'POST', body: { url: 'https://wall.moonetix.com/app123/offer/1?user_id={USER_ID}&hash={HASH}' } });
    assert.ok(r.status === 401 || r.status === 403 || r.status === 428, 'lecture réservée à l’admin connecté, reçu ' + r.status);
    const appJs = await (await fetch(base + '/app.js')).text();
    assert.ok(appJs.includes('btn-resolve') && appJs.includes('Tout remplir depuis le lien') && appJs.includes('data-slug') && appJs.includes('/api/admin/missions/resolve') && appJs.includes("addEventListener('paste'"), 'UI admin : lecture automatique au collage du lien, sans clic');
  } finally { proc.kill(); }
});

test('seed admin : ADMIN_EMAIL + ADMIN_PASSWORD créent le compte vérifié au démarrage', async () => {
  const { proc, base } = await startServer(3222, { ADMIN_EMAIL: 'seed-admin@test.fr', ADMIN_PASSWORD: 'SeedFortR27!x9', NODE_ENV: 'production' });
  try {
    let r = await req(base, '/api/auth/login', { method: 'POST', body: { email: 'seed-admin@test.fr', password: 'SeedFortR27!x9' } });
    assert.equal(r.status, 200, JSON.stringify(r.body));
    assert.ok(r.body.token, 'connexion du compte seedé');
    const me = await req(base, '/api/me', { token: r.body.token });
    assert.equal(me.body.user.role, 'admin', 'le compte seedé est administrateur');
    assert.equal(me.body.user.email_verified, true, 'le compte seedé est déjà vérifié (pas d’email à attendre)');
    r = await req(base, '/api/auth/login', { method: 'POST', body: { email: 'seed-admin@test.fr', password: 'MauvaisMotDePasse42!' } });
    assert.equal(r.status, 401, 'mauvais mot de passe refusé');
  } finally { proc.kill(); }
});

test('ancienne base avec doublons : le démarrage survit aux index uniques (prod réelle)', async () => {
  const { DatabaseSync } = require('node:sqlite');
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'ravencash-olddb-'));
  const dbPath = path.join(dir, 'old.db');
  const odb = new DatabaseSync(dbPath);
  odb.exec("CREATE TABLE users(id INTEGER PRIMARY KEY AUTOINCREMENT, email TEXT UNIQUE, password_hash TEXT, name TEXT, dob TEXT DEFAULT '', role TEXT DEFAULT 'user', status TEXT DEFAULT 'active', email_verified INTEGER DEFAULT 0, verify_token TEXT DEFAULT '', reset_token TEXT DEFAULT '', reset_expires INTEGER DEFAULT 0, signup_ip TEXT DEFAULT '', device_id TEXT DEFAULT '', flagged INTEGER NOT NULL DEFAULT 0, referral_code TEXT DEFAULT '', balance_cents INTEGER NOT NULL DEFAULT 0, pending_cents INTEGER NOT NULL DEFAULT 0, total_earned_cents INTEGER NOT NULL DEFAULT 0, bonus_total_cents INTEGER NOT NULL DEFAULT 0, created_at INTEGER, last_login_at INTEGER DEFAULT 0)");
  odb.exec("CREATE TABLE missions(id INTEGER PRIMARY KEY AUTOINCREMENT, provider_id INTEGER, category_id INTEGER, title TEXT, reward_cents INTEGER, points INTEGER, enabled INTEGER DEFAULT 1, external_id TEXT DEFAULT '', created_at INTEGER)");
  const insU = odb.prepare("INSERT INTO users(email,password_hash,name,role,email_verified,created_at,referral_code) VALUES(?,?,?,?,1,1000,'DUP12345')");
  insU.run('vieux1@exemple.fr', 'x', 'Vieux1', 'user'); insU.run('vieux2@exemple.fr', 'x', 'Vieux2', 'user');
  const insM = odb.prepare("INSERT INTO missions(provider_id,category_id,title,reward_cents,points,enabled,external_id,created_at) VALUES(2,5,'Doublon',50,25,0,'__postback__',1000)");
  insM.run(); insM.run();
  odb.close();
  const { proc, base } = await startServer(3223, { DATABASE_PATH: dbPath });
  try {
    let r = await req(base, '/api/public');
    assert.equal(r.status, 200, 'le site démarre malgré les doublons : ' + JSON.stringify(r.body).slice(0, 200));
    r = await req(base, '/api/auth/register', { method: 'POST', body: { name: 'Nouveau', email: 'nouveau@exemple.fr', password: 'FortNeufR28!x9', dob: '1995-01-01', accept_terms: true } });
    assert.equal(r.status, 201, JSON.stringify(r.body));
  } finally { proc.kill(); }
});

test('peau R29 : dégradés colorés et tilt 3D servis', async () => {
  const { proc, base } = await startServer(3224);
  try {
    const css = await (await fetch(base + '/style.css')).text();
    assert.ok(css.includes('R31') && css.includes('rotateX(4deg)') && css.includes('212,175,55') && css.includes('radial-gradient'), 'dégradés dorés et tilt 3D présents dans style.css');
  } finally { proc.kill(); }
});

test('palette luxe R31 : or champagne mat désaturé sur noir chaud, zéro jaune vif', async () => {
  const { proc, base } = await startServer(3225);
  try {
    const css = await (await fetch(base + '/style.css')).text();
    assert.ok(css.includes('#D4AF37') && css.includes('212,175,55') && css.includes('234,208,144') && !css.includes('#B39B5E'), 'or métal #D4AF37 appliqué, champagne assorti');
    assert.ok(!css.includes('#2dd4bf') && !css.includes('#8b7cf6') && !css.includes('45,212,191') && !css.includes('139,124,246'), 'aucune trace turquoise/violet');
  } finally { proc.kill(); }
});

test('R33 : zéro mouvement déco, lumière sur l\'or uniquement', async () => {
  const { proc, base } = await startServer(3226);
  try {
    const css = await (await fetch(base + '/style.css')).text();
    const js = await (await fetch(base + '/app.js')).text();
    assert.ok(css.includes('R33') && css.includes('feTurbulence') && css.includes('.gold-dust{display:none') && css.includes('#mainnav'), 'mouvements déco coupés, barre basse mobile, textures conservées');
    assert.ok(!js.includes('gold-dust') && js.includes('pointermove'), 'zéro poussière d\'or dans app.js, tilt doux conservé');
  } finally { proc.kill(); }
});

test('R34 : barre du haut atteignable (cloche + solde épinglé mobile)', async () => {
  const { proc, base } = await startServer(3227);
  try {
    const css = await (await fetch(base + '/style.css')).text();
    const js = await (await fetch(base + '/app.js')).text();
    assert.ok(css.includes('R34') && css.includes('top-notif-btn') && css.includes('safe-area-inset-top') && css.includes('right:78px'), 'cloche, zone sûre et solde épinglé en haut à droite');
    assert.ok(js.includes('top-notif-btn') && js.includes('/api/notifications'), 'cloche créée en JS avec compteur');
  } finally { proc.kill(); }
});

test('R35 : splash doré autour de l\'aigle + cluster du haut descendu', async () => {
  const { proc, base } = await startServer(3228);
  try {
    const css = await (await fetch(base + '/style.css')).text();
    const home = await (await fetch(base + '/')).text();
    assert.ok(home.includes('splash-emblem'), 'emblème autour du logo dans la page');
    assert.ok(css.includes('R35') && css.includes('splashSpin') && css.includes('conic-gradient') && css.includes('splashPulse'), 'anneau d\'or tournant et halo dans style.css');
    assert.ok(css.includes('calc(22px + env(safe-area-inset-top,0px))') && css.includes('right:70px'), 'solde descendu et aligné avec la cloche');
  } finally { proc.kill(); }
});

test('R36 : barre basse libérée du flou du haut + texte doré avec repli solide', async () => {
  const { proc, base } = await startServer(3229);
  try {
    const css = await (await fetch(base + '/style.css')).text();
    assert.ok(css.includes('R36') && css.includes('.topbar{backdrop-filter:none!important'), 'flou de la barre du haut retiré (fixed libéré)');
    assert.ok(css.includes('@supports') && css.includes('background-clip:text') && css.includes('-webkit-text-fill-color:#EAD090'), 'texte doré : repli couleur or puis dégradé si supporté');
  } finally { proc.kill(); }
});

test('R37 : menu burger restauré, navigation en panneau déroulant', async () => {
  const { proc, base } = await startServer(3230);
  try {
    const css = await (await fetch(base + '/style.css')).text();
    assert.ok(css.includes('R37') && css.includes('.topbar .burger{display:grid'), 'burger 48px visible sur mobile');
    assert.ok(css.includes('nav#mainnav.open{display:flex') && css.includes('position:absolute;top:100%'), 'navigation déroulante sous la barre du haut');
  } finally { proc.kill(); }
});

test('R38 : menu fermé par défaut, ouvert seulement au tap sur ☰', async () => {
  const { proc, base } = await startServer(3231);
  try {
    const css = await (await fetch(base + '/style.css')).text();
    const js = await (await fetch(base + '/app.js')).text();
    assert.ok(css.includes('R38') && css.includes('nav#mainnav{display:none!important'), 'menu caché par défaut sur mobile malgré l\'ancien réglage');
    assert.ok(js.includes("closest('#mainnav')") && js.includes("classList.remove('open')"), 'tap en dehors = menu fermé');
  } finally { proc.kill(); }
});

test('R42 : corbeaux argentés d\'origine restaurés (fin du contour doré)', async () => {
  const { proc, base } = await startServer(3232);
  try {
    const css = await (await fetch(base + '/style.css')).text();
    const js = await (await fetch(base + '/app.js')).text();
    assert.ok(css.includes('R42') && css.includes('.page-wipe{background:radial-gradient(circle at 38% 34%,#454f5f'), 'transition fond noir restaurée');
    assert.ok(js.includes('fill="#aeb8c6"') && !js.includes('144,62 156,62'), 'corbeaux argentés d\'origine, sans bijou');
  } finally { proc.kill(); }
});

test('R47 : transition fluide doré foncé assortie au fond neutre', async () => {
  const { proc, base } = await startServer(3233);
  try {
    const css = await (await fetch(base + '/style.css')).text();
    const js = await (await fetch(base + '/app.js')).text();
    assert.ok(css.includes('R47') && css.includes('#14161a 100%') && css.includes('transition:transform .7s cubic-bezier(.22,.61,.36,1)'), 'disque doré foncé assorti au fond neutre, mouvement doux');
    assert.ok(!js.includes('144,62 156,62') && js.includes('translateX(-118%)') && js.includes('wipe.remove(), 680'), 'corbeaux d\'origine conservés + transition plus lente');
  } finally { proc.kill(); }
});

test('R44 : menu zoom depuis le burger, pastille solde dans la barre du haut', async () => {
  const { proc, base } = await startServer(3234);
  try {
    const css = await (await fetch(base + '/style.css')).text();
    const js = await (await fetch(base + '/app.js')).text();
    assert.ok(css.includes('R44') && css.includes('scale(.92)') && css.includes('transform-origin:calc(100% - 40px)') && css.includes('cubic-bezier(.22,1.25,.36,1)'), 'zoom fluide depuis les trois traits');
    assert.ok(js.includes('placePill') && js.includes('MutationObserver'), 'pastille déplacée en JS sur mobile, icône synchronisée');
  } finally { proc.kill(); }
});

test('R45 : révélation synchronisée avec le rendu (plus de flash de l\'ancienne page)', async () => {
  const { proc, base } = await startServer(3235);
  try {
    const js = await (await fetch(base + '/app.js')).text();
    assert.ok(js.includes("dispatchEvent(new CustomEvent('rc:rendered'))"), 'route() signale la fin du rendu');
    assert.ok(js.includes("addEventListener('rc:rendered', onRendered)") && js.includes('wipe.remove(), 680') && js.includes('2800'), 'le cercle attend le rendu, avec délai de sécurité');
  } finally { proc.kill(); }
});

test('R46 : bouton « Comment ça marche ? » + visite guidée en étapes', async () => {
  const { proc, base } = await startServer(3236);
  try {
    const css = await (await fetch(base + '/style.css')).text();
    const js = await (await fetch(base + '/app.js')).text();
    assert.ok(css.includes('R46') && css.includes('.top-help-btn') && css.includes('helpIn'), 'bouton doré et carte animée dans style.css');
    assert.ok(js.includes('top-help-btn') && js.includes('Comment ça marche ?') && js.includes('Bienvenue sur RavenCash') && js.includes('Étape '), 'bouton créé en JS avec les étapes de la visite');
  } finally { proc.kill(); }
});

test('R47 : noirs neutres partout, or riche en accent seulement', async () => {
  const { proc, base } = await startServer(3237);
  try {
    const css = await (await fetch(base + '/style.css')).text();
    assert.ok(css.includes('R47') && css.includes('--bg:#0b0c0e') && css.includes('--surface:#15171b') && css.includes('--line:#262b33'), 'surfaces neutres non marrons');
    assert.ok(css.includes('#D4AF37') && css.includes('linear-gradient(155deg,#141518'), 'fond neutre avec halos dorés discrets');
  } finally { proc.kill(); }
});

test('R48 : or métal #D4AF37 (plus clair que #C5A24D) sur fonds neutres', async () => {
  const { proc, base } = await startServer(3238);
  try {
    const css = await (await fetch(base + '/style.css')).text();
    assert.ok(css.includes('R48') && css.includes('#D4AF37') && css.includes('212,175,55'), 'or #D4AF37 appliqué');
    assert.ok(css.includes('--bg:#0b0c0e') && css.includes('--surface:#15171b'), 'fonds neutres inchangés (pas d\'effet marron)');
  } finally { proc.kill(); }
});

test('R51 : fond noir neutre + vrai aigle du logo dans l\'anneau', async () => {
  const { proc, base } = await startServer(3239);
  try {
    const css = await (await fetch(base + '/style.css')).text();
    const js = await (await fetch(base + '/app.js')).text();
    assert.ok(css.includes('R51') && css.includes('.page-emblem') && css.includes('pageSpin') && css.includes('#101216 100%'), 'anneau doré tournant sur fond noir neutre');
    assert.ok(js.includes('page-emblem-ring') && js.includes('.topbar .raven-logo') && js.includes('cloneNode'), 'aigle cloné depuis le logo de la barre du haut (toujours présent)');
  } finally { proc.kill(); }
});
