/**
 * LAB PÉDAGOGIQUE — App "victime" volontairement vulnérable
 * Faille démontrée : CORS mal configuré (Origin réfléchi + credentials)
 * combiné à une absence de vérification du XSRF-TOKEN côté serveur
 * sur l'endpoint sensible /api/change_passwd.
 *
 * À utiliser UNIQUEMENT dans un environnement de lab isolé (VM/conteneurs),
 * jamais exposé sur un réseau réel.
 */

const express = require('express');
const cookieParser = require('cookie-parser');
const crypto = require('crypto');
const path = require('path');

const app = express();
app.use(express.json());
app.use(cookieParser());
app.use(express.static(path.join(__dirname, 'public')));

// ---- "Base" en mémoire -------------------------------------------------
const users = {
  'alice@northgate.io': { password: 'P@ssw0rd2026' }
};
// sessionId -> username
const sessions = {};

function randomToken() {
  return crypto.randomBytes(24).toString('hex');
}

// ---- Middleware CORS VULNÉRABLE ----------------------------------------
// Reflète l'Origin de la requête au lieu d'une allowlist stricte,
// et autorise les credentials : exactement le pattern vu sur la capture
// Burp (Access-Control-Allow-Origin dynamique + Allow-Credentials: true).
app.use((req, res, next) => {
  if (req.headers.origin) {
    res.header('Access-Control-Allow-Origin', req.headers.origin); // <-- FAILLE
    res.header('Access-Control-Allow-Credentials', 'true');
  }
  res.header('Access-Control-Allow-Methods', 'GET,POST,PUT,DELETE,OPTIONS');
  res.header('Access-Control-Allow-Headers', 'Content-Type,X-XSRF-TOKEN,Authorization');
  if (req.method === 'OPTIONS') return res.sendStatus(204);
  next();
});

function getSession(req) {
  const sid = req.cookies['session'];
  if (!sid || !sessions[sid]) return null;
  return sessions[sid];
}

// ---- Pages ---------------------------------------------------------------
app.get('/', (req, res) => res.redirect('/login.html'));

// ---- Auth ------------------------------------------------------------
app.post('/api/login', (req, res) => {
  const { email, password } = req.body || {};
  const user = users[email];
  if (!user || user.password !== password) {
    return res.status(401).json({ error: 'Identifiants invalides' });
  }

  const sid = randomToken();
  const xsrf = randomToken();
  sessions[sid] = { username: email, xsrf };

  // cookie de session : httpOnly, inaccessible en JS
  res.cookie('session', sid, { httpOnly: true, sameSite: 'Lax', path: '/' });
  // cookie XSRF : volontairement lisible par le JS du front légitime
  // (pattern "double submit cookie" — correct seulement si le serveur
  // le revérifie ensuite, ce qui N'EST PAS le cas ici sur change_passwd)
  res.cookie('XSRF-TOKEN', xsrf, { httpOnly: false, sameSite: 'Lax', path: '/' });

  res.json({ status: 'ok', user: email });
});

app.post('/api/logout', (req, res) => {
  const sid = req.cookies['session'];
  if (sid) delete sessions[sid];
  res.clearCookie('session');
  res.clearCookie('XSRF-TOKEN');
  res.json({ status: 'ok' });
});

app.get('/api/me', (req, res) => {
  const session = getSession(req);
  if (!session) return res.status(401).json({ error: 'Non authentifié' });
  res.json({ user: session.username });
});

// ---- Documentation API exposée publiquement (pas d'auth !) -------------
// Spec OpenAPI minimaliste mais réaliste, consommée par une UI type
// Swagger (public/api-docs.html). C'est ce endpoint qui, dans le
// scénario, permet à un attaquant de découvrir l'existence de
// /api/checker_pass et /api/change_passwd.
app.get('/api/openapi.json', (req, res) => {
  res.json({
    openapi: '3.0.0',
    info: { title: 'Northgate Workspace API', version: '1.4.2' },
    servers: [{ url: '/api' }],
    paths: {
      '/login': {
        post: {
          summary: 'Authentification utilisateur',
          requestBody: { content: { 'application/json': { schema: { type: 'object', properties: { email: { type: 'string' }, password: { type: 'string' } } } } } },
          responses: { 200: { description: 'OK' }, 401: { description: 'Identifiants invalides' } }
        }
      },
      '/me': {
        get: { summary: 'Utilisateur courant', responses: { 200: { description: 'OK' }, 401: { description: 'Non authentifié' } } }
      },
      '/checker_pass': {
        post: {
          summary: 'Vérifie l’ancien mot de passe avant changement',
          requestBody: { content: { 'application/json': { schema: { type: 'object', properties: { old_password: { type: 'string' } } } } } },
          responses: { 200: { description: 'OK' } }
        }
      },
      '/change_passwd': {
        post: {
          summary: 'Applique le nouveau mot de passe du compte courant',
          requestBody: { content: { 'application/json': { schema: { type: 'object', properties: { new_password: { type: 'string' } } } } } },
          responses: { 200: { description: 'OK' } }
        }
      },
      '/logout': {
        post: { summary: 'Déconnexion', responses: { 200: { description: 'OK' } } }
      }
    }
  });
});

// ---- Étape 1 (légitime) : vérifier l'ancien mot de passe ---------------
app.post('/api/checker_pass', (req, res) => {
  const session = getSession(req);
  if (!session) return res.status(401).json({ error: 'Non authentifié' });

  const { old_password } = req.body || {};
  const user = users[session.username];
  const ok = user && user.password === old_password;
  res.json({ valid: !!ok });
});

// ---- Étape 2 (VULNÉRABLE) : appliquer le nouveau mot de passe ----------
// Bug #1 : ne vérifie jamais le header X-XSRF-TOKEN contre le cookie
//          XSRF-TOKEN (double-submit cassé -> CSRF possible).
// Bug #2 : ne revérifie pas non plus que /api/checker_pass a été
//          appelé avant -> l'attaquant peut sauter directement ici.
app.post('/api/change_passwd', (req, res) => {
  const session = getSession(req);
  if (!session) return res.status(401).json({ error: 'Non authentifié' });

  const { new_password } = req.body || {};
  if (!new_password) return res.status(400).json({ error: 'new_password requis' });

  users[session.username].password = new_password;
  console.log(`[VULN] Mot de passe changé pour ${session.username} -> ${new_password} ` +
              `(Origin reçu: ${req.headers.origin || 'aucun'})`);
  res.json({ status: 'ok' });
});

const PORT = process.env.PORT || 3000;
app.listen(PORT, () => {
  console.log(`App victime en écoute sur http://localhost:${PORT}`);
  console.log(`Identifiants de test : alice@northgate.io / P@ssw0rd2026`);
});
