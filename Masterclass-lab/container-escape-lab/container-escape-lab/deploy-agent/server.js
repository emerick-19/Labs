/**
 * Northgate Deploy Agent — microservice interne volontairement vulnérable.
 *
 * Rôle légitime : ce service redéploie les conteneurs des projets listés
 * dans Northgate Workspace (cf. /projects.html du premier lab). Pour faire
 * cela, il a BESOIN de parler à l'API Docker de l'hôte — d'où le montage
 * de /var/run/docker.sock, une pratique réelle et très répandue pour ce
 * type d'outil (CI/CD, agents de supervision, Portainer, Watchtower...).
 *
 * La faille : l'endpoint de diagnostic /api/diagnostics/ping construit une
 * commande shell à partir d'un paramètre utilisateur non filtré.
 *
 * ⚠️ LAB PÉDAGOGIQUE — à n'utiliser que dans un environnement isolé.
 */

const express = require('express');
const { exec } = require('child_process');
const http = require('http');

const app = express();

app.get('/', (req, res) => res.send('Northgate Deploy Agent — opérationnel'));

// Endpoint légitime : liste les conteneurs via le socket Docker monté.
// C'est la vraie raison métier du montage — pas un prétexte artificiel.
app.get('/api/containers', (req, res) => {
  const options = { socketPath: '/var/run/docker.sock', path: '/containers/json', method: 'GET' };
  const request = http.request(options, (dockerRes) => {
    let data = '';
    dockerRes.on('data', (chunk) => (data += chunk));
    dockerRes.on('end', () => res.type('json').send(data));
  });
  request.on('error', (e) => res.status(500).json({ error: e.message }));
  request.end();
});

// Endpoint VULNÉRABLE : diagnostic réseau, injection de commande.
app.get('/api/diagnostics/ping', (req, res) => {
  const host = req.query.host;
  if (!host) return res.status(400).send('Paramètre "host" requis');

  // FAILLE : concaténation directe dans un appel shell, sans échappement
  // ni allowlist de caractères. Un ; & | ` $( ) permet d'enchaîner une
  // commande arbitraire.
  exec(`ping -c 2 ${host}`, { timeout: 5000 }, (err, stdout, stderr) => {
    res.type('text/plain').send(stdout || stderr || String(err));
  });
});

const PORT = process.env.PORT || 4000;
app.listen(PORT, '0.0.0.0', () => {
  console.log(`Northgate Deploy Agent en écoute sur le port ${PORT}`);
});
