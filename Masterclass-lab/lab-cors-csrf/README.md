# Lab CORS mal configuré → CSRF sur changement de mot de passe

Lab pédagogique pour démontrer le chaînage :
**doc API publique → découverte des endpoints → CORS mal configuré → CSRF sur `/api/change_passwd`**

Application fictive utilisée comme cible : **Northgate Workspace**. Toute ressemblance avec une
entreprise réelle est purement fortuite — adaptez le nom si besoin dans vos propres livrables.

⚠️ À utiliser uniquement dans un environnement isolé (VM, conteneurs, réseau privé de lab).

## 1. Lancer l'app victime

```bash
cd lab
npm install
npm start
```

L'app écoute sur `http://localhost:3000`.
Identifiants de test : `alice@northgate.io` / `P@ssw0rd2026`

Pages disponibles :

- `/login.html` — connexion
- `/dashboard.html` — aperçu général (projets, activité récente) — **ne contient aucune action sensible**
- `/security.html` — paramètres de sécurité du compte, dont le changement de mot de passe (checker_pass → change_passwd)
- `/api-docs.html` — documentation API (style Swagger) exposée publiquement, consommant `/api/openapi.json`

## 2. Lancer le site attaquant

Dans un second terminal, servez `attacker/` sur un **port/domaine différent** pour avoir une vraie origine distincte :

```bash
cd lab/attacker
python3 -m http.server 8080
```

Pour que ce soit encore plus réaliste, ajoutez dans `/etc/hosts` :

```
127.0.0.1 app-victime.lab
127.0.0.1 attaquant.lab
```

et adaptez `VICTIM_ORIGIN` dans `attacker/index.html` en conséquence.

## 3. Déroulé de la démo

1. Se connecter sur `/login.html` (la victime récupère ses cookies `session` + `XSRF-TOKEN`)
2. Consulter `/api-docs.html` pour "découvrir" l'existence de `/api/checker_pass` et `/api/change_passwd`
3. Ouvrir `http://localhost:8080` (le site attaquant) dans le **même navigateur/session**
4. Le script s'exécute automatiquement et appelle `/api/change_passwd` en cross-origin, sans jamais passer par `checker_pass` ni connaître le XSRF-TOKEN
5. Revenir sur `/login.html` et se connecter avec le nouveau mot de passe (`Pwn3d_By_Attacker!`) pour prouver l'impact

## Root cause

- `Access-Control-Allow-Origin` réfléchit l'`Origin` de la requête au lieu d'une allowlist
- `Access-Control-Allow-Credentials: true` combiné à ce qui précède
- `/api/change_passwd` ne vérifie jamais le header `X-XSRF-TOKEN` contre le cookie `XSRF-TOKEN` (pattern double-submit cassé)
- Aucune vérification serveur que `/api/checker_pass` a bien été appelé avant (logique métier reposant uniquement sur le front)

## Remediation (à démontrer séparément si besoin)

- Allowlist stricte d'origines (pas de reflect dynamique)
- Validation serveur du `X-XSRF-TOKEN` sur toute mutation d'état
- `SameSite=Strict` sur le cookie de session pour les actions sensibles
- Réauthentification (mot de passe courant) exigée côté serveur sur `/api/change_passwd`, pas seulement côté front
