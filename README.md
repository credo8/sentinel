# Sentinel

**L'extension VS Code qui vous aide à écrire du code sécurisé, dès la première ligne.**

Sentinel analyse votre code JavaScript et TypeScript en temps réel, pendant que vous tapez. Dès qu'une vulnérabilité est détectée, elle est immédiatement soulignée, expliquée, et une correction adaptée à votre contexte vous est proposée.

**Objectif :** Ne plus jamais déployer de code vulnérable sans le savoir.

---

## Le problème

La plupart des outils de sécurité (SonarQube, SonarLint, ESLint, Semgrep) détectent les vulnérabilités, mais :

- Ils ne corrigent pas automatiquement
- Ils n'expliquent pas pourquoi le code est dangereux
- Ils n'adaptent pas la correction au contexte du projet (Express, Prisma, MongoDB, React, etc.)
- Ils interviennent trop tard dans le cycle de développement

Résultat : le développeur sait qu'il y a un problème, mais il ne sait pas quoi écrire à la place.

---

## La solution : Sentinel

Sentinel est une extension VS Code qui assiste le développeur à chaque étape :

| Fonctionnalité | Description |
|----------------|-------------|
| Détection en temps réel | Analyse à la frappe, sans dépendance externe |
| Explication pédagogique | Décrit la faille, son impact et un scénario d'attaque |
| Correction contextuelle | Propose un patch adapté au framework utilisé |
| Tableau de bord | Visualise les vulnérabilités, leur sévérité et leur statut |
| Correction en 1 clic | Applique la correction directement dans l'éditeur |

---

## Exemple concret

### Code vulnérable (détecté par Sentinel)

```typescript
// Injection SQL : concaténation directe de l'email dans la requête
const users = await prisma.$queryRawUnsafe(
  `SELECT * FROM users WHERE email='${email}' AND password='${hashedPwd}'`
);
```

**Ce que Sentinel affiche :**

- Vulnérabilité : Injection SQL
- Impact : Un attaquant peut contourner l'authentification avec `' OR '1'='1' --`
- Scénario : Injection dans le champ email, accès admin sans mot de passe
- Correction proposée : Utiliser `prisma.user.findFirst` avec `where`

### Code corrigé (proposé par Sentinel)

```typescript
// Correction : requête paramétrée via l'API Prisma
const user = await prisma.user.findFirst({
  where: {
    email: email,
    password: hashedPwd
  }
});

if (!user) {
  return res.status(401).json({ error: 'Email ou mot de passe incorrect' });
}
```

---

## Vulnérabilités détectées (13 types)

| # | Vulnérabilité | Exemple |
|---|---------------|---------|
| 1 | Injection SQL | `$queryRawUnsafe` avec concaténation |
| 2 | XSS stocké | `Review.create({ content })` sans sanitisation |
| 3 | Path Traversal | `path.join(baseDir, userInput)` |
| 4 | Command Injection | `exec("convert " + format)` |
| 5 | SSRF | `axios.get(userUrl)` |
| 6 | Prototype Pollution | `Object.assign(target, req.body)` |
| 7 | NoSQL Injection | `Model.find(req.body)` |
| 8 | Prisma Raw Unsafe | `$queryRawUnsafe` |
| 9 | Crypto faible | MD5, SHA1, `Math.random()` |
| 10 | Secrets hardcodés | `const JWT_SECRET = "..."` |
| 11 | Prompt Injection IA | `content: message` dans OpenAI |
| 12 | Open Redirect | `res.redirect(req.query.url)` |
| 13 | Validation manquante | `total` venant du frontend |

---

## Technologies

| Technologie | Rôle |
|-------------|------|
| TypeScript | Langage principal |
| VS Code Extension API | Intégration à l'éditeur |
| Babel | Analyse syntaxique (AST) |
| Semgrep | Règles de sécurité avancées |
| HTML / CSS / Webview | Dashboard interactif |

---

## Installation

```bash
# 1. Cloner le dépôt
git clone https://github.com/credo8/sentinel.git
cd sentinel

# 2. Installer les dépendances
npm install

# 3. Compiler l'extension
npm run compile
```

### Utilisation dans VS Code

1. Ouvrez le projet `sentinel` dans VS Code
2. Appuyez sur F5 pour lancer l'Extension Development Host
3. Ouvrez un projet JavaScript ou TypeScript
4. Sentinel analyse automatiquement votre code

---

## Prérequis

- Node.js 18 ou supérieur
- VS Code 1.85 ou supérieur
- Git

---

## Auteurs

- **DOSSEH Crédel** — [GitHub](https://github.com/credo8)

Projet réalisé dans le cadre du stage au Port Autonome de Cotonou (PAC), Département des Systèmes d'Information (DSI).

---

## Licence

MIT — voir le fichier [LICENSE](LICENSE) pour plus de détails.

---

## Remerciements

Merci à mes encadrants et à l'équipe du PAC pour leur soutien et leurs conseils tout au long de ce projet.
