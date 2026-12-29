# Sentinel

**L'extension VS Code qui vous aide à écrire du code sécurisé, dès la première ligne.**

Sentinel analyse votre code JavaScript et TypeScript en temps réel, pendant que vous tapez. Il est spécialisé dans **Next.js, NestJS, Prisma et les applications d'IA**. Dès qu'une vulnérabilité est détectée, elle est immédiatement soulignée, expliquée, et une correction adaptée à votre contexte vous est proposée.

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

| # | Vulnérabilité | Exemple signalé |
|---|---------------|---------|
| 1 | Injection SQL | ``db.query(`… WHERE id = ${id}`)``, `sql.raw()` de Drizzle, QueryBuilder TypeORM |
| 2 | XSS | `dangerouslySetInnerHTML` ou `innerHTML` avec une donnée utilisateur ou une réponse d'IA |
| 3 | Path Traversal | `fs.readFile('docs/' + params.nom)` |
| 4 | Command Injection | `exec("convert " + format)`, y compris depuis un outil d'IA |
| 5 | SSRF | `fetch(url)`, `HttpService` de NestJS |
| 6 | Prototype Pollution | `Object.assign(cible, req.body)` |
| 7 | NoSQL Injection | `Model.find(req.body)` |
| 8 | Prisma Raw Unsafe | `$queryRawUnsafe`, `Prisma.raw` |
| 9 | Crypto faible | MD5, SHA1, `Math.random()` |
| 10 | Secrets hardcodés | `const JWT_SECRET = "..."` |
| 11 | Prompt Injection IA | donnée utilisateur dans la consigne système, clé d'API dans le navigateur |
| 12 | Open Redirect | `redirect(searchParams.next)`, `router.push()` |
| 13 | Validation manquante | `@Body() body: any`, `prisma.user.create({ data: req.body })` |

Une donnée est suivie depuis sa source réelle (requête, formulaire, paramètre de route, réponse d'un modèle) jusqu'à l'appel dangereux. Le nom d'une variable ne déclenche jamais d'alerte à lui seul, et une valeur vérifiée ou nettoyée avant usage n'est pas signalée.

### Limites connues

- Les paramètres d'une fonction ne sont suivis que depuis les appels du même fichier. Entre un contrôleur et un service NestJS placés dans deux fichiers, seules les requêtes SQL et Prisma brutes sont signalées, en sévérité moyenne.
- Sentinel complète une relecture et des tests de sécurité, il ne les remplace pas.

Pour ignorer un problème : `// sentinel-ignore` sur la ligne ou juste au-dessus, `// sentinel-ignore-file` pour tout le fichier.

---

## Ligne de commande et GitHub

La même analyse fonctionne sans VS Code :

```bash
npm run compile
node dist/cli.js src                                        # rapport lisible
node dist/cli.js src --format sarif --sortie sentinel.sarif # rapport pour GitHub
node dist/cli.js src --seuil critique                       # n'échoue que sur les failles critiques
```

La commande renvoie `0` si rien n'atteint le seuil (`haute` par défaut), `1` s'il est atteint, `2` si l'analyse est incomplète.

Pour bloquer une demande de fusion et afficher les problèmes sur les lignes concernées, créez `.github/workflows/sentinel.yml` :

```yaml
name: Sentinel
on: pull_request
permissions:
  contents: read
  security-events: write
jobs:
  sentinel:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: credo8/sentinel@main
        with:
          chemin: src
          seuil: haute
      - uses: github/codeql-action/upload-sarif@v3
        if: always()
        with:
          sarif_file: sentinel.sarif
```

L'affichage des problèmes dans GitHub (dernière étape) est gratuit pour les dépôts publics ; un dépôt privé demande GitHub Code Security.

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

- Node.js 22 ou supérieur
- VS Code 1.109 ou supérieur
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
