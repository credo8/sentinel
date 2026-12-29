import * as t from '@babel/types';
import { obtenirNomComplet, obtenirNomMethode } from './noms';
import {
    ContexteAnalyse,
    Correction,
    creerVulnerabilite,
    RessourceApprentissage,
    RegleSecurite,
    Severite,
    Vulnerabilite
} from '../types/Vulnerabilite';
import { NoeudAvecContexte } from '../analyseur/ParseurAST';
import { estConstante, estEntreeUtilisateur } from '../analyseur/MoteurTaintInterFonctions';

// ---------------------------------------------------------------------------
// Types internes
// ---------------------------------------------------------------------------

/**
 * Sous-types de vulnérabilités Prisma détectés par cette règle
 */
type TypePrismaVuln =
    | 'queryRawUnsafe_direct'
    | 'executeRawUnsafe_direct'
    | 'queryRawUnsafe_template'
    | 'executeRawUnsafe_template'
    | 'queryRawUnsafe_concat'
    | 'prisma_raw_call'
    | 'dynamic_model_access';

interface PatternMethodeDangereuse {
    methode: string;
    type: TypePrismaVuln;
    severite: Severite;
    cvss: number;
}

// ---------------------------------------------------------------------------
// Règle principale
// ---------------------------------------------------------------------------

/**
 * Règle de détection des injections SQL via les méthodes Prisma dangereuses.
 *
 * Prisma expose des méthodes "Unsafe" qui exécutent du SQL brut sans
 * paramétrage automatique. Passer de l'entrée utilisateur dans ces méthodes
 * est équivalent à une injection SQL classique. De plus, `Prisma.raw()` court-
 * circuite la paramétisation même dans les requêtes `$queryRaw` taguées.
 *
 * OWASP A03:2021 — Injection | CWE-89
 */
export class ReglePrismaRawUnsafe implements RegleSecurite {
    // Identifiants
    id = 'prisma-raw-unsafe';
    nom = 'Injection SQL via Prisma Raw Unsafe';
    description =
        'Détecte l\'utilisation de méthodes Prisma dangereuses ($queryRawUnsafe, ' +
        '$executeRawUnsafe, Prisma.raw) avec des données contrôlées par l\'utilisateur, ' +
        'ouvrant la voie à des injections SQL.';

    // Classification
    categorie = 'InjectionSQL';
    severiteParDefaut: Severite = 'CRITIQUE';
    tags = [
        'injection-sql',
        'prisma',
        'orm',
        'raw-query',
        'owasp-a03',
        'cwe-89',
        'base-de-donnees'
    ];

    // Configuration
    active = true;
    priorite = 95;

    // Métadonnées OWASP/CWE
    idOWASP = 'A03:2021';
    idCWE = 'CWE-89';
    references = [
        'https://owasp.org/Top10/A03_2021-Injection/',
        'https://www.prisma.io/docs/concepts/components/prisma-client/raw-database-access',
        'https://cheatsheetseries.owasp.org/cheatsheets/SQL_Injection_Prevention_Cheat_Sheet.html',
        'https://cwe.mitre.org/data/definitions/89.html',
        'https://portswigger.net/web-security/sql-injection'
    ];

    // -----------------------------------------------------------------------
    // Tables de référence internes
    // -----------------------------------------------------------------------

    /** Méthodes Prisma directement dangereuses */
    private readonly methodesDangereuses: PatternMethodeDangereuse[] = [
        {
            methode: '$queryRawUnsafe',
            type: 'queryRawUnsafe_direct',
            severite: 'CRITIQUE',
            cvss: 9.8
        },
        {
            methode: '$executeRawUnsafe',
            type: 'executeRawUnsafe_direct',
            severite: 'CRITIQUE',
            cvss: 9.8
        }
    ];

    // -----------------------------------------------------------------------
    // Point d'entrée principal
    // -----------------------------------------------------------------------

    analyser(noeud: any, contexteNoeud: NoeudAvecContexte, contexteAnalyse: ContexteAnalyse): Vulnerabilite[] {
        const vulnerabilites: Vulnerabilite[] = [];

        if (!t.isCallExpression(noeud)) {
            return vulnerabilites;
        }

        const appel = noeud as t.CallExpression;

        // 1. Détecter prisma.$queryRawUnsafe / prisma.$executeRawUnsafe
        const vulnsMethodesUnsafe = this.analyserMethodesUnsafe(appel, contexteNoeud, contexteAnalyse);
        vulnerabilites.push(...vulnsMethodesUnsafe);

        // 2. Détecter Prisma.raw(userInput)
        const vulnPrismaRaw = this.analyserPrismaRaw(appel, contexteNoeud, contexteAnalyse);
        if (vulnPrismaRaw) {
            vulnerabilites.push(vulnPrismaRaw);
        }

        // 3. Détecter l'accès dynamique aux modèles : prisma[tableName].findMany()
        const vulnDynamicModel = this.analyserAccesDynamiqueModele(appel, contexteNoeud, contexteAnalyse);
        if (vulnDynamicModel) {
            vulnerabilites.push(vulnDynamicModel);
        }

        return vulnerabilites;
    }

    // -----------------------------------------------------------------------
    // Analyseurs spécialisés
    // -----------------------------------------------------------------------

    /**
     * Détecte prisma.$queryRawUnsafe(arg) et prisma.$executeRawUnsafe(arg)
     * dans toutes les variantes : chaîne directe, template literal, concaténation,
     * et résultat de fonction constructrice.
     */
    private analyserMethodesUnsafe(
        appel: t.CallExpression,
        contexteNoeud: NoeudAvecContexte,
        contexteAnalyse: ContexteAnalyse
    ): Vulnerabilite[] {
        const nomMethode = obtenirNomMethode(appel.callee);
        const patternTrouve = this.methodesDangereuses.find(p => p.methode === nomMethode);
        const requete = appel.arguments[0];
        if (!patternTrouve || !requete || estConstante(requete, contexteNoeud)) { return []; }

        const lecture = nomMethode === '$queryRawUnsafe';
        const [type, forme]: [TypePrismaVuln, string] = t.isTemplateLiteral(requete)
            ? [lecture ? 'queryRawUnsafe_template' : 'executeRawUnsafe_template', 'un template literal']
            : t.isBinaryExpression(requete) ? ['queryRawUnsafe_concat', 'une concaténation']
            : ['queryRawUnsafe_direct', 'une variable'];

        return [estEntreeUtilisateur(requete, contexteNoeud)
            ? this.creerVulnerabiliteInterne(
                appel, type, contexteNoeud, contexteAnalyse,
                `${nomMethode}() exécute ${forme} contenant une donnée utilisateur, insérée telle quelle dans le SQL`,
                patternTrouve.severite, patternTrouve.cvss
            )
            : this.creerVulnerabiliteInterne(
                appel, type, contexteNoeud, contexteAnalyse,
                `${nomMethode}() exécute ${forme} construite à l'exécution : vérifiez qu'aucune partie ne vient de l'utilisateur`,
                'MOYENNE', 5.5
            )];
    }

    /**
     * Détecte Prisma.raw(valeurDynamique) — contourne la paramétisation quel
     * que soit le contexte dans lequel il est utilisé.
     */
    private analyserPrismaRaw(
        appel: t.CallExpression,
        contexteNoeud: NoeudAvecContexte,
        contexteAnalyse: ContexteAnalyse
    ): Vulnerabilite | null {
        const nomMethode = obtenirNomMethode(appel.callee);
        const nomObjet = this.obtenirNomObjet(appel.callee);

        if (nomMethode !== 'raw' || nomObjet !== 'Prisma') {
            return null;
        }

        if (appel.arguments.length === 0) {
            return null;
        }

        const argument = appel.arguments[0];
        if (estConstante(argument, contexteNoeud)) { return null; }

        return estEntreeUtilisateur(argument, contexteNoeud)
            ? this.creerVulnerabiliteInterne(
                appel, 'prisma_raw_call', contexteNoeud, contexteAnalyse,
                'Prisma.raw() insère une donnée utilisateur telle quelle dans la requête SQL, sans paramétrage',
                'CRITIQUE', 9.8
            )
            : this.creerVulnerabiliteInterne(
                appel, 'prisma_raw_call', contexteNoeud, contexteAnalyse,
                'Prisma.raw() reçoit une valeur construite à l\'exécution : n\'y passez que des valeurs d\'une liste autorisée',
                'MOYENNE', 5.5
            );
    }

    /**
     * Détecte l'accès dynamique aux modèles Prisma via une clé contrôlée
     * par l'utilisateur : prisma[tableName].findMany(...)
     */
    private analyserAccesDynamiqueModele(
        appel: t.CallExpression,
        contexteNoeud: NoeudAvecContexte,
        contexteAnalyse: ContexteAnalyse
    ): Vulnerabilite | null {
        if (!t.isMemberExpression(appel.callee)) {
            return null;
        }

        const callee = appel.callee as t.MemberExpression;

        // Le callee doit être prisma[expr].methode — l'objet est un computed member access
        if (!t.isMemberExpression(callee.object) || !callee.object.computed) {
            return null;
        }

        const objetBase = callee.object as t.MemberExpression;

        if (!t.isIdentifier(objetBase.object)) {
            return null;
        }

        const nomInstance = objetBase.object.name;
        if (!this.estInstancePrisma(nomInstance)) {
            return null;
        }

        // La clé peut être un identifiant (prisma[tableName]) ou une string variable
        const cle = objetBase.property;
        let nomCle: string | null = null;

        if (t.isIdentifier(cle)) {
            nomCle = cle.name;
        } else if (t.isStringLiteral(cle)) {
            nomCle = cle.value;
        } else if (t.isMemberExpression(cle)) {
            nomCle = obtenirNomComplet(cle);
        }

        if (!nomCle) {
            return null;
        }

        if (estEntreeUtilisateur(cle, contexteNoeud)) {
            const nomMethodeORM = obtenirNomMethode(callee);
            return this.creerVulnerabiliteInterne(
                appel, 'dynamic_model_access', contexteNoeud, contexteAnalyse,
                `Accès dynamique au modèle Prisma via '${nomInstance}[${nomCle}].${nomMethodeORM}()' — ` +
                'si la clé est contrôlée par l\'utilisateur, il peut accéder à n\'importe quelle ' +
                'table de la base de données et exfiltrer des données sensibles',
                'HAUTE', 8.1
            );
        }

        return null;
    }

    /**
     * Vérifie si un nom correspond à une instance Prisma Client
     */
    private estInstancePrisma(nom: string): boolean {
        const patternsInstance = [/^prisma$/i, /^db$/i, /^client$/i, /^prismaClient$/i, /^prismadb$/i];
        return patternsInstance.some(p => p.test(nom));
    }

    private obtenirNomObjet(callee: t.Node): string {
        if (t.isMemberExpression(callee) && t.isIdentifier(callee.object)) {
            return callee.object.name;
        }
        return '';
    }

    // -----------------------------------------------------------------------
    // Création des vulnérabilités
    // -----------------------------------------------------------------------

    private creerVulnerabiliteInterne(
        _noeud: t.Node,
        type: TypePrismaVuln,
        contexteNoeud: NoeudAvecContexte,
        contexteAnalyse: ContexteAnalyse,
        message: string,
        severite: Severite,
        cvss: number
    ): Vulnerabilite {

        const ressources: RessourceApprentissage[] = [
            {
                titre: 'Prisma — Raw Database Access (Requêtes Paramétrées)',
                url: 'https://www.prisma.io/docs/concepts/components/prisma-client/raw-database-access',
                type: 'documentation'
            },
            {
                titre: 'OWASP — SQL Injection Prevention Cheat Sheet',
                url: 'https://cheatsheetseries.owasp.org/cheatsheets/SQL_Injection_Prevention_Cheat_Sheet.html',
                type: 'cheatsheet'
            },
            {
                titre: 'CWE-89 — Improper Neutralization of Special Elements in SQL',
                url: 'https://cwe.mitre.org/data/definitions/89.html',
                type: 'documentation'
            },
            {
                titre: 'PortSwigger — SQL Injection',
                url: 'https://portswigger.net/web-security/sql-injection',
                type: 'tutoriel'
            }
        ];

        const ligneCode = contexteAnalyse.contenu.split('\n')[contexteNoeud.position.debut.ligne - 1]?.trim() ?? '';

        const vuln = creerVulnerabilite({
            idRegle: this.id,
            nom: `${this.nom} — ${this.libelleLisible(type)}`,
            categorie: this.categorie,
            severite,
            confidence: this.calculerConfiance(type),
            fichier: contexteAnalyse.fichier,
            ligne: contexteNoeud.position.debut.ligne,
            colonne: contexteNoeud.position.debut.colonne,
            message,
            descriptionDetaillee: this.obtenirDescriptionDetaillee(type),
            impactSecurite:
                'Accès non autorisé à la base de données : lecture, modification ou suppression de données ' +
                'sensibles. Possibilité de contournement d\'authentification et, selon la configuration ' +
                'du SGBD, d\'exécution de commandes système.',
            scenarioAttaque: this.obtenirScenarioAttaque(type),
            codeVulnerable: ligneCode,
            ressources,
            cvssScore: cvss
        });

        vuln.correction = this.genererCorrection(vuln, type as any) ?? undefined;
        vuln.correctionsAlternatives = this.genererCorrectionsAlternatives(type);

        return vuln;
    }

    private genererCorrectionsAlternatives(type: TypePrismaVuln): Correction[] {
        const alternatives: Correction[] = [];

        // Alternative 1 : API Prisma type-safe (toujours applicable)
        alternatives.push({
            description: 'Utiliser l\'API Prisma type-safe — findMany, create, update, delete avec where/data',
            code: [
                `const user = await prisma.user.findUnique({`,
                `  where: { id: parseInt(userId, 10) },`,
                `  select: { id: true, email: true, name: true }`,
                `});`,
                ``,
                `const posts = await prisma.post.findMany({`,
                `  where: {`,
                `    authorId: userId,`,
                `    publishedAt: { gte: new Date(dateDebut) }`,
                `  },`,
                `  orderBy: { createdAt: 'desc' },`,
                `  take: 50`,
                `});`,
                ``,
                `await prisma.user.update({`,
                `  where: { id: userId },`,
                `  data: { lastLogin: new Date() }`,
                `});`,
                ``,
                `await prisma.post.deleteMany({`,
                `  where: { authorId: userId }`,
                `});`
            ].join('\n'),
            type: 'remplacement'
        });

        // Alternative 2 : $queryRaw avec tagged template literal (si SQL brut inévitable)
        if (['queryRawUnsafe_direct', 'queryRawUnsafe_template', 'queryRawUnsafe_concat'].includes(type)) {
            alternatives.push({
                description: 'Utiliser $queryRaw avec tagged template literal — paramétrage automatique par Prisma',
                code: [
                    `const rows = await prisma.$queryRaw<User[]>\``,
                    `  SELECT id, email, name`,
                    `  FROM "User"`,
                    `  WHERE id = \${parseInt(userId, 10)}`,
                    `  AND active = \${true}`,
                    `\`;`,
                    ``,
                    `import { Prisma } from '@prisma/client';`,
                    ``,
                    `const whereClause = Prisma.sql\`WHERE id = \${userId}\`;`,
                    `const orderClause = Prisma.sql\`ORDER BY createdAt DESC\`;`,
                    ``,
                    `const rows = await prisma.$queryRaw<User[]>(`,
                    `  Prisma.sql\`SELECT * FROM "User" \${whereClause} \${orderClause}\``,
                    `);`
                ].join('\n'),
                type: 'remplacement'
            });
        }

        // Alternative 3 : $executeRaw avec template literal
        if (['executeRawUnsafe_direct', 'executeRawUnsafe_template'].includes(type)) {
            alternatives.push({
                description: 'Utiliser $executeRaw avec tagged template literal pour les requêtes de modification',
                code: [
                    `const ROLES_AUTORISES = ['user', 'admin', 'moderator'] as const;`,
                    `type Role = typeof ROLES_AUTORISES[number];`,
                    ``,
                    `function estRoleValide(r: string): r is Role {`,
                    `  return ROLES_AUTORISES.includes(r as Role);`,
                    `}`,
                    ``,
                    `if (!estRoleValide(role)) {`,
                    `  throw new Error('Rôle invalide');`,
                    `}`,
                    ``,
                    `await prisma.$executeRaw\``,
                    `  UPDATE "User"`,
                    `  SET role = \${role}, updatedAt = \${new Date()}`,
                    `  WHERE id = \${userId}`,
                    `\`;`
                ].join('\n'),
                type: 'remplacement'
            });
        }

        // Alternative 4 : Validation Zod avant toute requête brute
        alternatives.push({
            description: 'Valider et transformer les entrées avec Zod avant toute requête Prisma',
            code: [
                `import { z } from 'zod';`,
                ``,
                `const schemaFiltreUtilisateur = z.object({`,
                `  id: z.coerce.number().int().positive(),`,
                `  email: z.string().email().optional(),`,
                `  role: z.enum(['user', 'admin', 'moderator']).optional(),`,
                `  actif: z.boolean().optional().default(true)`,
                `});`,
                ``,
                `const params = schemaFiltreUtilisateur.parse({`,
                `  id: req.params.id,`,
                `  email: req.query.email,`,
                `  role: req.body.role`,
                `});`,
                ``,
                `const user = await prisma.user.findUnique({`,
                `  where: { id: params.id }`,
                `});`,
                ``,
                `const rows = await prisma.$queryRaw<User[]>\``,
                `  SELECT * FROM "User" WHERE id = \${params.id}`,
                `\`;`
            ].join('\n'),
            type: 'remplacement'
        });

        return alternatives;
    }

    private libelleLisible(type: TypePrismaVuln): string {
        const libelles: Record<TypePrismaVuln, string> = {
            queryRawUnsafe_direct: '$queryRawUnsafe avec variable utilisateur',
            executeRawUnsafe_direct: '$executeRawUnsafe avec variable utilisateur',
            queryRawUnsafe_template: '$queryRawUnsafe avec template literal interpolé',
            executeRawUnsafe_template: '$executeRawUnsafe avec template literal interpolé',
            queryRawUnsafe_concat: '$queryRawUnsafe avec concaténation de chaînes',
            prisma_raw_call: 'Prisma.raw() avec valeur dynamique',
            dynamic_model_access: 'Accès dynamique au modèle Prisma par clé utilisateur',
        };
        return libelles[type] ?? type;
    }

    private calculerConfiance(type: TypePrismaVuln): number {
        const confiances: Record<TypePrismaVuln, number> = {
            queryRawUnsafe_direct: 95,
            executeRawUnsafe_direct: 95,
            queryRawUnsafe_template: 92,
            executeRawUnsafe_template: 92,
            queryRawUnsafe_concat: 90,
            prisma_raw_call: 88,
            dynamic_model_access: 80,
        };
        return confiances[type] ?? 80;
    }

    private obtenirDescriptionDetaillee(type: TypePrismaVuln): string {
        switch (type) {
            case 'queryRawUnsafe_direct':
            case 'executeRawUnsafe_direct':
                return 'Les méthodes $queryRawUnsafe et $executeRawUnsafe de Prisma exécutent du SQL brut ' +
                    'SANS paramétisation. Contrairement à $queryRaw utilisé avec un tagged template literal, ' +
                    'elles n\'effectuent aucun échappement automatique des paramètres. Passer directement ' +
                    'une variable contenant des données utilisateur est une injection SQL directe.';

            case 'queryRawUnsafe_template':
            case 'executeRawUnsafe_template':
                return 'L\'utilisation d\'un template literal ES6 (backtick `...`) dans $queryRawUnsafe ' +
                    'ou $executeRawUnsafe interpole les expressions ${...} sous forme de texte SQL brut, ' +
                    'sans aucune paramétisation. Contrairement à $queryRaw`...` (tagged template sécurisé), ' +
                    'ce pattern est identique à la concaténation de chaînes du point de vue de la sécurité.';

            case 'queryRawUnsafe_concat':
                return 'La construction d\'une requête SQL par concaténation de chaînes (opérateur +) puis ' +
                    'son passage à $queryRawUnsafe est l\'anti-pattern classique d\'injection SQL. Chaque ' +
                    'fragment de données utilisateur peut contenir du SQL arbitraire qui sera exécuté ' +
                    'directement par le moteur de base de données.';

            case 'prisma_raw_call':
                return 'Prisma.raw() est conçu pour insérer des fragments SQL statiques (noms de colonnes, ' +
                    'mots-clés ORDER BY, ASC/DESC) dans des requêtes paramétrées. L\'utiliser avec une valeur ' +
                    'dynamique ou issue de l\'utilisateur contourne entièrement la paramétisation de Prisma et ' +
                    'crée une injection SQL directe sur le fragment concerné.';

            case 'dynamic_model_access':
                return 'Accéder aux modèles Prisma via une clé dynamique (prisma[tableName]) permet à un ' +
                    'attaquant de cibler n\'importe quelle table de la base de données si le nom de table ' +
                    'provient de l\'entrée utilisateur. Même sans SQL brut, cela peut conduire à une ' +
                    'exfiltration non autorisée de données sensibles.';

            default:
                return 'Utilisation dangereuse des API Prisma Raw avec des données potentiellement ' +
                    'contrôlées par l\'utilisateur. Une injection SQL est possible.';
        }
    }

    private obtenirScenarioAttaque(type: TypePrismaVuln): string {
        switch (type) {
            case 'queryRawUnsafe_direct':
            case 'queryRawUnsafe_template':
                return 'Un attaquant envoie GET /users?id=1+OR+1%3D1--. La requête SQL devient ' +
                    '"SELECT * FROM \\"User\\" WHERE id = 1 OR 1=1--" et retourne tous les utilisateurs ' +
                    'de la base. Avec une attaque UNION, il peut extraire des tables entières.';

            case 'executeRawUnsafe_direct':
            case 'executeRawUnsafe_template':
                return 'Un attaquant envoie POST /cleanup avec { "date": "2020-01-01\'; DROP TABLE \\"User\\";--" }. ' +
                    'La requête DELETE exécute le DROP TABLE en cascade, détruisant toutes les données.';

            case 'queryRawUnsafe_concat':
                return 'L\'attaquant contrôle le paramètre searchQuery et envoie ' +
                    '"name = \'\' UNION SELECT password,email,NULL FROM \\"User\\"--". ' +
                    'La requête retourne les mots de passe hashés et emails de tous les utilisateurs.';

            case 'prisma_raw_call':
                return 'Si Prisma.raw(req.query.order) est utilisé pour ORDER BY, l\'attaquant injecte ' +
                    '"(SELECT CASE WHEN (SELECT COUNT(*) FROM \\"User\\")>0 THEN name ELSE price END)" ' +
                    'pour effectuer une injection booléenne et exfiltrer des données colonne par colonne.';

            case 'dynamic_model_access':
                return 'L\'attaquant envoie GET /data?model=User pour accéder à la table User, ' +
                    'puis ?model=Session pour voler des tokens de session actifs, ' +
                    'et ?model=ApiKey pour obtenir les clés d\'API de tous les clients.';

            default:
                return 'Injection SQL via les API Prisma Raw avec des données utilisateur non paramétrées.';
        }
    }

    private obtenirExempleSecurise(type: TypePrismaVuln): string {
        switch (type) {
            case 'queryRawUnsafe_direct':
            case 'queryRawUnsafe_template':
            case 'queryRawUnsafe_concat':
                return [
                    'const userId = req.params.id;',
                    'const results = await prisma.$queryRaw`',
                    '  SELECT * FROM "User" WHERE id = ${userId}',
                    '`;',
                    '',
                    'const user = await prisma.user.findUnique({',
                    '  where: { id: parseInt(userId, 10) }',
                    '});'
                ].join('\n');

            case 'executeRawUnsafe_direct':
            case 'executeRawUnsafe_template':
                return [
                    'const date = new Date(req.body.date);',
                    'await prisma.$executeRaw`',
                    '  DELETE FROM "Log" WHERE date < ${date}',
                    '`;'
                ].join('\n');

            case 'prisma_raw_call':
                return [
                    "const ORDRES_AUTORISES = ['asc', 'desc'] as const;",
                    'type OrdreSQL = typeof ORDRES_AUTORISES[number];',
                    '',
                    'function validerOrdre(valeur: string): OrdreSQL {',
                    '  const ordre = valeur.toLowerCase();',
                    '  if (!ORDRES_AUTORISES.includes(ordre as OrdreSQL)) {',
                    "    throw new Error('Ordre de tri invalide : doit être asc ou desc');",
                    '  }',
                    '  return ordre as OrdreSQL;',
                    '}',
                    '',
                    'const ordre = validerOrdre(req.query.order as string);',
                    'await prisma.$queryRaw`SELECT * FROM "User" ORDER BY name ${Prisma.raw(ordre)}`;'
                ].join('\n');

            case 'dynamic_model_access':
                return [
                    "const MODELES_AUTORISES = ['product', 'category', 'review'] as const;",
                    'type NomModeleAutorise = typeof MODELES_AUTORISES[number];',
                    '',
                    'function validerNomModele(valeur: string): NomModeleAutorise {',
                    '  if (!MODELES_AUTORISES.includes(valeur as NomModeleAutorise)) {',
                    "    throw new Error(`Modèle non autorisé : ${valeur}`);",
                    '  }',
                    '  return valeur as NomModeleAutorise;',
                    '}',
                    '',
                    'const nomModele = validerNomModele(req.params.model);',
                    'const data = await (prisma[nomModele] as any).findMany({ take: 100 });'
                ].join('\n');

            default:
                return [
                    'const results = await prisma.user.findMany({',
                    '  where: { name: req.query.name as string }',
                    '});'
                ].join('\n');
        }
    }

    // -----------------------------------------------------------------------
    // Interface RegleSecurite — genererCorrection
    // -----------------------------------------------------------------------

    genererCorrection(_vulnerabilite: Vulnerabilite, proprieteDangereuse?: any): Correction | null {
        const type = proprieteDangereuse as TypePrismaVuln;

        if (type === 'prisma_raw_call') {
            return {
                description:
                    'Remplacer Prisma.raw(valeurDynamique) par une liste blanche de valeurs statiques autorisées. ' +
                    'Prisma.raw() ne doit jamais recevoir de données utilisateur directement.',
                code: this.obtenirExempleSecurise('prisma_raw_call'),
                type: 'remplacement'
            };
        }

        if (type === 'dynamic_model_access') {
            return {
                description:
                    'Ne jamais accéder aux modèles Prisma via une clé dynamique issue de l\'utilisateur. ' +
                    'Définir une liste blanche explicite des noms de modèles autorisés et valider en entrée.',
                code: this.obtenirExempleSecurise('dynamic_model_access'),
                type: 'remplacement'
            };
        }

        if (
            type === 'queryRawUnsafe_direct' ||
            type === 'queryRawUnsafe_template' ||
            type === 'queryRawUnsafe_concat'
        ) {
            return {
                description:
                    'Remplacer prisma.$queryRawUnsafe() par prisma.$queryRaw`SQL ${param}` ' +
                    '(tagged template literal, paramétré automatiquement par Prisma) ou ' +
                    'par une méthode ORM Prisma comme prisma.user.findMany().',
                code: this.obtenirExempleSecurise('queryRawUnsafe_direct'),
                type: 'remplacement'
            };
        }

        if (type === 'executeRawUnsafe_direct' || type === 'executeRawUnsafe_template') {
            return {
                description:
                    'Remplacer prisma.$executeRawUnsafe() par prisma.$executeRaw`SQL ${param}` ' +
                    '(tagged template literal, paramétré automatiquement par Prisma).',
                code: this.obtenirExempleSecurise('executeRawUnsafe_direct'),
                type: 'remplacement'
            };
        }

        // Correction générique
        return {
            description:
                'Utiliser les méthodes ORM de Prisma (findMany, findUnique, create, update, delete) ' +
                'plutôt que les méthodes Raw. Si du SQL brut est indispensable, utiliser ' +
                'prisma.$queryRaw`...${param}...` avec tagged template literals.',
            code: [
                'const user = await prisma.user.findUnique({',
                '  where: { id: userId }',
                '});',
                '',
                'const rows = await prisma.$queryRaw`',
                '  SELECT * FROM "User" WHERE id = ${userId}',
                '`;'
            ].join('\n'),
            type: 'remplacement'
        };
    }
}

// ---------------------------------------------------------------------------
// Export
// ---------------------------------------------------------------------------

export const reglePrismaRawUnsafe = new ReglePrismaRawUnsafe();
export default reglePrismaRawUnsafe;
