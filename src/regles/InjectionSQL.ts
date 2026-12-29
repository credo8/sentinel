// src/regles/InjectionSQL.ts

import * as t from '@babel/types';
import { obtenirNomMethode } from './noms';
import { 
    RegleSecurite, 
    Vulnerabilite, 
    Correction,
    Severite,
    creerVulnerabilite,
    RessourceApprentissage 
} from '../types/Vulnerabilite';
import { NoeudAvecContexte } from '../analyseur/ParseurAST';
import { estConstante, estEntreeUtilisateur } from '../analyseur/MoteurTaintInterFonctions';
import { ContexteAnalyse } from '../types/Vulnerabilite';

/**
 * Règle de détection d'injection SQL
 * Détecte les concaténations non sécurisées dans les requêtes SQL
 */
export class RegleInjectionSQL implements RegleSecurite {
    // Identifiants
    id = 'injection-sql';
    nom = 'Injection SQL';
    description = 'Détecte les injections SQL dans les requêtes de base de données';
    
    // Classification
    categorie = 'Injection';
    severiteParDefaut: Severite = 'CRITIQUE';
    tags = ['sql', 'database', 'owasp-a03', 'injection'];
    
    // Configuration
    active = true;
    priorite = 100;
    
    // Métadonnées
    idOWASP = 'A03:2021';
    idCWE = 'CWE-89';
    references = [
        'https://owasp.org/www-community/attacks/SQL_Injection',
        'https://cheatsheetseries.owasp.org/cheatsheets/SQL_Injection_Prevention_Cheat_Sheet.html',
        'https://portswigger.net/web-security/sql-injection'
    ];

    // Méthodes de base de données à surveiller
    // Note: exec est volontairement exclu (child_process, géré par CommandInjection)
    // Note: $queryRawUnsafe/$executeRawUnsafe sont gérés par la règle PrismaRawUnsafe
    // NE PAS les ajouter ici : estImbriqueDansAppelDB les exclurait et le template
    // literal serait invisible (régression de détection)
    private methodesBaseDonnees = [
        'query',
        'execute',
        'run',
        'all',
        'get',
        'each',
        'queryRaw',
        'executeRaw',
        '$queryRaw',
        '$executeRaw'
    ];

    private methodesRawDangereuses = [
        'literal'
    ];

    // Méthodes ORM raw dangereuses uniquement (les méthodes ORM typées sont safe par construction)
    private methodesORMRaw = [
        'query',
        'raw',
        'rawQuery',
        'literal'
    ];

    // Mots-clés SQL dangereux (quand concaténés)
    private motsClesSQL = [
        'SELECT', 'INSERT', 'UPDATE', 'DELETE', 'DROP', 'CREATE', 'ALTER',
        'TRUNCATE', 'EXEC', 'EXECUTE', 'UNION', 'OR', 'AND', 'WHERE',
        'FROM', 'INTO', 'VALUES', 'SET', 'TABLE', 'DATABASE', 'INDEX'
    ];

    /**
     * Analyse un nœud AST pour détecter les injections SQL
     */
    analyser(noeud: any, contexteNoeud: NoeudAvecContexte, contexteAnalyse: ContexteAnalyse): Vulnerabilite[] {
        const vulnerabilites: Vulnerabilite[] = [];

        // Détecter les appels de méthodes de base de données
        if (t.isCallExpression(noeud)) {
            const appelVulnerable = this.analyserAppelBaseDonnees(noeud, contexteNoeud, contexteAnalyse);
            if (appelVulnerable) {
                vulnerabilites.push(appelVulnerable);
            }
        }

        // Détecter les template literals avec concaténation SQL
        // Ignorer si le template est imbriqué dans un appel DB (déjà géré par analyserAppelBaseDonnees)
        // sql`… ${x}` : la fonction devant le template paramètre les valeurs
        if (t.isTemplateLiteral(noeud) && !t.isTaggedTemplateExpression(contexteNoeud.parents[0]) && !this.estImbriqueDansAppelDB(contexteNoeud)) {
            const templateVulnerable = this.analyserTemplateLiteral(noeud, contexteNoeud, contexteAnalyse);
            if (templateVulnerable) {
                vulnerabilites.push(templateVulnerable);
            }
        }

        // Détecter les concaténations de strings
        // Ignorer si la concaténation est imbriquée dans un appel DB (déjà géré par analyserAppelBaseDonnees)
        if (t.isBinaryExpression(noeud) && noeud.operator === '+' && !this.estImbriqueDansAppelDB(contexteNoeud)) {
            const concatenationVulnerable = this.analyserConcatenation(noeud, contexteNoeud, contexteAnalyse);
            if (concatenationVulnerable) {
                vulnerabilites.push(concatenationVulnerable);
            }
        }

        return vulnerabilites;
    }

    private estImbriqueDansAppelDB(contexteNoeud: NoeudAvecContexte): boolean {
        for (const parent of contexteNoeud.parents) {
            if (t.isCallExpression(parent)) {
                const nomMethode = obtenirNomMethode(parent.callee);
                if (this.estMethodeBaseDonnees(nomMethode)) {
                    return true;
                }
            }
        }
        return false;
    }

    /**
     * Analyse un appel de méthode de base de données
     */
    private analyserAppelBaseDonnees(
        appel: t.CallExpression,
        contexteNoeud: NoeudAvecContexte,
        contexteAnalyse: ContexteAnalyse
    ): Vulnerabilite | null {
        const nomMethode = obtenirNomMethode(appel.callee);

        // Morceaux de requête : TypeORM where(`nom = '${x}'`), Knex whereRaw(x)
        const fragment = appel.arguments[0];
        const texteConstruit = t.isTemplateLiteral(fragment) || t.isBinaryExpression(fragment);
        if (fragment && (/^(where|having|orderBy|groupBy|join|select)Raw$/.test(nomMethode)
            || (texteConstruit && /^(where|andWhere|orWhere|having|andHaving|orHaving|orderBy|addOrderBy)$/.test(nomMethode)))) {
            return estEntreeUtilisateur(fragment, contexteNoeud) ? this.creerVulnerabiliteInjectionSQL(
                appel, 'template_literal', contexteNoeud, contexteAnalyse,
                `Donnée utilisateur insérée dans le SQL de ${nomMethode}() : passez-la en paramètre`
            ) : null;
        }

        if (!this.estMethodeBaseDonnees(nomMethode)) {
            return null;
        }

        // query({ text, values }) : seul le texte SQL compte, les valeurs sont paramétrées
        const argument = appel.arguments[0];
        const requete = t.isObjectExpression(argument)
            ? argument.properties.find((p): p is t.ObjectProperty =>
                t.isObjectProperty(p) && t.isIdentifier(p.key) && /^(text|sql)$/.test(p.key.name))?.value
            : argument;
        if (!requete) { return null; }

        if (this.estMethodeRawDangereuse(nomMethode)) {
            return estConstante(requete, contexteNoeud) ? null : this.creerVulnerabiliteInjectionSQL(
                appel, 'raw_unsafe_method', contexteNoeud, contexteAnalyse,
                `${nomMethode}() insère une valeur construite à l'exécution dans la requête SQL`
            );
        }

        // map.get(id), commande.execute(dto) : ces noms ne désignent une base que si l'argument est du SQL
        if (!/quer|raw/i.test(nomMethode) && !this.contientSQL(requete, contexteNoeud)) { return null; }
        if (!estEntreeUtilisateur(requete, contexteNoeud)) {
            const parametre = this.parametreInsere(requete, contexteNoeud);
            return parametre ? this.creerVulnerabiliteInjectionSQL(
                appel, 'template_literal', contexteNoeud, contexteAnalyse,
                `Paramètre "${parametre}" inséré dans une requête SQL : sûr seulement si aucun appelant ne lui passe une donnée utilisateur`,
                'MOYENNE'
            ) : null;
        }

        const [type, message] = t.isTemplateLiteral(requete)
            ? ['template_literal', 'Donnée utilisateur insérée dans une requête SQL par un template literal']
            : t.isBinaryExpression(requete) ? ['concatenation', 'Donnée utilisateur concaténée dans une requête SQL']
            : t.isIdentifier(requete) ? ['identifier_taint', `Variable "${requete.name}" construite avec une donnée utilisateur, puis utilisée comme requête SQL`]
            : ['identifier_taint', 'Requête SQL fournie par une donnée utilisateur'];
        return this.creerVulnerabiliteInjectionSQL(appel, type, contexteNoeud, contexteAnalyse, message);
    }

    /**
     * Nom du paramètre de fonction inséré à la place d'une valeur SQL (`WHERE nom = '${nom}'`).
     * Un service ne voit pas d'où viennent ses paramètres, mais une valeur se passe toujours à part.
     */
    private parametreInsere(requete: t.Node, contexteNoeud: NoeudAvecContexte): string | null {
        const portee = contexteNoeud.chemin?.scope;
        const declaration = t.isIdentifier(requete) ? portee?.getBinding(requete.name)?.path.node : null;
        const texte = t.isVariableDeclarator(declaration) ? declaration.init : requete;
        if (!t.isTemplateLiteral(texte)) { return null; }
        for (const [i, expression] of texte.expressions.entries()) {
            if (!t.isIdentifier(expression) || !/(=|<|>|\bLIKE|\bIN\s*\()\s*['"%]*$/i.test(texte.quasis[i].value.raw)) { continue; }
            const liaison = portee?.getBinding(expression.name);
            const annotation = liaison?.identifier.typeAnnotation;
            const numerique = t.isTSTypeAnnotation(annotation) && /^TS(Number|Boolean|BigInt)Keyword$/.test(annotation.typeAnnotation.type);
            if (liaison?.kind === 'param' && !numerique) { return expression.name; }
        }
        return null;
    }

    /** Vrai si l'expression, ou la variable qu'elle désigne, contient du texte SQL */
    private contientSQL(noeud: t.Node, contexteNoeud: NoeudAvecContexte): boolean {
        const declaration = t.isIdentifier(noeud) ? contexteNoeud.chemin?.scope.getBinding(noeud.name)?.path.node : null;
        const source = t.isVariableDeclarator(declaration) && declaration.init ? declaration.init : noeud;
        let trouve = false;
        t.traverseFast(source, (n) => {
            const texte = t.isStringLiteral(n) ? n.value : t.isTemplateElement(n) ? n.value.raw : '';
            trouve ||= /\b(SELECT|INSERT\s+INTO|UPDATE|DELETE\s+FROM|WHERE|ORDER\s+BY|DROP|CALL)\b/i.test(texte);
        });
        return trouve;
    }

    /**
     * Analyse un template literal
     */
    private analyserTemplateLiteral(
        template: t.TemplateLiteral,
        contexteNoeud: NoeudAvecContexte,
        contexteAnalyse: ContexteAnalyse
    ): Vulnerabilite | null {
        // Vérifier si le template est dans un contexte SQL
        const estContexteSQL = this.estDansContexteSQL(contexteNoeud);
        
        if (!estContexteSQL) {
            return null;
        }

        // Vérifier si le template contient des expressions
        if (template.expressions.length === 0) {
            return null;
        }

        // Vérifier si les expressions sont dangereuses
        for (const expression of template.expressions) {
            if (estEntreeUtilisateur(expression, contexteNoeud)) {
                return this.creerVulnerabiliteInjectionSQL(
                    template,
                    'template_expression',
                    contexteNoeud,
                    contexteAnalyse,
                    'Donnée utilisateur insérée dans une requête SQL par un template literal'
                );
            }
        }

        return null;
    }

    /**
     * Analyse une concaténation binaire
     */
    private analyserConcatenation(
        expression: t.BinaryExpression,
        contexteNoeud: NoeudAvecContexte,
        contexteAnalyse: ContexteAnalyse
    ): Vulnerabilite | null {
        // Vérifier si la concaténation est dans un contexte SQL
        const estContexteSQL = this.estDansContexteSQL(contexteNoeud);
        
        if (!estContexteSQL) {
            return null;
        }

        if (!this.concatenationContientMotCleSQL(expression)) {
            return null;
        }

        // Vérifier si un des côtés contient de l'entrée utilisateur
        if (estEntreeUtilisateur(expression, contexteNoeud)) {
            return this.creerVulnerabiliteInjectionSQL(
                expression,
                'string_concatenation',
                contexteNoeud,
                contexteAnalyse,
                'Donnée utilisateur concaténée dans une requête SQL'
            );
        }

        return null;
    }

    /**
     * Vérifie si on est dans un contexte SQL
     */
    private estDansContexteSQL(contexteNoeud: NoeudAvecContexte): boolean {
        // Vérifier les parents pour le contexte
        for (const parent of contexteNoeud.parents) {
            if (t.isCallExpression(parent)) {
                const nomMethode = obtenirNomMethode(parent.callee);
                if (this.estMethodeBaseDonnees(nomMethode)) {
                    return true;
                }
            }
            
            // Vérifier les noms de variables contenant "sql"/"stmt" (query seul est trop bruité)
            if (t.isVariableDeclarator(parent) && t.isIdentifier(parent.id)) {
                const nomVariable = parent.id.name.toLowerCase();
                if (nomVariable.includes('sql') || nomVariable.includes('stmt')) {
                    if (parent.init && this.noeudContientMotCleSQL(parent.init)) {
                        return true;
                    }
                }
            }
        }
        
        return false;
    }

    private concatenationContientMotCleSQL(expression: t.BinaryExpression): boolean {
        const visiter = (n: t.Node): boolean => {
            if (this.noeudContientMotCleSQL(n)) {
                return true;
            }
            if (t.isBinaryExpression(n) && n.operator === '+') {
                return visiter(n.left) || visiter(n.right);
            }
            return false;
        };
        return visiter(expression);
    }

    private noeudContientMotCleSQL(noeud: t.Node): boolean {
        const contientMotCle = (value: string): boolean => {
            const upper = value.toUpperCase();
            return this.motsClesSQL.some((mot) => upper.includes(mot));
        };

        if (t.isStringLiteral(noeud)) {
            return contientMotCle(noeud.value);
        }
        if (t.isTemplateLiteral(noeud)) {
            return noeud.quasis.some((q) => contientMotCle(q.value.cooked || q.value.raw || ''));
        }
        return false;
    }

    /**
     * Vérifie si c'est une méthode de base de données (SQL brut uniquement)
     */
    private estMethodeBaseDonnees(nom: string): boolean {
        const nomMinuscule = nom.toLowerCase();

        for (const methode of this.methodesBaseDonnees) {
            if (nomMinuscule === methode.toLowerCase()) {
                return true;
            }
        }

        for (const methode of this.methodesORMRaw) {
            if (nomMinuscule === methode.toLowerCase()) {
                return true;
            }
        }

        return false;
    }

    private estMethodeRawDangereuse(nomMethode: string): boolean {
        const nomNormalise = nomMethode.toLowerCase();
        return this.methodesRawDangereuses.some((methode) => methode.toLowerCase() === nomNormalise);
    }

    /**
     * Crée une vulnérabilité d'injection SQL
     */
    private creerVulnerabiliteInjectionSQL(
        _noeud: t.Node,
        type: string,
        contexteNoeud: NoeudAvecContexte,
        contexteAnalyse: ContexteAnalyse,
        message: string,
        severite: Severite = this.severiteParDefaut
    ): Vulnerabilite {

        const ressources: RessourceApprentissage[] = [
            {
                titre: 'OWASP SQL Injection Prevention Cheat Sheet',
                url: 'https://cheatsheetseries.owasp.org/cheatsheets/SQL_Injection_Prevention_Cheat_Sheet.html',
                type: 'cheatsheet'
            },
            {
                titre: 'PortSwigger SQL Injection Tutorial',
                url: 'https://portswigger.net/web-security/sql-injection',
                type: 'tutoriel'
            },
            {
                titre: 'SQL Injection Examples',
                url: 'https://www.w3schools.com/sql/sql_injection.asp',
                type: 'exemple'
            }
        ];

        const codeVulnerable = contexteAnalyse.contenu.split('\n')[contexteNoeud.position.debut.ligne - 1]?.trim() || '';

        const vulnerabilite = creerVulnerabilite({
            idRegle: this.id,
            nom: this.nom,
            categorie: this.categorie,
            severite,
            confidence: 85,
            fichier: contexteAnalyse.fichier,
            ligne: contexteNoeud.position.debut.ligne,
            colonne: contexteNoeud.position.debut.colonne,
            message: message,
            descriptionDetaillee: 'Cette vulnérabilité permet à un attaquant d\'exécuter des commandes SQL arbitraires sur votre base de données.',
            impactSecurite: 'Vol, modification ou suppression de données sensibles; élévation de privilèges; exécution de commandes arbitraires.',
            scenarioAttaque: 'Un attaquant injecte " OR 1=1 --" pour contourner l\'authentification, ou "; DROP TABLE users --" pour supprimer des tables.',
            codeVulnerable,
            ressources: ressources,
            cvssScore: 9.8
        });

        // Générer la correction principale et les alternatives
        vulnerabilite.correction = this.genererCorrectionContextuelle(vulnerabilite, contexteAnalyse, type) || undefined;
        vulnerabilite.correctionsAlternatives = this.genererCorrectionsAlternatives(vulnerabilite, contexteAnalyse);

        return vulnerabilite;
    }

    /**
     * Génère une correction pour une vulnérabilité d'injection SQL
     */
    genererCorrection(vulnerabilite: Vulnerabilite): Correction | null {
        const typeDatabase = this.detecterTypeBaseDonnees(vulnerabilite.contexteCode);

        switch (typeDatabase) {
            case 'mysql':
            case 'mysql2':
                return {
                    description: 'Requêtes paramétrées MySQL2 avec placeholders ?',
                    code: [
                        `const userId = parseInt(req.params.id, 10);`,
                        `if (isNaN(userId)) return res.status(400).json({ error: 'ID invalide' });`,
                        ``,
                        `const [rows] = await pool.query<User[]>(`,
                        `  'SELECT id, email, name FROM users WHERE id = ? AND active = ?',`,
                        `  [userId, true]`,
                        `);`
                    ].join('\n'),
                    type: 'remplacement'
                };

            case 'pg':
            case 'postgres':
                return {
                    description: 'Requêtes paramétrées PostgreSQL avec placeholders positionnels ($1, $2)',
                    code: [
                        `const { name, role } = req.body;`,
                        `const { rows } = await client.query<User>(`,
                        `  'SELECT id, email, created_at FROM users WHERE name = $1 AND role = $2',`,
                        `  [name, role]`,
                        `);`
                    ].join('\n'),
                    type: 'remplacement'
                };

            case 'sqlite':
                return {
                    description: 'Requêtes paramétrées SQLite avec better-sqlite3',
                    code: [
                        `const id = Number(req.params.id);`,
                        `if (!Number.isInteger(id) || id <= 0) throw new Error('ID invalide');`,
                        `const user = db.prepare('SELECT id, email FROM users WHERE id = ?').get(id);`
                    ].join('\n'),
                    type: 'remplacement'
                };

            case 'sequelize':
                return {
                    description: 'Sequelize — méthodes finder paramétrées ou query avec replacements nommés',
                    code: [
                        `const user = await User.findOne({`,
                        `  where: { name: req.body.name, active: true },`,
                        `  attributes: ['id', 'email', 'createdAt']`,
                        `});`
                    ].join('\n'),
                    type: 'remplacement'
                };

            case 'typeorm':
                return {
                    description: 'TypeORM — Repository ou QueryBuilder avec paramètres nommés',
                    code: [
                        `const user = await userRepository.findOne({`,
                        `  where: { name: req.body.name, isActive: true }`,
                        `});`
                    ].join('\n'),
                    type: 'remplacement'
                };

                    case 'prisma':
            return {
                description: 'Prisma — méthodes ORM paramétrées ou $queryRaw avec tagged template',
                code: [
                    `const user = await prisma.user.findFirst({`,
                    `  where: { email: email, password: hashedPwd }`,
                    `});`
                ].join('\n'),
                type: 'remplacement'
            };

            case 'mongoose':
                return {
                    description: 'Mongoose — filtre objet typé plutôt que $where ou interpolation',
                    code: [
                        `import mongoose from 'mongoose';`,
                        ``,
                        `const { id, name } = req.body;`,
                        `if (id && !mongoose.isValidObjectId(id)) {`,
                        `  return res.status(400).json({ error: 'ID MongoDB invalide' });`,
                        `}`,
                        ``,
                        `const user = await User.findOne({`,
                        `  ...(id   && { _id: new mongoose.Types.ObjectId(id) }),`,
                        `  ...(name && { name: String(name).trim().slice(0, 100) })`,
                        `}).select('id email createdAt').lean();`
                    ].join('\n'),
                    type: 'remplacement'
                };

            case 'knex':
                return {
                    description: 'Knex.js — API fluent where() avec valeurs séparées',
                    code: [
                        `const users = await knex('users')`,
                        `  .where('name', req.body.name)`,
                        `  .where('active', true)`,
                        `  .select('id', 'email', 'name')`,
                        `  .limit(100);`
                    ].join('\n'),
                    type: 'remplacement'
                };

            default:
                return {
                    description: 'Requêtes paramétrées avec placeholders — ne jamais interpoler de données utilisateur',
                    code: [
                        `const userId = req.params.id;`,
                        `const [rows] = await db.query(`,
                        `  'SELECT id, email, name FROM users WHERE id = ? AND active = ?',`,
                        `  [userId, true]`,
                        `);`
                    ].join('\n'),
                    type: 'remplacement'
                };
        }
    }

    private genererCorrectionContextuelle(
        vulnerabilite: Vulnerabilite,
        contexteAnalyse: ContexteAnalyse,
        typeDetection: string
    ): Correction | null {
        const correctionBase = this.genererCorrection(vulnerabilite);
        const stack = this.detecterStackBaseDonnees(contexteAnalyse, vulnerabilite.contexteCode);
        // Cas spécial Prisma pour authentification (email + password)
        if (stack === 'prisma' && /email.*password|password.*email/i.test(vulnerabilite.contexteCode)) {
            return {
                description: 'Remplacer la requête SQL brute par findFirst avec email/password',
                code: `const user = await prisma.user.findFirst({
            where: {
                email: email,
                password: hashedPwd
            }
        });`,
                type: 'remplacement'
            };
        }
        if (stack === 'prisma' && typeDetection === 'raw_unsafe_method') {
            return {
                description: 'Remplacer Prisma raw unsafe par l’API Prisma paramétrée.',
                code: [
                    'const user = await prisma.user.findUnique({',
                    '  where: { id: userId }',
                    '});'
                ].join('\n'),
                type: 'remplacement'
            };
        }

        if (stack === 'sequelize') {
            return {
                description: 'Utiliser Sequelize avec where/replacements et sans concaténation.',
                code: [
                    'const user = await User.findOne({',
                    '  where: { id: userId }',
                    '});'
                ].join('\n'),
                type: 'remplacement'
            };
        }

        if (stack === 'typeorm') {
            return {
                description: 'Utiliser QueryBuilder/Repository TypeORM avec paramètres nommés.',
                code: [
                    'const user = await dataSource',
                    '  .getRepository(User)',
                    "  .createQueryBuilder('u')",
                    "  .where('u.id = :id', { id: userId })",
                    '  .getOne();'
                ].join('\n'),
                type: 'remplacement'
            };
        }

        if (stack === 'pg') {
            return {
                description: 'Utiliser des placeholders PostgreSQL ($1, $2, ...) avec tableau de params.',
                code: "const result = await client.query('SELECT * FROM users WHERE id = $1', [userId]);",
                type: 'remplacement'
            };
        }

        if (stack === 'mysql' || stack === 'mysql2') {
            return {
                description: 'Utiliser des placeholders SQL (?) avec tableau de params.',
                code: "const [rows] = await db.query('SELECT * FROM users WHERE id = ?', [userId]);",
                type: 'remplacement'
            };
        }

        return correctionBase;
    }

    private genererCorrectionsAlternatives(
        vulnerabilite: Vulnerabilite,
        contexteAnalyse: ContexteAnalyse
    ): Correction[] {
        const alternatives: Correction[] = [];
        const stack = this.detecterStackBaseDonnees(contexteAnalyse, vulnerabilite.contexteCode);

        if (stack === 'pg' || stack === 'postgres') {
            alternatives.push({
                description: 'Requêtes paramétrées PostgreSQL avec placeholders positionnels ($1, $2)',
                code: [
                    `const { name, role } = req.body;`,
                    `const { rows } = await client.query(`,
                    `  'SELECT id, email, created_at FROM users WHERE name = $1 AND role = $2',`,
                    `  [name, role]`,
                    `);`
                ].join('\n'),
                type: 'remplacement'
            });
        } else if (stack === 'mysql' || stack === 'mysql2') {
            alternatives.push({
                description: 'Requêtes paramétrées MySQL2 avec placeholders ?',
                code: [
                    `const userId = req.params.id;`,
                    `const [rows] = await pool.query(`,
                    `  'SELECT id, email, name FROM users WHERE id = ? AND active = ?',`,
                    `  [userId, true]`,
                    `);`
                ].join('\n'),
                type: 'remplacement'
            });
        } else if (stack === 'sequelize') {
            alternatives.push({
                description: 'Sequelize — méthodes finder paramétrées',
                code: [
                    `const user = await User.findOne({`,
                    `  where: { name: req.body.name, active: true },`,
                    `  attributes: ['id', 'email', 'createdAt']`,
                    `});`
                ].join('\n'),
                type: 'remplacement'
            });
        } else if (stack === 'typeorm') {
            alternatives.push({
                description: 'TypeORM — Repository ou QueryBuilder avec paramètres nommés',
                code: [
                    `const users = await dataSource`,
                    `  .getRepository(User)`,
                    `  .createQueryBuilder('u')`,
                    `  .where('u.name = :name AND u.role = :role', {`,
                    `    name: req.body.name,`,
                    `    role: req.body.role`,
                    `  })`,
                    `  .andWhere('u.isActive = :active', { active: true })`,
                    `  .getMany();`
                ].join('\n'),
                type: 'remplacement'
            });
        } else if (stack === 'prisma') {
            alternatives.push({
                description: 'Prisma — méthodes ORM paramétrées ou $queryRaw avec tagged template',
                code: [
                    `const user = await prisma.user.findFirst({`,
                    `  where: { name: req.body.name, active: true },`,
                    `  select: { id: true, email: true, name: true }`,
                    `});`
                ].join('\n'),
                type: 'remplacement'
            });
        } else if (stack === 'knex') {
            alternatives.push({
                description: 'Knex.js — API fluent where() avec valeurs séparées',
                code: [
                    `const users = await knex('users')`,
                    `  .where('name', req.body.name)`,
                    `  .where('active', true)`,
                    `  .select('id', 'email', 'name');`
                ].join('\n'),
                type: 'remplacement'
            });
        }

        alternatives.push({
            description: 'Valider et assainir l\'entrée utilisateur avec Zod avant toute requête SQL',
            code: [
                `import { z } from 'zod';`,
                ``,
                `const searchSchema = z.object({`,
                `  id:     z.coerce.number().int().positive().max(2_147_483_647),`,
                `  name:   z.string().min(1).max(100).regex(/^[\\w\\s'-]+$/),`,
                `  email:  z.string().email().toLowerCase().trim(),`,
                `  status: z.enum(['active', 'inactive', 'pending']),`,
                `});`,
                ``,
                `const parsed = searchSchema.safeParse(req.body);`,
                `if (!parsed.success) {`,
                `  return res.status(400).json({ errors: parsed.error.flatten() });`,
                `}`,
                `const { id, name, email, status } = parsed.data;`,
                ``,
                `const user = await prisma.user.findFirst({`,
                `  where: { id, name, email, status }`,
                `});`
            ].join('\n'),
            type: 'remplacement'
        });

        alternatives.push({
            description: 'Appliquer le principe de moindre privilège sur le compte base de données (PostgreSQL / MySQL)',
            code: [
                `CREATE USER app_user WITH PASSWORD 'mot_de_passe_fort';`,
                `GRANT SELECT, INSERT ON users TO app_user;`,
                `GRANT SELECT ON products, categories TO app_user;`,
                ``,
                `CREATE USER 'app_user'@'localhost' IDENTIFIED BY 'mot_de_passe_fort';`,
                `GRANT SELECT, INSERT, UPDATE ON mydb.users TO 'app_user'@'localhost';`,
                `FLUSH PRIVILEGES;`
            ].join('\n'),
            type: 'insertion'
        });

        return alternatives;
    }

    private detecterStackBaseDonnees(contexteAnalyse: ContexteAnalyse, contexteCode: string): string {
        const bibliotheques = (contexteAnalyse.metadata.bibliotheques || []).map((b) => b.toLowerCase());
        const profil = contexteAnalyse.metadata.profilTechnique?.basesDeDonnees?.map((b) => b.toLowerCase()) || [];
        const corpus = `${contexteCode}\n${contexteAnalyse.contenu}`.toLowerCase();

        const contient = (motif: string): boolean =>
            bibliotheques.includes(motif) || profil.includes(motif) || corpus.includes(motif);

        if (contient('prisma')) { return 'prisma'; }
        if (contient('sequelize')) { return 'sequelize'; }
        if (contient('typeorm')) { return 'typeorm'; }
        if (contient('knex')) { return 'knex'; }
        if (contient('pg') || contient('postgres')) { return 'pg'; }
        if (contient('mysql2') || contient('mysql')) { return 'mysql2'; }
        if (contient('sqlite')) { return 'sqlite'; }

        return this.detecterTypeBaseDonnees(contexteCode);
    }

    /**
     * Détecte le type de base de données depuis le contexte
     */
    private detecterTypeBaseDonnees(contexteCode: string): string {
        const motifs = [
            { pattern: /require\(['"]mysql['"]\)/, type: 'mysql' },
            { pattern: /require\(['"]mysql2['"]\)/, type: 'mysql2' },
            { pattern: /require\(['"]pg['"]\)/, type: 'pg' },
            { pattern: /require\(['"]postgres['"]\)/, type: 'postgres' },
            { pattern: /require\(['"]sqlite3['"]\)/, type: 'sqlite' },
            { pattern: /require\(['"]sequelize['"]\)/, type: 'sequelize' },
            { pattern: /require\(['"]typeorm['"]\)/, type: 'typeorm' },
            { pattern: /require\(['"]prisma['"]\)/, type: 'prisma' },
            { pattern: /require\(['"]mongoose['"]\)/, type: 'mongoose' },
            { pattern: /require\(['"]knex['"]\)/, type: 'knex' },
            { pattern: /from ['"]mysql['"]/, type: 'mysql' },
            { pattern: /from ['"]pg['"]/, type: 'pg' },
            { pattern: /import.*from.*['"]sequelize['"]/, type: 'sequelize' },
            { pattern: /import.*from.*['"]typeorm['"]/, type: 'typeorm' },
            { pattern: /import.*from.*['"]prisma['"]/, type: 'prisma' }
        ];
        
        for (const motif of motifs) {
            if (motif.pattern.test(contexteCode)) {
                return motif.type;
            }
        }
        
        return 'unknown';
    }
}

// Export singleton pour faciliter l'utilisation
export const regleInjectionSQL = new RegleInjectionSQL();
export default regleInjectionSQL;


