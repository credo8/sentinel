// src/regles/InjectionSQL.ts

import * as t from '@babel/types';
import { 
    RegleSecurite, 
    Vulnerabilite, 
    Correction,
    Severite,
    creerVulnerabilite,
    MetadonneesOWASP,
    RessourceApprentissage 
} from '../types/Vulnerabilite';
import { NoeudAvecContexte } from '../analyseur/ParseurAST';
import { moteurTaintInterFonctions } from '../analyseur/MoteurTaintInterFonctions';
import { ContexteAnalyse } from '../types/Vulnerabilite';

/**
 * Règle de détection d'injection SQL
 * Détecte les concaténations non sécurisées dans les requêtes SQL
 */
export class RegleInjectionSQL implements RegleSecurite {
    // Identifiants
    id = 'injection-sql';
    nom = 'Injection SQL';
    description = 'Detecte les injections SQL dans les requetes de base de donnees';
    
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

    // Objets HTTP/Express — leurs méthodes (get, post…) ne sont pas des DB calls
    private objetsSinksHTTP = new Set([
        'axios', 'http', 'https', 'got', 'request', 'superagent',
        'router', 'app', 'express', 'res', 'response', 'fetch',
        'needle', 'urllib', 'dns'
    ]);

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

    // Sources d'entrée utilisateur courantes
    private sourcesEntreeUtilisateur = [
        'req.params',
        'req.query',
        'req.body',
        'req.headers',
        'req.cookies',
        'req.session',
        'localStorage',
        'sessionStorage',
        'document.cookie',
        'window.location',
        'URLSearchParams',
        'FormData'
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
        if (t.isTemplateLiteral(noeud) && !this.estImbriqueDansAppelDB(contexteNoeud)) {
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
                const nomMethode = this.obtenirNomMethode(parent.callee);
                if (this.estMethodeBaseDonnees(nomMethode)) {
                    return true;
                }
            }
        }
        return false;
    }

    /** Retourne true si l'appelant est un client HTTP (axios, router…) — pas un sink SQL */
    private estAppelHTTPClient(nomMethode: string): boolean {
        const parties = nomMethode.split('.');
        if (parties.length < 2) { return false; }
        return this.objetsSinksHTTP.has(parties[0].toLowerCase());
    }

    /**
     * Analyse un appel de méthode de base de données
     */
    private analyserAppelBaseDonnees(
        appel: t.CallExpression,
        contexteNoeud: NoeudAvecContexte,
        contexteAnalyse: ContexteAnalyse
    ): Vulnerabilite | null {
        const nomMethode = this.obtenirNomMethode(appel.callee);

        if (!this.estMethodeBaseDonnees(nomMethode)) {
            return null;
        }

        // Exclure les clients HTTP (axios.get, router.get, app.post…)
        if (this.estAppelHTTPClient(nomMethode)) {
            return null;
        }

        if (this.estMethodeRawDangereuse(nomMethode)) {
            return this.creerVulnerabiliteInjectionSQL(
                appel,
                'raw_unsafe_method',
                contexteNoeud,
                contexteAnalyse,
                `Utilisation de ${nomMethode} avec risque d'injection SQL`
            );
        }

        if (appel.arguments.length === 0) {
            return null;
        }

        const premierArgument = appel.arguments[0];
        
        // Vérifier les template literals
        if (t.isTemplateLiteral(premierArgument)) {
            if (this.templateContientExpressionsDangereuses(premierArgument, contexteNoeud)) {
                return this.creerVulnerabiliteInjectionSQL(
                    appel,
                    'template_literal',
                    contexteNoeud,
                    contexteAnalyse,
                    'Utilisation de template literal avec expressions dans une requete SQL'
                );
            }
        }
        
        // Vérifier les concaténations
        if (t.isBinaryExpression(premierArgument) && premierArgument.operator === '+') {
            if (this.concatenationContientEntreeUtilisateur(premierArgument, contexteNoeud)) {
                return this.creerVulnerabiliteInjectionSQL(
                    appel,
                    'concatenation',
                    contexteNoeud,
                    contexteAnalyse,
                    'Concatenation de chaines avec entree utilisateur dans une requete SQL'
                );
            }
        }
        
        // Vérifier les appels de fonctions dangereuses
        if (t.isCallExpression(premierArgument)) {
            const nomFonction = this.obtenirNomMethode(premierArgument.callee);
            if (this.estFonctionDangereuse(nomFonction)) {
                return this.creerVulnerabiliteInjectionSQL(
                    appel,
                    'dangerous_function',
                    contexteNoeud,
                    contexteAnalyse,
                    `Utilisation de fonction dangereuse "${nomFonction}" dans une requête SQL`
                );
            }
        }

        // Variables intermediaires potentiellement taintes
        if (t.isIdentifier(premierArgument) && this.variableEstDangereuse(premierArgument.name, contexteNoeud)) {
            return this.creerVulnerabiliteInjectionSQL(
                appel,
                'identifier_taint',
                contexteNoeud,
                contexteAnalyse,
                `Variable "${premierArgument.name}" potentiellement non securisee utilisee dans une requete SQL`
            );
        }

        return null;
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
            if (this.expressionEstDangereuse(expression, contexteNoeud)) {
                return this.creerVulnerabiliteInjectionSQL(
                    template,
                    'template_expression',
                    contexteNoeud,
                    contexteAnalyse,
                    'Expression non securisee dans un template literal de requete SQL'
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
        if (this.concatenationContientEntreeUtilisateur(expression, contexteNoeud)) {
            return this.creerVulnerabiliteInjectionSQL(
                expression,
                'string_concatenation',
                contexteNoeud,
                contexteAnalyse,
                'Concatenation de chaine avec entree utilisateur dans un contexte SQL'
            );
        }

        return null;
    }

    /**
     * Vérifie si une expression est dangereuse pour l'injection SQL
     */
    private expressionEstDangereuse(expression: t.Node, contexteNoeud: NoeudAvecContexte): boolean {
        // Appel à une fonction du projet qui renvoie une entrée utilisateur : getId(req)
        if (moteurTaintInterFonctions.appelRetourneEntree(expression, contexteNoeud)) {
            return true;
        }

        // Identifiers (variables)
        if (t.isIdentifier(expression)) {
            return this.variableEstDangereuse(expression.name, contexteNoeud);
        }
        
        // Member expressions (obj.prop)
        if (t.isMemberExpression(expression)) {
            const nomComplet = this.obtenirNomCompletMembre(expression);
            return this.variableEstDangereuse(nomComplet, contexteNoeud);
        }
        
        // Call expressions (fonctions)
        if (t.isCallExpression(expression)) {
            const nomFonction = this.obtenirNomMethode(expression.callee);
            return this.estFonctionDangereuse(nomFonction);
        }
        
        // Autres expressions (potentiellement dangereuses)
        return true;
    }

    /**
     * Vérifie si une variable est dangereuse
     */
    private variableEstDangereuse(nomVariable: string, contexteNoeud: NoeudAvecContexte): boolean {
        const nomMinuscule = nomVariable.toLowerCase();

        // Verifier les sources d'entree utilisateur
        for (const source of this.sourcesEntreeUtilisateur) {
            const sourceNorm = source.toLowerCase();
            if (nomMinuscule === sourceNorm
                || nomMinuscule.startsWith(sourceNorm + '.')
                || nomMinuscule.startsWith(sourceNorm + '[')) {
                return true;
            }
        }
        
        // Patterns courants — volontairement stricts pour éviter les faux positifs
        const patternsDangereux = [
            /user(input|data)/i,
            /^(param|input)(s?)$/i,
            /raw(query|sql|input)/i,
            /unvalidated|untrusted|unsafe/i,
            /from_(client|browser|frontend)/i
        ];
        
        for (const pattern of patternsDangereux) {
            if (pattern.test(nomMinuscule)) {
                return true;
            }
        }
        
        // Vérifier dans la portée si la variable vient d'une source dangereuse
        const declaration = contexteNoeud.portee.get(nomVariable);
        if (declaration && t.isVariableDeclarator(declaration)) {
            if (declaration.init) {
                return this.valeurInitialeEstDangereuse(declaration.init, contexteNoeud);
            }
        }
        
        return false;
    }

    /**
     * Vérifie si une valeur initiale est dangereuse
     */
    private valeurInitialeEstDangereuse(valeur: t.Node, contexteNoeud: NoeudAvecContexte): boolean {
        // Appel à une fonction du projet qui renvoie une entrée utilisateur : getId(req)
        if (moteurTaintInterFonctions.appelRetourneEntree(valeur, contexteNoeud)) {
            return true;
        }

        if (t.isTemplateLiteral(valeur)) {
            return this.templateContientExpressionsDangereuses(valeur, contexteNoeud);
        }

        if (t.isBinaryExpression(valeur) && valeur.operator === '+') {
            return this.concatenationContientEntreeUtilisateur(valeur, contexteNoeud);
        }

        if (t.isCallExpression(valeur)) {
            const nomFonction = this.obtenirNomMethode(valeur.callee);
            return this.estFonctionDangereuse(nomFonction);
        }

        if (t.isMemberExpression(valeur)) {
            const nomComplet = this.obtenirNomCompletMembre(valeur);
            return this.variableEstDangereuse(nomComplet, contexteNoeud);
        }

        return false;
    }
    /**
     * Vérifie si une concaténation contient de l'entrée utilisateur
     */
    private concatenationContientEntreeUtilisateur(
        expression: t.BinaryExpression,
        contexteNoeud: NoeudAvecContexte
    ): boolean {
        const analyserCote = (cote: t.Node): boolean => {
            if (t.isStringLiteral(cote)) {
                return false; // String littérale safe
            }
            
            if (t.isIdentifier(cote)) {
                return this.variableEstDangereuse(cote.name, contexteNoeud);
            }
            
            if (t.isMemberExpression(cote)) {
                const nomComplet = this.obtenirNomCompletMembre(cote);
                return this.variableEstDangereuse(nomComplet, contexteNoeud);
            }
            
            if (t.isBinaryExpression(cote) && cote.operator === '+') {
                return this.concatenationContientEntreeUtilisateur(cote, contexteNoeud);
            }
            
            if (t.isTemplateLiteral(cote)) {
                return this.templateContientExpressionsDangereuses(cote, contexteNoeud);
            }
            
            // Par défaut, considérer comme dangereux
            return true;
        };
        
        return analyserCote(expression.left) || analyserCote(expression.right);
    }

    /**
     * Vérifie si un template contient des expressions dangereuses
     */
    private templateContientExpressionsDangereuses(
        template: t.TemplateLiteral,
        contexteNoeud: NoeudAvecContexte
    ): boolean {
        for (const expression of template.expressions) {
            if (this.expressionEstDangereuse(expression, contexteNoeud)) {
                return true;
            }
        }
        return false;
    }

    /**
     * Vérifie si on est dans un contexte SQL
     */
    private estDansContexteSQL(contexteNoeud: NoeudAvecContexte): boolean {
        // Vérifier les parents pour le contexte
        for (const parent of contexteNoeud.parents) {
            if (t.isCallExpression(parent)) {
                const nomMethode = this.obtenirNomMethode(parent.callee);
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
     * Obtient le nom d'une méthode/function
     */
    private obtenirNomMethode(callee: t.Node): string {
        if (t.isIdentifier(callee)) {
            return callee.name;
        }
        
        if (t.isMemberExpression(callee)) {
            if (t.isIdentifier(callee.property)) {
                return callee.property.name;
            }
        }
        
        return '';
    }

    /**
     * Obtient le nom complet d'une expression membre
     */
    private obtenirNomCompletMembre(membre: t.MemberExpression): string {
        const parties: string[] = [];
        
        let noeudCourant: t.Node = membre;
        while (t.isMemberExpression(noeudCourant)) {
            if (t.isIdentifier(noeudCourant.property)) {
                parties.unshift(noeudCourant.property.name);
            }
            noeudCourant = noeudCourant.object;
        }
        
        if (t.isIdentifier(noeudCourant)) {
            parties.unshift(noeudCourant.name);
        }
        
        return parties.join('.');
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
     * Vérifie si une fonction retourne une valeur dangereuse pour SQL
     */
    private estFonctionDangereuse(nomFonction: string): boolean {
        // Seulement les fonctions qui peuvent retourner une entrée utilisateur brute dans un contexte SQL
        const fonctionsDangereuses = ['eval', 'format', 'sprintf', 'vsprintf'];
        return fonctionsDangereuses.includes(nomFonction.toLowerCase());
    }

    /**
     * Crée une vulnérabilité d'injection SQL
     */
    private creerVulnerabiliteInjectionSQL(
        _noeud: t.Node,
        type: string,
        contexteNoeud: NoeudAvecContexte,
        contexteAnalyse: ContexteAnalyse,
        message: string
    ): Vulnerabilite {
        const metadonneesOWASP: MetadonneesOWASP = {
            idOWASP: 'A03:2021',
            categorieOWASP: 'Injection',
            titreOWASP: 'Injection SQL',
            descriptionOWASP: 'Les injections SQL se produisent lorsque des données non fiables sont envoyées à un interpréteur dans le cadre d\'une commande ou d\'une requête. Les données hostiles de l\'attaquant peuvent tromper l\'interpréteur pour qu\'il exécute des commandes non voulues ou accède à des données sans autorisation.',
            impactPotentiel: 'Vol, modification ou suppression de données; exécution de commandes d\'administration; contournement de l\'authentification',
            vecteurAttaque: 'L\'attaquant envoie des données malveillantes dans les paramètres d\'une requête SQL',
            contreMesures: [
                'Utiliser des requêtes paramétrées (Prepared Statements)',
                'Utiliser des procédures stockées',
                'Échapper toutes les entrées utilisateur',
                'Utiliser des ORMs avec paramétrage',
                'Valider et sanitizer toutes les entrées',
                'Privilège minimum pour les comptes de base de données'
            ]
        };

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
            severite: this.severiteParDefaut,
            confidence: 85,
            fichier: contexteAnalyse.fichier,
            ligne: contexteNoeud.position.debut.ligne,
            colonne: contexteNoeud.position.debut.colonne,
            message: message,
            descriptionDetaillee: 'Cette vulnérabilité permet à un attaquant d\'exécuter des commandes SQL arbitraires sur votre base de données.',
            impactSecurite: 'Vol, modification ou suppression de données sensibles; élévation de privilèges; exécution de commandes arbitraires.',
            scenarioAttaque: 'Un attaquant injecte " OR 1=1 --" pour contourner l\'authentification, ou "; DROP TABLE users --" pour supprimer des tables.',
            codeVulnerable,
            metadonneesOWASP: metadonneesOWASP,
            ressources: ressources,
            complexiteExploitation: 'FAIBLE',
            impactMetier: 'ELEVE',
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
                description: 'Remplacer Prisma raw unsafe par API Prisma parametree.',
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
                description: 'Utiliser Sequelize avec where/replacements et sans concatenation.',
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
                description: 'Utiliser QueryBuilder/Repository TypeORM avec parametres nommes.',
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


