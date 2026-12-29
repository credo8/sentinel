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
 * Types de path traversal détectés
 */
type TypePathTraversal =
    | 'concatenation_directe'
    | 'join_non_valide'
    | 'resolve_utilisateur'
    | 'sink_fichier_direct'
    | 'require_dynamique'
    | 'import_dynamique'
    | 'sendfile_express'
    | 'extraction_archive'
    | 'validation_insuffisante'
    | 'dirname_concatenation';

/**
 * Informations sur un sink (point de consommation) de fichier dangereux
 */
interface SinkFichier {
    /** Nom de la méthode */
    nom: string;
    /** Module auquel appartient le sink */
    module: 'fs' | 'path' | 'express' | 'require' | 'import' | 'archive';
    /** Index de l'argument du chemin (0-based) */
    indexArgChemin: number;
    /** Niveau de risque intrinsèque */
    risque: 'critique' | 'eleve' | 'moyen';
    /** Description de l'opération */
    description: string;
}

/**
 * Règle de détection de Path Traversal (Traversée de répertoire)
 *
 * Détecte l'ensemble des patterns permettant à un attaquant de lire ou écrire
 * des fichiers arbitraires sur le système hôte via des séquences `../`.
 *
 * Référence OWASP : A01:2021 – Broken Access Control
 * CWE-22 : Improper Limitation of a Pathname to a Restricted Directory
 */
export class ReglePathTraversal implements RegleSecurite {
    // Identifiants
    id = 'path-traversal';
    nom = 'Path Traversal (Traversée de répertoire)';
    description =
        'Détecte les constructions de chemins de fichiers avec des entrées utilisateur ' +
        'non validées pouvant mener à la lecture/écriture de fichiers arbitraires';

    // Classification
    categorie = 'Injection';
    severiteParDefaut: Severite = 'HAUTE';
    tags = ['path-traversal', 'lfi', 'rfi', 'filesystem', 'owasp-a01', 'cwe-22'];

    // Configuration
    active = true;
    priorite = 88;

    // Métadonnées
    idOWASP = 'A01:2021';
    idCWE = 'CWE-22';
    references = [
        'https://owasp.org/www-community/attacks/Path_Traversal',
        'https://cwe.mitre.org/data/definitions/22.html',
        'https://cheatsheetseries.owasp.org/cheatsheets/File_Upload_Cheat_Sheet.html',
        'https://portswigger.net/web-security/file-path-traversal',
        'https://nodejs.org/api/path.html#pathnormalizepath'
    ];

    // -------------------------------------------------------------------------
    // Sinks : opérations sur fichiers dangereuses
    // -------------------------------------------------------------------------

    private readonly sinksFichiers: SinkFichier[] = [
        // Module fs — lecture
        { nom: 'readFile',        module: 'fs', indexArgChemin: 0, risque: 'critique', description: 'Lecture asynchrone de fichier' },
        { nom: 'readFileSync',    module: 'fs', indexArgChemin: 0, risque: 'critique', description: 'Lecture synchrone de fichier' },
        { nom: 'createReadStream',module: 'fs', indexArgChemin: 0, risque: 'critique', description: 'Flux de lecture de fichier' },
        { nom: 'open',            module: 'fs', indexArgChemin: 0, risque: 'eleve',    description: 'Ouverture de descripteur de fichier' },
        { nom: 'openSync',        module: 'fs', indexArgChemin: 0, risque: 'eleve',    description: 'Ouverture synchrone de fichier' },
        { nom: 'stat',            module: 'fs', indexArgChemin: 0, risque: 'moyen',    description: 'Métadonnées de fichier' },
        { nom: 'statSync',        module: 'fs', indexArgChemin: 0, risque: 'moyen',    description: 'Métadonnées synchrones de fichier' },
        { nom: 'access',          module: 'fs', indexArgChemin: 0, risque: 'moyen',    description: 'Test d\'accès à un fichier' },
        { nom: 'accessSync',      module: 'fs', indexArgChemin: 0, risque: 'moyen',    description: 'Test d\'accès synchrone' },
        // Module fs — écriture
        { nom: 'writeFile',       module: 'fs', indexArgChemin: 0, risque: 'critique', description: 'Écriture asynchrone de fichier' },
        { nom: 'writeFileSync',   module: 'fs', indexArgChemin: 0, risque: 'critique', description: 'Écriture synchrone de fichier' },
        { nom: 'createWriteStream',module:'fs', indexArgChemin: 0, risque: 'critique', description: 'Flux d\'écriture de fichier' },
        { nom: 'appendFile',      module: 'fs', indexArgChemin: 0, risque: 'eleve',    description: 'Ajout asynchrone dans fichier' },
        { nom: 'appendFileSync',  module: 'fs', indexArgChemin: 0, risque: 'eleve',    description: 'Ajout synchrone dans fichier' },
        // Module fs — suppression / déplacement
        { nom: 'unlink',          module: 'fs', indexArgChemin: 0, risque: 'critique', description: 'Suppression asynchrone de fichier' },
        { nom: 'unlinkSync',      module: 'fs', indexArgChemin: 0, risque: 'critique', description: 'Suppression synchrone de fichier' },
        { nom: 'rename',          module: 'fs', indexArgChemin: 0, risque: 'eleve',    description: 'Renommage/déplacement de fichier' },
        { nom: 'renameSync',      module: 'fs', indexArgChemin: 0, risque: 'eleve',    description: 'Renommage synchrone' },
        { nom: 'copyFile',        module: 'fs', indexArgChemin: 0, risque: 'eleve',    description: 'Copie de fichier' },
        { nom: 'copyFileSync',    module: 'fs', indexArgChemin: 0, risque: 'eleve',    description: 'Copie synchrone de fichier' },
        // Répertoires
        { nom: 'readdir',         module: 'fs', indexArgChemin: 0, risque: 'moyen',    description: 'Listage de répertoire' },
        { nom: 'readdirSync',     module: 'fs', indexArgChemin: 0, risque: 'moyen',    description: 'Listage synchrone de répertoire' },
        { nom: 'mkdir',           module: 'fs', indexArgChemin: 0, risque: 'moyen',    description: 'Création de répertoire' },
        { nom: 'mkdirSync',       module: 'fs', indexArgChemin: 0, risque: 'moyen',    description: 'Création synchrone de répertoire' },
        { nom: 'rmdir',           module: 'fs', indexArgChemin: 0, risque: 'eleve',    description: 'Suppression de répertoire' },
        { nom: 'rmdirSync',       module: 'fs', indexArgChemin: 0, risque: 'eleve',    description: 'Suppression synchrone de répertoire' },
        // Express
        { nom: 'sendFile',        module: 'express', indexArgChemin: 0, risque: 'critique', description: 'Envoi de fichier via Express' },
        { nom: 'download',        module: 'express', indexArgChemin: 0, risque: 'critique', description: 'Téléchargement via Express' },
        { nom: 'render',          module: 'express', indexArgChemin: 0, risque: 'moyen',    description: 'Rendu de template via Express' }
    ];

    /** Méthodes path.* pouvant être dangereuses selon les arguments */
    private readonly methodesPath = ['join', 'resolve'];

    /** Méthodes de validation insuffisante détectées */
    private readonly validationsInsuffisantes = [
        'includes', 'indexOf', 'startsWith', 'endsWith', 'match', 'test'
    ];

    // -------------------------------------------------------------------------
    // Sources d'entrée utilisateur contrôlables
    // -------------------------------------------------------------------------

    /** Sources d'entrée HTTP (Express, Fastify, Koa, NestJS) */
    private readonly sourcesRequete = [
        'req.params', 'req.query', 'req.body', 'req.headers', 'req.cookies',
        'request.params', 'request.query', 'request.body', 'request.headers',
        'ctx.params', 'ctx.query', 'ctx.request.body', 'ctx.headers',
        'event.body', 'event.pathParameters', 'event.queryStringParameters'
    ];

    /** Sources CLI et environnement */
    private readonly sourcesCLI = [
        'process.argv'
    ];

    /** Noms de variables heuristiques indiquant une entrée utilisateur */
    private readonly nomsVariablesSuspects = [
        /^(file|path|filepath|filename|dir|directory|folder)s?$/i,
        /^(input|userInput|clientInput|rawPath|rawFile)s?$/i,
        /^(param|query|body|request|route|url)s?$/i,
        /^(upload|asset|resource|page|view|template)s?$/i
    ];

    // -------------------------------------------------------------------------
    // Méthode principale d'analyse
    // -------------------------------------------------------------------------

    analyser(noeud: any, contexteNoeud: NoeudAvecContexte, contexteAnalyse: ContexteAnalyse): Vulnerabilite[] {
        const vulns: Vulnerabilite[] = [];

        if (t.isCallExpression(noeud)) {
            vulns.push(...this.analyserAppelFonction(noeud, contexteNoeud, contexteAnalyse));
        }

        if (t.isBinaryExpression(noeud) && noeud.operator === '+') {
            const vuln = this.analyserConcatenationChemin(noeud, contexteNoeud, contexteAnalyse);
            if (vuln) { vulns.push(vuln); }
        }

        if (t.isTemplateLiteral(noeud)) {
            const vuln = this.analyserTemplateLiteralChemin(noeud, contexteNoeud, contexteAnalyse);
            if (vuln) { vulns.push(vuln); }
        }

        return vulns;
    }

    // -------------------------------------------------------------------------
    // Analyse des appels de fonctions
    // -------------------------------------------------------------------------

    private analyserAppelFonction(
        appel: t.CallExpression,
        contexteNoeud: NoeudAvecContexte,
        contexteAnalyse: ContexteAnalyse
    ): Vulnerabilite[] {
        const vulns: Vulnerabilite[] = [];
        const nomMethode = this.obtenirNomMethode(appel.callee);
        const nomComplet = this.obtenirNomComplet(appel.callee);

        // --- require() dynamique ---
        if (nomMethode === 'require' && appel.arguments.length > 0) {
            const arg = appel.arguments[0];
            if (!t.isSpreadElement(arg) && !t.isArgumentPlaceholder(arg)) {
                if (!t.isStringLiteral(arg) && this.expressionEstEntreeUtilisateur(arg, contexteNoeud)) {
                    vulns.push(this.creerVulnerabilite(
                        appel, 'require_dynamique',
                        'require() avec un chemin contrôlé par l\'utilisateur — chargement de module arbitraire possible',
                        'CRITIQUE', 95, contexteNoeud, contexteAnalyse
                    ));
                    return vulns;
                }
            }
        }

        // --- import() dynamique ---
        if (t.isCallExpression(appel) && t.isImport(appel.callee)) {
            const arg = appel.arguments[0];
            if (arg && !t.isSpreadElement(arg) && !t.isArgumentPlaceholder(arg)) {
                if (!t.isStringLiteral(arg) && this.expressionEstEntreeUtilisateur(arg, contexteNoeud)) {
                    vulns.push(this.creerVulnerabilite(
                        appel, 'import_dynamique',
                        'import() dynamique avec un chemin contrôlé par l\'utilisateur',
                        'CRITIQUE', 90, contexteNoeud, contexteAnalyse
                    ));
                    return vulns;
                }
            }
        }

        // --- path.join() / path.resolve() ---
        if (this.methodesPath.includes(nomMethode)) {
            const vuln = this.analyserMethodePath(appel, nomMethode, contexteNoeud, contexteAnalyse);
            if (vuln) { vulns.push(vuln); }
            return vulns;
        }

        // --- Sinks fs.*, express.sendFile, etc. ---
        const sink = this.trouverSink(nomMethode);
        if (sink) {
            const vuln = this.analyserSinkFichier(appel, sink, nomComplet, contexteNoeud, contexteAnalyse);
            if (vuln) { vulns.push(vuln); }
        }

        // --- Validation insuffisante avec .includes('../') ---
        if (this.validationsInsuffisantes.includes(nomMethode)) {
            const vuln = this.analyserValidationInsuffisante(appel, nomMethode, contexteNoeud, contexteAnalyse);
            if (vuln) { vulns.push(vuln); }
        }

        return vulns;
    }

    // -------------------------------------------------------------------------
    // path.join() / path.resolve() avec entrée utilisateur
    // -------------------------------------------------------------------------

    private analyserMethodePath(
        appel: t.CallExpression,
        nomMethode: string,
        contexteNoeud: NoeudAvecContexte,
        contexteAnalyse: ContexteAnalyse
    ): Vulnerabilite | null {
        // Chercher un argument contrôlé par l'utilisateur dans la liste
        const argsDangereux = appel.arguments.filter((arg): arg is t.Expression => {
            if (t.isSpreadElement(arg) || t.isArgumentPlaceholder(arg)) { return false; }
            return this.expressionEstEntreeUtilisateur(arg, contexteNoeud);
        });

        if (argsDangereux.length === 0) { return null; }

        // path.resolve avec entrée utilisateur directe : critique
        if (nomMethode === 'resolve') {
            // Si le premier argument (et unique) vient de l'utilisateur → critique
            const premierArg = appel.arguments[0];
            if (!t.isSpreadElement(premierArg) && !t.isArgumentPlaceholder(premierArg) &&
                this.expressionEstEntreeUtilisateur(premierArg, contexteNoeud)) {
                return this.creerVulnerabilite(
                    appel, 'resolve_utilisateur',
                    'path.resolve() avec une entrée utilisateur directe — chemin absolu arbitraire possible',
                    'HAUTE', 90, contexteNoeud, contexteAnalyse
                );
            }
        }

        // path.join sans vérification que le résultat reste dans le répertoire de base
        return this.creerVulnerabilite(
            appel, 'join_non_valide',
            `path.${nomMethode}() avec une entrée utilisateur non validée — ` +
            'séquences ../ possibles sans vérification du répertoire racine',
            'HAUTE', 85, contexteNoeud, contexteAnalyse
        );
    }

    // -------------------------------------------------------------------------
    // Sinks de fichiers (fs.readFile, fs.writeFile, res.sendFile, etc.)
    // -------------------------------------------------------------------------

    private analyserSinkFichier(
        appel: t.CallExpression,
        sink: SinkFichier,
        nomComplet: string,
        contexteNoeud: NoeudAvecContexte,
        contexteAnalyse: ContexteAnalyse
    ): Vulnerabilite | null {
        const argChemin = appel.arguments[sink.indexArgChemin];
        if (!argChemin || t.isSpreadElement(argChemin) || t.isArgumentPlaceholder(argChemin)) {
            return null;
        }

        // Chemin statique → pas vulnérable
        if (t.isStringLiteral(argChemin)) { return null; }

        if (!this.expressionEstEntreeUtilisateur(argChemin, contexteNoeud)) { return null; }

        const severite: Severite = sink.risque === 'critique' ? 'CRITIQUE' : 'HAUTE';
        const confidence = sink.risque === 'critique' ? 92 : 80;

        const type: TypePathTraversal = sink.module === 'express' ? 'sendfile_express' : 'sink_fichier_direct';

        return this.creerVulnerabilite(
            appel, type,
            `${sink.description} (${nomComplet}) avec un chemin contrôlé par l\'utilisateur — ` +
            'traversée de répertoire et accès à des fichiers sensibles possible',
            severite, confidence, contexteNoeud, contexteAnalyse
        );
    }

    // -------------------------------------------------------------------------
    // Concaténation de chemin : baseDir + '/' + userInput
    // -------------------------------------------------------------------------

    private analyserConcatenationChemin(
        expression: t.BinaryExpression,
        contexteNoeud: NoeudAvecContexte,
        contexteAnalyse: ContexteAnalyse
    ): Vulnerabilite | null {
        // Vérifier que la concaténation ressemble à une construction de chemin
        if (!this.ressembleACheminConcatene(expression)) { return null; }

        // Vérifier qu'au moins un opérande vient de l'utilisateur
        if (!this.concatenationContientEntreeUtilisateur(expression, contexteNoeud)) { return null; }

        return this.creerVulnerabilite(
            expression, 'concatenation_directe',
            'Concaténation de chaîne pour construire un chemin de fichier avec une entrée utilisateur — ' +
            'utiliser path.join() avec vérification du répertoire de base',
            'HAUTE', 82, contexteNoeud, contexteAnalyse
        );
    }

    private ressembleACheminConcatene(expr: t.BinaryExpression): boolean {
        const contientSeparateurOuDir = (n: t.Node): boolean => {
            if (t.isStringLiteral(n)) {
                return /[\/\\]|__dirname|__filename|uploads|public|static|tmp|var|files/i.test(n.value);
            }
            if (t.isIdentifier(n)) {
                return /^(baseDir|rootDir|uploadDir|staticDir|publicDir|__dirname|dir|folder)$/i.test(n.name);
            }
            if (t.isMemberExpression(n)) {
                const nom = this.obtenirNomComplet(n);
                return /dirname|basedir|rootdir/i.test(nom);
            }
            if (t.isBinaryExpression(n) && n.operator === '+') {
                return contientSeparateurOuDir(n.left) || contientSeparateurOuDir(n.right);
            }
            return false;
        };
        return contientSeparateurOuDir(expr.left) || contientSeparateurOuDir(expr.right);
    }

    private concatenationContientEntreeUtilisateur(
        expr: t.BinaryExpression,
        contexteNoeud: NoeudAvecContexte
    ): boolean {
        const verifier = (n: t.Node): boolean => {
            if (t.isBinaryExpression(n) && n.operator === '+') {
                return verifier(n.left) || verifier(n.right);
            }
            return this.expressionEstEntreeUtilisateur(n, contexteNoeud);
        };
        return verifier(expr.left) || verifier(expr.right);
    }

    // -------------------------------------------------------------------------
    // Template literal : `${baseDir}/${userInput}`
    // -------------------------------------------------------------------------

    private analyserTemplateLiteralChemin(
        template: t.TemplateLiteral,
        contexteNoeud: NoeudAvecContexte,
        contexteAnalyse: ContexteAnalyse
    ): Vulnerabilite | null {
        if (template.expressions.length === 0) { return null; }

        // Vérifier que les parties fixes ressemblent à un chemin
        const partiesFixesChemins = template.quasis.some(q =>
            /[\/\\]|uploads|files|public|static|tmp/i.test(q.value.raw)
        );
        if (!partiesFixesChemins) { return null; }

        // Vérifier qu'au moins une expression provient de l'utilisateur
        const expressionDangereuse = template.expressions.some(expr =>
            t.isExpression(expr) && this.expressionEstEntreeUtilisateur(expr, contexteNoeud)
        );
        if (!expressionDangereuse) { return null; }

        // Vérifier si on est dans un contexte de sink de fichier (parent)
        const dansContexteSink = contexteNoeud.parents.some(parent => {
            if (t.isCallExpression(parent)) {
                const nom = this.obtenirNomMethode(parent.callee);
                return this.trouverSink(nom) !== null || this.methodesPath.includes(nom);
            }
            return false;
        });

        if (!dansContexteSink) { return null; }

        return this.creerVulnerabilite(
            template, 'concatenation_directe',
            'Template literal utilisé pour construire un chemin de fichier avec une entrée utilisateur — ' +
            'vérifier que le chemin résolu reste dans le répertoire autorisé',
            'HAUTE', 80, contexteNoeud, contexteAnalyse
        );
    }

    // -------------------------------------------------------------------------
    // Validation insuffisante : if (path.includes('../')) → bypass possible
    // -------------------------------------------------------------------------

    private analyserValidationInsuffisante(
        appel: t.CallExpression,
        nomMethode: string,
        contexteNoeud: NoeudAvecContexte,
        contexteAnalyse: ContexteAnalyse
    ): Vulnerabilite | null {
        // Détecter les patterns comme : userPath.includes('../') ou userPath.indexOf('../') !== -1
        if (!t.isMemberExpression(appel.callee)) { return null; }

        const objetExpression = appel.callee.object;
        if (!this.expressionEstEntreeUtilisateur(objetExpression, contexteNoeud)) { return null; }

        // Vérifier que l'argument est un pattern de traversal
        const arg = appel.arguments[0];
        if (!arg || t.isSpreadElement(arg) || t.isArgumentPlaceholder(arg)) { return null; }
        if (!t.isStringLiteral(arg)) { return null; }

        const valeurArg = arg.value;
        if (!/(\.\.\/|\.\.\\|\.\.%2[Ff])/.test(valeurArg)) { return null; }

        return this.creerVulnerabilite(
            appel, 'validation_insuffisante',
            `Validation de traversal insuffisante via .${nomMethode}('../') — ` +
            'contournable par encodage URL (%2F), doubles encodages, ou chemins Windows (..\\)',
            'MOYENNE', 75, contexteNoeud, contexteAnalyse
        );
    }

    // -------------------------------------------------------------------------
    // Détection des entrées utilisateur contrôlables
    // -------------------------------------------------------------------------

    private expressionEstEntreeUtilisateur(
        expr: t.Node,
        contexteNoeud: NoeudAvecContexte
    ): boolean {
        // Appel à une fonction du projet qui renvoie une entrée utilisateur : getId(req)
        if (moteurTaintInterFonctions.appelRetourneEntree(expr, contexteNoeud)) {
            return true;
        }

        // Littéral statique → jamais dangereux
        if (t.isStringLiteral(expr) || t.isNumericLiteral(expr) ||
            t.isBooleanLiteral(expr) || t.isNullLiteral(expr)) {
            return false;
        }

        // TypeScript : assertions de type (expr as Type) et (<Type>expr)
        // Le cast ne neutralise pas le taint — analyser l'expression interne
        if (t.isTSAsExpression(expr) || t.isTSTypeAssertion(expr)) {
            return this.expressionEstEntreeUtilisateur(
                (expr as t.TSAsExpression | t.TSTypeAssertion).expression,
                contexteNoeud
            );
        }

        // TypeScript : opérateur non-null (expr!) — idem
        if (t.isTSNonNullExpression(expr)) {
            return this.expressionEstEntreeUtilisateur(expr.expression, contexteNoeud);
        }

        // Accès member : req.params.id, req.query.file, req.body.path, event.pathParameters.key
        if (t.isMemberExpression(expr)) {
            const nomComplet = this.obtenirNomComplet(expr);
            if (this.sourcesRequete.some(s => nomComplet.startsWith(s))) { return true; }
            if (this.sourcesCLI.some(s => nomComplet.startsWith(s))) { return true; }
            // __dirname seul n'est pas dangereux, mais __dirname + userInput l'est
            if (/^__dirname/.test(nomComplet)) { return false; }
        }

        // Identifiant : variable précédemment assignée depuis req.* ou heuristique
        if (t.isIdentifier(expr)) {
            const nom = expr.name;
            // Vérifier dans la portée
            const declaration = contexteNoeud.portee.get(nom);
            if (declaration && t.isVariableDeclarator(declaration) && declaration.init) {
                const init = declaration.init;
                if (t.isCallExpression(init)) {
                    const nomInit = this.obtenirNomMethode(init.callee);
                    // Déjà sanitisé par path.basename() directement → toujours sûr
                    if (nomInit === 'basename') { return false; }
                    // path.resolve(baseDir, path.basename(input)) ou
                    // path.join(baseDir, path.basename(input)) → basename neutralise le traversal
                    if (['resolve', 'join'].includes(nomInit)) {
                        const argSecurise = init.arguments.some(arg =>
                            !t.isSpreadElement(arg) && !t.isArgumentPlaceholder(arg) &&
                            t.isCallExpression(arg) && this.obtenirNomMethode(arg.callee) === 'basename'
                        );
                        if (argSecurise) { return false; }
                    }
                }
                // Si la récursion détecte du taint → retourner immédiatement
                if (this.expressionEstEntreeUtilisateur(init, contexteNoeud)) { return true; }
                // Déclaration trouvée et analysée sûre. Ne pas appliquer l'heuristique sur
                // le nom si l'init est un appel de fonction (CallExpression) ou un accès
                // membre — ces cas sont couverts par la récursion. Appliquer l'heuristique
                // uniquement pour les LogicalExpression/BinaryExpression qui ne sont pas
                // traversés et peuvent cacher un taint (ex: invoiceId || '').
                if (!t.isLogicalExpression(init) && !t.isBinaryExpression(init) && !t.isIdentifier(init)) {
                    return false;
                }
            }
            // Heuristique sur le nom : utilisée quand (a) aucune déclaration en portée,
            // ou (b) la déclaration contient une expression non traversée (LogicalExpression).
            return this.nomsVariablesSuspects.some(pattern => pattern.test(nom));
        }

        // Template literal avec expressions
        if (t.isTemplateLiteral(expr)) {
            return expr.expressions.some(e =>
                t.isExpression(e) && this.expressionEstEntreeUtilisateur(e, contexteNoeud)
            );
        }

        // Concaténation
        if (t.isBinaryExpression(expr) && expr.operator === '+') {
            return this.expressionEstEntreeUtilisateur(expr.left, contexteNoeud) ||
                   this.expressionEstEntreeUtilisateur(expr.right, contexteNoeud);
        }

        // Appel de fonction retournant potentiellement une entrée utilisateur
        if (t.isCallExpression(expr)) {
            const nomAppel = this.obtenirNomMethode(expr.callee);
            // path.basename() supprime tous les composants de répertoire → toujours sûr
            if (nomAppel === 'basename') { return false; }
            const appelsDangereux = ['getUserInput', 'getParam', 'getQuery', 'getBody', 'readInput'];
            if (appelsDangereux.some(a => nomAppel.toLowerCase().includes(a.toLowerCase()))) {
                return true;
            }
            // Appel avec arguments dangereux (ex: path.join(baseDir, userInput))
            return expr.arguments.some(arg =>
                !t.isSpreadElement(arg) && !t.isArgumentPlaceholder(arg) &&
                this.expressionEstEntreeUtilisateur(arg, contexteNoeud)
            );
        }

        return false;
    }

    // -------------------------------------------------------------------------
    // Création de vulnérabilité
    // -------------------------------------------------------------------------

    private creerVulnerabilite(
        _noeud: t.Node,
        type: TypePathTraversal,
        message: string,
        severite: Severite,
        confidence: number,
        contexteNoeud: NoeudAvecContexte,
        contexteAnalyse: ContexteAnalyse
    ): Vulnerabilite {
        const metadonneesOWASP: MetadonneesOWASP = {
            idOWASP: 'A01:2021',
            categorieOWASP: 'Broken Access Control',
            titreOWASP: 'Path Traversal / Directory Traversal',
            descriptionOWASP:
                'Une traversée de répertoire permet à un attaquant d\'accéder à des fichiers ' +
                'situés hors du répertoire prévu en manipulant des chemins avec des séquences "../". ' +
                'Cela peut exposer des fichiers de configuration, des clés privées ou des données sensibles.',
            impactPotentiel:
                'Lecture de fichiers sensibles (/etc/passwd, .env, clés privées), ' +
                'écriture arbitraire (déploiement de webshells, modification de configuration), ' +
                'exécution de code à distance via des modules chargés dynamiquement.',
            vecteurAttaque:
                'L\'attaquant forge un nom de fichier ou chemin contenant "../" (ou ses variantes encodées ' +
                '%2F, %252F, ....//.../) pour sortir du répertoire autorisé.',
            contreMesures: [
                'Utiliser path.basename() pour extraire uniquement le nom de fichier sans chemin',
                'Résoudre le chemin avec path.resolve() et vérifier qu\'il commence par le répertoire de base',
                'Utiliser une liste blanche (whitelist) de fichiers ou répertoires autorisés',
                'Ne jamais concaténer directement des entrées utilisateur avec des chemins de fichier',
                'Normaliser les chemins et rejeter ceux contenant des séquences de traversal'
            ]
        };

        const ressources: RessourceApprentissage[] = [
            {
                titre: 'OWASP Path Traversal',
                url: 'https://owasp.org/www-community/attacks/Path_Traversal',
                type: 'documentation'
            },
            {
                titre: 'PortSwigger - File Path Traversal',
                url: 'https://portswigger.net/web-security/file-path-traversal',
                type: 'tutoriel'
            },
            {
                titre: 'CWE-22 - Improper Limitation of a Pathname',
                url: 'https://cwe.mitre.org/data/definitions/22.html',
                type: 'documentation'
            }
        ];

        const codeVulnerable = this.extraireCodeLigne(contexteAnalyse.contenu, contexteNoeud.position.debut.ligne);

        const vuln = creerVulnerabilite({
            idRegle: this.id,
            nom: `Path Traversal — ${this.obtenirNomType(type)}`,
            categorie: this.categorie,
            severite,
            confidence,
            fichier: contexteAnalyse.fichier,
            ligne: contexteNoeud.position.debut.ligne,
            colonne: contexteNoeud.position.debut.colonne,
            message,
            descriptionDetaillee: this.obtenirDescriptionDetaillee(type),
            impactSecurite:
                'Lecture ou écriture de fichiers arbitraires sur le serveur, ' +
                'potentiellement des fichiers de configuration, des clés privées ou des données utilisateurs.',
            scenarioAttaque: this.obtenirScenarioAttaque(type),
            codeVulnerable,
            metadonneesOWASP,
            ressources,
            complexiteExploitation: 'FAIBLE',
            impactMetier: 'ELEVE',
            cvssScore: severite === 'CRITIQUE' ? 9.1 : 7.5
        });

        vuln.correction = this.genererCorrection(vuln) ?? undefined;
        vuln.correctionsAlternatives = this.genererCorrectionsAlternatives(type);

        return vuln;
    }

    // -------------------------------------------------------------------------
    // Génération des corrections
    // -------------------------------------------------------------------------

    genererCorrection(_vulnerabilite: Vulnerabilite, _proprieteDangereuse?: any): Correction | null {
        return {
            description: 'Valider et normaliser le chemin — vérifier qu\'il reste dans le répertoire autorisé',
            code: [
                `import path from 'path';`,
                ``,
                `const REPERTOIRE_BASE = path.resolve('/var/app/uploads');`,
                ``,
                `function verifierChemin(entreeUtilisateur: string): string {`,
                `  const nomFichierSûr = path.basename(entreeUtilisateur);`,
                ``,
                `  const cheminResolu = path.resolve(REPERTOIRE_BASE, nomFichierSûr);`,
                ``,
                `  if (!cheminResolu.startsWith(REPERTOIRE_BASE + path.sep)) {`,
                `    throw new Error('Accès refusé : traversée de répertoire détectée');`,
                `  }`,
                ``,
                `  return cheminResolu;`,
                `}`,
                ``,
                `const cheminSûr = verifierChemin(req.params.filename);`,
                `const contenu = fs.readFileSync(cheminSûr, 'utf8');`
            ].join('\n'),
            type: 'remplacement'
        };
    }

    private genererCorrectionsAlternatives(type: TypePathTraversal): Correction[] {
        const alternatives: Correction[] = [];

        // Alternative 1 : Whitelist de fichiers/chemins autorisés (universel)
        alternatives.push({
            description: 'Utiliser un mapping explicite fichier→chemin réel — jamais construire un chemin depuis l\'entrée',
            code: [
                `import path from 'path';`,
                ``,
                `const DOCUMENTS_AUTORISES: Record<string, string> = {`,
                `  'conditions-utilisation': '/var/app/docs/cgu.pdf',`,
                `  'politique-confidentialite': '/var/app/docs/rgpd.pdf',`,
                `  'guide-utilisateur': '/var/app/docs/guide.pdf'`,
                `};`,
                ``,
                `function obtenirDocument(cle: string): string {`,
                `  const chemin = DOCUMENTS_AUTORISES[cle];`,
                `  if (!chemin) throw new Error('Document non trouvé');`,
                `  return chemin;`,
                `}`,
                ``,
                `const fichiers = await fs.readdir(BASE_DIR);`,
                `const mappingDynamique = Object.fromEntries(`,
                `  fichiers.map(f => [encodeURIComponent(f), path.join(BASE_DIR, f)])`,
                `);`
            ].join('\n'),
            type: 'remplacement'
        });

        // Alternative 2 : Validation stricte avec realpath
        alternatives.push({
            description: 'Valider le chemin résolu avec fs.realpath() — détecte les symlinks malicieux',
            code: [
                `import path from 'path';`,
                `import fs from 'fs/promises';`,
                ``,
                `const REPERTOIRE_BASE = path.resolve('/var/app/uploads');`,
                ``,
                `async function validerCheminSûr(entreeUtilisateur: string): Promise<string> {`,
                `  // 1. Construire le chemin candidat`,
                `  const candidat = path.join(REPERTOIRE_BASE, entreeUtilisateur);`,
                ``,
                `  // 2. Résoudre les symlinks ET normaliser les ../`,
                `  let reel: string;`,
                `  try {`,
                `    reel = await fs.realpath(candidat);`,
                `  } catch {`,
                `    throw new Error('Fichier inexistant ou inaccessible');`,
                `  }`,
                ``,
                `  // 3. Vérifier que le chemin résolu reste dans le répertoire autorisé`,
                `  if (!reel.startsWith(REPERTOIRE_BASE + path.sep)) {`,
                `    throw new Error('Traversée de répertoire détectée');`,
                `  }`,
                ``,
                `  // 4. Vérifier l'extension`,
                `  const EXTENSIONS_AUTORISEES = new Set(['.pdf', '.png', '.jpg', '.txt']);`,
                `  if (!EXTENSIONS_AUTORISEES.has(path.extname(reel).toLowerCase())) {`,
                `    throw new Error('Type de fichier non autorisé');`,
                `  }`,
                ``,
                `  return reel; // chemin sûr et validé`,
                `}`
            ].join('\n'),
            type: 'remplacement'
        });

        // Alternative 3 : require/import dynamique — registre de modules
        if (type === 'require_dynamique' || type === 'import_dynamique') {
            alternatives.push({
                description: 'Pour require/import dynamique : registre de modules autorisés avec import() statique',
                code: [
                    `const PLUGINS_AUTORISES: Record<string, () => Promise<{ default: unknown }>> = {`,
                    `  'analytics': () => import('./plugins/analytics'),`,
                    `  'export-pdf': () => import('./plugins/export-pdf'),`,
                    `  'notification': () => import('./plugins/notification')`,
                    `};`,
                    ``,
                    `async function chargerPlugin(nom: string) {`,
                    `  const charger = PLUGINS_AUTORISES[nom];`,
                    `  if (!charger) {`,
                    `    throw new Error(\`Plugin non autorisé : \${nom}\`);`,
                    `  }`,
                    `  const module = await charger();`,
                    `  return module.default;`,
                    `}`,
                    ``,
                    `const plugin = await chargerPlugin(req.query.plugin as string);`
                ].join('\n'),
                type: 'remplacement'
            });
        }

        // Alternative 4 : Express sendFile avec root
        if (type === 'sendfile_express') {
            alternatives.push({
                description: 'Express res.sendFile() : utiliser l\'option root pour confiner au répertoire',
                code: [
                    `import path from 'path';`,
                    `import express from 'express';`,
                    ``,
                    `const DOSSIER_PUBLIC = path.resolve('/var/app/public');`,
                    `const EXTENSIONS_OK = new Set(['.pdf', '.png', '.jpg', '.gif', '.txt']);`,
                    ``,
                    `app.get('/fichiers/:nom', (req, res) => {`,
                    `  // basename() supprime toute traversée de répertoire`,
                    `  const nomSûr = path.basename(req.params.nom);`,
                    ``,
                    `  if (!EXTENSIONS_OK.has(path.extname(nomSûr).toLowerCase())) {`,
                    `    return res.status(400).json({ error: 'Type de fichier refusé' });`,
                    `  }`,
                    ``,
                    `  res.sendFile(nomSûr, { root: DOSSIER_PUBLIC }, (err) => {`,
                    `    if (err) res.status(404).json({ error: 'Fichier introuvable' });`,
                    `  });`,
                    `});`,
                    ``,
                    `app.use('/public', express.static(DOSSIER_PUBLIC, {`,
                    `  dotfiles: 'deny',`,
                    `  index: false,`,
                    `  extensions: ['pdf', 'png', 'txt']`,
                    `}));`
                ].join('\n'),
                type: 'remplacement'
            });
        }

        // Alternative 5 : Extraction d'archive sécurisée
        if (type === 'extraction_archive') {
            alternatives.push({
                description: 'Extraction d\'archive : valider chaque entrée avant extraction pour éviter le Zip Slip',
                code: [
                    `import path from 'path';`,
                    `import fs from 'fs/promises';`,
                    `import AdmZip from 'adm-zip'; // npm install adm-zip`,
                    ``,
                    `const DESTINATION = path.resolve('/var/app/uploads/extractions');`,
                    `const TAILLE_MAX_TOTALE = 100 * 1024 * 1024; // 100 Mo max (anti-zip bomb)`,
                    `const ENTREES_MAX = 1000;`,
                    ``,
                    `async function extraireZipSûr(cheminZip: string): Promise<void> {`,
                    `  const zip = new AdmZip(cheminZip);`,
                    `  const entrees = zip.getEntries();`,
                    ``,
                    `  if (entrees.length > ENTREES_MAX) throw new Error('Archive trop volumineuse');`,
                    ``,
                    `  let tailleTotal = 0;`,
                    `  for (const entree of entrees) {`,
                    `    const cheminCible = path.resolve(DESTINATION, entree.entryName);`,
                    ``,
                    `    if (!cheminCible.startsWith(DESTINATION + path.sep)) {`,
                    `      throw new Error(\`Zip Slip détecté : \${entree.entryName}\`);`,
                    `    }`,
                    ``,
                    `    tailleTotal += entree.header.size;`,
                    `    if (tailleTotal > TAILLE_MAX_TOTALE) throw new Error('Archive trop grande décompressée');`,
                    ``,
                    `    // Extraire l'entrée validée`,
                    `    if (!entree.isDirectory) {`,
                    `      await fs.mkdir(path.dirname(cheminCible), { recursive: true });`,
                    `      await fs.writeFile(cheminCible, entree.getData());`,
                    `    }`,
                    `  }`,
                    `}`
                ].join('\n'),
                type: 'remplacement'
            });
        }

        // Alternative 6 : __dirname + validation
        if (type === 'dirname_concatenation') {
            alternatives.push({
                description: '__dirname/import.meta.url : construire des chemins avec path.join() et valider le résultat',
                code: [
                    `import path from 'path';`,
                    `import { fileURLToPath } from 'url';`,
                    ``,
                    `const __filename = fileURLToPath(import.meta.url);`,
                    `const __dirname = path.dirname(__filename);`,
                    ``,
                    `const TEMPLATES_DIR = path.resolve(__dirname, '..', 'templates');`,
                    ``,
                    `function chargerTemplate(nom: string): string {`,
                    `  const nomSûr = path.basename(nom);`,
                    ``,
                    `  if (!/^[a-zA-Z0-9_-]+\.(hbs|html)$/.test(nomSûr)) {`,
                    `    throw new Error('Nom de template invalide');`,
                    `  }`,
                    ``,
                    `  const cheminFinal = path.resolve(TEMPLATES_DIR, nomSûr);`,
                    `  if (!cheminFinal.startsWith(TEMPLATES_DIR + path.sep)) {`,
                    `    throw new Error('Traversée de répertoire détectée');`,
                    `  }`,
                    ``,
                    `  return require('fs').readFileSync(cheminFinal, 'utf8');`,
                    `}`
                ].join('\n'),
                type: 'remplacement'
            });
        }

        return alternatives;
    }

    // -------------------------------------------------------------------------
    // Utilitaires
    // -------------------------------------------------------------------------

    private obtenirNomMethode(callee: t.Node): string {
        if (t.isIdentifier(callee)) { return callee.name; }
        if (t.isMemberExpression(callee) && t.isIdentifier(callee.property)) {
            return callee.property.name;
        }
        return '';
    }

    private obtenirNomComplet(noeud: t.Node): string {
        if (t.isIdentifier(noeud)) { return noeud.name; }
        if (t.isMemberExpression(noeud)) {
            const parties: string[] = [];
            let courant: t.Node = noeud;
            while (t.isMemberExpression(courant)) {
                if (t.isIdentifier(courant.property)) {
                    parties.unshift(courant.property.name);
                }
                courant = courant.object;
            }
            if (t.isIdentifier(courant)) { parties.unshift(courant.name); }
            return parties.join('.');
        }
        return '';
    }

    private trouverSink(nomMethode: string): SinkFichier | null {
        return this.sinksFichiers.find(s => s.nom === nomMethode) ?? null;
    }

    private extraireCodeLigne(contenu: string, ligne: number): string {
        return contenu.split('\n')[ligne - 1]?.trim() ?? '';
    }

    private obtenirNomType(type: TypePathTraversal): string {
        const noms: Record<TypePathTraversal, string> = {
            concatenation_directe: 'Concaténation directe de chemin',
            join_non_valide: 'path.join() sans validation',
            resolve_utilisateur: 'path.resolve() avec entrée utilisateur',
            sink_fichier_direct: 'Sink de fichier avec entrée directe',
            require_dynamique: 'require() dynamique',
            import_dynamique: 'import() dynamique',
            sendfile_express: 'Express sendFile() non sécurisé',
            extraction_archive: 'Extraction d\'archive non sécurisée',
            validation_insuffisante: 'Validation de traversal insuffisante',
            dirname_concatenation: 'Concaténation avec __dirname'
        };
        return noms[type] ?? type;
    }

    private obtenirDescriptionDetaillee(type: TypePathTraversal): string {
        switch (type) {
            case 'concatenation_directe':
                return 'Une concaténation de chaîne construit un chemin de fichier en incluant directement ' +
                    'une entrée utilisateur sans normalisation ni validation du résultat. ' +
                    'Un attaquant peut inclure des séquences "../" pour remonter dans l\'arborescence.';
            case 'join_non_valide':
                return 'path.join() est utilisé avec une entrée utilisateur sans vérifier que le chemin ' +
                    'résultant reste dans le répertoire de base autorisé. path.join() normalise les chemins ' +
                    'mais ne protège pas contre la traversée si aucune vérification n\'est faite après.';
            case 'resolve_utilisateur':
                return 'path.resolve() avec une entrée utilisateur peut retourner n\'importe quel chemin ' +
                    'absolu du système si l\'entrée commence par "/" ou contient des séquences "../".';
            case 'sink_fichier_direct':
                return 'Une opération sur le système de fichiers (lecture, écriture, suppression) reçoit ' +
                    'directement une entrée utilisateur comme chemin sans validation préalable.';
            case 'require_dynamique':
                return 'require() avec un chemin contrôlé par l\'utilisateur permet le chargement ' +
                    'de modules arbitraires, potentiellement malveillants ou contenant du code sensible.';
            case 'import_dynamique':
                return 'import() dynamique avec un chemin utilisateur expose la même surface d\'attaque ' +
                    'que require() dynamique, avec un risque de chargement de modules arbitraires.';
            case 'sendfile_express':
                return 'Express res.sendFile() avec un chemin non validé peut exposer des fichiers ' +
                    'arbitraires du serveur au client, y compris des fichiers de configuration sensibles.';
            case 'validation_insuffisante':
                return 'La validation du chemin se fait par vérification de chaîne (includes, indexOf) ' +
                    'qui est contournable par encodage URL (%2F au lieu de /), double encodage (%252F), ' +
                    'ou variantes Windows ("..\\" au lieu de "../").';
            default:
                return 'Utilisation d\'une entrée utilisateur non validée dans une opération sur le système de fichiers.';
        }
    }

    private obtenirScenarioAttaque(type: TypePathTraversal): string {
        switch (type) {
            case 'concatenation_directe':
            case 'join_non_valide':
                return `Un attaquant envoie req.params.filename = "../../.env" ou "../../../etc/passwd".
Le code construit path.join('/var/app/uploads', '../../.env') qui résout à '/var/.env'.
L'attaquant obtient les variables d'environnement avec les credentials de l'application.`;
            case 'resolve_utilisateur':
                return `L'attaquant fournit "/etc/shadow" comme chemin.
path.resolve('/etc/shadow') retourne directement ce chemin absolu.
Le serveur lit et retourne le fichier shadow contenant les hachages de mots de passe.`;
            case 'sink_fichier_direct':
                return `req.query.file = "../../../../etc/passwd"
fs.readFile(req.query.file) lit directement /etc/passwd.
L'attaquant peut itérer sur les fichiers sensibles du système.`;
            case 'require_dynamique':
                return `req.query.plugin = "../../lib/config-secrets"
require(req.query.plugin) charge le module de configuration contenant les credentials.
Le module exporté est retourné dans la réponse ou exécuté de manière arbitraire.`;
            case 'sendfile_express':
                return `req.params.file = "../../../.env"
res.sendFile('../../../.env', { root: '/app/public' })
Express résout le chemin et envoie le fichier .env au navigateur de l'attaquant.`;
            case 'validation_insuffisante':
                return `L'attaquant utilise l'encodage URL : req.params.path = "..%2F..%2Fetc%2Fpasswd"
La vérification path.includes('../') ne trouve rien (le caractère est encodé).
Après décodage par Express, le chemin traverse les répertoires comme prévu.`;
            default:
                return `Un attaquant manipule le chemin de fichier via une entrée contrôlée
pour accéder à des fichiers hors du répertoire prévu, pouvant exposer
des données sensibles ou permettre l'écriture de fichiers arbitraires.`;
        }
    }
}

export const reglePathTraversal = new ReglePathTraversal();
export default reglePathTraversal;
