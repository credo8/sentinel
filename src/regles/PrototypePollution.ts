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
 * Types de pollution de prototype détectés
 */
type TypePollution =
    | 'merge_lodash'
    | 'merge_objet'
    | 'assign_objet'
    | 'spread_corps'
    | 'acces_crochet_dynamique'
    | 'assignation_proto_direct'
    | 'define_property'
    | 'set_prototype'
    | 'json_parse_merge'
    | 'copie_proprietes_boucle';

/**
 * Règle de détection de pollution de prototype (Prototype Pollution)
 *
 * La pollution de prototype est une vulnérabilité JavaScript permettant à un
 * attaquant de modifier le prototype global Object.prototype via des données
 * contrôlées. Cela peut mener à une exécution de code arbitraire, à des
 * contournements d'authentification, ou à des injections dans des moteurs de template.
 *
 * Référence OWASP : A03:2021 – Injection
 * CWE : CWE-915 (Modification incorrecte d'attributs déterminés dynamiquement)
 */
export class ReglePrototypePollution implements RegleSecurite {
    // Identifiants
    id = 'prototype-pollution';
    nom = 'Pollution de prototype (Prototype Pollution)';
    description =
        'Détecte les patterns dangereux permettant la modification du prototype JavaScript ' +
        'via des données contrôlées par l\'utilisateur';

    // Classification
    categorie = 'PrototypePollution';
    severiteParDefaut: Severite = 'HAUTE';
    tags = [
        'prototype-pollution', 'injection', 'owasp-a03', 'cwe-915',
        'lodash', 'merge', 'object-assign', 'supply-chain'
    ];

    // Configuration
    active = true;
    priorite = 85;

    // Métadonnées
    idOWASP = 'A03:2021';
    idCWE = 'CWE-915';
    references = [
        'https://owasp.org/www-community/attacks/Prototype_Pollution',
        'https://cheatsheetseries.owasp.org/cheatsheets/Prototype_Pollution_Prevention_Cheat_Sheet.html',
        'https://portswigger.net/web-security/prototype-pollution',
        'https://www.npmjs.com/package/lodash',
        'https://snyk.io/vuln/npm:lodash'
    ];

    // ---------------------------------------------------------------------------
    // Fonctions de fusion dangereuses connues
    // ---------------------------------------------------------------------------

    /** Fonctions de fusion récursive dont le résultat pollue le prototype si la cible remonte jusqu'à {} */
    private fonctionsMergeDangereuses = new Set([
        // Lodash
        'merge', 'mergeWith', 'defaultsDeep',
        // Packages de fusion
        'deepmerge', 'assignDeep', 'mergeDeep', 'deepAssign', 'deepExtend',
        // Utilitaires courants
        'extend', 'defaults',
        // Autres
        'mixIn', 'mixin'
    ]);

    /** Membres qualifiés dangereux : _.merge, _.mergeWith, _.defaultsDeep */
    private membresMergeDangereux = [
        '_.merge', '_.mergeWith', '_.defaultsDeep',
        'lodash.merge', 'lodash.mergeWith', 'lodash.defaultsDeep',
        'R.merge', 'R.mergeDeepRight', 'R.mergeDeepLeft'
    ];

    /** Clés de prototype sensibles — leur présence dans une clé dynamique est suspecte */
    private clesSensibles = new Set([
        '__proto__', 'constructor', 'prototype',
        '__defineGetter__', '__defineSetter__',
        '__lookupGetter__', '__lookupSetter__'
    ]);

    // ---------------------------------------------------------------------------
    // Sources d'entrée utilisateur
    // ---------------------------------------------------------------------------

    private sourcesEntree = [
        'req.body', 'req.query', 'req.params', 'req.headers', 'req.cookies',
        'request.body', 'request.query', 'request.params',
        'ctx.body', 'ctx.query', 'ctx.request.body',
        'args', 'input', 'data', 'payload',
        'userInput', 'userdata', 'formData',
        'event.body', 'event.data', 'event.queryStringParameters'
    ];

    private patternsVariablesSuspectes: RegExp[] = [
        /^body$/i, /^payload$/i, /^input$/i, /^data$/i,
        /userInput/i, /^formData$/i, /^userData$/i,
        /^params$/i, /^query$/i, /^args$/i
    ];

    // ===========================================================================
    // Méthode principale d'analyse
    // ===========================================================================

    analyser(noeud: any, contexteNoeud: NoeudAvecContexte, contexteAnalyse: ContexteAnalyse): Vulnerabilite[] {
        const vulnerabilites: Vulnerabilite[] = [];

        // Appels de fonctions : Object.assign, _.merge, deepmerge, etc.
        if (t.isCallExpression(noeud)) {
            const vulns = this.analyserAppelFonction(noeud, contexteNoeud, contexteAnalyse);
            vulnerabilites.push(...vulns);
        }

        // Assignation : obj[cle] = valeur, obj.__proto__ = x, Object.setPrototypeOf
        if (t.isAssignmentExpression(noeud)) {
            const vuln = this.analyserAssignation(noeud, contexteNoeud, contexteAnalyse);
            if (vuln) { vulnerabilites.push(vuln); }
        }

        // Spread dans un objet littéral : { ...req.body } ou { ...defaults, ...req.body }
        if (t.isObjectExpression(noeud)) {
            const vuln = this.analyserSpreadObjet(noeud, contexteNoeud, contexteAnalyse);
            if (vuln) { vulnerabilites.push(vuln); }
        }

        // Boucle for…in avec copie de propriétés
        if (t.isForInStatement(noeud)) {
            const vuln = this.analyserBoucleCopie(noeud, contexteNoeud, contexteAnalyse);
            if (vuln) { vulnerabilites.push(vuln); }
        }

        // Boucle for…of sur Object.keys(source) sans garde __proto__ (deepMerge custom)
        if (t.isForOfStatement(noeud)) {
            const vuln = this.analyserBoucleForOf(noeud, contexteNoeud, contexteAnalyse);
            if (vuln) { vulnerabilites.push(vuln); }
        }

        // Fonctions nommées deepMerge/merge/extend/cloneDeep sans blocage de __proto__
        if (t.isFunctionDeclaration(noeud)) {
            const vuln = this.analyserFonctionMergeDangereuse(noeud, contexteNoeud, contexteAnalyse);
            if (vuln) { vulnerabilites.push(vuln); }
        }

        return vulnerabilites;
    }

    // ===========================================================================
    // Analyse des appels de fonctions
    // ===========================================================================

    private analyserAppelFonction(
        appel: t.CallExpression,
        contexteNoeud: NoeudAvecContexte,
        contexteAnalyse: ContexteAnalyse
    ): Vulnerabilite[] {
        const vulnerabilites: Vulnerabilite[] = [];
        const nomMethode = this.obtenirNomCompletAppel(appel.callee);
        const nomCourt = nomMethode.includes('.') ? nomMethode.split('.').pop()! : nomMethode;

        // -----------------------------------------------------------------------
        // Object.assign(target, userInput) — fusion plate dangereuse
        // -----------------------------------------------------------------------
        if (nomMethode === 'Object.assign' && appel.arguments.length >= 2) {
            const source = appel.arguments[1];
            if (this.argEstSourceUtilisateur(source as t.Node, contexteNoeud, contexteAnalyse)) {
                vulnerabilites.push(this.construireVulnerabilite(
                    appel, 'assign_objet', contexteNoeud, contexteAnalyse,
                    'Object.assign() fusionne des données utilisateur dans un objet cible — risque de pollution de prototype'
                ));
            }
        }

        // -----------------------------------------------------------------------
        // Object.defineProperty avec nom de propriété dynamique
        // -----------------------------------------------------------------------
        if (nomMethode === 'Object.defineProperty' && appel.arguments.length >= 2) {
            const nomProp = appel.arguments[1];
            if (this.argEstSourceUtilisateur(nomProp as t.Node, contexteNoeud, contexteAnalyse)) {
                vulnerabilites.push(this.construireVulnerabilite(
                    appel, 'define_property', contexteNoeud, contexteAnalyse,
                    'Object.defineProperty() avec un nom de propriété contrôlé par l\'utilisateur'
                ));
            }
        }

        // -----------------------------------------------------------------------
        // Object.setPrototypeOf(obj, userInput)
        // -----------------------------------------------------------------------
        if (nomMethode === 'Object.setPrototypeOf' && appel.arguments.length >= 2) {
            const protoArg = appel.arguments[1];
            if (this.argEstSourceUtilisateur(protoArg as t.Node, contexteNoeud, contexteAnalyse)) {
                vulnerabilites.push(this.construireVulnerabilite(
                    appel, 'set_prototype', contexteNoeud, contexteAnalyse,
                    'Object.setPrototypeOf() avec prototype contrôlé par l\'utilisateur'
                ));
            }
        }

        // -----------------------------------------------------------------------
        // _.merge, _.mergeWith, _.defaultsDeep, deepmerge, etc.
        // -----------------------------------------------------------------------
        const estMergeMembre = this.membresMergeDangereux.includes(nomMethode);
        const estMergeCourt = this.fonctionsMergeDangereuses.has(nomCourt);

        if ((estMergeMembre || estMergeCourt) && appel.arguments.length >= 2) {
            // La dernière source est souvent l'entrée utilisateur
            const sources = appel.arguments.slice(1);
            for (const src of sources) {
                if (this.argEstSourceUtilisateur(src as t.Node, contexteNoeud, contexteAnalyse)) {
                    const typePollution: TypePollution = estMergeMembre && nomMethode.startsWith('_.')
                        ? 'merge_lodash'
                        : 'merge_objet';
                    vulnerabilites.push(this.construireVulnerabilite(
                        appel, typePollution, contexteNoeud, contexteAnalyse,
                        `${nomMethode}() fusionne récursivement des données utilisateur — clé "__proto__" possible`
                    ));
                    break;
                }
            }
        }

        // -----------------------------------------------------------------------
        // JSON.parse(userInput) suivi d'une fusion — détecté si dans un contexte merge
        // -----------------------------------------------------------------------
        if (nomMethode === 'JSON.parse' && appel.arguments.length > 0) {
            const arg = appel.arguments[0];
            if (
                this.argEstSourceUtilisateur(arg as t.Node, contexteNoeud, contexteAnalyse) &&
                this.estDansContexteMerge(contexteNoeud)
            ) {
                vulnerabilites.push(this.construireVulnerabilite(
                    appel, 'json_parse_merge', contexteNoeud, contexteAnalyse,
                    'JSON.parse() sur données utilisateur utilisé dans un contexte de fusion — injection de __proto__ possible'
                ));
            }
        }

        // -----------------------------------------------------------------------
        // Object.keys(userInput).forEach(k => obj[k] = ...) — copie directe
        // -----------------------------------------------------------------------
        if (nomMethode === 'Object.keys' && appel.arguments.length > 0) {
            const arg = appel.arguments[0];
            if (
                this.argEstSourceUtilisateur(arg as t.Node, contexteNoeud, contexteAnalyse) &&
                this.estDansContexteCopie(contexteNoeud)
            ) {
                vulnerabilites.push(this.construireVulnerabilite(
                    appel, 'copie_proprietes_boucle', contexteNoeud, contexteAnalyse,
                    'Object.keys() sur données utilisateur suivi d\'une copie de propriétés — injection de __proto__ possible'
                ));
            }
        }

        return vulnerabilites;
    }

    // ===========================================================================
    // Analyse des assignations
    // ===========================================================================

    private analyserAssignation(
        assignation: t.AssignmentExpression,
        contexteNoeud: NoeudAvecContexte,
        contexteAnalyse: ContexteAnalyse
    ): Vulnerabilite | null {
        const cible = assignation.left;

        // -----------------------------------------------------------------------
        // obj.__proto__ = userInput — assignation directe du prototype
        // -----------------------------------------------------------------------
        if (t.isMemberExpression(cible) && !cible.computed) {
            if (t.isIdentifier(cible.property) && this.clesSensibles.has(cible.property.name)) {
                return this.construireVulnerabilite(
                    assignation, 'assignation_proto_direct', contexteNoeud, contexteAnalyse,
                    `Assignation directe à la propriété sensible "${cible.property.name}" — pollution de prototype`
                );
            }
        }

        // -----------------------------------------------------------------------
        // obj[userKey] = value — accès par crochet avec clé dynamique
        // -----------------------------------------------------------------------
        if (t.isMemberExpression(cible) && cible.computed) {
            const cle = cible.property;
            if (this.argEstSourceUtilisateur(cle, contexteNoeud, contexteAnalyse)) {
                return this.construireVulnerabilite(
                    assignation, 'acces_crochet_dynamique', contexteNoeud, contexteAnalyse,
                    'Assignation de propriété avec clé dynamique contrôlée par l\'utilisateur — __proto__ injectable'
                );
            }
            // Clé littérale mais sensible
            if (t.isStringLiteral(cle) && this.clesSensibles.has(cle.value)) {
                return this.construireVulnerabilite(
                    assignation, 'assignation_proto_direct', contexteNoeud, contexteAnalyse,
                    `Assignation par crochet sur clé sensible "${cle.value}" — pollution de prototype directe`
                );
            }
        }

        return null;
    }

    // ===========================================================================
    // Analyse du spread dans un objet littéral
    // ===========================================================================

    private analyserSpreadObjet(
        objet: t.ObjectExpression,
        contexteNoeud: NoeudAvecContexte,
        contexteAnalyse: ContexteAnalyse
    ): Vulnerabilite | null {
        for (const prop of objet.properties) {
            if (t.isSpreadElement(prop)) {
                if (this.argEstSourceUtilisateur(prop.argument, contexteNoeud, contexteAnalyse)) {
                    return this.construireVulnerabilite(
                        objet, 'spread_corps', contexteNoeud, contexteAnalyse,
                        'Spread d\'objet utilisateur dans un littéral objet : { ...req.body } — propriétés __proto__ copiées'
                    );
                }
            }
        }
        return null;
    }

    // ===========================================================================
    // Analyse des boucles for…of (deepMerge custom sans garde __proto__)
    // ===========================================================================

    /**
     * Détecte les boucles for…of sur Object.keys(source) qui copient toutes les propriétés
     * sans filtrer __proto__ / constructor — pattern typique des deepMerge vulnérables.
     *
     * Exemple vulnérable (cart.ts) :
     *   for (const key of Object.keys(source)) {
     *     target[key] = source[key];  // __proto__ copié sans vérification
     *   }
     */
    private analyserBoucleForOf(
        boucle: t.ForOfStatement,
        contexteNoeud: NoeudAvecContexte,
        contexteAnalyse: ContexteAnalyse
    ): Vulnerabilite | null {
        // L'iterable doit être Object.keys(…)
        if (!t.isCallExpression(boucle.right)) { return null; }
        const appel = boucle.right as t.CallExpression;
        const nomAppel = this.obtenirNomCompletAppel(appel.callee);
        if (nomAppel !== 'Object.keys') { return null; }

        // Vérifier via l'AST que le corps contient une assignation avec crochet dynamique
        if (!this.corpsContiendAssignationDynamique(boucle.body)) { return null; }

        // Vérifier via le texte source que la boucle ne filtre pas __proto__
        const debut = boucle.loc?.start.line ?? 0;
        const fin = boucle.loc?.end.line ?? 0;
        if (debut > 0 && fin > 0) {
            const lignes = contexteAnalyse.contenu.split('\n');
            const corpsCode = lignes.slice(Math.max(0, debut - 1), fin).join('\n');
            if (/(__proto__|prototype|constructor)/.test(corpsCode)) { return null; }
        }

        return this.construireVulnerabilite(
            boucle, 'copie_proprietes_boucle', contexteNoeud, contexteAnalyse,
            'Boucle for…of sur Object.keys() qui copie toutes les propriétés sans filtrer ' +
            '"__proto__" — un payload {"__proto__":{"isAdmin":true}} pollue Object.prototype'
        );
    }

    /**
     * Détecte les fonctions nommées deepMerge / merge / extend / cloneDeep qui
     * contiennent Object.keys() + assignation target[key] sans blocage de __proto__.
     * Couvre le pattern exact de cart.ts.
     */
    private analyserFonctionMergeDangereuse(
        fn: t.FunctionDeclaration,
        contexteNoeud: NoeudAvecContexte,
        contexteAnalyse: ContexteAnalyse
    ): Vulnerabilite | null {
        if (!fn.id) { return null; }
        const nomFn = fn.id.name.toLowerCase();

        const estFonctionMerge = /merge|extend|clone|assign|mixin|deepcopy|deep_copy/.test(nomFn);
        if (!estFonctionMerge) { return null; }

        // Vérifier le corps via le texte source
        const debut = fn.loc?.start.line ?? 0;
        const fin = fn.loc?.end.line ?? 0;
        if (debut <= 0 || fin <= 0) { return null; }

        const lignes = contexteAnalyse.contenu.split('\n');
        const corpsCode = lignes.slice(Math.max(0, debut - 1), fin).join('\n');

        // Doit contenir Object.keys(
        if (!corpsCode.includes('Object.keys(')) { return null; }

        // Doit contenir une assignation dynamique target[key] = …
        if (!/\w+\s*\[\s*\w+\s*\]\s*=/.test(corpsCode)) { return null; }

        // Ne doit PAS déjà bloquer __proto__
        if (/(__proto__|prototype|constructor)\b/.test(corpsCode)) { return null; }

        return this.construireVulnerabilite(
            fn, 'copie_proprietes_boucle', contexteNoeud, contexteAnalyse,
            `Fonction "${fn.id.name}" fusionne récursivement des propriétés avec Object.keys() ` +
            'sans filtrer "__proto__" ni "constructor" — pollution de prototype possible via ' +
            '{"__proto__":{"isAdmin":true}}'
        );
    }

    /** Vérifie via l'AST qu'un Statement contient une assignation avec crochet dynamique */
    private corpsContiendAssignationDynamique(stmt: t.Statement): boolean {
        if (t.isBlockStatement(stmt)) {
            for (const s of stmt.body) {
                if (this.corpsContiendAssignationDynamique(s)) { return true; }
            }
        }
        if (t.isExpressionStatement(stmt) && t.isAssignmentExpression(stmt.expression)) {
            const gauche = stmt.expression.left;
            if (t.isMemberExpression(gauche) && gauche.computed) { return true; }
        }
        if (t.isIfStatement(stmt)) {
            if (this.corpsContiendAssignationDynamique(stmt.consequent)) { return true; }
            if (stmt.alternate && this.corpsContiendAssignationDynamique(stmt.alternate)) { return true; }
        }
        return false;
    }

    // ===========================================================================
    // Analyse des boucles for…in copiant les propriétés
    // ===========================================================================

    private analyserBoucleCopie(
        boucle: t.ForInStatement,
        contexteNoeud: NoeudAvecContexte,
        contexteAnalyse: ContexteAnalyse
    ): Vulnerabilite | null {
        // Vérifier si l'objet itéré est une source utilisateur
        if (this.argEstSourceUtilisateur(boucle.right, contexteNoeud, contexteAnalyse)) {
            return this.construireVulnerabilite(
                boucle, 'copie_proprietes_boucle', contexteNoeud, contexteAnalyse,
                'Boucle for…in sur un objet utilisateur copiant ses propriétés — __proto__ et constructor inclus'
            );
        }
        return null;
    }

    // ===========================================================================
    // Détection des sources d'entrée utilisateur
    // ===========================================================================

    private argEstSourceUtilisateur(
        noeud: t.Node | t.Expression | t.SpreadElement | t.JSXNamespacedName | t.ArgumentPlaceholder,
        contexteNoeud: NoeudAvecContexte,
        contexteAnalyse: ContexteAnalyse
    ): boolean {
        // Appel à une fonction du projet qui renvoie une entrée utilisateur : getId(req)
        if (moteurTaintInterFonctions.appelRetourneEntree(noeud, contexteNoeud)) {
            return true;
        }

        if (t.isMemberExpression(noeud)) {
            const nom = this.obtenirNomCompletMembre(noeud);
            if (this.estSourceConnue(nom)) { return true; }
        }

        if (t.isIdentifier(noeud)) {
            if (this.estSourceConnue(noeud.name)) { return true; }
            if (this.nomVariableEstSuspect(noeud.name)) { return true; }
            const decl = contexteNoeud.portee.get(noeud.name);
            if (decl) { return this.declarationEstSource(decl, contexteNoeud, contexteAnalyse); }
        }

        // JSON.parse(userInput) est lui-même une source si l'argument l'est
        if (t.isCallExpression(noeud)) {
            const nom = this.obtenirNomCompletAppel(noeud.callee);
            if (nom === 'JSON.parse' && noeud.arguments.length > 0) {
                return this.argEstSourceUtilisateur(noeud.arguments[0] as t.Node, contexteNoeud, contexteAnalyse);
            }
        }

        return false;
    }

    private declarationEstSource(
        decl: t.Node,
        contexteNoeud: NoeudAvecContexte,
        contexteAnalyse: ContexteAnalyse
    ): boolean {
        if (t.isVariableDeclarator(decl) && decl.init) {
            return this.argEstSourceUtilisateur(decl.init, contexteNoeud, contexteAnalyse);
        }
        return false;
    }

    private estSourceConnue(nom: string): boolean {
        const nomNorm = nom.toLowerCase();
        for (const source of this.sourcesEntree) {
            if (nomNorm === source.toLowerCase() || nomNorm.startsWith(source.toLowerCase() + '.')) {
                return true;
            }
        }
        return false;
    }

    private nomVariableEstSuspect(nom: string): boolean {
        return this.patternsVariablesSuspectes.some(p => p.test(nom));
    }

    // ===========================================================================
    // Détection du contexte de fusion ou copie (via nœuds parents)
    // ===========================================================================

    private estDansContexteMerge(contexteNoeud: NoeudAvecContexte): boolean {
        for (const parent of contexteNoeud.parents) {
            if (t.isCallExpression(parent)) {
                const nom = this.obtenirNomCompletAppel(parent.callee);
                const nomCourt = nom.includes('.') ? nom.split('.').pop()! : nom;
                if (this.fonctionsMergeDangereuses.has(nomCourt)) { return true; }
                if (this.membresMergeDangereux.includes(nom)) { return true; }
            }
        }
        return false;
    }

    private estDansContexteCopie(contexteNoeud: NoeudAvecContexte): boolean {
        for (const parent of contexteNoeud.parents) {
            // forEach(k => obj[k] = ...)
            if (t.isCallExpression(parent)) {
                const nom = this.obtenirNomCompletAppel(parent.callee);
                if (nom.endsWith('.forEach') || nom.endsWith('.reduce') || nom.endsWith('.map')) {
                    return true;
                }
            }
            // for (const k in obj) { cible[k] = ... }
            if (t.isForInStatement(parent)) { return true; }
        }
        return false;
    }

    // ===========================================================================
    // Utilitaires AST
    // ===========================================================================

    private obtenirNomCompletMembre(membre: t.MemberExpression): string {
        const parties: string[] = [];
        let courant: t.Node = membre;
        while (t.isMemberExpression(courant)) {
            if (t.isIdentifier(courant.property)) { parties.unshift(courant.property.name); }
            else if (t.isStringLiteral(courant.property)) { parties.unshift(courant.property.value); }
            courant = courant.object;
        }
        if (t.isIdentifier(courant)) { parties.unshift(courant.name); }
        return parties.join('.');
    }

    private obtenirNomCompletAppel(callee: t.Node): string {
        if (t.isIdentifier(callee)) { return callee.name; }
        if (t.isMemberExpression(callee)) { return this.obtenirNomCompletMembre(callee); }
        return '';
    }

    // ===========================================================================
    // Construction de la vulnérabilité
    // ===========================================================================

    private construireVulnerabilite(
        _noeud: t.Node,
        type: TypePollution,
        contexteNoeud: NoeudAvecContexte,
        contexteAnalyse: ContexteAnalyse,
        message: string
    ): Vulnerabilite {
        const metadonneesOWASP: MetadonneesOWASP = {
            idOWASP: 'A03:2021',
            categorieOWASP: 'Injection — Pollution de prototype',
            titreOWASP: 'Prototype Pollution',
            descriptionOWASP:
                'La pollution de prototype JavaScript permet à un attaquant de modifier ' +
                'Object.prototype en injectant des clés spéciales (__proto__, constructor, prototype) ' +
                'via des fonctions de fusion récursive ou des accès dynamiques aux propriétés. ' +
                'Toutes les instances d\'Object héritent ensuite des propriétés injectées.',
            impactPotentiel:
                'Contournement d\'authentification (ex: admin=true sur toutes les instances), ' +
                'injection dans les moteurs de template (Handlebars, Pug, EJS), ' +
                'exécution de code arbitraire côté serveur (RCE via gadget chains), ' +
                'déni de service (crash de l\'application Node.js)',
            vecteurAttaque:
                'L\'attaquant envoie {"__proto__":{"admin":true}} dans req.body. ' +
                'Après fusion avec _.merge({}, userInput), tous les objets JavaScript ' +
                'héritent de la propriété "admin" valant true.',
            contreMesures: [
                'Utiliser Object.create(null) pour créer des objets sans prototype',
                'Valider les données utilisateur avec un schéma JSON avant toute fusion',
                'Utiliser structuredClone() ou JSON.parse(JSON.stringify()) à la place du deep merge',
                'Filtrer les clés __proto__, constructor, prototype avant fusion',
                'Object.freeze(Object.prototype) pour immobiliser le prototype global',
                'Mettre à jour lodash >= 4.17.21 (patch CVE-2019-10744)',
                'Utiliser Map au lieu de plain objects pour les dictionnaires dynamiques'
            ]
        };

        const ressources: RessourceApprentissage[] = [
            {
                titre: 'OWASP – Prototype Pollution',
                url: 'https://owasp.org/www-community/attacks/Prototype_Pollution',
                type: 'documentation'
            },
            {
                titre: 'PortSwigger – Prototype Pollution',
                url: 'https://portswigger.net/web-security/prototype-pollution',
                type: 'tutoriel'
            },
            {
                titre: 'Snyk – Lodash CVE-2019-10744',
                url: 'https://snyk.io/vuln/SNYK-JS-LODASH-450202',
                type: 'documentation'
            },
            {
                titre: 'OWASP Cheat Sheet – Prototype Pollution Prevention',
                url: 'https://cheatsheetseries.owasp.org/cheatsheets/Prototype_Pollution_Prevention_Cheat_Sheet.html',
                type: 'cheatsheet'
            }
        ];

        const ligneCode = contexteAnalyse.contenu.split('\n')[contexteNoeud.position.debut.ligne - 1]?.trim() ?? '';
        const confidence = this.calculerConfiance(type);

        const vuln = creerVulnerabilite({
            idRegle: this.id,
            nom: `${this.nom} — ${this.obtenirNomType(type)}`,
            categorie: this.categorie,
            severite: this.severiteParDefaut,
            confidence,
            fichier: contexteAnalyse.fichier,
            ligne: contexteNoeud.position.debut.ligne,
            colonne: contexteNoeud.position.debut.colonne,
            endLigne: contexteNoeud.position.fin.ligne,
            endColonne: contexteNoeud.position.fin.colonne,
            message,
            descriptionDetaillee: this.obtenirDescriptionDetaillee(type),
            impactSecurite:
                'Modification de Object.prototype affectant toutes les instances d\'objet JavaScript, ' +
                'pouvant mener à un contournement d\'authentification, une injection dans des moteurs de ' +
                'template ou une exécution de code arbitraire (RCE via gadget chains).',
            scenarioAttaque: this.obtenirScenarioAttaque(type),
            contexteCode: ligneCode,
            codeVulnerable: ligneCode,
            codeSecurise: this.obtenirExempleSecurise(type),
            metadonneesOWASP,
            ressources,
            complexiteExploitation: 'MOYENNE',
            impactMetier: 'ELEVE',
            cvssScore: 8.0
        });

        vuln.correction = this.genererCorrection(vuln) ?? undefined;
        vuln.correctionsAlternatives = this.genererCorrectionsAlternatives(type);

        return vuln;
    }

    // ===========================================================================
    // Calcul de confiance selon le type de pollution
    // ===========================================================================

    private calculerConfiance(type: TypePollution): number {
        switch (type) {
            case 'assignation_proto_direct': return 95;  // Très certain
            case 'set_prototype':            return 95;
            case 'merge_lodash':             return 90;  // Lodash explicitement nommé
            case 'json_parse_merge':         return 85;
            case 'merge_objet':              return 85;
            case 'spread_corps':             return 80;
            case 'acces_crochet_dynamique':  return 80;
            case 'assign_objet':             return 80;
            case 'define_property':          return 85;
            case 'copie_proprietes_boucle':  return 75;
            default:                         return 80;
        }
    }

    private obtenirNomType(type: TypePollution): string {
        switch (type) {
            case 'merge_lodash':              return 'Fusion Lodash avec entrée utilisateur';
            case 'merge_objet':               return 'Fusion récursive avec entrée utilisateur';
            case 'assign_objet':              return 'Object.assign() avec entrée utilisateur';
            case 'spread_corps':              return 'Spread d\'objet utilisateur';
            case 'acces_crochet_dynamique':   return 'Accès par crochet avec clé dynamique';
            case 'assignation_proto_direct':  return 'Assignation directe à __proto__/constructor';
            case 'define_property':           return 'Object.defineProperty() avec clé utilisateur';
            case 'set_prototype':             return 'Object.setPrototypeOf() avec valeur utilisateur';
            case 'json_parse_merge':          return 'JSON.parse() dans contexte de fusion';
            case 'copie_proprietes_boucle':   return 'Copie de propriétés en boucle';
            default:                          return 'Pollution de prototype';
        }
    }

    // ===========================================================================
    // Descriptions, scénarios et exemples sécurisés
    // ===========================================================================

    private obtenirDescriptionDetaillee(type: TypePollution): string {
        switch (type) {
            case 'merge_lodash':
                return (
                    'La fonction _.merge() de Lodash effectue une fusion récursive profonde. Si l\'objet ' +
                    'source contient la clé "__proto__", Lodash copie ses propriétés dans le prototype de ' +
                    'l\'objet cible. Cela affecte tous les objets JavaScript de l\'application. ' +
                    'CVE-2019-10744 : versions Lodash < 4.17.13 vulnérables.'
                );
            case 'merge_objet':
                return (
                    'Les fonctions de fusion récursive (deepmerge, assign-deep, merge-deep, etc.) ' +
                    'parcourent récursivement les propriétés source et destination. Si une propriété ' +
                    'source est "__proto__", la fusion descend dans le prototype d\'Object, modifiant ' +
                    'le comportement de tous les objets de l\'application.'
                );
            case 'assign_objet':
                return (
                    'Object.assign() copie les propriétés énumérables propres d\'un objet source vers ' +
                    'une cible. Si l\'objet source (req.body) contient {"__proto__": {"admin": true}}, ' +
                    'la propriété __proto__ est copiée, modifiant le prototype de l\'objet cible. ' +
                    'Note : moins grave que le deep merge car non récursif.'
                );
            case 'spread_corps':
                return (
                    'L\'opérateur spread {...req.body} copie les propriétés énumérables de req.body. ' +
                    'Un objet malveillant {"__proto__": {"polluted": true}} peut être spread dans ' +
                    'un objet littéral, bien que les moteurs JS modernes protègent partiellement ' +
                    'contre cette variante. Restera problématique avec des bibliothèques de fusion.'
                );
            case 'acces_crochet_dynamique':
                return (
                    'L\'accès dynamique aux propriétés via obj[cle] où cle est contrôlée par ' +
                    'l\'utilisateur permet d\'accéder/modifier obj.__proto__, obj.constructor ou ' +
                    'obj.prototype si cle vaut respectivement "__proto__", "constructor", "prototype". ' +
                    'Exemple : obj[req.query.key] = req.query.value pollue si key = "__proto__".'
                );
            case 'assignation_proto_direct':
                return (
                    'L\'assignation directe à obj.__proto__ ou obj["__proto__"] modifie explicitement ' +
                    'le prototype de l\'objet. Si obj est {} ou un objet standard, cela modifie ' +
                    'Object.prototype global, affectant tous les objets de l\'application.'
                );
            case 'json_parse_merge':
                return (
                    'JSON.parse() sur des données utilisateur peut produire un objet contenant ' +
                    'la clé "__proto__". Si le résultat est ensuite utilisé dans une fonction de ' +
                    'fusion récursive, les propriétés de __proto__ sont copiées dans Object.prototype.'
                );
            case 'copie_proprietes_boucle':
                return (
                    'Une boucle for…in ou Object.keys().forEach() sur un objet utilisateur copie ' +
                    'toutes les propriétés énumérables, y compris celles héritées (__proto__, constructor). ' +
                    'Sans vérification hasOwnProperty, les propriétés héritées sont également copiées.'
                );
            default:
                return 'Pattern de pollution de prototype détecté — données utilisateur pouvant modifier Object.prototype.';
        }
    }

    private obtenirScenarioAttaque(type: TypePollution): string {
        switch (type) {
            case 'merge_lodash':
            case 'merge_objet':
                return (
                    'L\'attaquant envoie POST /api/update avec body : ' +
                    '{"__proto__":{"isAdmin":true,"role":"admin"}}. ' +
                    'Après _.merge({}, req.body), tous les objets JavaScript héritent de isAdmin=true. ' +
                    'Le middleware d\'autorisation if(user.isAdmin) retourne true pour tous les utilisateurs.'
                );
            case 'assign_objet':
                return (
                    'L\'attaquant envoie {"__proto__":{"polluted":"yes"}} dans req.body. ' +
                    'Object.assign(target, req.body) copie __proto__, et ({}).polluted vaut maintenant "yes". ' +
                    'Si le moteur de template Pug utilise ({}).polluted, du code arbitraire peut s\'exécuter.'
                );
            case 'acces_crochet_dynamique':
                return (
                    'L\'attaquant envoie GET /api?key=__proto__&value[isAdmin]=true. ' +
                    'Le serveur exécute obj[req.query.key] = req.query.value, soit ' +
                    'obj["__proto__"] = {isAdmin:true}. Tous les objets héritent de isAdmin=true.'
                );
            case 'assignation_proto_direct':
                return (
                    'L\'attaquant contrôle une valeur assignée à obj.__proto__. ' +
                    'En injectant {toString: () => "hacked"}, la méthode toString() de tous ' +
                    'les objets est remplacée, causant des comportements inattendus ou un crash.'
                );
            default:
                return (
                    'L\'attaquant injecte {"__proto__":{"admin":true}} dans les données utilisateur. ' +
                    'Après traitement, ({}).admin === true pour tous les objets JavaScript de l\'application.'
                );
        }
    }

    private obtenirExempleSecurise(type: TypePollution): string {
        switch (type) {
            case 'merge_lodash':
            case 'merge_objet':
                return [
                    'const données = structuredClone(valeurParDéfaut);',
                    '',
                    'function nettoyerObjet<T extends Record<string, unknown>>(obj: T): T {',
                    '    const clésSensibles = new Set([\'__proto__\', \'constructor\', \'prototype\']);',
                    '    return Object.fromEntries(',
                    '        Object.entries(obj).filter(([k]) => !clésSensibles.has(k))',
                    '    ) as T;',
                    '}',
                    'const saisieNettoyée = nettoyerObjet(req.body);',
                    'const résultat = _.merge({}, valeurParDéfaut, saisieNettoyée);',
                    '',
                    "import { z } from 'zod';",
                    'const schéma = z.object({ nom: z.string(), age: z.number() });',
                    'const données2 = schéma.parse(req.body);'
                ].join('\n');
            case 'assign_objet':
                return [
                    'const { nom, email } = req.body;',
                    'const utilisateurMisÀJour = Object.assign({}, utilisateurExistant, {',
                    '    nom: typeof nom === \'string\' ? nom : utilisateurExistant.nom,',
                    '    email: typeof email === \'string\' ? email : utilisateurExistant.email',
                    '});'
                ].join('\n');
            case 'acces_crochet_dynamique':
                return [
                    'const stockage = new Map<string, unknown>();',
                    'stockage.set(req.query.key as string, req.query.value);',
                    '',
                    'const CLÉS_AUTORISÉES = new Set([\'couleur\', \'langue\', \'thème\']);',
                    'const clé = req.query.key as string;',
                    'if (!CLÉS_AUTORISÉES.has(clé)) {',
                    '    throw new Error(`Clé non autorisée : ${clé}`);',
                    '}',
                    'objetConfig[clé] = req.query.value;'
                ].join('\n');
            default:
                return [
                    'const objetSécurisé = Object.create(null);',
                    '',
                    "import { z } from 'zod';",
                    'const schéma = z.object({ /* champs attendus */ });',
                    'const donnéesValidées = schéma.parse(req.body);'
                ].join('\n');
        }
    }

    // ===========================================================================
    // Génération des corrections
    // ===========================================================================

    genererCorrection(vulnerabilite: Vulnerabilite, _proprieteDangereuse?: any): Correction | null {
        const message = vulnerabilite.message.toLowerCase();

        // Corrections spécifiques selon le type de pollution détecté
        if (message.includes('lodash') || message.includes('_.merge') || message.includes('fusion')) {
            return {
                description: 'Filtrer les clés sensibles avant toute fusion récursive et mettre à jour Lodash',
                code: [
                    'const CLÉS_INTERDITES = new Set([\'__proto__\', \'constructor\', \'prototype\']);',
                    '',
                    'function nettoyerRécursivement(obj: unknown): unknown {',
                    '    if (typeof obj !== \'object\' || obj === null) return obj;',
                    '    return Object.fromEntries(',
                    '        Object.entries(obj as Record<string, unknown>)',
                    '            .filter(([k]) => !CLÉS_INTERDITES.has(k))',
                    '            .map(([k, v]) => [k, nettoyerRécursivement(v)])',
                    '    );',
                    '}',
                    '',
                    'const saisieNettoyée = nettoyerRécursivement(req.body);',
                    'const résultat = _.merge({}, configParDéfaut, saisieNettoyée);'
                ].join('\n'),
                type: 'remplacement',
                position: { ligne: vulnerabilite.ligne, colonne: vulnerabilite.colonne }
            };
        }

        if (message.includes('crochet') || message.includes('dynamique') || message.includes('bracket')) {
            return {
                description: 'Valider la clé dynamique contre une liste d\'autorisation avant l\'accès',
                code: [
                    'const CLÉS_AUTORISÉES = new Set([\'couleur\', \'langue\', \'thème\']);',
                    '',
                    'function accèsSécurisé(obj: Record<string, unknown>, clé: string, valeur: unknown): void {',
                    '    if (!CLÉS_AUTORISÉES.has(clé)) {',
                    '        throw new Error(`Clé non autorisée : ${clé}`);',
                    '    }',
                    '    obj[clé] = valeur;',
                    '}'
                ].join('\n'),
                type: 'remplacement',
                position: { ligne: vulnerabilite.ligne, colonne: vulnerabilite.colonne }
            };
        }

        // Correction générique
        return {
            description: 'Valider les données avec un schéma strict et éviter la fusion directe de req.body',
            code: [
                "import { z } from 'zod';",
                '',
                'const schémaMiseÀJour = z.object({',
                '    nom: z.string().max(100),',
                '    email: z.string().email(),',
                '});',
                '',
                'const donnéesValidées = schémaMiseÀJour.parse(req.body);',
                '',
                'const objetMisÀJour = { ...objetExistant, ...donnéesValidées };'
            ].join('\n'),
            type: 'remplacement',
            position: { ligne: vulnerabilite.ligne, colonne: vulnerabilite.colonne }
        };
    }

    private genererCorrectionsAlternatives(type: TypePollution): Correction[] {
        const corrections: Correction[] = [];

        // Alternative 1 : Object.create(null) — dictionnaire sans prototype
        corrections.push({
            description: 'Object.create(null) — dictionnaire sans prototype, immunisé contre la pollution',
            code: [
                `const cache = Object.create(null) as Record<string, unknown>;`,
                ``,
                `cache[req.body.cle] = req.body.valeur;`,
                `const valeur = cache['__proto__'];`,
                ``,
                `function parseSûr(json: string): Record<string, unknown> {`,
                `  const parsed = JSON.parse(json);`,
                `  const sûr = Object.create(null) as Record<string, unknown>;`,
                `  for (const [k, v] of Object.entries(parsed)) {`,
                `    if (k !== '__proto__' && k !== 'constructor' && k !== 'prototype') {`,
                `      sûr[k] = v;`,
                `    }`,
                `  }`,
                `  return sûr;`,
                `}`
            ].join('\n'),
            type: 'remplacement'
        });

        // Alternative 2 : Map pour dictionnaires dynamiques
        if (type === 'acces_crochet_dynamique' || type === 'merge_objet' || type === 'assign_objet') {
            corrections.push({
                description: 'Map<string, T> — structure de données native sans prototype, idéale pour les dictionnaires dynamiques',
                code: [
                    `const store = new Map<string, unknown>();`,
                    ``,
                    `store.set(req.body.key, req.body.value);`,
                    `const valeur = store.get(req.body.key);`,
                    `const existe = store.has('__proto__');`,
                    ``,
                    `for (const [cle, val] of store.entries()) {`,
                    `  console.log(cle, val);`,
                    `}`,
                    ``,
                    `const json = JSON.stringify(Object.fromEntries(store));`
                ].join('\n'),
                type: 'remplacement'
            });
        }

        // Alternative 3 : structuredClone pour copies profondes
        corrections.push({
            description: 'structuredClone() — copie profonde native qui n\'hérite pas des pollutions de prototype',
            code: [
                `const configSûre = structuredClone(objetParDefaut);`,
                ``,
                `import { z } from 'zod';`,
                ``,
                `const schemaConfig = z.object({`,
                `  timeout: z.number().int().min(0).max(30000).optional(),`,
                `  retries: z.number().int().min(0).max(5).optional(),`,
                `}).strict();`,
                ``,
                `const configUtilisateur = schemaConfig.parse(req.body);`,
                `Object.assign(configSûre, configUtilisateur);`
            ].join('\n'),
            type: 'remplacement'
        });

        // Alternative 4 : Copie sécurisée avec filtrage des clés dangereuses
        corrections.push({
            description: 'Filtrer les clés dangereuses (__proto__, constructor, prototype) dans toute fusion d\'objets',
            code: [
                `const CLÉS_INTERDITES = new Set(['__proto__', 'constructor', 'prototype']);`,
                ``,
                `function fusionnerSûrement<T extends object>(cible: T, source: Partial<T>): T {`,
                `  for (const [clé, valeur] of Object.entries(source)) {`,
                `    if (CLÉS_INTERDITES.has(clé)) continue;`,
                `    if (!Object.prototype.hasOwnProperty.call(cible, clé)) continue;`,
                `    (cible as Record<string, unknown>)[clé] = valeur;`,
                `  }`,
                `  return cible;`,
                `}`,
                ``,
                `function estPrototypePollué(): boolean {`,
                `  return (({} as any).polluted === true);`,
                `}`
            ].join('\n'),
            type: 'remplacement'
        });

        // Alternative 5 : freeze du prototype en production
        corrections.push({
            description: 'Geler Object.prototype au démarrage — couche de défense en profondeur',
            code: [
                `if (process.env.NODE_ENV === 'production') {`,
                `  Object.freeze(Object.prototype);`,
                `  Object.freeze(Function.prototype);`,
                `  Object.freeze(Array.prototype);`,
                `}`,
                ``,
                `const handler: ProxyHandler<object> = {`,
                `  set(target, prop, value) {`,
                `    if (String(prop) === '__proto__') {`,
                `      console.error('Tentative de pollution de prototype détectée !');`,
                `      return false;`,
                `    }`,
                `    return Reflect.set(target, prop, value);`,
                `  }`,
                `};`
            ].join('\n'),
            type: 'insertion'
        });

        return corrections;
    }
}

// Export singleton
export const reglePrototypePollution = new ReglePrototypePollution();
export default reglePrototypePollution;
