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
 * Types de XSS détectés
 */
type TypeXSS = 'dom' | 'reflechi' | 'stocke' | 'base64' | 'javascript_url';

/**
 * Propriétés DOM dangereuses qui peuvent mener à du XSS
 */
interface ProprieteDangereuse {
    nom: string;
    type: TypeXSS;
    risque: 'eleve' | 'moyen' | 'faible';
    alternativeSecurisee?: string;
    sanitizersRecommandes: string[];
}

/**
 * Règle de détection de Cross-Site Scripting (XSS)
 * Détecte les vulnérabilités XSS DOM-based, réfléchies et stockées
 */
export class RegleXSS implements RegleSecurite {
    // Identifiants
    id = 'xss';
    nom = 'Cross-Site Scripting (XSS)';
    description = 'Détecte les vulnérabilités XSS dans les applications web';
    
    // Classification
    categorie = 'XSS';
    severiteParDefaut: Severite = 'HAUTE';
    tags = ['xss', 'dom', 'reflected', 'stored', 'owasp-a03', 'injection'];
    
    // Configuration
    active = true;
    priorite = 90;
    
    // Métadonnées
    idOWASP = 'A03:2021';
    idCWE = 'CWE-79';
    references = [
        'https://owasp.org/www-community/attacks/xss/',
        'https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html',
        'https://portswigger.net/web-security/cross-site-scripting'
    ];

    // Propriétés DOM dangereuses
    private proprietesDangereuses: ProprieteDangereuse[] = [
        // Propriétés à haut risque
        {
            nom: 'innerHTML',
            type: 'dom',
            risque: 'eleve',
            alternativeSecurisee: 'textContent',
            sanitizersRecommandes: ['DOMPurify.sanitize', 'sanitizeHtml', 'escapeHtml']
        },
        {
            nom: 'outerHTML',
            type: 'dom',
            risque: 'eleve',
            sanitizersRecommandes: ['DOMPurify.sanitize', 'sanitizeHtml']
        },
        {
            nom: 'document.write',
            type: 'dom',
            risque: 'eleve',
            sanitizersRecommandes: []
        },
        {
            nom: 'document.writeln',
            type: 'dom',
            risque: 'eleve',
            sanitizersRecommandes: []
        },
        
        // Propriétés à risque moyen
        {
            nom: 'insertAdjacentHTML',
            type: 'dom',
            risque: 'moyen',
            alternativeSecurisee: 'insertAdjacentText',
            sanitizersRecommandes: ['DOMPurify.sanitize', 'sanitizeHtml']
        },
        {
            nom: 'src',
            type: 'javascript_url',
            risque: 'moyen',
            sanitizersRecommandes: ['validateUrl', 'sanitizeUrl']
        },
        {
            nom: 'href',
            type: 'javascript_url',
            risque: 'moyen',
            sanitizersRecommandes: ['validateUrl', 'sanitizeUrl']
        },
        
        // Propriétés à faible risque (mais à surveiller)
        {
            nom: 'innerText',
            type: 'dom',
            risque: 'faible',
            sanitizersRecommandes: []
        },
        {
            nom: 'value',
            type: 'dom',
            risque: 'faible',
            sanitizersRecommandes: []
        }
    ];

    // Méthodes dangereuses
    private methodesDangereuses = [
        'eval',
        'function',
        'settimeout',
        'setinterval',
        'setimmediate',
        'execscript'
    ];

    // Fonctions de sanitization reconnues
    private sanitizersConnus = [
        'DOMPurify.sanitize',
        'sanitizeHtml',
        'escapeHtml',
        'escape',
        'encodeURI',
        'encodeURIComponent',
        'escapeString',
        'validator.escape',
        'xssFilters',
        'sanitize'
    ];

    // Sources d'entrée utilisateur pour XSS
    private sourcesEntreeXSS = [
        // Cote serveur (Node/Express)
        'req.params',
        'req.query',
        'req.body',
        'req.headers',
        'req.cookies',
        'request.params',
        'request.query',
        'request.body',
        'request.headers',
        'request.cookies',

        // URL et navigation
        'location.href',
        'location.search',
        'location.hash',
        'document.URL',
        'document.documentURI',
        'document.baseURI',
        'window.location',
        
        // Formulaires et input
        'document.forms',
        'document.getElementById',
        'document.querySelector',
        'document.getElementsByTagName',
        
        // Cookies et stockage
        'document.cookie',
        'localStorage',
        'sessionStorage',
        'IndexedDB',
        
        // Réseau
        'XMLHttpRequest',
        'fetch',
        'Response',
        'Request',
        
        // Métadonnées
        'document.referrer',
        'window.name',
        'history.state',
        
        // Mobile
        'navigator.userAgent',
        'navigator.platform',
        'screen.width',
        'screen.height'
    ];

    // Patterns de payload XSS courants
    private patternsXSS = [
        /<script[^>]*>/i,
        /javascript:/i,
        /on\w+\s*=/i,  // onclick=, onload=, etc.
        /data:/i,
        /vbscript:/i,
        /expression\s*\(/i
    ];

    // Frameworks et bibliothèques avec protection XSS intégrée
    private frameworksAvecProtection = [
        'react',
        'vue',
        'angular',
        'svelte',
        'ember',
        'preact'
    ];

    /**
     * Analyse un nœud AST pour détecter les vulnérabilités XSS
     */
    analyser(noeud: any, contexteNoeud: NoeudAvecContexte, contexteAnalyse: ContexteAnalyse): Vulnerabilite[] {
        const vulnerabilites: Vulnerabilite[] = [];

        // Détecter les assignations de propriétés DOM dangereuses
        if (t.isAssignmentExpression(noeud)) {
            const vuln = this.analyserAssignationPropriete(noeud, contexteNoeud, contexteAnalyse);
            if (vuln) {
                vulnerabilites.push(vuln);
            }
        }

        // Détecter les appels de méthodes dangereuses
        if (t.isCallExpression(noeud)) {
            const vulns = this.analyserAppelMethode(noeud, contexteNoeud, contexteAnalyse);
            vulnerabilites.push(...vulns);
        }

        // Détecter le XSS stocké côté backend : souligner la propriété dangereuse (content,)
        // et non l'appel Review.create entier — on visite l'ObjectProperty directement.
        if (t.isObjectProperty(noeud)) {
            const vuln = this.analyserObjectPropertyXSSStocke(noeud, contexteNoeud, contexteAnalyse);
            if (vuln) { vulnerabilites.push(vuln); }
        }

        // Détecter les template literals dangereux
        if (t.isTemplateLiteral(noeud)) {
            const vuln = this.analyserTemplateLiteral(noeud, contexteNoeud, contexteAnalyse);
            if (vuln) {
                vulnerabilites.push(vuln);
            }
        }

        // Détecter les URLs JavaScript dangereuses
        if (t.isStringLiteral(noeud)) {
            const vuln = this.analyserUrlJavaScript(noeud, contexteNoeud, contexteAnalyse);
            if (vuln) {
                vulnerabilites.push(vuln);
            }
        }


        // Détecter les événements inline
        const vulnsEvenements = this.analyserEvenementsInline(noeud, contexteNoeud, contexteAnalyse);
        vulnerabilites.push(...vulnsEvenements);

        return vulnerabilites;
    }

    /**
     * Analyse une assignation de propriété DOM
     */
    private analyserAssignationPropriete(
        assignation: t.AssignmentExpression,
        contexteNoeud: NoeudAvecContexte,
        contexteAnalyse: ContexteAnalyse
    ): Vulnerabilite | null {
        // Vérifier si c'est une assignation à une propriété DOM
        if (!t.isMemberExpression(assignation.left)) {
            return null;
        }

        const nomPropriete = this.obtenirNomPropriete(assignation.left);
        if (!nomPropriete) {
            return null;
        }

        // Vérifier si c'est une propriété dangereuse
        const proprieteDangereuse = this.trouverProprieteDangereuse(nomPropriete);
        if (!proprieteDangereuse) {
            return null;
        }

        // Vérifier si la valeur assignée est dangereuse
        const valeurEstDangereuse = this.valeurEstDangereuseXSS(
            assignation.right, 
            contexteNoeud, 
            contexteAnalyse,
            proprieteDangereuse.nom
        );

        const estValeurDynamique = this.estValeurDynamiqueDOM(assignation.right, contexteNoeud);
        const proprieteTresDangereuse = ['innerHTML', 'outerHTML', 'insertAdjacentHTML'].includes(proprieteDangereuse.nom);

        if (!valeurEstDangereuse && !(proprieteTresDangereuse && estValeurDynamique)) {
            return null;
        }

        // Vérifier si la valeur est déjà sanitized
        const estSanitize = this.valeurEstSanitizee(assignation.right, contexteNoeud);
        if (estSanitize) {
            return null;
        }

        // Vérifier le contexte du framework
        const framework = contexteAnalyse.metadata.framework;
        if (framework && this.frameworksAvecProtection.includes(framework)) {
            // Certains frameworks ont une protection XSS intégrée
            // Vérifier si c'est une prop spéciale du framework
            if (this.estPropFrameworkSecurisee(framework, nomPropriete, contexteNoeud)) {
                return null;
            }
        }

        return this.creerVulnerabiliteXSS(
            assignation,
            proprieteDangereuse.type,
            contexteNoeud,
            contexteAnalyse,
            `Assignation non sécurisée à ${nomPropriete} avec entrée utilisateur`,
            proprieteDangereuse
        );
    }

    /**
     * Détecte le XSS stocké en visitant directement l'ObjectProperty dangereuse.
     * Permet de souligner `content,` plutôt que l'appel Review.create entier.
     * AnalyseurPrincipal passe chaque ObjectProperty à toutes les règles —
     * on vérifie ici que la prop est à l'intérieur d'un appel de stockage.
     */
    private analyserObjectPropertyXSSStocke(
        noeud: t.ObjectProperty,
        contexteNoeud: NoeudAvecContexte,
        contexteAnalyse: ContexteAnalyse
    ): Vulnerabilite | null {
        const champsSensibles = new Set(['content', 'html', 'body', 'message', 'text', 'comment', 'description', 'note', 'bio']);
        const methodesStockage = new Set(['create', 'insertOne', 'insertMany', 'save', 'findOneAndUpdate', 'updateOne', 'updateMany']);

        // Nom de la propriété
        const nomProp = t.isIdentifier(noeud.key) ? noeud.key.name
            : t.isStringLiteral(noeud.key) ? noeud.key.value : '';
        if (!champsSensibles.has(nomProp.toLowerCase())) { return null; }

        // Contexte backend uniquement
        if (!/\b(req|res|router|express|prisma|mongoose)\b/.test(contexteAnalyse.contenu)) { return null; }

        // La valeur doit provenir d'une source utilisateur
        const valeur = noeud.value;
        const estDangereuse =
            this.argEstSourceUtilisateurXSS(valeur, contexteNoeud, contexteAnalyse) ||
            (t.isIdentifier(valeur) && this.variableVientDeReqBody(valeur.name, contexteNoeud, contexteAnalyse));
        if (!estDangereuse) { return null; }

        // Le grand-parent doit être un appel de stockage (create, insertOne…)
        // parents[0] = ObjectExpression, parents[1] = CallExpression arguments[0]
        // parents[2] = la CallExpression elle-même
        const callParent = contexteNoeud.parents.find(p => t.isCallExpression(p));
        if (!callParent || !t.isCallExpression(callParent)) { return null; }
        const nomMethode = this.obtenirNomMethode(callParent.callee);
        const nomCourt = nomMethode.includes('.') ? nomMethode.split('.').pop()! : nomMethode;
        if (!methodesStockage.has(nomCourt)) { return null; }

        return this.creerVulnerabiliteXSS(
            noeud, 'stocke', contexteNoeud, contexteAnalyse,
            `XSS stocké — la propriété "${nomProp}" contient des données utilisateur non sanitisées ` +
            `qui seront stockées puis réaffichées à d'autres utilisateurs.`,
            null
        );
    }

    /**
     * Détecte le XSS stocké côté serveur : Model.create/insertOne avec contenu HTML non sanitisé
     * Couvre Review.create({ content }), db.insertOne({ html }), etc.
     */
    private analyserXSSStockeBackend(
        appel: t.CallExpression,
        contexteNoeud: NoeudAvecContexte,
        contexteAnalyse: ContexteAnalyse
    ): Vulnerabilite | null {
        const nomMethode = this.obtenirNomMethode(appel.callee);
        const methodesStockage = ['create', 'insertOne', 'insertMany', 'save', 'findOneAndUpdate', 'updateOne', 'updateMany'];
        const nomCourt = nomMethode.includes('.') ? nomMethode.split('.').pop()! : nomMethode;

        if (!methodesStockage.includes(nomCourt)) { return null; }

        // Vérifier si on est dans un fichier backend (présence de req., res., router., etc.)
        const estBackend = /\b(req|res|router|express|prisma|mongoose)\b/.test(contexteAnalyse.contenu);
        if (!estBackend) { return null; }

        // Champs HTML sensibles susceptibles de stocker du XSS
        const champsSensibles = new Set(['content', 'html', 'body', 'message', 'text', 'comment', 'description', 'note', 'bio']);

        if (appel.arguments.length === 0) { return null; }
        const premierArg = appel.arguments[0];

        let argContientChampSensible = false;

        if (t.isObjectExpression(premierArg)) {
            for (const prop of premierArg.properties) {
                if (!t.isObjectProperty(prop)) { continue; }
                const nomProp = t.isIdentifier(prop.key) ? prop.key.name
                    : t.isStringLiteral(prop.key) ? prop.key.value : '';
                if (!champsSensibles.has(nomProp.toLowerCase())) { continue; }

                // La valeur vient-elle d'une source utilisateur ?
                const valeur = prop.value as t.Node;
                if (this.argEstSourceUtilisateurXSS(valeur, contexteNoeud, contexteAnalyse)) {
                    argContientChampSensible = true;
                    break;
                }
                // Ou c'est un shorthand { content } → vérifier si content vient de req.body
                if (t.isIdentifier(valeur) &&
                    this.variableVientDeReqBody(valeur.name, contexteNoeud, contexteAnalyse)) {
                    argContientChampSensible = true;
                    break;
                }
            }
        }

        if (!argContientChampSensible) { return null; }

        return this.creerVulnerabiliteXSS(
            appel, 'stocke', contexteNoeud, contexteAnalyse,
            `XSS stocké — ${nomMethode}() enregistre un champ HTML non sanitisé issu de req.body. ` +
            `Tout visiteur consultant ce contenu exécutera le script injecté.`,
            null
        );
    }

    /**
     * Vérifie si une variable vient de req.body.
     * Couvre les deux formes :
     *   - const content = req.body.content   (MemberExpression directe)
     *   - const { content } = req.body       (destructuration — cas products.ts)
     */
    private variableVientDeReqBody(
        nom: string,
        contexteNoeud: NoeudAvecContexte,
        contexteAnalyse: ContexteAnalyse
    ): boolean {
        const decl = contexteNoeud.portee?.get(nom);

        if (decl) {
            // Cas 1 : const content = req.body.content
            if (t.isVariableDeclarator(decl) && decl.init) {
                const init = decl.init;
                if (t.isMemberExpression(init)) {
                    const nomInit = this.obtenirNomMembre(init as t.MemberExpression);
                    if (nomInit.startsWith('req.body') || nomInit.startsWith('request.body')) {
                        return true;
                    }
                }
            }
        }

        // Cas 2 (destructuration) : const { content, rating } = req.body
        // La portée pointe vers l'ObjectProperty du pattern, pas un VariableDeclarator simple.
        // On utilise le texte source comme fallback fiable.
        const ligneActuelle = contexteNoeud.position?.debut?.ligne ?? 1;
        const lignes = contexteAnalyse.contenu.split('\n');
        // Chercher dans les 20 lignes précédant l'appel .create()
        const debut = Math.max(0, ligneActuelle - 20);
        const extrait = lignes.slice(debut, ligneActuelle).join('\n');

        // Matches: { content } = req.body  ou  { content, rating } = req.body
        const destructRegex = new RegExp(
            `\\{[^}]*\\b${nom}\\b[^}]*\\}\\s*=\\s*(?:req|request)\\.body`,
            'i'
        );
        if (destructRegex.test(extrait)) { return true; }

        // Matches: req.body.content  ou  request.body[content]
        const memberRegex = new RegExp(
            `(?:req|request)\\.body(?:\\.${nom}|\\['${nom}'\\]|\\["${nom}"\\])`,
            'i'
        );
        return memberRegex.test(extrait);
    }

    private argEstSourceUtilisateurXSS(
        noeud: t.Node,
        contexteNoeud: NoeudAvecContexte,
        contexteAnalyse: ContexteAnalyse
    ): boolean {
        if (t.isMemberExpression(noeud)) {
            const nom = this.obtenirNomMembre(noeud as t.MemberExpression);
            if (nom.startsWith('req.body') || nom.startsWith('req.query') || nom.startsWith('req.params')) {
                return true;
            }
        }
        if (t.isIdentifier(noeud)) {
            return this.sourcesEntreeXSS.some(s => noeud.name === s.split('.').pop());
        }
        return false;
    }

    private obtenirNomMembre(membre: t.MemberExpression): string {
        const obj = t.isIdentifier(membre.object) ? membre.object.name
            : t.isMemberExpression(membre.object) ? this.obtenirNomMembre(membre.object) : '';
        const prop = t.isIdentifier(membre.property) ? membre.property.name : '';
        return obj ? `${obj}.${prop}` : prop;
    }

    /**
     * Analyse un appel de méthode dangereuse
     */
    private analyserAppelMethode(
        appel: t.CallExpression,
        contexteNoeud: NoeudAvecContexte,
        contexteAnalyse: ContexteAnalyse
    ): Vulnerabilite[] {
        const vulnerabilites: Vulnerabilite[] = [];
        const nomMethode = this.obtenirNomMethode(appel.callee);

        // Vérifier les méthodes dangereuses (eval, Function, etc.)
        if (this.estMethodeDangereuse(nomMethode)) {
            if (appel.arguments.length > 0) {
                const premierArg = appel.arguments[0];
                if (nomMethode.toLowerCase() === 'eval' && !t.isStringLiteral(premierArg)) {
                    vulnerabilites.push(
                        this.creerVulnerabiliteXSS(
                            appel,
                            'dom',
                            contexteNoeud,
                            contexteAnalyse,
                            'Utilisation de eval() avec un argument dynamique',
                            null
                        )
                    );
                    return vulnerabilites;
                }
                if (this.valeurEstDangereuseXSS(premierArg, contexteNoeud, contexteAnalyse, nomMethode)) {
                    vulnerabilites.push(
                        this.creerVulnerabiliteXSS(
                            appel,
                            'dom',
                            contexteNoeud,
                            contexteAnalyse,
                            `Utilisation de ${nomMethode} avec entrée utilisateur`,
                            null
                        )
                    );
                }
            }
        }

        // Vérifier les méthodes DOM comme document.write()
        if (nomMethode === 'write' || nomMethode === 'writeln') {
            if (this.estAppelDocument(appel.callee)) {
                vulnerabilites.push(
                    this.creerVulnerabiliteXSS(
                        appel,
                        'dom',
                        contexteNoeud,
                        contexteAnalyse,
                        `Utilisation de document.${nomMethode}() - méthode dangereuse`,
                        null
                    )
                );
            }
        }

        return vulnerabilites;
    }

    /**
     * Analyse un template literal pour XSS
     */
    private analyserTemplateLiteral(
        template: t.TemplateLiteral,
        contexteNoeud: NoeudAvecContexte,
        contexteAnalyse: ContexteAnalyse
    ): Vulnerabilite | null {
        // Vérifier si le template est utilisé dans un contexte dangereux
        const contexteDangereux = this.estDansContexteDangereux(contexteNoeud);
        if (!contexteDangereux) {
            return null;
        }

        // Vérifier si le template contient des expressions dangereuses
        let contientExpressionDangereuse = false;
        
        for (const expression of template.expressions) {
            if (this.expressionEstDangereuseXSS(expression, contexteNoeud, contexteAnalyse)) {
                contientExpressionDangereuse = true;
                break;
            }
        }

        if (!contientExpressionDangereuse) {
            return null;
        }

        // Vérifier les patterns XSS dans les parties fixes du template
        for (const quasi of template.quasis) {
            if (this.contientPatternXSS(quasi.value.raw)) {
                return this.creerVulnerabiliteXSS(
                    template,
                    'reflechi',
                    contexteNoeud,
                    contexteAnalyse,
                    'Template literal contenant des patterns XSS',
                    null
                );
            }
        }

        return this.creerVulnerabiliteXSS(
            template,
            'reflechi',
            contexteNoeud,
            contexteAnalyse,
            'Template literal avec expressions non sécurisées dans un contexte HTML/JavaScript',
            null
        );
    }

    /**
     * Analyse une URL JavaScript dangereuse
     */
    private analyserUrlJavaScript(
    literal: t.StringLiteral, // Changer de t.Literal à t.StringLiteral
    contexteNoeud: NoeudAvecContexte,
    contexteAnalyse: ContexteAnalyse
): Vulnerabilite | null {
    const valeur = literal.value;
        if (typeof valeur !== 'string') {
            return null;
        }

        // Vérifier les URLs JavaScript dangereuses
        if (valeur.toLowerCase().startsWith('javascript:')) {
            // Vérifier le contexte (assignation à href, src, etc.)
            const contexte = this.obtenirContexteAssignation(contexteNoeud);
            if (contexte && this.estContexteUrlDangereux(contexte)) {
                return this.creerVulnerabiliteXSS(
                    literal,
                    'javascript_url',
                    contexteNoeud,
                    contexteAnalyse,
                    'URL JavaScript dangereuse détectée',
                    null
                );
            }
        }

        // Vérifier les data URLs avec JavaScript
        if (valeur.toLowerCase().startsWith('data:text/html') || 
            valeur.toLowerCase().startsWith('data:application/x-javascript')) {
            if (this.contientPatternXSS(valeur)) {
                return this.creerVulnerabiliteXSS(
                    literal,
                    'base64',
                    contexteNoeud,
                    contexteAnalyse,
                    'Data URL contenant du JavaScript potentiellement dangereux',
                    null
                );
            }
        }

        return null;
    }

    /**
     * Analyse les événements inline dangereux
     */
    private analyserEvenementsInline(
        noeud: t.Node,
        contexteNoeud: NoeudAvecContexte,
        contexteAnalyse: ContexteAnalyse
    ): Vulnerabilite[] {
        const vulnerabilites: Vulnerabilite[] = [];

        // Vérifier les attributs avec handlers d'événements
        if (t.isJSXAttribute(noeud)) {
            const vuln = this.analyserAttributJSX(noeud, contexteNoeud, contexteAnalyse);
            if (vuln) {
                vulnerabilites.push(vuln);
            }
        }

        // Vérifier les expressions avec onclick=, onload=, etc.
        if (t.isStringLiteral(noeud) || t.isTemplateLiteral(noeud)) {
            const valeur = this.obtenirValeurString(noeud);
            if (valeur && this.contientEvenementInline(valeur)) {
                // Vérifier le contexte (dans un attribut HTML/JSX)
                if (this.estDansAttributHTML(contexteNoeud)) {
                    vulnerabilites.push(
                        this.creerVulnerabiliteXSS(
                            noeud,
                            'dom',
                            contexteNoeud,
                            contexteAnalyse,
                            'Événement inline détecté dans un attribut',
                            null
                        )
                    );
                }
            }
        }

        return vulnerabilites;
    }

    /**
     * Analyse un attribut JSX dangereux
     */
    private analyserAttributJSX(
        attribut: any,
        contexteNoeud: NoeudAvecContexte,
        contexteAnalyse: ContexteAnalyse
    ): Vulnerabilite | null {
        const nomAttribut = attribut.name?.name;
        if (!nomAttribut) {
            return null;
        }

        // Vérifier les attributs dangereux
        const attributsDangereux = [
            'dangerouslySetInnerHTML',
            'innerHTML',
            'outerHTML'
        ];

        if (attributsDangereux.includes(nomAttribut)) {
            // Vérifier si la valeur est dangereuse
            const valeur = attribut.value;
            if (valeur && this.valeurEstDangereuseXSS(valeur, contexteNoeud, contexteAnalyse, nomAttribut)) {
                return this.creerVulnerabiliteXSS(
                    attribut,
                    'dom',
                    contexteNoeud,
                    contexteAnalyse,
                    `Attribut JSX dangereux: ${nomAttribut}`,
                    null
                );
            }
        }

        // Vérifier les attributs d'événements avec des strings
        if (nomAttribut.startsWith('on') && attribut.value) {
            if (t.isStringLiteral(attribut.value) || t.isTemplateLiteral(attribut.value)) {
                return this.creerVulnerabiliteXSS(
                    attribut,
                    'dom',
                    contexteNoeud,
                    contexteAnalyse,
                    `Événement JSX avec string: ${nomAttribut}`,
                    null
                );
            }
        }

        return null;
    }

    /**
     * Vérifie si une valeur est dangereuse pour XSS
     */
    private valeurEstDangereuseXSS(
        valeur: t.Node,
        contexteNoeud: NoeudAvecContexte,
        contexteAnalyse: ContexteAnalyse,
        contextePropriete: string
    ): boolean {
        // Appel à une fonction du projet qui renvoie une entrée utilisateur : getId(req)
        if (moteurTaintInterFonctions.appelRetourneEntree(valeur, contexteNoeud)) {
            return true;
        }

        // Identifiers (variables)
        if (t.isIdentifier(valeur)) {
            return this.variableEstDangereuseXSS(valeur.name, contexteNoeud, contexteAnalyse);
        }
        
        // Member expressions (obj.prop)
        if (t.isMemberExpression(valeur)) {
            const nomComplet = this.obtenirNomCompletMembre(valeur);
            return this.variableEstDangereuseXSS(nomComplet, contexteNoeud, contexteAnalyse);
        }
        
        // Call expressions
        if (t.isCallExpression(valeur)) {
            const nomFonction = this.obtenirNomMethode(valeur.callee);
            
            // Certaines fonctions retournent de l'entrée utilisateur
            const fonctionsRetournantEntree = [
                'getElementById',
                'querySelector',
                'getElementsByTagName',
                'getElementsByClassName',
                'getAttribute',
                'getElementsByName'
            ];
            
            if (fonctionsRetournantEntree.includes(nomFonction)) {
                return true;
            }
        }
        
        // Template literals avec expressions
        if (t.isTemplateLiteral(valeur)) {
            return valeur.expressions.length > 0;
        }
        
        // String literals avec patterns XSS
        if (t.isStringLiteral(valeur)) {
            return this.contientPatternXSS(valeur.value);
        }
        
        // Binary expressions avec concaténation
        if (t.isBinaryExpression(valeur) && valeur.operator === '+') {
            return this.concatenationContientDangerXSS(valeur, contexteNoeud, contexteAnalyse);
        }
        
        return false;
    }

    /**
     * Vérifie si une variable est dangereuse pour XSS
     */
    private variableEstDangereuseXSS(nomVariable: string, contexteNoeud: NoeudAvecContexte, contexteAnalyse: ContexteAnalyse): boolean {
        const nomMinuscule = nomVariable.toLowerCase();
        
        // Vérifier les sources d'entrée utilisateur
        for (const source of this.sourcesEntreeXSS) {
            const sourceMinuscule = source.toLowerCase();
            const sourceNormalisee = sourceMinuscule.replace(/\./g, '_');
            const nomAvecUnderscore = nomMinuscule.replace(/\./g, '_');

            if (
                nomMinuscule.includes(sourceMinuscule) ||
                nomMinuscule.includes(sourceNormalisee) ||
                nomAvecUnderscore.includes(sourceNormalisee)
            ) {
                return true;
            }
        }
        
        // Patterns stricts — éviter les faux positifs sur des variables courantes
        const patternsDangereux = [
            /user(input|data)/i,
            /^(rawhtml|unsafehtml|dirtyhtml)$/i,
            /^(comment|payload|injection)s?$/i,
            /unvalidated|untrusted|unsafe/i,
            /from_(client|browser|frontend|user)/i,
            /external(content|data|input)/i
        ];
        
        for (const pattern of patternsDangereux) {
            if (pattern.test(nomMinuscule)) {
                return true;
            }
        }
        
        // Vérifier dans la portée
        const declaration = contexteNoeud.portee.get(nomVariable);
        if (declaration && t.isVariableDeclarator(declaration) && declaration.init) {
            return this.valeurEstDangereuseXSS(
                declaration.init,
                contexteNoeud,
                contexteAnalyse,
                ''
            );
        }
        
        return false;
    }

    /**
     * Vérifie si une valeur est déjà sanitizée
     */
    /**
     * Valeur dynamique potentiellement controllable dans un sink DOM
     */
    private estValeurDynamiqueDOM(valeur: t.Node, contexteNoeud: NoeudAvecContexte): boolean {
        if (t.isStringLiteral(valeur) || t.isNumericLiteral(valeur) || t.isBooleanLiteral(valeur) || t.isNullLiteral(valeur)) {
            return false;
        }

        if (t.isIdentifier(valeur)) {
            // Variable jamais réassignée et initialisée par un littéral : pas dynamique
            const liaison = contexteNoeud.chemin?.scope.getBinding(valeur.name);
            const declaration = liaison?.path.node;
            return !(liaison?.constant && t.isVariableDeclarator(declaration) && t.isStringLiteral(declaration.init));
        }

        if (t.isMemberExpression(valeur)) {
            return true;
        }

        if (t.isTemplateLiteral(valeur)) {
            return valeur.expressions.length > 0;
        }

        if (t.isBinaryExpression(valeur) && valeur.operator === '+') {
            return true;
        }

        if (t.isCallExpression(valeur)) {
            return true;
        }

        return false;
    }

    private valeurEstSanitizee(valeur: t.Node, contexteNoeud: NoeudAvecContexte): boolean {
        // Vérifier les appels de fonctions de sanitization
        if (t.isCallExpression(valeur)) {
    let nomFonction = '';
    
    if (t.isMemberExpression(valeur.callee)) {
        nomFonction = this.obtenirNomCompletMembre(valeur.callee);
    } else if (t.isIdentifier(valeur.callee)) {
        nomFonction = valeur.callee.name;
    } else {
        nomFonction = this.obtenirNomMethode(valeur.callee);
    }
    
    for (const sanitizer of this.sanitizersConnus) {
        if (nomFonction.includes(sanitizer)) {
            return true;
        }
    }
}
        
        // Vérifier les wrappers de sanitization
        if (t.isMemberExpression(valeur)) {
            const nomComplet = this.obtenirNomCompletMembre(valeur);
            if (nomComplet.includes('sanitized') ||
                nomComplet.includes('escaped') ||
                nomComplet.includes('encoded')) {
                return true;
            }
        }

        // Vérifier les identifiants dont le nom indique une valeur sanitisée
        // (ex: const clean = DOMPurify.sanitize(...); el.innerHTML = clean;)
        if (t.isIdentifier(valeur)) {
            const nom = valeur.name.toLowerCase();
            if (nom === 'clean' || nom === 'safe' || nom === 'sanitized' || nom === 'purified' ||
                nom === 'escaped' || nom === 'encoded' || nom.includes('sanitiz') || nom.includes('purif')) {
                return true;
            }
        }

        return false;
    }

    /**
     * Vérifie si une concaténation contient du danger XSS
     */
    private concatenationContientDangerXSS(
        expression: t.BinaryExpression,
        contexteNoeud: NoeudAvecContexte,
        contexteAnalyse: ContexteAnalyse
    ): boolean {
        const analyserCote = (cote: t.Node): boolean => {
            return this.valeurEstDangereuseXSS(cote, contexteNoeud, contexteAnalyse, '');
        };
        
        return analyserCote(expression.left) || analyserCote(expression.right);
    }

    /**
     * Vérifie si une expression est dangereuse pour XSS
     */
    private expressionEstDangereuseXSS(
        expression: t.Node,
        contexteNoeud: NoeudAvecContexte,
        contexteAnalyse: ContexteAnalyse
    ): boolean {
        return this.valeurEstDangereuseXSS(expression, contexteNoeud, contexteAnalyse, '');
    }

    /**
     * Vérifie si une string contient des patterns XSS
     */
    private contientPatternXSS(str: string): boolean {
        for (const pattern of this.patternsXSS) {
            if (pattern.test(str)) {
                return true;
            }
        }
        return false;
    }

    /**
     * Vérifie si une string contient un événement inline
     */
    private contientEvenementInline(str: string): boolean {
        return /\bon\w+\s*=\s*["']/.test(str) || /\bon\w+\s*=\s*`/.test(str);
    }

    /**
     * Vérifie si on est dans un contexte dangereux
     */
    private estDansContexteDangereux(contexteNoeud: NoeudAvecContexte): boolean {
        // Vérifier les assignations à des propriétés dangereuses
        for (const parent of contexteNoeud.parents) {
            if (t.isAssignmentExpression(parent)) {
                if (t.isMemberExpression(parent.left)) {
                    const nomPropriete = this.obtenirNomPropriete(parent.left);
                    if (nomPropriete && this.trouverProprieteDangereuse(nomPropriete)) {
                        return true;
                    }
                }
            }
            
            // Vérifier les appels de méthodes dangereuses
            if (t.isCallExpression(parent)) {
                const nomMethode = this.obtenirNomMethode(parent.callee);
                if (this.estMethodeDangereuse(nomMethode)) {
                    return true;
                }
            }
            
            // Vérifier les attributs JSX/HTML
            if (t.isJSXAttribute(parent)) {
                return true;
            }
        }
        
        return false;
    }

    /**
     * Obtient le contexte d'assignation
     */
    private obtenirContexteAssignation(contexteNoeud: NoeudAvecContexte): string | null {
        for (const parent of contexteNoeud.parents) {
            if (t.isAssignmentExpression(parent)) {
                if (t.isMemberExpression(parent.left)) {
                    return this.obtenirNomPropriete(parent.left);
                }
            }
        }
        return null;
    }

    /**
     * Vérifie si un contexte est dangereux pour les URLs
     */
    private estContexteUrlDangereux(contexte: string): boolean {
        const contextesDangereux = ['href', 'src', 'action', 'formaction', 'data', 'cite', 'poster'];
        return contextesDangereux.includes(contexte);
    }

    /**
     * Vérifie si on est dans un attribut JSX/HTML
     */
    private estDansAttributHTML(contexteNoeud: NoeudAvecContexte): boolean {
        for (const parent of contexteNoeud.parents) {
            if (t.isJSXAttribute(parent)) {
                return true;
            }
        }
        return false;
    }

    /**
     * Vérifie si une prop de framework est sécurisée
     */
    private estPropFrameworkSecurisee(
        framework: string,
        nomPropriete: string,
        contexteNoeud: NoeudAvecContexte
    ): boolean {
        if (framework === 'react') {
            // React escape automatiquement le contenu des props
            // Mais dangerouslySetInnerHTML est explicitement dangereux
            return nomPropriete !== 'dangerouslySetInnerHTML';
        }
        
        if (framework === 'vue') {
            // Vue a v-html qui est dangereux, mais v-text est safe
            return nomPropriete !== 'v-html' && nomPropriete !== 'innerHTML';
        }
        
        if (framework === 'angular') {
            // Angular a [innerHTML] qui est dangereux
            return nomPropriete !== 'innerHTML';
        }
        
        return false;
    }

    /**
     * Utilitaires pour obtenir les noms
     */
    private obtenirNomPropriete(membre: t.MemberExpression): string | null {
        if (t.isIdentifier(membre.property)) {
            return membre.property.name;
        }
        return null;
    }

    private obtenirNomMethode(callee: t.Node): string {
        if (t.isIdentifier(callee)) {
            return callee.name;
        }
        if (t.isMemberExpression(callee) && t.isIdentifier(callee.property)) {
            return callee.property.name;
        }
        return '';
    }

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

    private obtenirValeurString(noeud: t.Node): string | null {
        if (t.isStringLiteral(noeud)) {
            return noeud.value;
        }
        if (t.isTemplateLiteral(noeud) && noeud.quasis.length === 1) {
            return noeud.quasis[0].value.raw;
        }
        return null;
    }

    /**
     * Recherche une propriété dangereuse
     */
    private trouverProprieteDangereuse(nomPropriete: string): ProprieteDangereuse | null {
        return this.proprietesDangereuses.find(p => p.nom === nomPropriete) || null;
    }

    /**
     * Vérifie si c'est une méthode dangereuse
     */
    private estMethodeDangereuse(nomMethode: string): boolean {
        return this.methodesDangereuses.includes(nomMethode.toLowerCase());
    }

    /**
     * Vérifie si c'est un appel à document.xxx()
     */
    private estAppelDocument(callee: t.Node): boolean {
        if (t.isMemberExpression(callee)) {
            const objet = this.obtenirNomCompletMembre(callee);
            return objet.startsWith('document.');
        }
        return false;
    }

    /**
     * Crée une vulnérabilité XSS
     */
    private creerVulnerabiliteXSS(
        noeud: t.Node,
        type: TypeXSS,
        contexteNoeud: NoeudAvecContexte,
        contexteAnalyse: ContexteAnalyse,
        message: string,
        proprieteDangereuse: ProprieteDangereuse | null
    ): Vulnerabilite {
        const metadonneesOWASP: MetadonneesOWASP = {
            idOWASP: 'A03:2021',
            categorieOWASP: 'Cross-Site Scripting (XSS)',
            titreOWASP: 'Cross-Site Scripting',
            descriptionOWASP: `XSS permet à un attaquant d'exécuter du JavaScript dans le navigateur de la victime, lui permettant de voler des sessions, défigurer des sites web ou rediriger l'utilisateur vers des sites malveillants.`,
            impactPotentiel: 'Vol de session, défiguration de site, redirection malveillante, exécution de code arbitraire dans le navigateur',
            vecteurAttaque: `L'attaquant injecte du JavaScript malveillant qui est exécuté par le navigateur de la victime`,
            contreMesures: [
                'Encoder toutes les sorties dynamiques',
                'Utiliser des Content Security Policies (CSP)',
                'Valider et sanitizer toutes les entrées',
                'Utiliser des frameworks avec protection XSS intégrée',
                'Éviter les méthodes DOM dangereuses (innerHTML, eval)',
                'Mettre en place des headers de sécurité HTTP'
            ]
        };

        const ressources: RessourceApprentissage[] = [
            {
                titre: 'OWASP XSS Prevention Cheat Sheet',
                url: 'https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html',
                type: 'cheatsheet'
            },
            {
                titre: 'PortSwigger XSS Tutorial',
                url: 'https://portswigger.net/web-security/cross-site-scripting',
                type: 'tutoriel'
            },
            {
                titre: 'Content Security Policy (CSP) Guide',
                url: 'https://developer.mozilla.org/en-US/docs/Web/HTTP/CSP',
                type: 'documentation'
            }
        ];

        const codeVulnerable = contexteAnalyse.contenu.split('\n')[contexteNoeud.position.debut.ligne - 1]?.trim() || '';

        const vulnerabilite = creerVulnerabilite({
            idRegle: this.id,
            nom: `${this.nom} (${type})`,
            categorie: this.categorie,
            severite: this.severiteParDefaut,
            confidence: proprieteDangereuse?.risque === 'eleve' ? 90 : 75,
            fichier: contexteAnalyse.fichier,
            ligne: contexteNoeud.position.debut.ligne,
            colonne: contexteNoeud.position.debut.colonne,
            message: message,
            descriptionDetaillee: this.obtenirDescriptionDetailleeXSS(type),
            impactSecurite: 'Exécution de code arbitraire dans le navigateur des utilisateurs.',
            scenarioAttaque: this.obtenirScenarioAttaqueXSS(type),
            codeVulnerable,
            metadonneesOWASP: metadonneesOWASP,
            ressources: ressources,
            complexiteExploitation: 'FAIBLE',
            impactMetier: 'ELEVE',
            cvssScore: type === 'dom' ? 7.5 : 6.5
        });

        // Générer la correction
        const correction = this.genererCorrectionContextuelle(vulnerabilite, proprieteDangereuse, contexteAnalyse);
        vulnerabilite.correction = correction || undefined;
        vulnerabilite.correctionsAlternatives = this.genererCorrectionsAlternativesXss(proprieteDangereuse, vulnerabilite) || undefined;

        return vulnerabilite;
    }

    private genererCorrectionsAlternativesXss(
        proprieteDangereuse: ProprieteDangereuse | null,
        vulnerabilite: Vulnerabilite
    ): Correction[] {
        const alternatives: Correction[] = [];
        const message = vulnerabilite.message.toLowerCase();

        if (message.includes('eval')) {
            alternatives.push({
                description: 'Eval securise: remplacer eval par operations autorisees (whitelist)',
                code: [
                    "const allowedOps: Record<string, (a:number,b:number)=>number> = { '+': (a,b)=>a+b, '-': (a,b)=>a-b, '*': (a,b)=>a*b, '/': (a,b)=>a/b };"
                ].join('\n'),
                type: 'remplacement'
            });
            return alternatives;
        }

        if (proprieteDangereuse?.nom === 'innerHTML') {
            alternatives.push(
                {
                    description: 'Option 1: remplacer par textContent (sans HTML)',
                    code: 'element.textContent = contenu;',
                    type: 'remplacement'
                },
                {
                    description: 'Option 2: HTML autorise, echapper avec escapeHtml',
                    code: [
                        'function escapeHtml(str) {',
                        "  if (!str) return '';",
                        '  return str',
                        "    .replace(/&/g, '&amp;')",
                        "    .replace(/</g, '&lt;')",
                        "    .replace(/>/g, '&gt;')",
                        "    .replace(/\"/g, '&quot;')",
                        "    .replace(/'/g, '&#39;');",
                        '}',
                        '',
                        'function render(comment) {',
                        '  element.innerHTML = escapeHtml(comment);',
                        '}'
                    ].join('\n'),
                    type: 'remplacement'
                },
                {
                    description: 'Option 3: HTML riche avec DOMPurify',
                    code: [
                        "const DOMPurify = require('dompurify');",
                        '',
                        'function render(comment) {',
                        '  const clean = DOMPurify.sanitize(comment);',
                        '  element.innerHTML = clean;',
                        '}'
                    ].join('\n'),
                    type: 'remplacement'
                }
            );
        }

        return alternatives;
    }

    /**
     * Obtient la description détaillée selon le type de XSS
     */
    private obtenirDescriptionDetailleeXSS(type: TypeXSS): string {
        switch (type) {
            case 'dom':
                return `XSS DOM-based: Le script malveillant est exécuté en modifiant l'environnement DOM du document.`;
            case 'reflechi':
                return 'XSS Réfléchi: Le script est inclus dans la requête HTTP et immédiatement retourné dans la réponse.';
            case 'stocke':
                return 'XSS Stocké: Le script est stocké sur le serveur (base de données, fichiers) et servi à tous les utilisateurs.';
            case 'javascript_url':
                return 'XSS via URL JavaScript: Le script est exécuté via une URL commençant par javascript:.';
            case 'base64':
                return 'XSS via Data URL: Le script est encod? en base64 dans une data URL.';
            default:
                return 'Vulnérabilité Cross-Site Scripting détectée.';
        }
    }

    /**
     * Obtient le scénario d'attaque selon le type de XSS
     */
    private obtenirScenarioAttaqueXSS(type: TypeXSS): string {
        switch (type) {
            case 'dom':
                return 'Un attaquant injecte <script>alert(\'XSS\')</script> via un paramètre URL qui est utilisé avec innerHTML.';
            case 'reflechi':
                return 'Un attaquant envoie un lien contenant <script>stealCookies()</script> dans un paramètre, qui est réfléchi dans la réponse.';
            case 'stocke':
                return 'Un attaquant poste un commentaire contenant du JavaScript qui est stocké et affiché à tous les utilisateurs.';
            case 'javascript_url':
                return 'Un attaquant crée un lien <a href="javascript:alert(\'XSS\')">Cliquez ici</a>.';
            default:
                return 'Exécution de code JavaScript arbitraire dans le navigateur de la victime.';
        }
    }

    /**
     * Génère une correction pour une vulnérabilité XSS
     */
    genererCorrection(vulnerabilite: Vulnerabilite, proprieteDangereuse?: ProprieteDangereuse | null): Correction | null {
        if (vulnerabilite.message.toLowerCase().includes('eval')) {
            return {
                description: 'Remplacer eval() par un evaluateur borne (whitelist) ou une logique explicite.',
                code: [
                    "const allowedOps: Record<string, (a:number,b:number)=>number> = { '+': (a,b)=>a+b, '-': (a,b)=>a-b, '*': (a,b)=>a*b, '/': (a,b)=>a/b };"
                ].join('\n'),
                type: 'remplacement'
            };
        }

        if (!proprieteDangereuse) {
            return this.genererCorrectionGenerique();
        }

        switch (proprieteDangereuse.nom) {
            case 'innerHTML':
                if (proprieteDangereuse.alternativeSecurisee) {
                    return {
                        description: `Remplacer innerHTML par ${proprieteDangereuse.alternativeSecurisee}`,
                        code: `element.${proprieteDangereuse.alternativeSecurisee} = contenu;`,
                        type: 'remplacement'
                    };
                } else if (proprieteDangereuse.sanitizersRecommandes.length > 0) {
                    return {
                        description: `Sanitizer le contenu avec ${proprieteDangereuse.sanitizersRecommandes[0]}`,
                        code: `element.innerHTML = ${proprieteDangereuse.sanitizersRecommandes[0]}(contenu);`,
                        type: 'remplacement'
                    };
                }
                break;

            case 'outerHTML':
                if (proprieteDangereuse.sanitizersRecommandes.length > 0) {
                    return {
                        description: `Sanitizer le contenu avant d'utiliser outerHTML`,
                        code: `element.outerHTML = ${proprieteDangereuse.sanitizersRecommandes[0]}(contenu);`,
                        type: 'remplacement'
                    };
                }
                break;

            case 'document.write':
            case 'document.writeln':
                return {
                    description: 'Éviter document.write() - utiliser des méthodes DOM sécurisées',
                    code: '// Utiliser element.textContent ou element.appendChild à la place',
                    type: 'remplacement'
                };

            case 'insertAdjacentHTML':
                if (proprieteDangereuse.alternativeSecurisee) {
                    return {
                        description: `Remplacer insertAdjacentHTML par ${proprieteDangereuse.alternativeSecurisee}`,
                        code: `element.${proprieteDangereuse.alternativeSecurisee}('beforebegin', contenu);`,
                        type: 'remplacement'
                    };
                }
                break;

            case 'src':
            case 'href':
                return {
                    description: 'Valider et sanitizer les URLs avant de les utiliser',
                    code: 'element.src = validateUrl(urlConcat) || "about:blank";',
                    type: 'remplacement'
                };
        }

        return this.genererCorrectionGenerique();
    }

    private genererCorrectionContextuelle(
        vulnerabilite: Vulnerabilite,
        proprieteDangereuse: ProprieteDangereuse | null | undefined,
        contexteAnalyse: ContexteAnalyse
    ): Correction | null {
        const framework = (contexteAnalyse.metadata.framework || '').toLowerCase();
        const libraries = (contexteAnalyse.metadata.bibliotheques || []).map((b) => b.toLowerCase());
        const contient = (nom: string): boolean =>
            framework.includes(nom) || libraries.includes(nom) || contexteAnalyse.contenu.toLowerCase().includes(nom);

        if (contient('react') && proprieteDangereuse?.nom === 'innerHTML') {
            return {
                description: 'React: eviter dangerouslySetInnerHTML et rendre du texte echappe.',
                code: [
                    '<div>{userContent}</div>'
                ].join('\n'),
                type: 'remplacement'
            };
        }

        if ((contient('vue') || contient('nuxt')) && proprieteDangereuse?.nom === 'innerHTML') {
            return {
                description: 'Vue/Nuxt: preferer v-text; utiliser une sanitization stricte si v-html est requis.',
                code: [
                    '<div v-text="userContent" />',
                    '<!-- ou -->',
                    '<div v-html="sanitize(userContent)" />'
                ].join('\n'),
                type: 'remplacement'
            };
        }

        if (contient('next') || contient('express') || contient('nest')) {
            return {
                description: 'Backend Express: ne pas injecter des données utilisateur dans le HTML. Utiliser res.json() ou échapper le contenu.',
                code: [
                    "const escapeHtml = (s) => String(s).replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;').replace(/\"/g,'&quot;');",
                    'res.send(`<p>${escapeHtml(req.query.name)}</p>`);',
                    '// ou mieux : res.json({ name: req.query.name });'
                ].join('\n'),
                type: 'remplacement'
            };
        }

        return this.genererCorrection(vulnerabilite, proprieteDangereuse);
    }

    /**
     * Génère une correction générique pour XSS
     */
    private genererCorrectionGenerique(): Correction {
        return {
            description: 'Encoder ou sanitizer toutes les entrées utilisateur avant de les afficher',
            code: `const contenuSecurise = DOMPurify.sanitize(contenuUtilisateur);
element.innerHTML = contenuSecurise;`,
            type: 'remplacement'
        };
    }
}

// Export singleton
export const regleXSS = new RegleXSS();
export default regleXSS;

