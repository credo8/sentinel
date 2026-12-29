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
import { estConstante, estEntreeUtilisateur, hoteEstFixe } from '../analyseur/MoteurTaintInterFonctions';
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

        const valeur = assignation.right;
        const estURL = proprieteDangereuse.type === 'javascript_url';
        if (estURL && hoteEstFixe(valeur, contexteNoeud)) { return null; }

        const utilisateur = estEntreeUtilisateur(valeur, contexteNoeud);
        // Sans donnée utilisateur visible, seul du HTML construit à l'exécution mérite une remarque
        if (!utilisateur && (estURL || this.valeurEstSure(valeur, contexteNoeud))) { return null; }

        return this.creerVulnerabiliteXSS(
            assignation, proprieteDangereuse.type, contexteNoeud, contexteAnalyse,
            utilisateur
                ? `Donnée utilisateur affectée à ${nomPropriete} sans nettoyage`
                : `${nomPropriete} reçoit du HTML construit à l'exécution : vérifiez son origine`,
            proprieteDangereuse, utilisateur ? 'HAUTE' : 'BASSE'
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
        if (!estEntreeUtilisateur(valeur, contexteNoeud)) { return null; }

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
            `"${nomProp}" enregistre une donnée utilisateur telle quelle : à échapper si elle est affichée comme du HTML`,
            null, 'BASSE'
        );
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

        // eval() et setTimeout(texte) sont signalés par la règle d'injection de commande
        const html = /^writeln?$/.test(nomMethode) && this.estAppelDocument(appel.callee) ? appel.arguments[0]
            : nomMethode === 'insertAdjacentHTML' ? appel.arguments[1] : undefined;
        if (!html || this.valeurEstSure(html, contexteNoeud)) { return vulnerabilites; }

        const utilisateur = estEntreeUtilisateur(html, contexteNoeud);
        vulnerabilites.push(this.creerVulnerabiliteXSS(
            appel, 'dom', contexteNoeud, contexteAnalyse,
            utilisateur
                ? `${nomMethode}() écrit une donnée utilisateur dans la page sans nettoyage`
                : `${nomMethode}() écrit du HTML construit à l'exécution : vérifiez son origine`,
            null, utilisateur ? 'HAUTE' : 'BASSE'
        ));
        return vulnerabilites;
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

        if (nomAttribut !== 'dangerouslySetInnerHTML' || !t.isJSXExpressionContainer(attribut.value)) { return null; }

        const expression = attribut.value.expression;
        const html = t.isObjectExpression(expression)
            ? expression.properties.find((p): p is t.ObjectProperty => t.isObjectProperty(p) && t.isIdentifier(p.key, { name: '__html' }))?.value
            : expression;
        if (!html || this.valeurEstSure(html, contexteNoeud)) { return null; }

        const utilisateur = estEntreeUtilisateur(html, contexteNoeud);
        return this.creerVulnerabiliteXSS(
            attribut, 'dom', contexteNoeud, contexteAnalyse,
            utilisateur
                ? 'dangerouslySetInnerHTML affiche une donnée utilisateur sans nettoyage'
                : 'dangerouslySetInnerHTML affiche du HTML construit à l\'exécution : nettoyez-le avec DOMPurify',
            null, utilisateur ? 'HAUTE' : 'MOYENNE'
        );
    }

    /** Vrai si le HTML ne contient que des littéraux et des valeurs nettoyées */
    private valeurEstSure(valeur: t.Node, contexteNoeud: NoeudAvecContexte): boolean {
        if (estConstante(valeur, contexteNoeud) || t.isNumericLiteral(valeur)) { return true; }
        if (t.isTemplateLiteral(valeur)) { return valeur.expressions.every(e => this.valeurEstSure(e, contexteNoeud)); }
        if (t.isBinaryExpression(valeur)) {
            return this.valeurEstSure(valeur.left, contexteNoeud) && this.valeurEstSure(valeur.right, contexteNoeud);
        }
        if (t.isCallExpression(valeur)) {
            const nom = t.isMemberExpression(valeur.callee) ? this.obtenirNomCompletMembre(valeur.callee) : this.obtenirNomMethode(valeur.callee);
            return nom === 'JSON.stringify' || /saniti[sz]|purif|escape|encode|nettoy|echapp/i.test(nom);
        }
        if (t.isIdentifier(valeur)) {
            const liaison = contexteNoeud.chemin?.scope.getBinding(valeur.name);
            const declaration = liaison?.path.node;
            // const propre = DOMPurify.sanitize(x)
            return !!liaison?.constant && t.isVariableDeclarator(declaration)
                && t.isCallExpression(declaration.init) && this.valeurEstSure(declaration.init, contexteNoeud);
        }
        return false;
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
        proprieteDangereuse: ProprieteDangereuse | null,
        severite: Severite = this.severiteParDefaut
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
            severite,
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

