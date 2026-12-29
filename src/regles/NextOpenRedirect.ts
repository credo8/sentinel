import * as t from '@babel/types';
import {
    ContexteAnalyse,
    Correction,
    creerVulnerabilite,
    MetadonneesOWASP,
    RessourceApprentissage,
    RegleSecurite,
    Severite,
    Vulnerabilite
} from '../types/Vulnerabilite';
import { NoeudAvecContexte } from '../analyseur/ParseurAST';
import { moteurTaintInterFonctions } from '../analyseur/MoteurTaintInterFonctions';

// ---------------------------------------------------------------------------
// Types internes
// ---------------------------------------------------------------------------

/**
 * Sous-types de vulnérabilités de redirection ouverte Next.js détectés
 */
type TypeOpenRedirect =
    | 'api_route_res_redirect'
    | 'api_route_res_redirect_avec_code'
    | 'middleware_nextresponse_redirect'
    | 'middleware_referer_redirect'
    | 'get_server_side_props_redirect'
    | 'client_router_push'
    | 'client_window_location'
    | 'nextauth_callback_url'
    | 'url_protocol_relative'
    | 'new_url_override';

interface PatternRedirectDangereux {
    methode: string;
    objet?: string;
    type: TypeOpenRedirect;
    severite: Severite;
    cvss: number;
    description: string;
}

// ---------------------------------------------------------------------------
// Règle principale
// ---------------------------------------------------------------------------

/**
 * Règle de détection des redirections ouvertes (Open Redirect) dans les
 * applications Next.js.
 *
 * Une redirection ouverte se produit lorsqu'une URL de destination est
 * contrôlée par l'utilisateur (via un paramètre de requête, le corps de la
 * requête ou un en-tête) sans validation que cette URL est relative ou pointe
 * vers un domaine autorisé. Un attaquant peut exploiter cela pour rediriger
 * les victimes vers des sites de phishing.
 *
 * OWASP A01:2021 — Broken Access Control | CWE-601 — URL Redirection to Untrusted Site
 */
export class RegleNextOpenRedirect implements RegleSecurite {
    // Identifiants
    id = 'next-open-redirect';
    nom = 'Redirection Ouverte Next.js';
    description =
        'Détecte les redirections HTTP dont la destination est contrôlée par l\'utilisateur ' +
        'dans les applications Next.js : API routes, Middleware, getServerSideProps, ' +
        'router.push() côté client et NextAuth. Une redirection ouverte permet à un attaquant ' +
        'de rediriger les victimes vers des sites malveillants.';

    // Classification
    categorie = 'RedirectionOuverte';
    severiteParDefaut: Severite = 'HAUTE';
    tags = [
        'open-redirect',
        'nextjs',
        'redirection',
        'phishing',
        'owasp-a01',
        'cwe-601',
        'middleware',
        'api-routes',
        'getserversideprops',
        'nextauth'
    ];

    // Configuration
    active = true;
    priorite = 80;

    // Métadonnées OWASP/CWE
    idOWASP = 'A01:2021';
    idCWE = 'CWE-601';
    references = [
        'https://owasp.org/Top10/A01_2021-Broken_Access_Control/',
        'https://cheatsheetseries.owasp.org/cheatsheets/Unvalidated_Redirects_and_Forwards_Cheat_Sheet.html',
        'https://cwe.mitre.org/data/definitions/601.html',
        'https://nextjs.org/docs/app/building-your-application/routing/redirecting',
        'https://next-auth.js.org/configuration/callbacks#redirect-callback',
        'https://portswigger.net/web-security/open-redirect'
    ];

    // -----------------------------------------------------------------------
    // Tables de référence internes
    // -----------------------------------------------------------------------

    /**
     * Patterns de méthodes de redirection potentiellement dangereuses
     */
    private readonly patternsRedirectDangereux: PatternRedirectDangereux[] = [
        {
            methode: 'redirect',
            objet: 'res',
            type: 'api_route_res_redirect',
            severite: 'HAUTE',
            cvss: 7.4,
            description: 'res.redirect() avec URL contrôlée par l\'utilisateur dans une API Route'
        },
        {
            methode: 'redirect',
            objet: 'NextResponse',
            type: 'middleware_nextresponse_redirect',
            severite: 'HAUTE',
            cvss: 7.8,
            description: 'NextResponse.redirect() avec URL contrôlée par l\'utilisateur dans le middleware'
        },
        {
            methode: 'push',
            objet: 'router',
            type: 'client_router_push',
            severite: 'MOYENNE',
            cvss: 6.1,
            description: 'router.push() avec URL contrôlée par l\'utilisateur côté client'
        },
        {
            methode: 'replace',
            objet: 'router',
            type: 'client_router_push',
            severite: 'MOYENNE',
            cvss: 6.1,
            description: 'router.replace() avec URL contrôlée par l\'utilisateur côté client'
        }
    ];

    /** Noms courants des paramètres de redirection dans les URLs */
    private readonly nomsParamRedirection = [
        'returnUrl', 'return_url', 'returnTo', 'return_to',
        'redirect', 'redirectTo', 'redirect_to', 'redirectUrl', 'redirect_url',
        'next', 'nextUrl', 'next_url',
        'url', 'goto', 'target', 'destination', 'dest',
        'callback', 'callbackUrl', 'callback_url',
        'forward', 'forwardTo', 'origin',
        'continueUrl', 'continue', 'from', 'back', 'backUrl'
    ];

    /** Sources d'entrée utilisateur contenant potentiellement une URL de redirection */
    private readonly sourcesEntreeURL = [
        // Paramètres de requête (les plus courants)
        'req.query', 'request.query',
        'req.query.returnUrl', 'req.query.redirect', 'req.query.next',
        'req.query.url', 'req.query.callback', 'req.query.callbackUrl',
        'req.query.returnTo', 'req.query.redirectTo', 'req.query.goto',
        'req.query.target', 'req.query.destination', 'req.query.forward',
        // Corps de la requête
        'req.body', 'request.body',
        'req.body.redirectTo', 'req.body.returnUrl', 'req.body.callback',
        // En-têtes
        'req.headers.referer', 'req.headers.referrer',
        'request.headers.referer',
        // Next.js Middleware
        'req.nextUrl.searchParams', 'request.nextUrl.searchParams',
        'searchParams.get', 'nextUrl.searchParams',
        // Côté client
        'searchParams', 'window.location.search',
        'location.search', 'location.hash',
        'router.query', 'useRouter',
        // Next.js API routes
        'query.returnUrl', 'query.redirect', 'query.next', 'query.url'
    ];

    /** Noms de variables indiquant une URL potentiellement dangereuse */
    private readonly patternsNomURLDangereuse = [
        /returnUrl/i, /return_url/i, /returnTo/i,
        /redirectUrl/i, /redirect_url/i, /redirectTo/i, /redirect/i,
        /callbackUrl/i, /callback_url/i, /callback/i,
        /nextUrl/i, /next_url/i, /^next$/i,
        /^url$/i, /^goto$/i, /^target$/i,
        /destination/i, /forwardTo/i, /continueUrl/i,
        /backUrl/i, /^back$/i, /^from$/i,
        /referer$/i, /referrer$/i
    ];

    /** Noms de variables indiquant une URL validée (réduction des faux positifs) */
    private readonly patternsURLSecurisee = [
        /^safeUrl$/i, /^validatedUrl$/i, /^relativeUrl$/i,
        /^sanitizedUrl$/i, /^checkedUrl$/i, /^allowedUrl$/i,
        /^internalUrl$/i, /^localUrl$/i
    ];

    // -----------------------------------------------------------------------
    // Point d'entrée principal
    // -----------------------------------------------------------------------

    analyser(noeud: any, contexteNoeud: NoeudAvecContexte, contexteAnalyse: ContexteAnalyse): Vulnerabilite[] {
        const vulnerabilites: Vulnerabilite[] = [];

        if (!t.isCallExpression(noeud) && !t.isReturnStatement(noeud) && !t.isAssignmentExpression(noeud)) {
            return vulnerabilites;
        }

        // 1. Détecter res.redirect(userInput) dans les API routes
        if (t.isCallExpression(noeud)) {
            const vulnsRedirect = this.analyserRedirectsAPIRoute(noeud, contexteNoeud, contexteAnalyse);
            vulnerabilites.push(...vulnsRedirect);

            // 2. Détecter NextResponse.redirect(userInput) dans le middleware
            const vulnMiddleware = this.analyserNextResponseRedirect(noeud, contexteNoeud, contexteAnalyse);
            if (vulnMiddleware) {
                vulnerabilites.push(vulnMiddleware);
            }

            // 3. Détecter new URL(userInput) avec potentiel override de protocole
            const vulnNewURL = this.analyserNewURLDangereuse(noeud, contexteNoeud, contexteAnalyse);
            if (vulnNewURL) {
                vulnerabilites.push(vulnNewURL);
            }

            // 4. Détecter router.push(userInput) côté client
            const vulnRouter = this.analyserRouterPush(noeud, contexteNoeud, contexteAnalyse);
            if (vulnRouter) {
                vulnerabilites.push(vulnRouter);
            }

            // 5. Détecter searchParams.get('next') passé à redirect
            const vulnSearchParams = this.analyserSearchParams(noeud, contexteNoeud, contexteAnalyse);
            if (vulnSearchParams) {
                vulnerabilites.push(vulnSearchParams);
            }
        }

        // 6. Détecter return { redirect: { destination: query.returnUrl } } dans getServerSideProps
        if (t.isReturnStatement(noeud)) {
            const vulnGSSP = this.analyserGetServerSidePropsRedirect(noeud, contexteNoeud, contexteAnalyse);
            if (vulnGSSP) {
                vulnerabilites.push(vulnGSSP);
            }
        }

        // 7. Détecter window.location.href = searchParams.get('next')
        if (t.isAssignmentExpression(noeud)) {
            const vulnWindowLocation = this.analyserWindowLocation(noeud, contexteNoeud, contexteAnalyse);
            if (vulnWindowLocation) {
                vulnerabilites.push(vulnWindowLocation);
            }
        }

        return vulnerabilites;
    }

    // -----------------------------------------------------------------------
    // Analyseurs spécialisés
    // -----------------------------------------------------------------------

    /**
     * Détecte res.redirect(userInput) et res.redirect(301, userInput)
     * dans les API routes Next.js.
     */
    private analyserRedirectsAPIRoute(
        appel: t.CallExpression,
        contexteNoeud: NoeudAvecContexte,
        contexteAnalyse: ContexteAnalyse
    ): Vulnerabilite[] {
        const vulnerabilites: Vulnerabilite[] = [];

        const nomMethode = this.obtenirNomMethode(appel.callee);
        const nomObjet = this.obtenirNomObjet(appel.callee);

        // redirect(url) / permanentRedirect(url) importés de next/navigation
        if (t.isIdentifier(appel.callee) && /^(redirect|permanentRedirect)$/.test(nomMethode)) {
            const importeDeNext = /from\s+['"]next\/navigation['"]/.test(contexteAnalyse.contenu);
            if (importeDeNext && appel.arguments[0] && this.argumentEstURLDangereuse(appel.arguments[0], contexteNoeud, contexteAnalyse)) {
                vulnerabilites.push(this.creerVulnerabiliteInterne(
                    appel, 'api_route_res_redirect', contexteNoeud, contexteAnalyse,
                    `${nomMethode}(urlUtilisateur) — l'URL de destination est contrôlée par l'utilisateur sans validation. ` +
                    'Un attaquant peut rediriger les victimes vers un site de phishing.',
                    'HAUTE', 7.4
                ));
            }
            return vulnerabilites;
        }

        if (nomMethode !== 'redirect') {
            return vulnerabilites;
        }

        // res.redirect(...) ou response.redirect(...)
        const objetsSortie = ['res', 'response', 'resp'];
        if (!objetsSortie.includes(nomObjet)) {
            return vulnerabilites;
        }

        // res.redirect(url) — un seul argument
        if (appel.arguments.length >= 1) {
            const argURL = appel.arguments.length === 1
                ? appel.arguments[0]
                : appel.arguments[1]; // res.redirect(301, url)

            if (!argURL) {
                return vulnerabilites;
            }

            if (this.argumentEstURLDangereuse(argURL, contexteNoeud, contexteAnalyse)) {
                const avecCode = appel.arguments.length > 1;
                vulnerabilites.push(
                    this.creerVulnerabiliteInterne(
                        appel,
                        avecCode ? 'api_route_res_redirect_avec_code' : 'api_route_res_redirect',
                        contexteNoeud, contexteAnalyse,
                        `${nomObjet}.redirect(${avecCode ? 'code, ' : ''}urlUtilisateur) — ` +
                        'l\'URL de destination est contrôlée par l\'utilisateur sans validation. ' +
                        'Un attaquant peut rediriger les victimes vers un site de phishing.',
                        'HAUTE', avecCode ? 7.8 : 7.4
                    )
                );
            }
        }

        return vulnerabilites;
    }

    /**
     * Détecte NextResponse.redirect(urlUtilisateur) dans middleware.ts
     */
    private analyserNextResponseRedirect(
        appel: t.CallExpression,
        contexteNoeud: NoeudAvecContexte,
        contexteAnalyse: ContexteAnalyse
    ): Vulnerabilite | null {
        const nomMethode = this.obtenirNomMethode(appel.callee);
        const nomObjet = this.obtenirNomObjet(appel.callee);

        if (nomMethode !== 'redirect' || nomObjet !== 'NextResponse') {
            return null;
        }

        if (appel.arguments.length === 0) {
            return null;
        }

        const argURL = appel.arguments[0];

        // NextResponse.redirect(new URL(userInput, req.url)) — cas particulièrement dangereux
        if (t.isNewExpression(argURL) && t.isIdentifier(argURL.callee) && argURL.callee.name === 'URL') {
            if (argURL.arguments.length >= 1) {
                const premierArgURL = argURL.arguments[0];
                if (this.argumentEstURLDangereuse(premierArgURL, contexteNoeud, contexteAnalyse)) {
                    return this.creerVulnerabiliteInterne(
                        appel, 'new_url_override', contexteNoeud, contexteAnalyse,
                        'NextResponse.redirect(new URL(userInput, req.url)) — si userInput commence par ' +
                        '"https://evil.com", il override la base URL et redirige vers un site externe. ' +
                        'new URL("https://evil.com", "https://monsite.com") retourne "https://evil.com".',
                        'CRITIQUE', 8.2
                    );
                }
            }
        }

        // NextResponse.redirect(req.headers.get('referer')) — redirection basée sur Referer
        if (this.argumentEstReferer(argURL)) {
            return this.creerVulnerabiliteInterne(
                appel, 'middleware_referer_redirect', contexteNoeud, contexteAnalyse,
                'NextResponse.redirect() avec l\'en-tête Referer comme destination — ' +
                'l\'en-tête Referer est entièrement contrôlable par le client et peut pointer ' +
                'vers n\'importe quel site externe',
                'HAUTE', 7.5
            );
        }

        if (this.argumentEstURLDangereuse(argURL, contexteNoeud, contexteAnalyse)) {
            return this.creerVulnerabiliteInterne(
                appel, 'middleware_nextresponse_redirect', contexteNoeud, contexteAnalyse,
                'NextResponse.redirect() avec URL contrôlée par l\'utilisateur dans le middleware — ' +
                'le middleware s\'applique à toutes les routes, ampliant l\'impact d\'une ' +
                'redirection ouverte non validée',
                'HAUTE', 7.8
            );
        }

        return null;
    }

    /**
     * Détecte new URL(userInput, baseUrl) qui peut être exploité si userInput
     * est une URL absolue (override de la base).
     */
    private analyserNewURLDangereuse(
        appel: t.CallExpression,
        contexteNoeud: NoeudAvecContexte,
        contexteAnalyse: ContexteAnalyse
    ): Vulnerabilite | null {
        // Chercher new URL(...) — c'est une NewExpression, pas CallExpression
        // On l'intercepte via les arguments d'autres appels
        return null;
    }

    /**
     * Détecte router.push(urlUtilisateur) côté client (pages/app router)
     */
    private analyserRouterPush(
        appel: t.CallExpression,
        contexteNoeud: NoeudAvecContexte,
        contexteAnalyse: ContexteAnalyse
    ): Vulnerabilite | null {
        const nomMethode = this.obtenirNomMethode(appel.callee);
        const nomObjet = this.obtenirNomObjet(appel.callee);

        const methodesRouter = ['push', 'replace'];
        const objetRouter = ['router'];

        if (!methodesRouter.includes(nomMethode) || !objetRouter.includes(nomObjet)) {
            return null;
        }

        if (appel.arguments.length === 0) {
            return null;
        }

        const argURL = appel.arguments[0];

        if (this.argumentEstURLDangereuse(argURL, contexteNoeud, contexteAnalyse)) {
            return this.creerVulnerabiliteInterne(
                appel, 'client_router_push', contexteNoeud, contexteAnalyse,
                `router.${nomMethode}(urlUtilisateur) — l\'URL de navigation est contrôlée par ` +
                'l\'utilisateur (via searchParams, query, ou props). Un attaquant peut naviguer ' +
                'vers des pages non prévues ou injecter des URLs de phishing dans les redirections ' +
                'post-authentification',
                'MOYENNE', 6.1
            );
        }

        return null;
    }

    /**
     * Détecte searchParams.get('next') ou req.nextUrl.searchParams.get('next')
     * utilisé directement comme URL de redirection sans validation.
     */
    private analyserSearchParams(
        appel: t.CallExpression,
        contexteNoeud: NoeudAvecContexte,
        contexteAnalyse: ContexteAnalyse
    ): Vulnerabilite | null {
        const nomMethode = this.obtenirNomMethode(appel.callee);

        if (nomMethode !== 'get') {
            return null;
        }

        // Vérifier que c'est un searchParams.get(paramName)
        if (!t.isMemberExpression(appel.callee)) {
            return null;
        }

        const nomCompletCallee = this.obtenirNomComplet(appel.callee);
        if (!nomCompletCallee.toLowerCase().includes('searchparams')) {
            return null;
        }

        // Vérifier que le nom du paramètre est un nom de redirection connu
        if (appel.arguments.length > 0 && t.isStringLiteral(appel.arguments[0])) {
            const nomParam = appel.arguments[0].value;
            if (this.nomsParamRedirection.includes(nomParam)) {
                // Vérifier que ce résultat est utilisé dans un contexte de redirection
                if (this.estUtiliseDansContexteRedirection(contexteNoeud)) {
                    return this.creerVulnerabiliteInterne(
                        appel, 'middleware_nextresponse_redirect', contexteNoeud, contexteAnalyse,
                        `searchParams.get('${nomParam}') utilisé comme URL de redirection — ` +
                        'ce paramètre est entièrement contrôlable par l\'utilisateur. ' +
                        'Valider que l\'URL est relative avant de rediriger.',
                        'HAUTE', 7.4
                    );
                }
            }
        }

        return null;
    }

    /**
     * Détecte return { redirect: { destination: query.returnUrl } } dans
     * getServerSideProps.
     */
    private analyserGetServerSidePropsRedirect(
        retour: t.ReturnStatement,
        contexteNoeud: NoeudAvecContexte,
        contexteAnalyse: ContexteAnalyse
    ): Vulnerabilite | null {
        if (!retour.argument) {
            return null;
        }

        // Chercher un objet { redirect: { destination: ... } }
        if (!t.isObjectExpression(retour.argument)) {
            return null;
        }

        for (const prop of retour.argument.properties) {
            if (!t.isObjectProperty(prop)) {
                continue;
            }

            const nomProp = t.isIdentifier(prop.key) ? prop.key.name : '';
            if (nomProp !== 'redirect') {
                continue;
            }

            if (!t.isObjectExpression(prop.value)) {
                continue;
            }

            for (const sousProp of prop.value.properties) {
                if (!t.isObjectProperty(sousProp)) {
                    continue;
                }

                const nomSousProp = t.isIdentifier(sousProp.key) ? sousProp.key.name : '';
                if (nomSousProp !== 'destination') {
                    continue;
                }

                if (this.argumentEstURLDangereuse(sousProp.value, contexteNoeud, contexteAnalyse)) {
                    return this.creerVulnerabiliteInterne(
                        retour, 'get_server_side_props_redirect', contexteNoeud, contexteAnalyse,
                        'return { redirect: { destination: urlUtilisateur } } dans getServerSideProps — ' +
                        'la destination de redirection est contrôlée par l\'utilisateur (query param, etc.). ' +
                        'Valider que l\'URL est relative ou dans la liste des domaines autorisés.',
                        'HAUTE', 7.5
                    );
                }
            }
        }

        return null;
    }

    /**
     * Détecte window.location.href = searchParams.get('next') côté client
     */
    private analyserWindowLocation(
        assignation: t.AssignmentExpression,
        contexteNoeud: NoeudAvecContexte,
        contexteAnalyse: ContexteAnalyse
    ): Vulnerabilite | null {
        if (!t.isMemberExpression(assignation.left)) {
            return null;
        }

        const nomGauche = this.obtenirNomComplet(assignation.left);

        // window.location.href, location.href, location.replace
        const sinksLocationDangereux = ['window.location.href', 'location.href', 'document.location.href'];
        if (!sinksLocationDangereux.includes(nomGauche)) {
            return null;
        }

        if (this.argumentEstURLDangereuse(assignation.right, contexteNoeud, contexteAnalyse)) {
            return this.creerVulnerabiliteInterne(
                assignation, 'client_window_location', contexteNoeud, contexteAnalyse,
                `${nomGauche} = urlUtilisateur — redirection côté client vers une URL ` +
                'contrôlée par l\'utilisateur (paramètre de requête, localStorage, cookie). ' +
                'Sans validation, un attaquant peut rediriger la victime vers un site de phishing.',
                'HAUTE', 7.2
            );
        }

        return null;
    }

    // -----------------------------------------------------------------------
    // Helpers d'analyse
    // -----------------------------------------------------------------------

    /**
     * Détermine si un argument est une URL potentiellement contrôlée par l'utilisateur
     */
    private argumentEstURLDangereuse(
        noeud: t.Node,
        contexteNoeud: NoeudAvecContexte,
        contexteAnalyse: ContexteAnalyse
    ): boolean {
        // Appel à une fonction du projet qui renvoie une entrée utilisateur : getId(req)
        if (moteurTaintInterFonctions.appelRetourneEntree(noeud, contexteNoeud)) {
            return true;
        }

        if (t.isIdentifier(noeud)) {
            return this.estVariableURLDangereuse(noeud.name, contexteNoeud, contexteAnalyse);
        }

        if (t.isMemberExpression(noeud)) {
            const nomComplet = this.obtenirNomComplet(noeud);
            return this.estVariableURLDangereuse(nomComplet, contexteNoeud, contexteAnalyse);
        }

        if (t.isCallExpression(noeud)) {
            const nomMethode = this.obtenirNomMethode(noeud.callee);
            const nomComplet = this.obtenirNomComplet(noeud.callee);

            // searchParams.get('next'), req.query.next, etc.
            if (nomMethode === 'get' && nomComplet.toLowerCase().includes('searchparams')) {
                if (noeud.arguments.length > 0 && t.isStringLiteral(noeud.arguments[0])) {
                    return this.nomsParamRedirection.includes(noeud.arguments[0].value);
                }
                return true;
            }

            // req.query['returnUrl'] via bracket notation
            if (nomMethode === 'get' && nomComplet.toLowerCase().includes('query')) {
                return true;
            }

            // Appels chaînés sur des sources dangereuses
            if (this.estVariableURLDangereuse(nomComplet, contexteNoeud, contexteAnalyse)) {
                return true;
            }

            // Vérifier les arguments récursivement
            return noeud.arguments.some(arg => this.argumentEstURLDangereuse(arg, contexteNoeud, contexteAnalyse));
        }

        if (t.isTemplateLiteral(noeud)) {
            // Template literal dont une expression est une URL dangereuse
            return noeud.expressions.some(expr =>
                this.argumentEstURLDangereuse(expr, contexteNoeud, contexteAnalyse)
            );
        }

        if (t.isBinaryExpression(noeud) && noeud.operator === '+') {
            return this.argumentEstURLDangereuse(noeud.left, contexteNoeud, contexteAnalyse) ||
                   this.argumentEstURLDangereuse(noeud.right, contexteNoeud, contexteAnalyse);
        }

        // Gestion des expressions logiques (||, &&, ??)
if (t.isLogicalExpression(noeud)) {
    const operateur = (noeud as t.LogicalExpression).operator;
    if (operateur === '||' || operateur === '??') {
        return this.argumentEstURLDangereuse(noeud.left, contexteNoeud, contexteAnalyse);
    }
    if (operateur === '&&') {
        return this.argumentEstURLDangereuse(noeud.left, contexteNoeud, contexteAnalyse) ||
               this.argumentEstURLDangereuse(noeud.right, contexteNoeud, contexteAnalyse);
    }
}

        return false;
    }

    /**
     * Détermine si un nom de variable représente une URL potentiellement dangereuse
     */
    private estVariableURLDangereuse(
        nomVariable: string,
        contexteNoeud: NoeudAvecContexte,
        contexteAnalyse: ContexteAnalyse
    ): boolean {
        const nomMin = nomVariable.toLowerCase();

        // Noms sécurisés — ne pas signaler
        for (const pattern of this.patternsURLSecurisee) {
            if (pattern.test(nomVariable)) {
                return false;
            }
        }

        // Sources d'entrée directes
        for (const source of this.sourcesEntreeURL) {
            if (nomMin.startsWith(source.toLowerCase()) || nomMin === source.toLowerCase()) {
                return true;
            }
        }

        // Patterns de noms d'URL dangereux
        for (const pattern of this.patternsNomURLDangereuse) {
            if (pattern.test(nomVariable)) {
                return true;
            }
        }

        // Analyse de portée — la variable est-elle initialisée depuis une source dangereuse ?
        const declaration = contexteNoeud.portee.get(nomVariable);
        if (declaration && t.isVariableDeclarator(declaration) && declaration.init) {
            return this.argumentEstURLDangereuse(declaration.init, contexteNoeud, contexteAnalyse);
        }

        return false;
    }

    /**
     * Vérifie si un nœud représente un accès à l'en-tête Referer
     */
    private argumentEstReferer(noeud: t.Node): boolean {
        const nomComplet = this.obtenirNomComplet(noeud).toLowerCase();
        if (nomComplet.includes('referer') || nomComplet.includes('referrer')) {
            return true;
        }

        if (t.isCallExpression(noeud)) {
            const nom = this.obtenirNomComplet(noeud.callee).toLowerCase();
            if (nom.includes('get') && noeud.arguments.length > 0) {
                const arg = noeud.arguments[0];
                if (t.isStringLiteral(arg) && (arg.value === 'referer' || arg.value === 'referrer')) {
                    return true;
                }
            }
        }

        return false;
    }

    /**
     * Vérifie si le contexte actuel est un appel de redirection
     */
    private estUtiliseDansContexteRedirection(contexteNoeud: NoeudAvecContexte): boolean {
        for (const parent of contexteNoeud.parents) {
            if (t.isCallExpression(parent)) {
                const nomMethode = this.obtenirNomMethode(parent.callee);
                const nomObjet = this.obtenirNomObjet(parent.callee);
                const redirectMethods = ['redirect', 'push', 'replace'];
                const redirectObjects = ['res', 'response', 'router', 'NextResponse'];
                if (redirectMethods.includes(nomMethode) && redirectObjects.includes(nomObjet)) {
                    return true;
                }
            }
        }
        return false;
    }

    // -----------------------------------------------------------------------
    // Helpers AST
    // -----------------------------------------------------------------------

    private obtenirNomMethode(callee: t.Node): string {
        if (t.isIdentifier(callee)) {
            return callee.name;
        }
        if (t.isMemberExpression(callee) && t.isIdentifier(callee.property)) {
            return callee.property.name;
        }
        return '';
    }

    private obtenirNomObjet(callee: t.Node): string {
        if (t.isMemberExpression(callee) && t.isIdentifier(callee.object)) {
            return callee.object.name;
        }
        if (t.isMemberExpression(callee) && t.isMemberExpression(callee.object)) {
            const objet = callee.object;
            if (t.isIdentifier(objet.object)) {
                return objet.object.name;
            }
        }
        return '';
    }

    private obtenirNomComplet(noeud: t.Node): string {
        if (t.isIdentifier(noeud)) {
            return noeud.name;
        }
        if (t.isMemberExpression(noeud)) {
            const parties: string[] = [];
            let courant: t.Node = noeud;
            while (t.isMemberExpression(courant)) {
                if (t.isIdentifier(courant.property)) {
                    parties.unshift(courant.property.name);
                } else if (t.isStringLiteral(courant.property)) {
                    parties.unshift(courant.property.value);
                }
                courant = courant.object;
            }
            if (t.isIdentifier(courant)) {
                parties.unshift(courant.name);
            }
            return parties.join('.');
        }
        return '';
    }

    // -----------------------------------------------------------------------
    // Création des vulnérabilités
    // -----------------------------------------------------------------------

    private creerVulnerabiliteInterne(
        _noeud: t.Node,
        type: TypeOpenRedirect,
        contexteNoeud: NoeudAvecContexte,
        contexteAnalyse: ContexteAnalyse,
        message: string,
        severite: Severite,
        cvss: number
    ): Vulnerabilite {
        const metadonneesOWASP: MetadonneesOWASP = {
            idOWASP: 'A01:2021',
            categorieOWASP: 'Contrôle d\'accès défaillant',
            titreOWASP: 'Redirection vers un site non fiable (Open Redirect)',
            descriptionOWASP:
                'Une redirection ouverte se produit lorsqu\'une application redirige les utilisateurs ' +
                'vers une URL fournie par l\'utilisateur sans valider que cette URL est relative ou ' +
                'pointe vers un domaine de confiance. OWASP CWE-601.',
            impactPotentiel:
                'Phishing sophistiqué utilisant le domaine de confiance de l\'application, ' +
                'vol de tokens OAuth via le paramètre callback_url, contournement des ' +
                'politiques CORS, et compromission de flux d\'authentification si le paramètre ' +
                'de redirection est utilisé après connexion.',
            vecteurAttaque:
                'L\'attaquant envoie un lien de phishing utilisant le domaine de l\'application : ' +
                'https://monsite.com/login?next=https://evil.com. La victime fait confiance au ' +
                'domaine monsite.com, se connecte, et est redirigée vers evil.com qui vole ses identifiants.',
            contreMesures: [
                'Valider que l\'URL de redirection est relative (commence par "/" mais pas "//")`,',
                'Utiliser une liste blanche de domaines autorisés pour les redirections absolues',
                'Implémenter une fonction safeRedirect() qui refuse les URLs absolues',
                'Pour Next.js : vérifier que l\'URL de retour commence par "/" et non par "//"',
                'Pour NextAuth : configurer le callback redirect pour valider la callbackUrl',
                'Ne jamais faire confiance à l\'en-tête Referer pour les redirections'
            ]
        };

        const ressources: RessourceApprentissage[] = [
            {
                titre: 'OWASP — Unvalidated Redirects and Forwards Cheat Sheet',
                url: 'https://cheatsheetseries.owasp.org/cheatsheets/Unvalidated_Redirects_and_Forwards_Cheat_Sheet.html',
                type: 'cheatsheet'
            },
            {
                titre: 'CWE-601 — URL Redirection to Untrusted Site',
                url: 'https://cwe.mitre.org/data/definitions/601.html',
                type: 'documentation'
            },
            {
                titre: 'PortSwigger — Open Redirect',
                url: 'https://portswigger.net/web-security/open-redirect',
                type: 'tutoriel'
            },
            {
                titre: 'Next.js — Redirecting (Documentation officielle)',
                url: 'https://nextjs.org/docs/app/building-your-application/routing/redirecting',
                type: 'documentation'
            },
            {
                titre: 'NextAuth.js — Redirect Callback',
                url: 'https://next-auth.js.org/configuration/callbacks#redirect-callback',
                type: 'documentation'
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
                'Phishing ciblé exploitant le domaine de confiance de l\'application, vol de tokens ' +
                'OAuth via le paramètre callback/next, compromission du flux d\'authentification, ' +
                'et potentiellement contournement des politiques CORS.',
            scenarioAttaque: this.obtenirScenarioAttaque(type),
            codeVulnerable: ligneCode,
            codeSecurise: this.obtenirExempleSecurise(type),
            metadonneesOWASP,
            ressources,
            complexiteExploitation: 'FAIBLE',
            impactMetier: 'MOYEN',
            cvssScore: cvss
        });

        vuln.correction = this.genererCorrection(vuln, type as any) ?? undefined;
        vuln.correctionsAlternatives = this.genererCorrectionsAlternatives(type);

        return vuln;
    }

    private genererCorrectionsAlternatives(type: TypeOpenRedirect): Correction[] {
        const alternatives: Correction[] = [];

        // Alternative 1 : Fonction safeRedirectUrl réutilisable
        alternatives.push({
            description: 'Créer une fonction safeRedirectUrl() réutilisable qui valide toutes les redirections',
            code: [
                `const DOMAINES_AUTORISES = new Set([`,
                `  'monapp.com',`,
                `  'www.monapp.com',`,
                `  'api.monapp.com',`,
                `  'monapp.vercel.app'`,
                `]);`,
                ``,
                `export function safeRedirectUrl(`,
                `  url: string | null | undefined,`,
                `  fallback = '/'`,
                `): string {`,
                `  if (!url) return fallback;`,
                ``,
                `  if (url.startsWith('/') && !url.startsWith('//') && !url.includes('\\\\')) {`,
                `    try {`,
                `      const parsed = new URL(url, 'https://placeholder.com');`,
                `      if (parsed.origin === 'https://placeholder.com') return url;`,
                `    } catch { return fallback; }`,
                `  }`,
                ``,
                `  try {`,
                `    const parsed = new URL(url);`,
                `    if (['http:', 'https:'].includes(parsed.protocol) &&`,
                `        DOMAINES_AUTORISES.has(parsed.hostname)) {`,
                `      return url;`,
                `    }`,
                `  } catch { /* URL malformée */ }`,
                ``,
                `  return fallback;`,
                `}`,
                ``,
                `import { safeRedirectUrl } from '@/lib/safe-redirect';`,
                ``,
                `export async function GET(req: Request) {`,
                `  const { searchParams } = new URL(req.url);`,
                `  const redirectTo = safeRedirectUrl(searchParams.get('next'), '/dashboard');`,
                `  return Response.redirect(redirectTo);`,
                `}`
            ].join('\n'),
            type: 'remplacement'
        });

        // Alternative 2 : redirects statiques dans next.config.js
        if (['api_route_res_redirect', 'get_server_side_props_redirect', 'middleware_nextresponse_redirect'].includes(type)) {
            alternatives.push({
                description: 'Utiliser les redirects statiques de next.config.js pour les redirections connues à l\'avance',
                code: [
                    `/** @type {import('next').NextConfig} */`,
                    `const nextConfig = {`,
                    `  async redirects() {`,
                    `    return [`,
                    `      {`,
                    `        source: '/ancien-chemin',`,
                    `        destination: '/nouveau-chemin',`,
                    `        permanent: true`,
                    `      },`,
                    `      {`,
                    `        source: '/',`,
                    `        has: [{ type: 'header', key: 'accept-language', value: 'fr.*' }],`,
                    `        destination: '/fr',`,
                    `        permanent: false`,
                    `      },`,
                    `      {`,
                    `        source: '/auth/callback',`,
                    `        destination: '/dashboard',`,
                    `        permanent: false`,
                    `      }`,
                    `    ];`,
                    `  }`,
                    `};`,
                    ``,
                    `module.exports = nextConfig;`
                ].join('\n'),
                type: 'remplacement'
            });
        }

        // Alternative 3 : Middleware avec validation stricte
        if (['middleware_nextresponse_redirect', 'middleware_referer_redirect', 'new_url_override'].includes(type)) {
            alternatives.push({
                description: 'Dans le Middleware Next.js : valider l\'URL avant NextResponse.redirect()',
                code: [
                    `import { NextResponse } from 'next/server';`,
                    `import type { NextRequest } from 'next/server';`,
                    ``,
                    `const CHEMINS_POST_LOGIN_AUTORISES = /^\\/(?:dashboard|profil|commandes|parametres)(?:\\/[a-z0-9_-]*)*$/i;`,
                    ``,
                    `export function middleware(request: NextRequest) {`,
                    `  const rawNext = request.nextUrl.searchParams.get('next') ?? '';`,
                    ``,
                    `  let destination = '/dashboard';`,
                    ``,
                    `  if (CHEMINS_POST_LOGIN_AUTORISES.test(rawNext)) {`,
                    `    destination = rawNext;`,
                    `  }`,
                    ``,
                    `  const redirectUrl = new URL(destination, request.nextUrl.origin);`,
                    `  return NextResponse.redirect(redirectUrl);`,
                    `}`,
                    ``,
                    `export const config = {`,
                    `  matcher: ['/auth/callback', '/login']`,
                    `};`
                ].join('\n'),
                type: 'remplacement'
            });
        }

        // Alternative 4 : Redirection côté client sécurisée
        if (['client_router_push', 'client_window_location'].includes(type)) {
            alternatives.push({
                description: 'Côté client : valider les URLs avant router.push() ou window.location.href',
                code: [
                    `import { useRouter } from 'next/navigation';`,
                    ``,
                    `const ROUTES_INTERNES_AUTORISEES = new Set([`,
                    `  '/dashboard', '/profil', '/parametres', '/commandes'`,
                    `]);`,
                    ``,
                    `export function useSafeRedirect() {`,
                    `  const router = useRouter();`,
                    ``,
                    `  return function redirectVersSûr(url: string, fallback = '/') {`,
                    `    if (url.startsWith('/') && !url.startsWith('//')) {`,
                    `      const cheminBase = '/' + url.split('/')[1];`,
                    `      if (ROUTES_INTERNES_AUTORISEES.has(cheminBase)) {`,
                    `        router.push(url);`,
                    `        return;`,
                    `      }`,
                    `    }`,
                    `    router.push(fallback);`,
                    `  };`,
                    `}`,
                    ``,
                    `export function LoginButton() {`,
                    `  const redirectSûr = useSafeRedirect();`,
                    `  const searchParams = useSearchParams();`,
                    ``,
                    `  const handleLogin = async () => {`,
                    `    await login();`,
                    `    redirectSûr(searchParams.get('next') ?? '/', '/dashboard');`,
                    `  };`,
                    ``,
                    `  return <button onClick={handleLogin}>Se connecter</button>;`,
                    `}`
                ].join('\n'),
                type: 'remplacement'
            });
        }

        // Alternative 5 : Token signé HMAC pour les redirections post-action
        alternatives.push({
            description: 'Signer cryptographiquement les URLs de retour avec HMAC pour les flux OAuth / post-login',
            code: [
                `import { createHmac } from 'crypto';`,
                ``,
                `const SECRET = process.env.REDIRECT_SECRET!;`,
                `const EXPIRATION_MS = 5 * 60 * 1000;`,
                ``,
                `export function creerTokenRedirect(chemin: string): string {`,
                `  if (!chemin.startsWith('/') || chemin.startsWith('//')) {`,
                `    throw new Error('Chemin invalide');`,
                `  }`,
                `  const expiration = Date.now() + EXPIRATION_MS;`,
                `  const payload = \`\${chemin}:\${expiration}\`;`,
                `  const signature = createHmac('sha256', SECRET).update(payload).digest('base64url');`,
                `  return Buffer.from(JSON.stringify({ chemin, expiration, signature })).toString('base64url');`,
                `}`,
                ``,
                `export function verifierTokenRedirect(token: string, fallback = '/'): string {`,
                `  try {`,
                `    const { chemin, expiration, signature } = JSON.parse(`,
                `      Buffer.from(token, 'base64url').toString()`,
                `    );`,
                `    if (Date.now() > expiration) return fallback;`,
                `    const payload = \`\${chemin}:\${expiration}\`;`,
                `    const attendu = createHmac('sha256', SECRET).update(payload).digest('base64url');`,
                `    if (signature !== attendu) return fallback;`,
                `    return chemin;`,
                `  } catch { return fallback; }`,
                `}`,
                ``,
                `const token = creerTokenRedirect(req.nextUrl.pathname);`,
                `return NextResponse.redirect(\`/login?t=\${token}\`);`,
                ``,
                `const chemin = verifierTokenRedirect(searchParams.get('t') ?? '');`,
                `return NextResponse.redirect(new URL(chemin, request.nextUrl.origin));`
            ].join('\n'),
            type: 'remplacement'
        });

        return alternatives;
    }

    private libelleLisible(type: TypeOpenRedirect): string {
        const libelles: Record<TypeOpenRedirect, string> = {
            api_route_res_redirect: 'res.redirect() avec URL utilisateur dans API Route',
            api_route_res_redirect_avec_code: 'res.redirect(code, url) avec URL utilisateur dans API Route',
            middleware_nextresponse_redirect: 'NextResponse.redirect() avec URL utilisateur dans Middleware',
            middleware_referer_redirect: 'Redirection basée sur l\'en-tête Referer',
            get_server_side_props_redirect: 'getServerSideProps redirect avec URL utilisateur',
            client_router_push: 'router.push() avec URL utilisateur côté client',
            client_window_location: 'window.location.href avec URL utilisateur',
            nextauth_callback_url: 'NextAuth callbackUrl sans validation de domaine',
            url_protocol_relative: 'URL relative au protocole ("//evil.com")',
            new_url_override: 'new URL(userInput, base) — override possible de la base'
        };
        return libelles[type] ?? type;
    }

    private calculerConfiance(type: TypeOpenRedirect): number {
        const confiances: Record<TypeOpenRedirect, number> = {
            api_route_res_redirect: 88,
            api_route_res_redirect_avec_code: 90,
            middleware_nextresponse_redirect: 92,
            middleware_referer_redirect: 85,
            get_server_side_props_redirect: 90,
            client_router_push: 72,
            client_window_location: 85,
            nextauth_callback_url: 80,
            url_protocol_relative: 95,
            new_url_override: 88
        };
        return confiances[type] ?? 80;
    }

    private obtenirDescriptionDetaillee(type: TypeOpenRedirect): string {
        switch (type) {
            case 'api_route_res_redirect':
            case 'api_route_res_redirect_avec_code':
                return 'Dans les API Routes Next.js (pages/api/ ou app/api/), res.redirect() ' +
                    'envoie une réponse HTTP 302 (ou 301) avec l\'en-tête Location défini sur ' +
                    'l\'URL fournie. Si cette URL provient d\'un paramètre de requête, du corps ' +
                    'ou d\'un en-tête HTTP, un attaquant peut rediriger les visiteurs vers ' +
                    'n\'importe quel site en construisant un lien utilisant votre domaine de confiance.';

            case 'middleware_nextresponse_redirect':
                return 'Le middleware Next.js s\'exécute avant chaque requête et peut intercepter ' +
                    'et rediriger le trafic. NextResponse.redirect() avec une URL contrôlée par ' +
                    'l\'utilisateur est particulièrement dangereux car le middleware s\'applique ' +
                    'à l\'ensemble des routes, maximisant la surface d\'attaque.';

            case 'middleware_referer_redirect':
                return 'L\'en-tête HTTP Referer est entièrement contrôlable par le client — ' +
                    'un attaquant peut définir n\'importe quelle valeur dans ses requêtes HTTP. ' +
                    'Utiliser l\'en-tête Referer comme URL de redirection de retour est un ' +
                    'anti-pattern de sécurité classique qui crée une redirection ouverte triviale.';

            case 'get_server_side_props_redirect':
                return 'Dans getServerSideProps, le retour { redirect: { destination: url } } ' +
                    'effectue une redirection serveur avant le rendu de la page. Si l\'URL de ' +
                    'destination provient de context.query (paramètres GET) sans validation, ' +
                    'un attaquant peut contrôler la destination de redirection.';

            case 'client_router_push':
                return 'router.push() dans Next.js navigue côté client vers l\'URL spécifiée. ' +
                    'Si l\'URL provient de searchParams, query params ou d\'une props contrôlée ' +
                    'depuis l\'URL, un attaquant peut injecter des URLs de phishing dans les ' +
                    'flux de navigation, notamment les redirections post-connexion.';

            case 'client_window_location':
                return 'L\'assignation directe à window.location.href effectue une navigation ' +
                    'côté client vers l\'URL fournie. Si cette URL provient de searchParams.get() ' +
                    'ou d\'autres sources contrôlées par l\'URL, un attaquant peut rediriger ' +
                    'les utilisateurs vers des sites externes en partageant un lien malveillant.';

            case 'new_url_override':
                return 'new URL(userInput, baseUrl) est conçu pour résoudre des URLs relatives ' +
                    'par rapport à une base. Cependant, si userInput est une URL absolue ' +
                    '(commençant par "https://" ou "//"), la base est ignorée et l\'URL de ' +
                    'l\'attaquant est utilisée directement. ' +
                    'Ex: new URL("https://evil.com", "https://monsite.com") = "https://evil.com"';

            default:
                return 'Une redirection HTTP dont la destination est contrôlée par l\'utilisateur ' +
                    'sans validation a été détectée dans cette application Next.js. ' +
                    'Un attaquant peut exploiter cela pour créer des liens de phishing ' +
                    'utilisant le domaine de confiance de votre application.';
        }
    }

    private obtenirScenarioAttaque(type: TypeOpenRedirect): string {
        switch (type) {
            case 'api_route_res_redirect':
            case 'api_route_res_redirect_avec_code':
                return 'L\'attaquant envoie un email de phishing avec le lien : ' +
                    'https://monsite.com/api/auth/login?returnUrl=https://evil.com/steal-credentials. ' +
                    'La victime voit le domaine monsite.com dans son navigateur, se connecte, ' +
                    'et est redirigée vers evil.com qui affiche un faux formulaire de confirmation ' +
                    'de paiement pour voler ses informations bancaires.';

            case 'middleware_nextresponse_redirect':
                return 'L\'attaquant forge une requête vers : ' +
                    'https://monsite.com/dashboard?next=https://evil.com. ' +
                    'Le middleware intercepte la requête, récupère next=https://evil.com, ' +
                    'et redirige l\'utilisateur (même authentifié) vers evil.com. ' +
                    'Combiné avec OAuth, cela permet de voler des tokens d\'accès.';

            case 'middleware_referer_redirect':
                return 'L\'attaquant envoie une requête HTTP avec l\'en-tête ' +
                    'Referer: https://evil.com/phishing. ' +
                    'L\'application lit req.headers.referer et redirige l\'utilisateur ' +
                    'vers evil.com après l\'action effectuée. ' +
                    'Exploitable via CSRF ou en convainquant la victime de cliquer sur un lien.';

            case 'get_server_side_props_redirect':
                return 'L\'URL /login?returnUrl=//evil.com/steal est partagée sur les réseaux sociaux. ' +
                    'La victime visite l\'URL, getServerSideProps lit context.query.returnUrl, ' +
                    'et retourne { redirect: { destination: "//evil.com/steal" } }. ' +
                    'Le navigateur interprète // comme relatif au protocole et redirige vers evil.com.';

            case 'client_router_push':
                return 'L\'application de connexion fait : router.push(searchParams.get("next") || "/"). ' +
                    'L\'attaquant envoie /login?next=https://evil.com/fake-dashboard. ' +
                    'Après connexion, l\'utilisateur est redirigé vers evil.com qui imite ' +
                    'le tableau de bord et lui demande de re-saisir ses identifiants.';

            case 'client_window_location':
                return 'Un bouton "Retour" fait : window.location.href = searchParams.get("back"). ' +
                    'L\'attaquant partage le lien /checkout?back=https://evil.com. ' +
                    'Après le paiement, l\'utilisateur clique "Retour" et est redirigé vers evil.com. ' +
                    'La confiance accordée après un paiement réussi facilite le vol.';

            case 'new_url_override':
                return 'Le code fait : new URL(req.query.next, req.url). ' +
                    'Si req.query.next = "https://evil.com", new URL retourne https://evil.com, ' +
                    'ignorant complètement req.url comme base. ' +
                    'NextResponse.redirect(new URL(req.query.next, req.url)) redirige vers evil.com.';

            default:
                return 'L\'attaquant construit un URL utilisant le domaine de l\'application ' +
                    'avec un paramètre de redirection pointant vers un site malveillant.';
        }
    }

    private obtenirExempleSecurise(type: TypeOpenRedirect): string {
        const helperValidation = [
            'function estURLRedirectionSure(url: string | null | undefined): boolean {',
            '  if (!url) return false;',
            '  const urlStr = String(url).trim();',
            '  if (!urlStr.startsWith("/") || urlStr.startsWith("//")) {',
            '    return false;',
            '  }',
            '  if (/^[a-z]+:/i.test(urlStr)) return false;',
            '  return true;',
            '}',
            '',
            'function safeRedirectUrl(url: string | null | undefined, defaut = "/"): string {',
            '  return estURLRedirectionSure(url) ? url! : defaut;',
            '}'
        ].join('\n');

        switch (type) {
            case 'api_route_res_redirect':
            case 'api_route_res_redirect_avec_code':
                return [
                    helperValidation,
                    '',
                    'export default function handler(req: NextApiRequest, res: NextApiResponse) {',
                    '  const urlRetour = safeRedirectUrl(req.query.returnUrl as string);',
                    '  res.redirect(urlRetour);',
                    '}'
                ].join('\n');

            case 'middleware_nextresponse_redirect':
                return [
                    helperValidation,
                    '',
                    'export function middleware(req: NextRequest) {',
                    '  const next = req.nextUrl.searchParams.get("next");',
                    '  const urlSure = safeRedirectUrl(next);',
                    '  return NextResponse.redirect(new URL(urlSure, req.url));',
                    '}'
                ].join('\n');

            case 'get_server_side_props_redirect':
                return [
                    helperValidation,
                    '',
                    'export const getServerSideProps: GetServerSideProps = async ({ query }) => {',
                    '  const destination = safeRedirectUrl(query.returnUrl as string);',
                    '  return {',
                    '    redirect: {',
                    '      destination,',
                    '      permanent: false',
                    '    }',
                    '  };',
                    '};'
                ].join('\n');

            case 'client_router_push':
                return [
                    '// Mauvais — navigation directe vers l\'URL du paramètre',
                    '// router.push(searchParams.get("next") as string);',
                    '',
                    '// Bon — avec validation de l\'URL',
                    helperValidation,
                    '',
                    'const next = searchParams.get("next");',
                    'const urlSure = safeRedirectUrl(next);',
                    'router.push(urlSure); // Toujours "/" ou un chemin relatif valide'
                ].join('\n');

            case 'client_window_location':
                return [
                    '// Mauvais — navigation directe',
                    '// window.location.href = searchParams.get("back") as string;',
                    '',
                    '// Bon — avec validation',
                    helperValidation,
                    '',
                    'const back = searchParams.get("back");',
                    'window.location.href = safeRedirectUrl(back);'
                ].join('\n');

            case 'new_url_override':
                return [
                    '// Mauvais — new URL(userInput, base) peut être overridé',
                    '// const dest = new URL(req.query.next as string, req.url);',
                    '// return NextResponse.redirect(dest);',
                    '',
                    '// Bon — construire l\'URL uniquement à partir d\'un chemin validé',
                    helperValidation,
                    '',
                    'const cheminSur = safeRedirectUrl(req.query.next as string);',
                    '// Construire depuis l\'origine connue, jamais depuis une entrée utilisateur',
                    'const urlFinale = new URL(cheminSur, req.nextUrl.origin);',
                    'return NextResponse.redirect(urlFinale);'
                ].join('\n');

            default:
                return [
                    '// Implémenter une fonction de validation des redirections',
                    helperValidation,
                    '',
                    '// Utiliser safeRedirectUrl() à chaque redirection basée sur l\'entrée utilisateur',
                    'const destination = safeRedirectUrl(req.query.next as string);',
                    'res.redirect(destination);'
                ].join('\n');
        }
    }

    // -----------------------------------------------------------------------
    // Interface RegleSecurite — genererCorrection
    // -----------------------------------------------------------------------

    genererCorrection(vulnerabilite: Vulnerabilite, proprieteDangereuse?: any): Correction | null {
        const type = (proprieteDangereuse as TypeOpenRedirect | undefined)
            ?? this.inferrerTypeDepuisMessage(vulnerabilite.message);

        if (type === 'middleware_nextresponse_redirect' || type === 'middleware_referer_redirect') {
            return {
                description:
                    'Dans le middleware Next.js, valider que l\'URL de redirection est relative ' +
                    '(commence par "/" mais pas "//") avant de l\'utiliser dans NextResponse.redirect(). ' +
                    'Utiliser une fonction safeRedirectUrl() pour garantir que la destination est interne.',
                code: this.obtenirExempleSecurise('middleware_nextresponse_redirect'),
                type: 'remplacement'
            };
        }

        if (type === 'get_server_side_props_redirect') {
            return {
                description:
                    'Dans getServerSideProps, valider que la destination de redirection est relative ' +
                    '(commence par "/" mais pas "//"). Utiliser "/" comme valeur par défaut si ' +
                    'l\'URL est externe ou invalide.',
                code: this.obtenirExempleSecurise('get_server_side_props_redirect'),
                type: 'remplacement'
            };
        }

        if (type === 'client_router_push') {
            return {
                description:
                    'Valider que l\'URL passée à router.push() est un chemin relatif valide ' +
                    'avant la navigation. Utiliser "/" comme fallback si l\'URL est invalide ou externe.',
                code: this.obtenirExempleSecurise('client_router_push'),
                type: 'remplacement'
            };
        }

        if (type === 'new_url_override') {
            return {
                description:
                    'Valider l\'entrée utilisateur avant de la passer à new URL(). ' +
                    'Si l\'entrée peut être une URL absolue, la valider contre une liste blanche ' +
                    'de domaines autorisés ou n\'accepter que des chemins relatifs.',
                code: this.obtenirExempleSecurise('new_url_override'),
                type: 'remplacement'
            };
        }

        // Correction générique pour res.redirect() et autres
        return {
            description:
                'Valider que l\'URL de redirection est relative (commence par "/" mais pas "//") ' +
                'ou appartient à la liste blanche des domaines autorisés. ' +
                'Implémenter une fonction safeRedirectUrl() réutilisable.',
            code: this.obtenirExempleSecurise('api_route_res_redirect'),
            type: 'remplacement'
        };
    }

    private inferrerTypeDepuisMessage(message: string): TypeOpenRedirect {
        if (message.includes('NextResponse') || message.includes('middleware')) {
            if (message.includes('Referer') || message.includes('referer')) {
                return 'middleware_referer_redirect';
            }
            if (message.includes('new URL')) {
                return 'new_url_override';
            }
            return 'middleware_nextresponse_redirect';
        }
        if (message.includes('getServerSideProps') || message.includes('destination')) {
            return 'get_server_side_props_redirect';
        }
        if (message.includes('router.push') || message.includes('router.replace')) {
            return 'client_router_push';
        }
        if (message.includes('window.location') || message.includes('location.href')) {
            return 'client_window_location';
        }
        if (message.includes('new URL')) {
            return 'new_url_override';
        }
        return 'api_route_res_redirect';
    }
}

// ---------------------------------------------------------------------------
// Export
// ---------------------------------------------------------------------------

export const regleNextOpenRedirect = new RegleNextOpenRedirect();
export default regleNextOpenRedirect;
