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
 * Types de SSRF détectés par cette règle
 */
type TypeSSRF =
    | 'requete_http_directe'
    | 'construction_url'
    | 'dns_rebinding'
    | 'websocket'
    | 'headless_browser'
    | 'curl_commande'
    | 'socket_brut'
    | 'entite_xml_externe';

/**
 * Représente un sink HTTP/réseau détecté
 */
interface SinkHttp {
    nom: string;
    type: TypeSSRF;
    severite: 'critique' | 'haute' | 'moyenne';
    description: string;
}

/**
 * Règle de détection de Server-Side Request Forgery (SSRF)
 *
 * Détecte les situations où une entrée utilisateur (req.params, req.query,
 * req.body, args GraphQL, entrée gRPC, etc.) atteint un sink HTTP ou réseau
 * sans validation préalable, permettant à un attaquant de forcer le serveur
 * à contacter des ressources internes arbitraires : services cloud internes,
 * endpoint de métadonnées AWS (169.254.169.254), localhost, plages IP privées.
 *
 * Référence OWASP : A10:2021 – Server-Side Request Forgery (SSRF)
 * CWE : CWE-918
 */
export class RegleSSRF implements RegleSecurite {
    // Identifiants
    id = 'ssrf';
    nom = 'Server-Side Request Forgery (SSRF)';
    description =
        'Détecte les requêtes HTTP/réseau côté serveur construites à partir de données utilisateur non validées';

    // Classification
    categorie = 'SSRF';
    severiteParDefaut: Severite = 'HAUTE';
    tags = ['ssrf', 'http', 'requete-server', 'owasp-a10', 'injection-reseau', 'metadata-cloud', 'cwe-918'];

    // Configuration
    active = true;
    priorite = 88;

    // Métadonnées
    idOWASP = 'A10:2021';
    idCWE = 'CWE-918';
    references = [
        'https://owasp.org/Top10/A10_2021-Server-Side_Request_Forgery_%28SSRF%29/',
        'https://cheatsheetseries.owasp.org/cheatsheets/Server_Side_Request_Forgery_Prevention_Cheat_Sheet.html',
        'https://portswigger.net/web-security/ssrf',
        'https://www.npmjs.com/package/ssrf-filter'
    ];

    // ---------------------------------------------------------------------------
    // Sinks HTTP/réseau dangereux
    // ---------------------------------------------------------------------------

    /** Fonctions dont le premier argument ou la propriété url est potentiellement contrôlable */
    private sinksHttp: SinkHttp[] = [
        // axios — toutes les méthodes
        { nom: 'axios.get',           type: 'requete_http_directe', severite: 'critique', description: 'axios.get() avec URL utilisateur' },
        { nom: 'axios.post',          type: 'requete_http_directe', severite: 'critique', description: 'axios.post() avec URL utilisateur' },
        { nom: 'axios.put',           type: 'requete_http_directe', severite: 'critique', description: 'axios.put() avec URL utilisateur' },
        { nom: 'axios.delete',        type: 'requete_http_directe', severite: 'critique', description: 'axios.delete() avec URL utilisateur' },
        { nom: 'axios.patch',         type: 'requete_http_directe', severite: 'critique', description: 'axios.patch() avec URL utilisateur' },
        { nom: 'axios.head',          type: 'requete_http_directe', severite: 'critique', description: 'axios.head() avec URL utilisateur' },
        { nom: 'axios.options',       type: 'requete_http_directe', severite: 'critique', description: 'axios.options() avec URL utilisateur' },
        { nom: 'axios.request',       type: 'requete_http_directe', severite: 'critique', description: 'axios.request() avec URL utilisateur' },
        { nom: 'axios',               type: 'requete_http_directe', severite: 'critique', description: 'axios() appelé directement avec objet config contenant url' },

        // fetch natif et node-fetch
        { nom: 'fetch',               type: 'requete_http_directe', severite: 'critique', description: 'fetch() avec URL utilisateur' },
        { nom: 'nodeFetch',           type: 'requete_http_directe', severite: 'critique', description: 'node-fetch() avec URL utilisateur' },

        // Node.js modules http/https natifs
        { nom: 'http.request',        type: 'requete_http_directe', severite: 'critique', description: 'http.request() avec URL utilisateur' },
        { nom: 'https.request',       type: 'requete_http_directe', severite: 'critique', description: 'https.request() avec URL utilisateur' },
        { nom: 'http.get',            type: 'requete_http_directe', severite: 'critique', description: 'http.get() avec URL utilisateur' },
        { nom: 'https.get',           type: 'requete_http_directe', severite: 'critique', description: 'https.get() avec URL utilisateur' },

        // Bibliothèques HTTP tierces
        { nom: 'got',                 type: 'requete_http_directe', severite: 'critique', description: 'got() avec URL utilisateur' },
        { nom: 'got.get',             type: 'requete_http_directe', severite: 'haute',    description: 'got.get() avec URL utilisateur' },
        { nom: 'got.post',            type: 'requete_http_directe', severite: 'haute',    description: 'got.post() avec URL utilisateur' },
        { nom: 'got.stream',          type: 'requete_http_directe', severite: 'haute',    description: 'got.stream() avec URL utilisateur' },
        { nom: 'request',             type: 'requete_http_directe', severite: 'critique', description: 'request() avec URL utilisateur' },
        { nom: 'needle',              type: 'requete_http_directe', severite: 'haute',    description: 'needle() avec URL utilisateur' },
        { nom: 'superagent.get',      type: 'requete_http_directe', severite: 'haute',    description: 'superagent.get() avec URL utilisateur' },
        { nom: 'superagent.post',     type: 'requete_http_directe', severite: 'haute',    description: 'superagent.post() avec URL utilisateur' },
        { nom: 'urllib.request',      type: 'requete_http_directe', severite: 'haute',    description: 'urllib.request() avec URL utilisateur' },

        // DNS — rebinding
        { nom: 'dns.lookup',          type: 'dns_rebinding', severite: 'haute',    description: 'dns.lookup() avec nom d\'hôte utilisateur — risque de DNS rebinding' },
        { nom: 'dns.resolve',         type: 'dns_rebinding', severite: 'haute',    description: 'dns.resolve() avec nom d\'hôte utilisateur' },
        { nom: 'dns.resolve4',        type: 'dns_rebinding', severite: 'haute',    description: 'dns.resolve4() avec hôte utilisateur' },
        { nom: 'dns.resolve6',        type: 'dns_rebinding', severite: 'haute',    description: 'dns.resolve6() avec hôte utilisateur' },
        { nom: 'dns.promises.lookup', type: 'dns_rebinding', severite: 'haute',    description: 'dns.promises.lookup() avec hôte utilisateur' },

        // WebSocket vers URL utilisateur
        { nom: 'WebSocket',           type: 'websocket', severite: 'haute', description: 'new WebSocket() avec URL utilisateur — connexion vers service interne possible' },

        // Navigateurs sans interface (Puppeteer / Playwright)
        { nom: 'page.goto',           type: 'headless_browser', severite: 'critique', description: 'page.goto() avec URL utilisateur — Puppeteer/Playwright' },
        { nom: 'browser.goto',        type: 'headless_browser', severite: 'critique', description: 'browser.goto() avec URL utilisateur — Playwright' },
        { nom: 'puppeteer.goto',      type: 'headless_browser', severite: 'critique', description: 'puppeteer.goto() avec URL utilisateur' },

        // Sockets TCP bruts
        { nom: 'socket.connect',      type: 'socket_brut', severite: 'haute', description: 'socket.connect() avec hôte/port utilisateur' },
        { nom: 'net.connect',         type: 'socket_brut', severite: 'haute', description: 'net.connect() avec hôte utilisateur' },
        { nom: 'net.createConnection',type: 'socket_brut', severite: 'haute', description: 'net.createConnection() avec hôte utilisateur' },
        { nom: 'tls.connect',         type: 'socket_brut', severite: 'haute', description: 'tls.connect() avec hôte utilisateur' },
    ];

    /** Ensemble des noms courts (partie après le dernier point) pour détection rapide */
    private readonly nomsSinksCourts = new Set(
        this.sinksHttp.map(s => s.nom.includes('.') ? s.nom.split('.').pop()! : s.nom)
    );

    /** Ensemble des noms complets pour correspondance exacte */
    private readonly nomsSinksComplets = new Set(this.sinksHttp.map(s => s.nom));

    /**
     * Objets connus comme clients HTTP — utilisé pour éviter de confondre
     * app.get / router.post (Express) avec axios.get / http.get (sinks SSRF)
     */
    private readonly objetsSinkHTTP = new Set([
        'axios', 'http', 'https', 'got', 'superagent', 'urllib',
        'dns', 'socket', 'net', 'tls', 'page', 'browser', 'puppeteer'
    ]);

    // ---------------------------------------------------------------------------
    // Sources d'entrée utilisateur connues
    // ---------------------------------------------------------------------------

    /** Préfixes de membres AST identifiés comme sources d'entrée utilisateur */
    private sourcesEntree = [
        // Express / Koa / Fastify / Hapi
        'req.params', 'req.query', 'req.body', 'req.headers', 'req.cookies',
        'request.params', 'request.query', 'request.body', 'request.headers',
        'ctx.params', 'ctx.query', 'ctx.body', 'ctx.request.body',
        // GraphQL resolvers
        'args', 'context.args', 'info.variableValues', 'parent.args',
        // gRPC
        'call.request', 'request.message',
        // Variables génériques souvent liées à l'URL ou l'hôte cible
        'userUrl', 'targetUrl', 'destinationUrl', 'webhookUrl', 'callbackUrl',
        'redirectUrl', 'proxyUrl', 'remoteUrl', 'externalUrl', 'imageUrl',
        'fetchUrl', 'endpoint', 'host', 'hostname', 'url',
    ];

    // ---------------------------------------------------------------------------
    // Patterns sémantiques suspects dans les noms de variables
    // ---------------------------------------------------------------------------

    private patternsVariablesSuspectes: RegExp[] = [
        /url$/i, /^url/i, /endpoint/i, /^host$/i, /hostname/i,
        /webhook/i, /callback/i, /redirect/i, /proxy/i, /remote/i,
        /target/i, /destination/i, /external/i, /fetchUrl/i,
        /image.*url/i, /avatar.*url/i, /logo.*url/i, /icon.*url/i
    ];

    // ===========================================================================
    // Méthode principale d'analyse
    // ===========================================================================

    analyser(noeud: any, contexteNoeud: NoeudAvecContexte, contexteAnalyse: ContexteAnalyse): Vulnerabilite[] {
        const vulnerabilites: Vulnerabilite[] = [];

        // Appels de fonctions (axios.get, fetch, http.request, etc.)
        // Note : les template literals passés directement à un sink sont détectés ici
        // via argEstSourceUtilisateur → donc analyserTemplateLiteralUrl est redondant
        // et créait des faux positifs sur les routes Express (app.get, router.post).
        if (t.isCallExpression(noeud)) {
            const vulns = this.analyserAppelFonction(noeud, contexteNoeud, contexteAnalyse);
            vulnerabilites.push(...vulns);
        }

        // new WebSocket(url), new URL(url) dans un contexte HTTP
        if (t.isNewExpression(noeud)) {
            const vuln = this.analyserNewExpression(noeud, contexteNoeud, contexteAnalyse);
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

        // Recherche du sink correspondant
        const sink = this.trouverSink(nomMethode) ?? this.trouverSink(nomCourt);
        if (!sink) { return vulnerabilites; }

        // -----------------------------------------------------------------------
        // Cas 1 : Premier argument directement contrôlé (fetch(req.body.url))
        //         Supporte aussi les wrappers String(url), String(req.query.url), etc.
        // -----------------------------------------------------------------------
        if (appel.arguments.length > 0) {
            let premierArg: t.Node = appel.arguments[0] as t.Node;

            // Déballer String(url) / String(req.query.url) / toString()
            if (t.isCallExpression(premierArg)) {
                const appelInterne = premierArg as t.CallExpression;
                const nomInterne = t.isIdentifier(appelInterne.callee)
                    ? appelInterne.callee.name
                    : t.isMemberExpression(appelInterne.callee) && t.isIdentifier((appelInterne.callee as t.MemberExpression).property)
                        ? ((appelInterne.callee as t.MemberExpression).property as t.Identifier).name
                        : '';
                if ((nomInterne === 'String' || nomInterne === 'toString') && appelInterne.arguments.length > 0) {
                    premierArg = appelInterne.arguments[0] as t.Node;
                }
            }

            if (this.argEstSourceUtilisateur(premierArg, contexteNoeud, contexteAnalyse)) {
                vulnerabilites.push(
                    this.construireVulnerabilite(appel, sink, contexteNoeud, contexteAnalyse,
                        `${sink.description} — premier argument contrôlé par l'utilisateur`)
                );
                return vulnerabilites;
            }
        }

        // -----------------------------------------------------------------------
        // Cas 2 : Objet de configuration avec propriété url (axios({ url: req.body.url }))
        // -----------------------------------------------------------------------
        if ((nomMethode === 'axios' || nomMethode === 'request') && appel.arguments.length > 0) {
            const premierArg = appel.arguments[0];
            if (t.isObjectExpression(premierArg)) {
                for (const prop of premierArg.properties) {
                    if (
                        t.isObjectProperty(prop) &&
                        t.isIdentifier(prop.key) &&
                        (prop.key.name === 'url' || prop.key.name === 'baseURL')
                    ) {
                        if (this.argEstSourceUtilisateur(prop.value as t.Node, contexteNoeud, contexteAnalyse)) {
                            vulnerabilites.push(
                                this.construireVulnerabilite(appel, sink, contexteNoeud, contexteAnalyse,
                                    `${sink.description} — propriété "${prop.key.name}" contrôlée par l'utilisateur`)
                            );
                        }
                    }
                }
            }
        }

        return vulnerabilites;
    }

    // ===========================================================================
    // Analyse des new Expression (WebSocket, URL)
    // ===========================================================================

    private analyserNewExpression(
        newExpr: t.NewExpression,
        contexteNoeud: NoeudAvecContexte,
        contexteAnalyse: ContexteAnalyse
    ): Vulnerabilite | null {
        if (!t.isIdentifier(newExpr.callee)) { return null; }
        const nomConstructeur = newExpr.callee.name;

        // new WebSocket(userUrl) — connexion vers un service interne
        if (nomConstructeur === 'WebSocket' && newExpr.arguments.length > 0) {
            const arg = newExpr.arguments[0];
            if (this.argEstSourceUtilisateur(arg as t.Node, contexteNoeud, contexteAnalyse)) {
                const sink = this.trouverSink('WebSocket')!;
                return this.construireVulnerabilite(newExpr, sink, contexteNoeud, contexteAnalyse,
                    'Connexion WebSocket vers une URL contrôlée par l\'utilisateur — service interne accessible');
            }
        }

        // new URL(userInput) utilisée dans un contexte HTTP amont — construction d'URL
        if (nomConstructeur === 'URL' && newExpr.arguments.length > 0) {
            const arg = newExpr.arguments[0];
            if (
                this.argEstSourceUtilisateur(arg as t.Node, contexteNoeud, contexteAnalyse) &&
                this.estDansContexteRequete(contexteNoeud)
            ) {
                const sinkSynthetique: SinkHttp = {
                    nom: 'new URL()',
                    type: 'construction_url',
                    severite: 'haute',
                    description: 'Construction d\'URL utilisateur puis passée à un client HTTP'
                };
                return this.construireVulnerabilite(newExpr, sinkSynthetique, contexteNoeud, contexteAnalyse,
                    'Objet URL construit à partir de données utilisateur et transmis à un client HTTP');
            }
        }

        return null;
    }

    // ===========================================================================
    // Suivi de flot de données (taint tracking simplifié)
    // ===========================================================================

    private argEstSourceUtilisateur(
        noeud: t.Node,
        contexteNoeud: NoeudAvecContexte,
        contexteAnalyse: ContexteAnalyse
    ): boolean {
        // Appel à une fonction du projet qui renvoie une entrée utilisateur : getId(req)
        if (moteurTaintInterFonctions.appelRetourneEntree(noeud, contexteNoeud)) {
            return true;
        }

        // Accès membre : req.body.url, req.query.target, etc.
        if (t.isMemberExpression(noeud)) {
            const nom = this.obtenirNomCompletMembre(noeud);
            if (this.estSourceConnue(nom)) { return true; }
        }

        // Identifiant : variable locale potentiellement contaminée
        if (t.isIdentifier(noeud)) {
            if (this.estSourceConnue(noeud.name)) { return true; }
            if (this.nomVariableEstSuspect(noeud.name)) { return true; }
            // Suivi dans la portée courante
            const decl = contexteNoeud.portee.get(noeud.name);
            if (decl) {
                return this.declarationEstSourceUtilisateur(decl, contexteNoeud, contexteAnalyse);
            }
        }

        // Template literal : `https://api.com/${req.query.path}`
        if (t.isTemplateLiteral(noeud)) {
            return noeud.expressions.some(e =>
                this.argEstSourceUtilisateur(e as t.Node, contexteNoeud, contexteAnalyse)
            );
        }

        // Concaténation binaire : "https://" + req.body.host
        if (t.isBinaryExpression(noeud) && noeud.operator === '+') {
            return (
                this.argEstSourceUtilisateur(noeud.left, contexteNoeud, contexteAnalyse) ||
                this.argEstSourceUtilisateur(noeud.right, contexteNoeud, contexteAnalyse)
            );
        }

        // Appel de fonction retournant de l'entrée utilisateur
        if (t.isCallExpression(noeud)) {
            const nom = this.obtenirNomCompletAppel(noeud.callee);
            if (/getParam|getQuery|getBody|getHeader|readBody|parseBody|getInput/i.test(nom)) {
                return true;
            }
            // Résultat de JSON.parse(req.body) utilisé comme URL
            if (nom === 'JSON.parse' && noeud.arguments.length > 0) {
                return this.argEstSourceUtilisateur(noeud.arguments[0] as t.Node, contexteNoeud, contexteAnalyse);
            }
        }

        return false;
    }

    private declarationEstSourceUtilisateur(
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
        const nomNormalise = nom.toLowerCase();
        for (const source of this.sourcesEntree) {
            const sourceNorm = source.toLowerCase();
            if (nomNormalise === sourceNorm || nomNormalise.startsWith(sourceNorm + '.')) {
                return true;
            }
        }
        return false;
    }

    private nomVariableEstSuspect(nom: string): boolean {
        return this.patternsVariablesSuspectes.some(p => p.test(nom));
    }

    // ===========================================================================
    // Détection du contexte de requête HTTP via les nœuds parents
    // ===========================================================================

    private estDansContexteRequete(contexteNoeud: NoeudAvecContexte): boolean {
        // Vérifier UNIQUEMENT le parent immédiat : remonter toute la chaîne
        // provoquerait des faux positifs (app.get, router.post sont des handlers
        // Express, pas des sinks HTTP — mais leur nom court 'get'/'post' matchait).
        if (contexteNoeud.parents.length === 0) { return false; }
        const parentImmédiat = contexteNoeud.parents[0];
        if (t.isCallExpression(parentImmédiat)) {
            const nom = this.obtenirNomCompletAppel(parentImmédiat.callee);
            if (this.trouverSink(nom) !== null) { return true; }
            const nomCourt = nom.includes('.') ? nom.split('.').pop()! : nom;
            if (this.nomsSinksCourts.has(nomCourt)) { return true; }
        }
        return false;
    }

    // ===========================================================================
    // Utilitaires de résolution de noms AST
    // ===========================================================================

    private obtenirNomCompletMembre(membre: t.MemberExpression): string {
        const parties: string[] = [];
        let courant: t.Node = membre;
        while (t.isMemberExpression(courant)) {
            if (t.isIdentifier(courant.property)) {
                parties.unshift(courant.property.name);
            } else if (t.isStringLiteral(courant.property)) {
                parties.unshift(courant.property.value);
            }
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

    private trouverSink(nom: string): SinkHttp | null {
        // Correspondance exacte sur le nom complet (ex : 'axios.get', 'fetch')
        if (this.nomsSinksComplets.has(nom)) {
            return this.sinksHttp.find(s => s.nom === nom) ?? null;
        }

        // Pour les expressions membres (ex : 'app.get', 'db.query'), vérifier que
        // l'objet est bien un client HTTP connu — cela évite de confondre
        // app.get / router.post (Express) avec axios.get / http.get
        if (nom.includes('.')) {
            const objetNom = nom.split('.')[0];
            if (!this.objetsSinkHTTP.has(objetNom)) {
                return null;
            }
        }

        const nomCourt = nom.includes('.') ? nom.split('.').pop()! : nom;
        return this.sinksHttp.find(s => {
            const sinkCourt = s.nom.includes('.') ? s.nom.split('.').pop()! : s.nom;
            return sinkCourt === nomCourt;
        }) ?? null;
    }

    // ===========================================================================
    // Construction de la vulnérabilité
    // ===========================================================================

    private construireVulnerabilite(
        _noeud: t.Node,
        sink: SinkHttp,
        contexteNoeud: NoeudAvecContexte,
        contexteAnalyse: ContexteAnalyse,
        message: string
    ): Vulnerabilite {
        const metadonneesOWASP: MetadonneesOWASP = {
            idOWASP: 'A10:2021',
            categorieOWASP: 'Server-Side Request Forgery (SSRF)',
            titreOWASP: 'Falsification de requête côté serveur',
            descriptionOWASP:
                'Le SSRF survient lorsqu\'une application web récupère une ressource distante ' +
                'sans valider l\'URL fournie par l\'utilisateur. Un attaquant peut forcer le serveur ' +
                'à envoyer des requêtes vers des destinations arbitraires, même derrière des pare-feux ' +
                'ou des contrôles d\'accès réseau.',
            impactPotentiel:
                'Accès aux services internes, vol de jetons d\'identité cloud (AWS IMDSv1 : 169.254.169.254), ' +
                'scan de ports réseau internes, exfiltration de données, pivot vers d\'autres systèmes, ' +
                'lecture de métadonnées Alibaba Cloud (100.100.100.200)',
            vecteurAttaque:
                'L\'attaquant soumet une URL pointant vers 169.254.169.254/latest/meta-data/ (métadonnées AWS), ' +
                'localhost:6379 (Redis interne), ou un service d\'administration sur le réseau privé (10.x.x.x)',
            contreMesures: [
                'Implémenter une liste d\'autorisation (allowlist) de domaines/URLs permis',
                'Valider et filtrer les adresses IP privées et localhost avant toute requête HTTP',
                'Utiliser le package ssrf-filter pour une protection automatique et complète',
                'Désactiver le suivi des redirections HTTP ou les revalider à chaque saut',
                'Isoler le service HTTP dans un réseau dédié sans accès aux services internes',
                'Utiliser AWS IMDSv2 pour protéger les métadonnées d\'instance contre le SSRF',
                'Journaliser et alerter sur toute requête vers des plages IP non attendues'
            ]
        };

        const ressources: RessourceApprentissage[] = [
            {
                titre: 'OWASP A10:2021 – SSRF',
                url: 'https://owasp.org/Top10/A10_2021-Server-Side_Request_Forgery_%28SSRF%29/',
                type: 'documentation'
            },
            {
                titre: 'OWASP SSRF Prevention Cheat Sheet',
                url: 'https://cheatsheetseries.owasp.org/cheatsheets/Server_Side_Request_Forgery_Prevention_Cheat_Sheet.html',
                type: 'cheatsheet'
            },
            {
                titre: 'PortSwigger Web Security – SSRF',
                url: 'https://portswigger.net/web-security/ssrf',
                type: 'tutoriel'
            },
            {
                titre: 'Package NPM ssrf-filter — Protection SSRF pour Node.js',
                url: 'https://www.npmjs.com/package/ssrf-filter',
                type: 'documentation'
            }
        ];

        const ligneCode = contexteAnalyse.contenu.split('\n')[contexteNoeud.position.debut.ligne - 1]?.trim() ?? '';
        const severite: Severite = sink.severite === 'critique' ? 'CRITIQUE' : 'HAUTE';
        const confidence = sink.severite === 'critique' ? 90 : 80;

        const vuln = creerVulnerabilite({
            idRegle: this.id,
            nom: `${this.nom} — ${sink.description}`,
            categorie: this.categorie,
            severite,
            confidence,
            fichier: contexteAnalyse.fichier,
            ligne: contexteNoeud.position.debut.ligne,
            colonne: contexteNoeud.position.debut.colonne,
            endLigne: contexteNoeud.position.fin.ligne,
            endColonne: contexteNoeud.position.fin.colonne,
            message,
            descriptionDetaillee: this.obtenirDescriptionDetaillee(sink.type),
            impactSecurite:
                'Accès non autorisé à des services internes, vol de jetons IAM cloud, ' +
                'scan de ports réseau internes, exfiltration de données sensibles, ' +
                'contournement des contrôles d\'accès réseau.',
            scenarioAttaque: this.obtenirScenarioAttaque(sink.type),
            contexteCode: ligneCode,
            codeVulnerable: ligneCode,
            codeSecurise: this.obtenirExempleSecurise(sink.type),
            metadonneesOWASP,
            ressources,
            complexiteExploitation: 'FAIBLE',
            impactMetier: 'ELEVE',
            cvssScore: sink.severite === 'critique' ? 9.0 : 7.5
        });

        vuln.correction = this.genererCorrection(vuln) ?? undefined;
        vuln.correctionsAlternatives = this.genererCorrectionsAlternatives(sink.type);

        return vuln;
    }

    // ===========================================================================
    // Descriptions, scénarios et exemples sécurisés
    // ===========================================================================

    private obtenirDescriptionDetaillee(type: TypeSSRF): string {
        switch (type) {
            case 'requete_http_directe':
                return (
                    'La requête HTTP est construite directement à partir de données fournies par ' +
                    'l\'utilisateur sans validation. Un attaquant peut cibler : les métadonnées AWS ' +
                    '(169.254.169.254), les métadonnées Alibaba Cloud (100.100.100.200), des bases de ' +
                    'données internes (localhost:5432), des services d\'administration (10.0.0.1:8080) ' +
                    'ou toute ressource sur le réseau privé inaccessible depuis Internet.'
                );
            case 'construction_url':
                return (
                    'Une URL est assemblée dynamiquement avec des données utilisateur puis transmise ' +
                    'à un client HTTP. Même si seule une partie de l\'URL est contrôlée, des techniques ' +
                    'comme l\'injection de "@" ou "#" permettent de rediriger la requête vers une cible ' +
                    'arbitraire : "https://trusted.com@evil.internal/admin" résout vers evil.internal.'
                );
            case 'dns_rebinding':
                return (
                    'La résolution DNS d\'un nom d\'hôte fourni par l\'utilisateur est effectuée côté ' +
                    'serveur. Un attaquant peut exploiter le DNS rebinding : le nom résout d\'abord ' +
                    'vers une IP publique légitime (passant la validation), puis re-résout vers ' +
                    '127.0.0.1 lors de la connexion TCP effective, contournant ainsi le filtrage IP.'
                );
            case 'websocket':
                return (
                    'Une connexion WebSocket est établie vers une URL contrôlée par l\'utilisateur. ' +
                    'Cela permet à un attaquant de créer des canaux de communication vers des services ' +
                    'internes (Redis, Memcached, bases de données) ou d\'exfiltrer des données ' +
                    'via le protocole WebSocket.'
                );
            case 'headless_browser':
                return (
                    'Un navigateur sans interface (Puppeteer/Playwright) navigue vers une URL ' +
                    'contrôlée par l\'utilisateur. Un attaquant peut soumettre ' +
                    '"file:///etc/passwd", "http://192.168.1.1/admin" ou des URLs de services internes ' +
                    'pour récupérer leur contenu dans les captures d\'écran ou les logs.'
                );
            case 'curl_commande':
                return (
                    'L\'outil curl est invoqué via exec/spawn avec une URL utilisateur. ' +
                    'En plus du risque SSRF classique, cela ouvre simultanément une vulnérabilité ' +
                    'd\'injection de commandes OS (ex: "http://x.com"; cat /etc/passwd).'
                );
            case 'socket_brut':
                return (
                    'Un socket TCP brut se connecte à un hôte et port contrôlés par l\'utilisateur, ' +
                    'permettant des connexions directes vers n\'importe quel service interne TCP : ' +
                    'Redis (6379), Memcached (11211), Elasticsearch (9200), RabbitMQ (5672).'
                );
            case 'entite_xml_externe':
                return (
                    'L\'activation des entités XML externes (XXE) dans le parseur XML permet à un ' +
                    'attaquant d\'inclure des ressources locales (file:///etc/passwd) ou distantes ' +
                    'via des entités DOCTYPE, combinant XXE et SSRF.'
                );
            default:
                return 'Requête réseau côté serveur construite avec des données utilisateur non validées.';
        }
    }

    private obtenirScenarioAttaque(type: TypeSSRF): string {
        switch (type) {
            case 'requete_http_directe':
                return (
                    'L\'attaquant envoie POST /api/fetch avec body {"url":"http://169.254.169.254/latest/' +
                    'meta-data/iam/security-credentials/my-role"} et récupère les jetons AWS IAM ' +
                    'temporaires (AccessKeyId, SecretAccessKey, Token) permettant un accès complet à S3, RDS, EC2.'
                );
            case 'construction_url':
                return (
                    'L\'application construit l\'URL : `https://api.trusted.com/${req.query.path}`. ' +
                    'L\'attaquant injecte "@internal-service/admin" dans req.query.path, forgeant ' +
                    '"https://api.trusted.com@internal-service/admin". Le client HTTP résout "internal-service" ' +
                    'car "@" indique un identifiant utilisateur, pas le domaine réel.'
                );
            case 'dns_rebinding':
                return (
                    'L\'attaquant enregistre evil.attacker.com avec TTL=1s. La première résolution DNS ' +
                    'retourne 1.2.3.4 (IP publique passant la validation). Lors de la connexion TCP, ' +
                    'evil.attacker.com re-résout vers 127.0.0.1, permettant l\'accès au panneau ' +
                    'd\'administration interne sur localhost:8080.'
                );
            case 'websocket':
                return (
                    'L\'attaquant passe "ws://internal-redis.prod:6379" comme URL WebSocket. ' +
                    'Le serveur établit une connexion vers le Redis interne et l\'attaquant peut ' +
                    'exécuter des commandes Redis via le protocole WebSocket.'
                );
            case 'headless_browser':
                return (
                    'L\'attaquant soumet "http://192.168.1.1/" (routeur interne) comme URL à visiter ' +
                    'par Puppeteer. L\'interface d\'administration du routeur est capturée en ' +
                    'screenshot et retournée à l\'attaquant via l\'API.'
                );
            default:
                return (
                    'L\'attaquant soumet une URL pointant vers des ressources internes ' +
                    '(169.254.169.254, localhost, 10.0.0.0/8) pour accéder à des services ' +
                    'non exposés publiquement via le serveur compromis.'
                );
        }
    }

    private obtenirExempleSecurise(type: TypeSSRF): string {
        switch (type) {
            case 'requete_http_directe':
            case 'construction_url':
                return [
                    "import ssrfFilter from 'ssrf-filter';",
                    '',
                    'async function requêteHTTPSécurisée(urlBrute: string) {',
                    '    const urlValidée = await ssrfFilter.url(urlBrute);',
                    '    return fetch(urlValidée);',
                    '}',
                    '',
                    "const DOMAINES_AUTORISES = new Set(['api.partenaire.com', 'cdn.monsite.com']);",
                    'function validerDomaine(urlBrute: string): URL {',
                    '    const url = new URL(urlBrute);',
                    '    if (!DOMAINES_AUTORISES.has(url.hostname)) {',
                    '        throw new Error(`Domaine non autorisé : ${url.hostname}`);',
                    '    }',
                    '    return url;',
                    '}'
                ].join('\n');
            case 'dns_rebinding':
                return [
                    "import dns from 'dns/promises';",
                    "import ipRangeCheck from 'ip-range-check';",
                    '',
                    'const PLAGES_BLOQUEES = [',
                    "    '127.0.0.0/8', '10.0.0.0/8', '172.16.0.0/12',",
                    "    '192.168.0.0/16', '169.254.0.0/16', '::1/128'",
                    '];',
                    '',
                    'async function validerHôteSécurisé(hostname: string): Promise<void> {',
                    '    const { address } = await dns.lookup(hostname);',
                    '    if (ipRangeCheck(address, PLAGES_BLOQUEES)) {',
                    '        throw new Error(`Adresse IP privée bloquée : ${address}`);',
                    '    }',
                    '}'
                ].join('\n');
            default:
                return [
                    "import ssrfFilter from 'ssrf-filter';",
                    "const urlSécurisée = await ssrfFilter.url(req.body.url);"
                ].join('\n');
        }
    }

    // ===========================================================================
    // Génération des corrections
    // ===========================================================================

    genererCorrection(vulnerabilite: Vulnerabilite, _proprieteDangereuse?: any): Correction | null {
        return {
            description: 'Valider l\'URL fournie par l\'utilisateur avec ssrf-filter avant toute requête HTTP',
            code: [
                "import ssrfFilter from 'ssrf-filter';",
                '',
                'async function requêteHTTPSécurisée(urlBrute: string) {',
                '    const urlValidée = await ssrfFilter.url(urlBrute);',
                '    return fetch(urlValidée);',
                '}'
            ].join('\n'),
            type: 'remplacement',
            position: {
                ligne: vulnerabilite.ligne,
                colonne: vulnerabilite.colonne
            }
        };
    }

    private genererCorrectionsAlternatives(type: TypeSSRF): Correction[] {
        const corrections: Correction[] = [];

        // Alternative 1 : Liste blanche stricte de domaines
        corrections.push({
            description: 'Liste blanche stricte de domaines autorisés avec validation de protocole',
            code: [
                `const DOMAINES_AUTORISES = new Set(['api.partenaire.com', 'webhook.service.io']);`,
                `const PROTOCOLES_AUTORISES = new Set(['https:']);`,
                ``,
                `function validerURL(urlBrute: string): URL {`,
                `  let url: URL;`,
                `  try { url = new URL(urlBrute); }`,
                `  catch { throw new Error('URL malformée'); }`,
                ``,
                `  if (!PROTOCOLES_AUTORISES.has(url.protocol)) {`,
                `    throw new Error(\`Protocole non autorisé : \${url.protocol}\`);`,
                `  }`,
                `  if (!DOMAINES_AUTORISES.has(url.hostname)) {`,
                `    throw new Error(\`Domaine non autorisé : \${url.hostname}\`);`,
                `  }`,
                `  if (url.username || url.password) {`,
                `    throw new Error('Credentials dans l\'URL interdits');`,
                `  }`,
                `  return url;`,
                `}`,
                ``,
                `const urlSûre = validerURL(req.query.url as string);`,
                `const response = await fetch(urlSûre.toString(), {`,
                `  redirect: 'error',`,
                `  signal: AbortSignal.timeout(5000)`,
                `});`
            ].join('\n'),
            type: 'remplacement'
        });

        // Alternative 2 : Blocage des IPs privées après résolution DNS
        corrections.push({
            description: 'Bloquer les IPs privées et cloud metadata après résolution DNS — résistant au DNS rebinding',
            code: [
                `import { lookup } from 'dns/promises';`,
                ``,
                `const PLAGES_BLOQUEES = [`,
                `  '127.0.0.0/8',`,
                `  '10.0.0.0/8',`,
                `  '172.16.0.0/12',`,
                `  '192.168.0.0/16',`,
                `  '169.254.0.0/16',`,
                `  '100.64.0.0/10',`,
                `  '192.0.2.0/24',`,
                `  '198.51.100.0/24',`,
                `  '0.0.0.0/8',`,
                `  '::1/128',`,
                `  'fc00::/7',`,
                `  'fe80::/10',`,
                `];`,
                ``,
                `function estIPPrivee(ip: string): boolean {`,
                `  const parties = ip.split('.').map(Number);`,
                `  if (parties.length !== 4) return false;`,
                `  const [a, b] = parties;`,
                `  return a === 127 || a === 10 || a === 0`,
                `    || (a === 172 && b >= 16 && b <= 31)`,
                `    || (a === 192 && b === 168)`,
                `    || (a === 169 && b === 254)`,
                `    || (a === 100 && b >= 64 && b <= 127);`,
                `}`,
                ``,
                `async function verifierIPNonPrivee(hostname: string): Promise<void> {`,
                `  const { address } = await lookup(hostname, { family: 4 });`,
                `  if (estIPPrivee(address)) {`,
                `    throw new Error(\`Accès bloqué vers IP interne : \${address}\`);`,
                `  }`,
                `}`,
                ``,
                `const url = validerURL(req.query.url as string);`,
                `await verifierIPNonPrivee(url.hostname);`
            ].join('\n'),
            type: 'insertion'
        });

        // Alternative 3 : got/axios avec configuration anti-SSRF
        corrections.push({
            description: 'Configurer got ou axios pour bloquer les redirections et forcer un timeout strict',
            code: [
                `import got from 'got';`,
                ``,
                `const clientSécurisé = got.extend({`,
                `  followRedirect: false,`,
                `  timeout: {`,
                `    request: 5000,`,
                `    connect: 2000,`,
                `    lookup: 1000`,
                `  },`,
                `  retry: { limit: 0 },`,
                `  hooks: {`,
                `    beforeRequest: [`,
                `      async (options) => {`,
                `        const hostname = options.url.hostname;`,
                `        await verifierIPNonPrivee(hostname);`,
                `      }`,
                `    ]`,
                `  }`,
                `});`,
                ``,
                `import axios from 'axios';`,
                `const clientAxios = axios.create({`,
                `  maxRedirects: 0,`,
                `  timeout: 5000,`,
                `  validateStatus: null`,
                `});`,
                `clientAxios.interceptors.request.use(async (config) => {`,
                `  const url = new URL(config.url!);`,
                `  await verifierIPNonPrivee(url.hostname);`,
                `  return config;`,
                `});`
            ].join('\n'),
            type: 'remplacement'
        });

        // Alternative 4 : Puppeteer sandboxé
        if (type === 'headless_browser') {
            corrections.push({
                description: 'Puppeteer : sandboxer le processus et bloquer les requêtes vers les IPs internes',
                code: [
                    `import puppeteer from 'puppeteer';`,
                    ``,
                    `async function naviguerSécurisé(urlBrute: string): Promise<string> {`,
                    `  const urlValidée = validerURL(urlBrute);`,
                    `  await verifierIPNonPrivee(urlValidée.hostname);`,
                    ``,
                    `  const browser = await puppeteer.launch({`,
                    `    args: [`,
                    `      '--no-sandbox',`,
                    `      '--disable-setuid-sandbox',`,
                    `      '--disable-dev-shm-usage',`,
                    `      '--disable-extensions',`,
                    `      '--disable-plugins'`,
                    `    ]`,
                    `  });`,
                    ``,
                    `  const page = await browser.newPage();`,
                    ``,
                    `  await page.setRequestInterception(true);`,
                    `  page.on('request', async (req) => {`,
                    `    try {`,
                    `      const reqUrl = new URL(req.url());`,
                    `      if (!['http:', 'https:'].includes(reqUrl.protocol)) {`,
                    `        return req.abort('blockedbyclient');`,
                    `      }`,
                    `      await verifierIPNonPrivee(reqUrl.hostname);`,
                    `      req.continue();`,
                    `    } catch {`,
                    `      req.abort('blockedbyclient');`,
                    `    }`,
                    `  });`,
                    ``,
                    `  await page.goto(urlValidée.toString(), { timeout: 10000, waitUntil: 'domcontentloaded' });`,
                    `  const contenu = await page.content();`,
                    `  await browser.close();`,
                    `  return contenu;`,
                    `}`
                ].join('\n'),
                type: 'remplacement'
            });
        }

        // Alternative 5 : Architecture — proxy sortant dédié
        corrections.push({
            description: 'Architecture : router toutes les requêtes sortantes via un proxy dédié avec liste blanche réseau',
            code: [
                `import { HttpsProxyAgent } from 'https-proxy-agent';`,
                ``,
                `const agent = new HttpsProxyAgent(process.env.HTTPS_PROXY!);`,
                `const response = await fetch(urlValidée, { agent } as RequestInit);`
            ].join('\n'),
            type: 'insertion'
        });

        return corrections;
    }
}

// Export singleton
export const regleSSRF = new RegleSSRF();
export default regleSSRF;
