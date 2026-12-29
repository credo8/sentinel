import * as fs from 'fs';
import * as path from 'path';
import * as babelParser from '@babel/parser';
import traverse, { Binding, NodePath } from '@babel/traverse';
import * as t from '@babel/types';
import { NoeudAvecContexte } from './ParseurAST';

/**
 * Étiquettes suivies dans une expression :
 *  - SRC : donnée utilisateur dont la structure est libre (corps JSON, query Express)
 *  - TXT : donnée utilisateur forcément textuelle (params, en-têtes, String(x))
 *  - IA  : réponse d'un modèle, ou paramètre qu'il choisit en appelant un outil
 *  - REQ, PAGE, TRPC, MSG : objets dont seuls certains champs viennent de l'utilisateur
 *  - v0  : valeur du paramètre 0 ; r0 : champ utilisateur lu sur le paramètre 0 (r.query…)
 */
type Etiquettes = Set<string>;
type Environnement = (nom: string) => Etiquettes;

interface ModuleAnalyse {
    dossier: string;
    fonctions: Map<string, t.Function>;
    /** nom local → module source ('*' = module entier) */
    imports: Map<string, { nom: string; source: string }>;
    exports: Map<string, { nom: string; source?: string }>;
    reexportsGlobaux: string[];
    resumes: Map<t.Function, Etiquettes>;
}

const VIDE: Etiquettes = new Set();
const REQUETE: Etiquettes = new Set(['REQ']);
const TEXTE: Etiquettes = new Set(['TXT']);
const STRUCTURE: Etiquettes = new Set(['SRC']);

const NOMS_REQUETE = /^(req|request|ctx|event)$/i;
/** Champs utilisateur de chaque objet étiqueté ; `texte` : la valeur ne peut pas être un objet */
const CHAMPS: Record<string, { structure: RegExp; texte: RegExp }> = {
    REQ: { structure: /^(body|query|queryStringParameters|json|formData|files?)$/, texte: /^(params|headers|cookies|searchParams|pathParameters|text|param|header)$/ },
    PAGE: { structure: /^$/, texte: /^(params|searchParams)$/ },
    TRPC: { structure: /^$/, texte: /^input$/ },
    MSG: { structure: /^data$/, texte: /^$/ }
};
const CHAMPS_UTILISATEUR = /^(body|query|params|headers|cookies|searchParams|queryStringParameters|pathParameters|json|text|formData)$/;
const CHAMPS_INTERMEDIAIRES = /^(request|nextUrl|req)$/;
const SOURCES_GLOBALES = /^((window|document)\.)?location(\.(search|hash|href))?$|^document\.(cookie|URL|documentURI|referrer)$|^window\.name$/;
/** Fonctions des frameworks dont le résultat vient de la requête */
const APPELS_SOURCES: Record<string, Etiquettes> = {
    useSearchParams: TEXTE, useParams: TEXTE, headers: TEXTE, cookies: TEXTE, useRouter: REQUETE
};
/** SDK Vercel, OpenAI, Anthropic, Gemini : une page ou un message piégé peut dicter la réponse du modèle */
const APPELS_IA = /^(generateText|generateObject|streamText|streamObject)$|(^|\.)(completions\.(create|parse)|responses\.(create|parse)|messages\.create|generateContent)$/;
const REPONSE_IA: Etiquettes = new Set(['IA']);
const FONCTIONS_NEUTRES = /^(String|decodeURI|decodeURIComponent|JSON\.stringify|(path\.)?(join|resolve|normalize)|util\.format|Buffer\.from|atob|use)$/;
const CONSTRUCTEURS_NEUTRES = /^(URL|URLSearchParams|String|Buffer)$/;
const FONCTIONS_ASSAINISSANTES = /sani|escape|encode|valid|clean|purif|^safe|nettoy|echapp/i;
const METHODES_COLLECTION = /^(map|forEach|filter|flatMap|find|some|every)$/;
const TYPES_REQUETE = /^(Request|NextRequest|NextApiRequest|FastifyRequest|IncomingMessage|APIGatewayProxyEvent(V2)?|GetServerSidePropsContext)$/;
/** Décorateurs de paramètres NestJS */
const DECORATEURS: Record<string, Etiquettes> = {
    Body: STRUCTURE, Query: STRUCTURE, Args: STRUCTURE, MessageBody: STRUCTURE, Payload: STRUCTURE, UploadedFile: STRUCTURE,
    Param: TEXTE, Headers: TEXTE, Cookies: TEXTE, Req: REQUETE, Request: REQUETE
};
const PROFONDEUR_MAX = 12;

/**
 * Suit les données utilisateur à travers les appels de fonctions, y compris importées.
 * Les modules importés ne sont lus que si un appel analysé en dépend.
 */
export class MoteurTaintInterFonctions {
    private modulesOuverts = new WeakMap<t.Node, ModuleAnalyse>();
    private liaisons = new WeakMap<Binding, Etiquettes>();
    private modulesDisque = new Map<string, { version: number; module: ModuleAnalyse }>();
    private cacheRacineProjet = new Map<string, string>();
    private cacheTsconfig = new Map<string, { baseUrl?: string; paths: Record<string, string[]> }>();
    private cacheMonorepoPackages = new Map<string, Map<string, string>>();

    /**
     * Vrai si l'expression porte une donnée contrôlée par l'utilisateur, d'après son origine
     * réelle et jamais d'après le nom des variables.
     * `structure` : ne retient que les données qui peuvent être des objets (NoSQL, fusion).
     * `ia` : compte aussi ce que produit un modèle d'IA.
     *
     * shortcut: les paramètres ne sont suivis que depuis les appels du même fichier,
     * à étendre quand un contrôleur et son service sont dans deux fichiers.
     */
    estEntreeUtilisateur(expression: t.Node, contexteNoeud: NoeudAvecContexte, { structure = false, ia = true } = {}): boolean {
        const { chemin } = contexteNoeud;
        if (!chemin) { return false; }
        const etiquettes = this.evaluer(expression, this.environnement(chemin, new Set()), this.moduleDe(chemin));
        return etiquettes.has('SRC') || (!structure && etiquettes.has('TXT')) || (ia && etiquettes.has('IA'));
    }

    /** Vrai si l'expression ne dépend que de littéraux écrits dans le code ou de valeurs vérifiées avant l'usage */
    estConstante(expression: t.Node, contexteNoeud: NoeudAvecContexte): boolean {
        const vues = new Set<Binding>();
        const constante = (noeud: t.Node, chemin: NodePath): boolean => {
            const expr = this.deballer(noeud);
            if (t.isTemplateLiteral(expr)) { return expr.expressions.every((e) => constante(e, chemin)); }
            if (t.isLiteral(expr)) { return true; }
            if (t.isBinaryExpression(expr)) { return constante(expr.left, chemin) && constante(expr.right, chemin); }
            if (t.isConditionalExpression(expr)) { return constante(expr.consequent, chemin) && constante(expr.alternate, chemin); }
            if (!t.isIdentifier(expr)) { return false; }
            const liaison = chemin.scope.getBinding(expr.name);
            const declaration = liaison?.path.node;
            if (liaison && this.estVerifieAvant(liaison, chemin)) { return true; }
            if (!liaison?.constant || vues.has(liaison) || !t.isVariableDeclarator(declaration)) { return false; }
            vues.add(liaison);
            return t.isIdentifier(declaration.id) && !!declaration.init && constante(declaration.init, liaison.path);
        };
        return !!contexteNoeud.chemin && constante(expression, contexteNoeud.chemin);
    }

    /**
     * Vrai si l'utilisateur ne peut pas choisir le site visé :
     * `https://api.x/${id}`, `${BASE}/${id}`, `/profil/${id}`, new URL(chemin fixe, base)
     */
    hoteEstFixe(expression: t.Node, contexteNoeud: NoeudAvecContexte): boolean {
        const vues = new Set<Binding>();
        const fixe = (noeud: t.Node, chemin: NodePath): boolean => {
            const expr = this.deballer(noeud);
            if (t.isIdentifier(expr)) {
                const liaison = chemin.scope.getBinding(expr.name);
                const declaration = liaison?.path.node;
                if (!liaison?.constant || vues.has(liaison) || !t.isVariableDeclarator(declaration) || !t.isIdentifier(declaration.id)) { return false; }
                vues.add(liaison);
                return !!declaration.init && fixe(declaration.init, liaison.path);
            }
            if (t.isNewExpression(expr) && this.nomComplet(expr.callee) === 'URL' && expr.arguments[0]) {
                return fixe(expr.arguments[0], chemin);
            }
            const env = this.environnement(chemin, new Set());
            const module = this.moduleDe(chemin);
            let debut = ''; // texte écrit avant la première donnée utilisateur, \0 = valeur du serveur
            for (const morceau of this.morceaux(expr)) {
                if (typeof morceau === 'string') { debut += morceau; continue; }
                const etiquettes = this.evaluer(morceau, env, module);
                if (etiquettes.has('SRC') || etiquettes.has('TXT')) { break; }
                debut += '\0';
            }
            return /^(https?:\/\/[^/?#]+[/?#]|\0[/?#]|\/[^/\\])/i.test(debut);
        };
        return !!contexteNoeud.chemin && fixe(expression, contexteNoeud.chemin);
    }

    /** Découpe une chaîne construite en morceaux, dans l'ordre */
    private morceaux(expr: t.Node): Array<string | t.Node> {
        if (t.isStringLiteral(expr)) { return [expr.value]; }
        if (t.isTemplateLiteral(expr)) {
            return expr.quasis.flatMap((q, i) => [q.value.cooked ?? '', ...(expr.expressions[i] ? this.morceaux(expr.expressions[i]) : [])]);
        }
        if (t.isBinaryExpression(expr) && expr.operator === '+') { return [...this.morceaux(expr.left), ...this.morceaux(expr.right)]; }
        return [expr];
    }

    /** Vrai si `const x = <nœud>` est suivi d'une vérification de x qui interrompt la fonction */
    resultatEstVerifie(contexteNoeud: NoeudAvecContexte): boolean {
        const declaration = contexteNoeud.chemin?.findParent((p) => p.isVariableDeclarator() || p.isStatement());
        const nom = declaration?.isVariableDeclarator() && t.isIdentifier(declaration.node.id) ? declaration.node.id.name : '';
        const liaison = nom && declaration?.scope.getBinding(nom);
        return !!liaison && this.gardes(liaison).length > 0;
    }

    private moduleDe(chemin: NodePath): ModuleAnalyse {
        const programme = chemin.scope.getProgramParent().block;
        let module = this.modulesOuverts.get(programme);
        if (!module) {
            module = this.indexerModule(programme as t.Program, path.dirname(programme.loc?.filename ?? ''));
            this.modulesOuverts.set(programme, module);
        }
        return module;
    }

    /** Résout les noms visibles depuis `chemin` vers les étiquettes de leur origine */
    private environnement(chemin: NodePath, enCours: Set<Binding>): Environnement {
        return (nom) => {
            if (NOMS_REQUETE.test(nom)) { return REQUETE; }
            const liaison = chemin.scope.getBinding(nom);
            if (!liaison || enCours.has(liaison) || enCours.size > PROFONDEUR_MAX) { return VIDE; }

            let etiquettes = this.liaisons.get(liaison);
            if (!etiquettes) {
                const racine = enCours.size === 0;
                enCours.add(liaison);
                etiquettes = this.evaluerLiaison(nom, liaison, enCours);
                enCours.delete(liaison);
                if (racine) { this.liaisons.set(liaison, etiquettes); } // un résultat calculé dans un cycle est partiel
            }
            return etiquettes.size > 0 && this.estVerifieAvant(liaison, chemin) ? VIDE : etiquettes;
        };
    }

    private evaluerLiaison(nom: string, liaison: Binding, enCours: Set<Binding>): Etiquettes {
        const { path: origine } = liaison;
        const module = this.moduleDe(origine);
        const lire = (motif: t.Node, valeur: t.Node | null | undefined, depuis: NodePath): Etiquettes =>
            this.lierMotif(motif, this.evaluer(valeur, this.environnement(depuis, enCours), module)).get(nom) ?? VIDE;

        const resultat = new Set<string>();
        if (liaison.kind === 'param') {
            this.lierMotif(origine.node, this.origineParametre(origine, enCours, module)).get(nom)?.forEach((e) => resultat.add(e));
        } else if (origine.isVariableDeclarator()) {
            const boucle = origine.parentPath?.parent;
            const valeur = t.isForOfStatement(boucle) || t.isForInStatement(boucle) ? boucle.right : origine.node.init;
            lire(origine.node.id, valeur, origine).forEach((e) => resultat.add(e));
        }
        for (const affectation of liaison.constantViolations) {
            if (affectation.isAssignmentExpression()) {
                lire(affectation.node.left, affectation.node.right, affectation).forEach((e) => resultat.add(e));
            }
        }
        return resultat;
    }

    /** Étiquettes reçues par un paramètre : conventions des frameworks, puis appels du même fichier */
    private origineParametre(parametre: NodePath, enCours: Set<Binding>, module: ModuleAnalyse): Etiquettes {
        const fonction = parametre.parentPath;
        const rang = Number(parametre.key);
        if (!fonction?.isFunction() || Number.isNaN(rang)) { return VIDE; }
        const motif = t.isAssignmentPattern(parametre.node) ? parametre.node.left : parametre.node;

        // NestJS : @Body() dto, @Param('id', ParseIntPipe) id
        const decorateurs = (parametre.node as t.Identifier).decorators ?? [];
        for (const { expression } of decorateurs) {
            if (!t.isCallExpression(expression)) { continue; }
            const convertie = expression.arguments.some((a) => /^Parse(Int|Float|Bool|UUID|Enum|Date)Pipe$/.test(this.nomComplet(t.isNewExpression(a) ? a.callee : a)));
            const etiquettes = DECORATEURS[this.nomComplet(expression.callee)];
            if (etiquettes) { return convertie ? VIDE : etiquettes; }
        }

        const annotation = (motif as t.Identifier).typeAnnotation;
        const type = t.isTSTypeAnnotation(annotation) && t.isTSTypeReference(annotation.typeAnnotation)
            ? this.nomComplet(annotation.typeAnnotation.typeName as t.Node).split('.').pop()! : '';
        if (TYPES_REQUETE.test(type)) { return REQUETE; }

        // Outils d'IA : tool({ inputSchema, execute: ({ x }) => … }), tool(({ x }) => …, { schema }), server.tool(…)
        // shortcut: le schéma n'est pas lu, un z.number() ou un z.enum() compte aussi, à affiner si le bruit le demande
        const outil = fonction.isObjectMethod() ? fonction : fonction.parentPath;
        if (rang === 0 && t.isObjectExpression(outil?.parent) && t.isIdentifier((outil.node as t.ObjectProperty).key, { name: 'execute' })
            && outil.parent.properties.some((p) => t.isObjectProperty(p) && t.isIdentifier(p.key) && /^(parameters|inputSchema)$/.test(p.key.name))) {
            return REPONSE_IA;
        }
        if (rang === 0 && t.isCallExpression(fonction.parent) && /(^|\.)(tool|registerTool)$/.test(this.nomComplet(fonction.parent.callee))) { return REPONSE_IA; }

        // Files de tâches (BullMQ) : job.data vient de l'appelant qui a créé la tâche
        if (t.isIdentifier(motif, { name: 'job' })) { return new Set(['MSG']); }

        const parent = fonction.parentPath;
        const nomFonction = this.nomFonction(fonction);
        if (rang === 0 && nomFonction === 'getServerSideProps') { return REQUETE; }

        // ({ body }, res) => …
        const suivant = fonction.node.params[1];
        if (rang === 0 && t.isObjectPattern(motif) && t.isIdentifier(suivant) && /^(res|response|reply)$/.test(suivant.name)) { return REQUETE; }

        // Next.js : fonctions serveur, pages et routes de l'App Router
        const programme = fonction.scope.getProgramParent().block as t.Program;
        const estServeur = (directives?: t.Directive[] | null): boolean => !!directives?.some((d) => d.value.value === 'use server');
        const exportee = !!parent?.isExportNamedDeclaration() || !!parent?.parentPath?.parentPath?.isExportNamedDeclaration();
        if (estServeur((fonction.node.body as t.BlockStatement).directives) || (exportee && estServeur(programme.directives))) { return STRUCTURE; }
        if (rang === 0 && (parent?.isExportDefaultDeclaration() || nomFonction === 'generateMetadata')) { return new Set(['PAGE']); }
        if (rang === 1 && exportee && /^(GET|POST|PUT|PATCH|DELETE)$/.test(nomFonction)) { return new Set(['PAGE']); }

        // Fonction passée en argument : tRPC, sockets, postMessage, méthodes de tableau
        if (parent?.isCallExpression() && fonction.listKey === 'arguments') {
            const { callee } = parent.node;
            const methode = t.isMemberExpression(callee) && t.isIdentifier(callee.property) ? callee.property.name : '';
            const premier = parent.node.arguments[0];
            if (rang === 0 && /^(query|mutation)$/.test(methode) && t.isObjectPattern(motif)) { return new Set(['TRPC']); }
            if (/^(socket|ws)\.on$/.test(this.nomComplet(callee))) { return STRUCTURE; }
            if (/(^|\.)addEventListener$/.test(this.nomComplet(callee)) && t.isStringLiteral(premier, { value: 'message' })) { return new Set(['MSG']); }
            if (rang === 0 && METHODES_COLLECTION.test(methode) && t.isMemberExpression(callee)) {
                return this.evaluer(callee.object, this.environnement(parent, enCours), module);
            }
        }

        // GraphQL : { Query: { user: (parent, args) => … } }
        const resolveurs = parent?.isObjectProperty() ? parent.parentPath?.parent : fonction.isObjectMethod() ? parent?.parent : null;
        if (rang === 1 && t.isObjectProperty(resolveurs) && t.isIdentifier(resolveurs.key) && /^(Query|Mutation)$/.test(resolveurs.key.name)) { return STRUCTURE; }

        const appels = nomFonction ? fonction.parentPath.scope.getBinding(nomFonction)?.referencePaths ?? [] : [];
        return new Set(appels.flatMap((reference) => {
            const appel = reference.parentPath;
            return appel?.isCallExpression() && reference.key === 'callee'
                ? [...this.evaluer(appel.node.arguments[rang], this.environnement(appel, enCours), module)] : [];
        }));
    }

    private nomFonction(fonction: NodePath<t.Function>): string {
        if (fonction.isFunctionDeclaration()) { return fonction.node.id?.name ?? ''; }
        const declaration = fonction.parent;
        return t.isVariableDeclarator(declaration) && t.isIdentifier(declaration.id) ? declaration.id.name : '';
    }

    /** `if (!LISTE.includes(x)) { return; }` avant l'usage, sur la donnée ou sur une valeur qui en est tirée */
    private estVerifieAvant(liaison: Binding, usage: NodePath): boolean {
        const position = usage.node.start ?? 0;
        const verifie = (l: Binding): boolean => this.gardes(l).some((si) =>
            this.interrompt(si.node.consequent) ? (si.node.end ?? 0) <= position
                : usage.findParent((p) => p.key === 'consequent' && p.parentPath === si) !== null);
        return verifie(liaison) || liaison.referencePaths.some((reference) => {
            const derivee = reference.findParent((p) => p.isVariableDeclarator() || p.isStatement() || p.isFunction());
            const nom = derivee?.isVariableDeclarator() && t.isIdentifier(derivee.node.id) ? derivee.node.id.name : '';
            const autre = nom && derivee?.scope.getBinding(nom);
            return !!autre && autre !== liaison && verifie(autre);
        });
    }

    /** Les `if` dont la condition valide la variable */
    private gardes(liaison: Binding): Array<NodePath<t.IfStatement>> {
        const gardes: Array<NodePath<t.IfStatement>> = [];
        for (const reference of liaison.referencePaths) {
            const appel = reference.findParent((p) => p.isCallExpression() || p.isStatement());
            if (!appel?.isCallExpression() || !this.estValidation(appel.node)) { continue; }
            const si = appel.findParent((p) => p.isStatement());
            if (si?.isIfStatement() && appel.findParent((p) => p.parentPath === si)?.key === 'test'
                || (si?.isIfStatement() && appel.parentPath === si && appel.key === 'test')) {
                gardes.push(si as NodePath<t.IfStatement>);
            }
        }
        return gardes;
    }

    private interrompt(branche: t.Statement): boolean {
        const derniere = t.isBlockStatement(branche) ? branche.body[branche.body.length - 1] : branche;
        return t.isReturnStatement(derniere) || t.isThrowStatement(derniere) || t.isContinueStatement(derniere);
    }

    /** LISTE.includes(x), MOTIF.test(x), x.startsWith(BASE) ; mais pas x.includes('../'), contournable */
    private estValidation(appel: t.CallExpression): boolean {
        const methode = t.isMemberExpression(appel.callee) && t.isIdentifier(appel.callee.property) ? appel.callee.property.name : '';
        if (/^(startsWith|has|test|some|every|hasOwn)$/.test(methode)) { return true; }
        return /^(includes|indexOf)$/.test(methode) && !t.isStringLiteral(appel.arguments[0]);
    }

    /** Calcule les étiquettes portées par une expression */
    private evaluer(noeud: t.Node | null | undefined, env: Environnement, module: ModuleAnalyse): Etiquettes {
        const expr = noeud && this.deballer(noeud);
        const union = (noeuds: Array<t.Node | null | undefined>): Etiquettes =>
            new Set(noeuds.flatMap((n) => [...this.evaluer(n, env, module)]));

        if (!expr) { return VIDE; }
        if (t.isIdentifier(expr)) { return env(expr.name); }
        if (t.isTemplateLiteral(expr)) { return this.enTexte(union(expr.expressions)); }
        if (t.isLogicalExpression(expr)) { return union([expr.left, expr.right]); }
        if (t.isBinaryExpression(expr)) { return expr.operator === '+' ? this.enTexte(union([expr.left, expr.right])) : VIDE; }
        if (t.isArrayExpression(expr)) { return union(expr.elements); }
        if (t.isSpreadElement(expr)) { return union([expr.argument]); }
        if (t.isObjectExpression(expr)) {
            return union(expr.properties.map((p) => t.isObjectProperty(p) ? p.value : t.isSpreadElement(p) ? p.argument : null));
        }
        if (t.isConditionalExpression(expr)) {
            // `LISTE.includes(x) ? x : defaut` est une validation
            let valide = false;
            t.traverseFast(expr.test, (n) => { valide ||= t.isCallExpression(n) && this.estValidation(n); });
            return valide ? VIDE : union([expr.consequent, expr.alternate]);
        }
        if (t.isMemberExpression(expr) || t.isOptionalMemberExpression(expr)) {
            if (SOURCES_GLOBALES.test(this.nomComplet(expr))) { return TEXTE; }
            const propriete = t.isIdentifier(expr.property) && !expr.computed ? expr.property.name
                : t.isStringLiteral(expr.property) ? expr.property.value : '';
            return this.lirePropriete(this.evaluer(expr.object, env, module), propriete);
        }
        if (t.isCallExpression(expr) || t.isOptionalCallExpression(expr)) {
            const nom = this.nomComplet(expr.callee);
            const methode = t.isMemberExpression(expr.callee) && t.isIdentifier(expr.callee.property) ? expr.callee.property.name : '';
            if (nom in APPELS_SOURCES && !module.fonctions.has(nom)) { return APPELS_SOURCES[nom]; }
            if (APPELS_IA.test(nom)) { return REPONSE_IA; }
            if (nom === 'JSON.parse') { return new Set([...union(expr.arguments)].map((e) => e === 'TXT' ? 'SRC' : e)); }
            // Un schéma (zod, yup, joi) fixe la structure, pas le contenu des chaînes
            if (/^(safeParse|parse|parseAsync|validateSync)$/.test(methode)) { return this.enTexte(union(expr.arguments)); }
            // x.replace(/[^a-z0-9]/g, '') ne laisse passer que des caractères choisis
            if (methode === 'replace' && t.isRegExpLiteral(expr.arguments[0]) && /\[\^/.test(expr.arguments[0].pattern)) { return VIDE; }
            if (FONCTIONS_ASSAINISSANTES.test(nom.split('.').pop()!) && !FONCTIONS_NEUTRES.test(nom)) { return VIDE; }

            const cible = this.trouverFonction(nom, module);
            if (cible) {
                const resultat = new Set<string>();
                for (const etiquette of this.resumer(cible.fonction, cible.module)) {
                    if (/^(SRC|TXT|IA)$/.test(etiquette)) { resultat.add(etiquette); continue; }
                    for (const recue of this.evaluer(expr.arguments[Number(etiquette.slice(1))], env, module)) {
                        if (etiquette.startsWith('v')) {
                            if (recue !== 'REQ') { resultat.add(recue); }
                        } else {
                            resultat.add(recue === 'REQ' ? 'SRC' : recue.replace('v', 'r'));
                        }
                    }
                }
                return resultat;
            }
            if (FONCTIONS_NEUTRES.test(nom)) { return this.enTexte(union(expr.arguments)); }
            // Méthode appelée sur une donnée suivie : req.query.x.trim(), searchParams.get()
            return t.isMemberExpression(expr.callee) || t.isOptionalMemberExpression(expr.callee) ? union([expr.callee]) : VIDE;
        }
        // new URL(req.url).searchParams
        const adresse = t.isNewExpression(expr) && this.nomComplet(expr.callee) === 'URL' ? expr.arguments[0] : null;
        if (t.isMemberExpression(adresse) && t.isIdentifier(adresse.property, { name: 'url' }) && this.evaluer(adresse.object, env, module).has('REQ')) { return REQUETE; }
        if (t.isNewExpression(expr) && CONSTRUCTEURS_NEUTRES.test(this.nomComplet(expr.callee))) { return this.enTexte(union(expr.arguments)); }
        return VIDE;
    }

    private enTexte(etiquettes: Etiquettes): Etiquettes {
        return etiquettes.has('SRC') ? new Set([...etiquettes].map((e) => e === 'SRC' ? 'TXT' : e)) : etiquettes;
    }

    private lirePropriete(objet: Etiquettes, propriete: string): Etiquettes {
        if (/^(includes|has|test|startsWith|endsWith|indexOf|some|every|length)$/.test(propriete)) { return VIDE; }
        const resultat = new Set<string>();
        for (const etiquette of objet) {
            if (etiquette in CHAMPS) {
                if (CHAMPS[etiquette].structure.test(propriete)) { resultat.add('SRC'); }
                else if (CHAMPS[etiquette].texte.test(propriete)) { resultat.add('TXT'); }
                else if (etiquette === 'REQ' && CHAMPS_INTERMEDIAIRES.test(propriete)) { resultat.add('REQ'); }
                continue;
            }
            resultat.add(etiquette);
            if (etiquette.startsWith('v') && CHAMPS_UTILISATEUR.test(propriete)) {
                resultat.add(etiquette.replace('v', 'r'));
            }
        }
        return resultat;
    }

    /** Associe les noms d'un motif (`x`, `{ a, b: c }`, `x = 1`) à leurs étiquettes */
    private lierMotif(motif: t.Node, etiquettes: Etiquettes, liens = new Map<string, Etiquettes>()): Map<string, Etiquettes> {
        if (t.isIdentifier(motif)) {
            liens.set(motif.name, etiquettes);
        } else if (t.isAssignmentPattern(motif)) {
            this.lierMotif(motif.left, etiquettes, liens);
        } else if (t.isObjectPattern(motif)) {
            for (const p of motif.properties) {
                if (t.isRestElement(p)) { this.lierMotif(p.argument, etiquettes, liens); }
                else { this.lierMotif(p.value, this.lirePropriete(etiquettes, t.isIdentifier(p.key) ? p.key.name : ''), liens); }
            }
        } else if (t.isArrayPattern(motif)) {
            motif.elements.forEach((e) => e && this.lierMotif(e, etiquettes, liens));
        }
        return liens;
    }

    /** Étiquettes que peut renvoyer une fonction, exprimées selon ses paramètres */
    private resumer(fonction: t.Function, module: ModuleAnalyse): Etiquettes {
        const connu = module.resumes.get(fonction);
        if (connu) { return connu; }

        const resume = new Set<string>();
        module.resumes.set(fonction, resume); // posé avant le calcul : arrête la récursion

        const locaux = new Map<string, Etiquettes>();
        fonction.params.forEach((param, i) => this.lierMotif(param, new Set([`v${i}`]), locaux));
        const env: Environnement = (nom) => locaux.get(nom) ?? (NOMS_REQUETE.test(nom) ? REQUETE : VIDE);
        const affecter = (motif: t.Node, valeur: t.Node): void => {
            for (const [nom, etiquettes] of this.lierMotif(motif, this.evaluer(valeur, env, module))) {
                locaux.set(nom, new Set([...(locaux.get(nom) ?? []), ...etiquettes]));
            }
        };
        const renvoyer = (valeur?: t.Node | null): void => {
            this.evaluer(valeur, env, module).forEach((e) => !(e in CHAMPS) && resume.add(e));
        };

        if (!t.isBlockStatement(fonction.body)) {
            renvoyer(fonction.body);
            return resume;
        }
        traverse(t.file(t.program(fonction.body.body)), {
            Function: (chemin) => chemin.skip(), // les return imbriqués ne sont pas ceux de la fonction
            VariableDeclarator: ({ node }) => { if (node.init) { affecter(node.id, node.init); } },
            AssignmentExpression: ({ node }) => affecter(node.left, node.right),
            ReturnStatement: { exit: ({ node }) => renvoyer(node.argument) }
        });
        return resume;
    }

    private trouverFonction(nom: string, module: ModuleAnalyse): { fonction: t.Function; module: ModuleAnalyse } | null {
        const locale = module.fonctions.get(nom);
        if (locale) { return { fonction: locale, module }; }

        const [racine, membre, ...reste] = nom.split('.');
        const lien = module.imports.get(racine);
        if (!lien || reste.length > 0) { return null; }
        if (membre && lien.nom !== '*' && lien.nom !== 'default') { return null; }
        return this.trouverExport(membre ?? (lien.nom === '*' ? 'default' : lien.nom), lien.source, module.dossier);
    }

    private trouverExport(
        nom: string,
        source: string,
        dossier: string,
        vus: Set<string> = new Set()
    ): { fonction: t.Function; module: ModuleAnalyse } | null {
        const fichier = this.resoudreModuleLocal(dossier, source);
        if (!fichier || vus.has(fichier)) { return null; }
        vus.add(fichier);

        const module = this.chargerModule(fichier);
        if (!module) { return null; }

        const lien = module.exports.get(nom);
        if (lien) {
            return lien.source
                ? this.trouverExport(lien.nom, lien.source, module.dossier, vus)
                : this.trouverFonction(lien.nom, module);
        }
        for (const autre of module.reexportsGlobaux) {
            const trouve = this.trouverExport(nom, autre, module.dossier, vus);
            if (trouve) { return trouve; }
        }
        return null;
    }

    private chargerModule(fichier: string): ModuleAnalyse | null {
        try {
            const version = fs.statSync(fichier).mtimeMs;
            const connu = this.modulesDisque.get(fichier);
            if (connu?.version === version) { return connu.module; }

            const module = this.indexerModule(this.parserModule(fs.readFileSync(fichier, 'utf8')).program, path.dirname(fichier));
            this.modulesDisque.set(fichier, { version, module });
            if (this.modulesDisque.size > 300) {
                this.modulesDisque.delete(this.modulesDisque.keys().next().value!);
            }
            return module;
        } catch {
            return null; // module illisible ou syntaxe non supportée
        }
    }

    private indexerModule(programme: t.Program, dossier: string): ModuleAnalyse {
        const module: ModuleAnalyse = {
            dossier, fonctions: new Map(), imports: new Map(), exports: new Map(), reexportsGlobaux: [], resumes: new Map()
        };
        const nomDe = (n: t.Identifier | t.StringLiteral): string => t.isIdentifier(n) ? n.name : n.value;
        const exporter = (nom: string, valeur: t.Node): void => {
            if (t.isIdentifier(valeur)) {
                module.exports.set(nom, { nom: valeur.name });
            } else if (t.isFunction(valeur)) {
                module.fonctions.set(`exports ${nom}`, valeur);
                module.exports.set(nom, { nom: `exports ${nom}` });
            }
        };

        traverse(t.file(programme), {
            FunctionDeclaration: ({ node }) => { if (node.id) { module.fonctions.set(node.id.name, node); } },
            VariableDeclarator: ({ node: { id, init } }) => {
                if (t.isIdentifier(id) && t.isFunction(init)) {
                    module.fonctions.set(id.name, init);
                }
                if (!t.isCallExpression(init) || !t.isIdentifier(init.callee, { name: 'require' }) || !t.isStringLiteral(init.arguments[0])) {
                    return;
                }
                const source = init.arguments[0].value;
                if (t.isIdentifier(id)) {
                    module.imports.set(id.name, { nom: '*', source });
                } else if (t.isObjectPattern(id)) {
                    for (const p of id.properties) {
                        if (t.isObjectProperty(p) && t.isIdentifier(p.key) && t.isIdentifier(p.value)) {
                            module.imports.set(p.value.name, { nom: p.key.name, source });
                        }
                    }
                }
            },
            ImportDeclaration: ({ node }) => {
                for (const s of node.specifiers) {
                    const nom = t.isImportSpecifier(s) ? nomDe(s.imported) : t.isImportDefaultSpecifier(s) ? 'default' : '*';
                    module.imports.set(s.local.name, { nom, source: node.source.value });
                }
            },
            ExportNamedDeclaration: ({ node }) => {
                if (t.isFunctionDeclaration(node.declaration) && node.declaration.id) {
                    exporter(node.declaration.id.name, node.declaration.id);
                } else if (t.isVariableDeclaration(node.declaration)) {
                    node.declaration.declarations.forEach((d) => t.isIdentifier(d.id) && exporter(d.id.name, d.id));
                }
                for (const s of node.specifiers) {
                    if (t.isExportSpecifier(s)) {
                        module.exports.set(nomDe(s.exported), { nom: s.local.name, source: node.source?.value });
                    }
                }
            },
            ExportAllDeclaration: ({ node }) => { module.reexportsGlobaux.push(node.source.value); },
            ExportDefaultDeclaration: ({ node }) => exporter('default', node.declaration),
            AssignmentExpression: ({ node }) => {
                const gauche = this.nomComplet(node.left);
                if (gauche === 'module.exports') {
                    exporter('default', node.right);
                    if (t.isObjectExpression(node.right)) {
                        for (const p of node.right.properties) {
                            if (t.isObjectMethod(p) && t.isIdentifier(p.key)) { exporter(p.key.name, p); }
                            if (t.isObjectProperty(p) && t.isIdentifier(p.key)) { exporter(p.key.name, p.value); }
                        }
                    }
                } else if (/^(module\.)?exports\.\w+$/.test(gauche)) {
                    exporter(gauche.split('.').pop()!, node.right);
                }
            }
        });
        return module;
    }

    /** Retire await, casts TypeScript et parenthèses, sans effet sur la donnée */
    private deballer(noeud: t.Node): t.Node {
        let courant = noeud;
        while (
            t.isAwaitExpression(courant) || t.isTSAsExpression(courant) || t.isTSNonNullExpression(courant)
            || t.isTSTypeAssertion(courant) || t.isTSSatisfiesExpression(courant) || t.isParenthesizedExpression(courant)
        ) {
            courant = t.isAwaitExpression(courant) ? courant.argument : courant.expression;
        }
        return courant;
    }

    private nomComplet(noeud: t.Node): string {
        if (t.isIdentifier(noeud)) { return noeud.name; }
        if ((t.isMemberExpression(noeud) || t.isOptionalMemberExpression(noeud)) && t.isIdentifier(noeud.property) && !noeud.computed) {
            return `${this.nomComplet(noeud.object)}.${noeud.property.name}`;
        }
        return '';
    }

    private parserModule(code: string): t.File {
        return babelParser.parse(code, {
            sourceType: 'module',
            plugins: ['typescript', 'jsx', 'dynamicImport', 'classProperties', 'optionalChaining', 'objectRestSpread']
        });
    }

    private resoudreModuleLocal(dossierCourant: string, source: string): string | null {
        let base: string | null = null;

        if (source.startsWith('./') || source.startsWith('../') || source.startsWith('/')) {
            base = source.startsWith('/')
                ? source
                : path.resolve(dossierCourant, source);
        } else if (source.startsWith('@/')) {
            const racineProjet = this.trouverRacineProjet(dossierCourant);
            base = path.join(racineProjet, 'src', source.slice(2));
        } else {
            base = this.resoudreViaTsconfigPaths(dossierCourant, source)
                ?? this.resoudreViaMonorepoPackages(dossierCourant, source);
            if (!base) {
                return null;
            }
        }
        return this.resoudreModuleDepuisBase(base);
    }

    private resoudreViaTsconfigPaths(dossierCourant: string, source: string): string | null {
        const racineProjet = this.trouverRacineProjet(dossierCourant);
        const conf = this.lireTsconfig(racineProjet);
        if (!conf) {
            return null;
        }

        const candidates: string[] = [];
        for (const [alias, destinations] of Object.entries(conf.paths)) {
            if (alias.endsWith('/*')) {
                const prefix = alias.slice(0, -2);
                if (!source.startsWith(prefix)) {
                    continue;
                }
                const suffix = source.slice(prefix.length);
                for (const destination of destinations) {
                    const destPrefix = destination.endsWith('/*') ? destination.slice(0, -2) : destination;
                    candidates.push(path.resolve(conf.baseUrl ?? racineProjet, `${destPrefix}${suffix}`));
                }
            } else if (alias === source) {
                for (const destination of destinations) {
                    candidates.push(path.resolve(conf.baseUrl ?? racineProjet, destination));
                }
            }
        }

        for (const candidate of candidates) {
            const resolved = this.resoudreModuleDepuisBase(candidate);
            if (resolved) {
                return resolved;
            }
        }

        return null;
    }

    private resoudreViaMonorepoPackages(dossierCourant: string, source: string): string | null {
        // Le premier package.json rencontré est celui du sous-paquet : les workspaces sont déclarés au-dessus
        let racine = this.trouverRacineProjet(dossierCourant);
        let packages = this.lirePackagesMonorepo(racine);
        while (packages.size === 0 && path.dirname(racine) !== racine) {
            racine = path.dirname(racine);
            packages = this.lirePackagesMonorepo(racine);
        }

        const segments = source.split('/');
        const nomPackage = segments.splice(0, source.startsWith('@') ? 2 : 1).join('/');
        const basePackage = packages.get(nomPackage);
        if (!basePackage) {
            return null;
        }

        const suffix = segments.join('/');
        const base = suffix.length > 0 ? path.join(basePackage, suffix) : basePackage;
        return this.resoudreModuleDepuisBase(base);
    }

    private lireTsconfig(racineProjet: string): { baseUrl?: string; paths: Record<string, string[]> } | null {
        const cache = this.cacheTsconfig.get(racineProjet);
        if (cache) {
            return cache;
        }

        const tsconfigPath = path.join(racineProjet, 'tsconfig.json');
        if (!fs.existsSync(tsconfigPath)) {
            const vide = { paths: {} as Record<string, string[]> };
            this.cacheTsconfig.set(racineProjet, vide);
            return vide;
        }

        try {
            const brut = fs.readFileSync(tsconfigPath, 'utf8');
            const sansCommentaires = brut
                .replace(/\/\*[\s\S]*?\*\//g, '')
                .replace(/^\s*\/\/.*$/gm, '');
            const json = JSON.parse(sansCommentaires);
            const compilerOptions = json.compilerOptions ?? {};
            const baseUrl = compilerOptions.baseUrl
                ? path.resolve(racineProjet, String(compilerOptions.baseUrl))
                : undefined;
            const rawPaths = compilerOptions.paths ?? {};
            const paths: Record<string, string[]> = {};
            for (const [alias, val] of Object.entries(rawPaths)) {
                if (Array.isArray(val)) {
                    paths[alias] = val.map((v) => String(v));
                }
            }
            const conf = { baseUrl, paths };
            this.cacheTsconfig.set(racineProjet, conf);
            return conf;
        } catch {
            const vide = { paths: {} as Record<string, string[]> };
            this.cacheTsconfig.set(racineProjet, vide);
            return vide;
        }
    }

    private lirePackagesMonorepo(racineProjet: string): Map<string, string> {
        const cache = this.cacheMonorepoPackages.get(racineProjet);
        if (cache) {
            return cache;
        }

        const map = new Map<string, string>();
        const packageJsonPath = path.join(racineProjet, 'package.json');
        if (!fs.existsSync(packageJsonPath)) {
            this.cacheMonorepoPackages.set(racineProjet, map);
            return map;
        }

        try {
            const pkg = JSON.parse(fs.readFileSync(packageJsonPath, 'utf8'));
            const workspaces: string[] = Array.isArray(pkg.workspaces)
                ? pkg.workspaces
                : (Array.isArray(pkg.workspaces?.packages) ? pkg.workspaces.packages : []);

            for (const ws of workspaces) {
                if (!ws.endsWith('/*')) {
                    continue;
                }
                const baseDir = path.resolve(racineProjet, ws.slice(0, -2));
                if (!fs.existsSync(baseDir) || !fs.statSync(baseDir).isDirectory()) {
                    continue;
                }
                for (const entry of fs.readdirSync(baseDir, { withFileTypes: true })) {
                    if (!entry.isDirectory()) {
                        continue;
                    }
                    const dir = path.join(baseDir, entry.name);
                    const subPkg = path.join(dir, 'package.json');
                    if (!fs.existsSync(subPkg)) {
                        continue;
                    }
                    try {
                        const json = JSON.parse(fs.readFileSync(subPkg, 'utf8'));
                        const name = typeof json.name === 'string' ? json.name : null;
                        if (!name) {
                            continue;
                        }
                        const srcBase = path.join(dir, 'src');
                        map.set(name, fs.existsSync(srcBase) ? srcBase : dir);
                    } catch {
                        // ignore invalid package
                    }
                }
            }
        } catch {
            // ignore
        }

        this.cacheMonorepoPackages.set(racineProjet, map);
        return map;
    }

    private resoudreModuleDepuisBase(base: string): string | null {
        const candidats = [
            base,
            `${base}.ts`,
            `${base}.tsx`,
            `${base}.js`,
            `${base}.jsx`,
            `${base}.mjs`,
            `${base}.cjs`,
            path.join(base, 'index.ts'),
            path.join(base, 'index.tsx'),
            path.join(base, 'index.js'),
            path.join(base, 'index.jsx'),
            path.join(base, 'index.mjs'),
            path.join(base, 'index.cjs')
        ];

        for (const candidat of candidats) {
            if (fs.existsSync(candidat) && fs.statSync(candidat).isFile()) {
                return candidat;
            }
        }
        return null;
    }

    private trouverRacineProjet(dossierCourant: string): string {
        const cache = this.cacheRacineProjet.get(dossierCourant);
        if (cache) {
            return cache;
        }

        let courant = dossierCourant;
        while (true) {
            const packageJson = path.join(courant, 'package.json');
            const tsconfig = path.join(courant, 'tsconfig.json');
            if (fs.existsSync(packageJson) || fs.existsSync(tsconfig)) {
                this.cacheRacineProjet.set(dossierCourant, courant);
                return courant;
            }

            const parent = path.dirname(courant);
            if (parent === courant) {
                this.cacheRacineProjet.set(dossierCourant, dossierCourant);
                return dossierCourant;
            }
            courant = parent;
        }
    }
}

export const moteurTaintInterFonctions = new MoteurTaintInterFonctions();

export const estEntreeUtilisateur = moteurTaintInterFonctions.estEntreeUtilisateur.bind(moteurTaintInterFonctions);
export const hoteEstFixe = moteurTaintInterFonctions.hoteEstFixe.bind(moteurTaintInterFonctions);
export const estConstante = moteurTaintInterFonctions.estConstante.bind(moteurTaintInterFonctions);
