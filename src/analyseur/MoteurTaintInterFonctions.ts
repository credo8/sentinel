import * as fs from 'fs';
import * as path from 'path';
import * as babelParser from '@babel/parser';
import traverse from '@babel/traverse';
import * as t from '@babel/types';
import { NoeudAvecContexte } from './ParseurAST';

/**
 * Étiquettes suivies dans une expression :
 *  - SRC : donnée utilisateur avérée
 *  - REQ : objet requête (seuls certains champs sont contrôlés par l'utilisateur)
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
const NOMS_REQUETE = /^(req|request|ctx|event)$/i;
const CHAMPS_UTILISATEUR = /^(body|query|params|headers|cookies|searchParams|queryStringParameters|pathParameters|json|text|formData)$/;
const CHAMPS_INTERMEDIAIRES = /^(request|nextUrl)$/;
const SOURCES_GLOBALES = /^(window\.)?location\.(search|hash|href)$|^document\.cookie$/;
const FONCTIONS_NEUTRES = /^(String|decodeURI|decodeURIComponent|JSON\.parse|JSON\.stringify|path\.(join|resolve|normalize))$/;
const FONCTIONS_ASSAINISSANTES = /sani|escape|encode|valid|clean|^safe|nettoy|echapp/i;
const TESTS_VALIDATION = /^(includes|has|test|startsWith|endsWith|indexOf|some|every|length)$/;

/**
 * Suit les données utilisateur à travers les appels de fonctions, y compris importées.
 * Les modules importés ne sont lus que si un appel analysé en dépend.
 */
export class MoteurTaintInterFonctions {
    private modulesOuverts = new WeakMap<t.Node, ModuleAnalyse>();
    private modulesDisque = new Map<string, { version: number; module: ModuleAnalyse }>();
    private cacheRacineProjet = new Map<string, string>();
    private cacheTsconfig = new Map<string, { baseUrl?: string; paths: Record<string, string[]> }>();
    private cacheMonorepoPackages = new Map<string, Map<string, string>>();

    /**
     * Vrai si l'expression est un appel à une fonction du projet qui renvoie
     * une donnée contrôlée par l'utilisateur, ex. `getId(req)`.
     */
    appelRetourneEntree(expression: t.Node, contexteNoeud: NoeudAvecContexte): boolean {
        const appel = this.deballer(expression);
        if (!t.isCallExpression(appel) || !contexteNoeud.chemin) {
            return false;
        }

        const programme = contexteNoeud.chemin.scope.getProgramParent().block;
        let module = this.modulesOuverts.get(programme);
        if (!module) {
            module = this.indexerModule(programme as t.Program, path.dirname(programme.loc?.filename ?? ''));
            this.modulesOuverts.set(programme, module);
        }

        const enCours = new Set<string>();
        const environnement: Environnement = (nom) => {
            const declaration = contexteNoeud.portee.get(nom);
            if (!t.isVariableDeclarator(declaration) || !declaration.init || enCours.has(nom)) {
                return NOMS_REQUETE.test(nom) ? new Set(['REQ']) : VIDE;
            }
            enCours.add(nom);
            const etiquettes = this.lierMotif(declaration.id, this.evaluer(declaration.init, environnement, module)).get(nom);
            enCours.delete(nom);
            return etiquettes ?? VIDE;
        };
        return this.evaluer(appel, environnement, module).has('SRC');
    }

    /** Calcule les étiquettes portées par une expression */
    private evaluer(noeud: t.Node | null | undefined, env: Environnement, module: ModuleAnalyse): Etiquettes {
        const expr = noeud && this.deballer(noeud);
        const union = (noeuds: Array<t.Node | null | undefined>): Etiquettes =>
            new Set(noeuds.flatMap((n) => [...this.evaluer(n, env, module)]));

        if (!expr) { return VIDE; }
        if (t.isIdentifier(expr)) { return env(expr.name); }
        if (t.isTemplateLiteral(expr)) { return union(expr.expressions); }
        if (t.isLogicalExpression(expr)) { return union([expr.left, expr.right]); }
        if (t.isBinaryExpression(expr)) { return expr.operator === '+' ? union([expr.left, expr.right]) : VIDE; }
        if (t.isArrayExpression(expr)) { return union(expr.elements); }
        if (t.isSpreadElement(expr)) { return union([expr.argument]); }
        if (t.isObjectExpression(expr)) {
            return union(expr.properties.map((p) => t.isObjectProperty(p) ? p.value : t.isSpreadElement(p) ? p.argument : null));
        }
        if (t.isConditionalExpression(expr)) {
            // `LISTE.includes(x) ? x : defaut` est une validation
            const valide = t.isCallExpression(expr.test) && TESTS_VALIDATION.test(this.nomComplet(expr.test.callee).split('.').pop()!);
            return valide ? VIDE : union([expr.consequent, expr.alternate]);
        }
        if (t.isMemberExpression(expr) || t.isOptionalMemberExpression(expr)) {
            if (SOURCES_GLOBALES.test(this.nomComplet(expr))) { return new Set(['SRC']); }
            const propriete = t.isIdentifier(expr.property) && !expr.computed ? expr.property.name
                : t.isStringLiteral(expr.property) ? expr.property.value : '';
            return this.lirePropriete(this.evaluer(expr.object, env, module), propriete);
        }
        if (t.isCallExpression(expr) || t.isOptionalCallExpression(expr)) {
            const nom = this.nomComplet(expr.callee);
            if (FONCTIONS_ASSAINISSANTES.test(nom.split('.').pop()!) && !FONCTIONS_NEUTRES.test(nom)) { return VIDE; }

            const cible = this.trouverFonction(nom, module);
            if (cible) {
                const resultat = new Set<string>();
                for (const etiquette of this.resumer(cible.fonction, cible.module)) {
                    if (etiquette === 'SRC') { resultat.add('SRC'); continue; }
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
            if (FONCTIONS_NEUTRES.test(nom)) { return union(expr.arguments); }
            // Méthode appelée sur une donnée suivie : req.query.x.trim(), searchParams.get()
            return t.isMemberExpression(expr.callee) || t.isOptionalMemberExpression(expr.callee) ? union([expr.callee]) : VIDE;
        }
        return VIDE;
    }

    private lirePropriete(objet: Etiquettes, propriete: string): Etiquettes {
        if (TESTS_VALIDATION.test(propriete)) { return VIDE; }
        const resultat = new Set<string>();
        for (const etiquette of objet) {
            if (etiquette === 'REQ') {
                if (CHAMPS_UTILISATEUR.test(propriete)) { resultat.add('SRC'); }
                else if (CHAMPS_INTERMEDIAIRES.test(propriete)) { resultat.add('REQ'); }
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
        const env: Environnement = (nom) => locaux.get(nom) ?? (NOMS_REQUETE.test(nom) ? new Set(['REQ']) : VIDE);
        const affecter = (motif: t.Node, valeur: t.Node): void => {
            for (const [nom, etiquettes] of this.lierMotif(motif, this.evaluer(valeur, env, module))) {
                locaux.set(nom, new Set([...(locaux.get(nom) ?? []), ...etiquettes]));
            }
        };
        const renvoyer = (valeur?: t.Node | null): void => {
            this.evaluer(valeur, env, module).forEach((e) => e !== 'REQ' && resume.add(e));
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
        const racineProjet = this.trouverRacineProjet(dossierCourant);
        const packages = this.lirePackagesMonorepo(racineProjet);
        if (packages.size === 0) {
            return null;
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
