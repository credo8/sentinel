import * as fs from 'fs';
import * as path from 'path';
import * as babelParser from '@babel/parser';
import traverse from '@babel/traverse';
import * as t from '@babel/types';
import { ContexteAnalyse } from '../types/Vulnerabilite';
import { NoeudAvecContexte } from './ParseurAST';

interface EtatTaintFichier {
    variablesTaintees: Set<string>;
    fonctionsPropagation: Map<string, Set<number>>;
}

interface ImportBinding {
    localName: string;
    importedName: string;
    sourcePath: string;
}

interface ResumeModuleTaint {
    fichier: string;
    codeHash: number;
    variablesTaintees: Set<string>;
    fonctionsPropagation: Map<string, Set<number>>;
    exportsTaintes: Set<string>;
}

const sourcesUtilisateurs = [
    'req.body',
    'req.query',
    'req.params',
    'request.body',
    'request.query',
    'request.params',
    'ctx.request.body',
    'event.body',
    'searchparams',
    'urlsearchparams',
    'cookies',
    'headers',
    'localstorage',
    'sessionstorage',
    'window.location'
];

const sanitizersConnus = [
    'dompurify.sanitize',
    'sanitizehtml',
    'validator.escape',
    'escapehtml',
    'zod.parse',
    'schema.parse',
    'classvalidator',
    'validationpipe',
    'joi.validate',
    'yup.validate',
    'parseint',
    'number',
    'string'
];

function hashCode(value: string): number {
    let hash = 0;
    for (let i = 0; i < value.length; i++) {
        const char = value.charCodeAt(i);
        hash = ((hash << 5) - hash) + char;
        hash = hash & hash;
    }
    return hash;
}

export class MoteurTaintInterFonctions {
    private cache = new Map<string, EtatTaintFichier>();
    private cacheModules = new Map<string, ResumeModuleTaint>();
    private cacheRacineProjet = new Map<string, string>();
    private cacheTsconfig = new Map<string, { baseUrl?: string; paths: Record<string, string[]> }>();
    private cacheMonorepoPackages = new Map<string, Map<string, string>>();

    estExpressionTainte(
        expression: t.Expression,
        contexteNoeud: NoeudAvecContexte,
        contexteAnalyse: ContexteAnalyse
    ): boolean {
        const etat = this.obtenirEtat(contexteAnalyse);
        return this.estExpressionTainteInterne(expression, contexteNoeud, etat, new Set());
    }

    estExpressionSanitizee(expression: t.Expression): boolean {
        if (!t.isCallExpression(expression)) {
            return false;
        }

        const nomAppel = this.obtenirNomComplet(expression.callee).toLowerCase();
        return sanitizersConnus.some((sanitizer) => nomAppel.includes(sanitizer));
    }

    private obtenirEtat(contexteAnalyse: ContexteAnalyse): EtatTaintFichier {
        const cle = `${contexteAnalyse.fichier}:${hashCode(contexteAnalyse.contenu)}`;
        const cache = this.cache.get(cle);
        if (cache) {
            return cache;
        }

        const etat: EtatTaintFichier = {
            variablesTaintees: new Set<string>(),
            fonctionsPropagation: new Map<string, Set<number>>()
        };

        const resumeCourant = this.construireResumeModule(
            contexteAnalyse.fichier,
            contexteAnalyse.contenu,
            contexteAnalyse.ast
        );
        etat.fonctionsPropagation = new Map(resumeCourant.fonctionsPropagation);
        etat.variablesTaintees = new Set(resumeCourant.variablesTaintees);

        this.cache.set(cle, etat);
        if (this.cache.size > 80) {
            const [premiere] = this.cache.keys();
            if (premiere) {
                this.cache.delete(premiere);
            }
        }

        return etat;
    }

    private construireResumeModule(
        fichier: string,
        contenu: string,
        astExistant?: t.File,
        pileResolution: Set<string> = new Set()
    ): ResumeModuleTaint {
        const hash = hashCode(contenu);
        const cleModule = `${fichier}:${hash}`;
        const resumeCache = this.cacheModules.get(cleModule);
        if (resumeCache) {
            return resumeCache;
        }

        if (pileResolution.has(fichier)) {
            return {
                fichier,
                codeHash: hash,
                variablesTaintees: new Set<string>(),
                fonctionsPropagation: new Map<string, Set<number>>(),
                exportsTaintes: new Set<string>()
            };
        }
        pileResolution.add(fichier);

        const ast = astExistant ?? this.parserModule(contenu);
        const etat: EtatTaintFichier = {
            variablesTaintees: new Set<string>(),
            fonctionsPropagation: new Map<string, Set<number>>()
        };
        const imports = this.extraireImports(ast, fichier);
        const localsImportesTaintes = this.resoudreImportsTaintes(imports, pileResolution);

        this.calculerFonctionsPropagation(ast, etat);
        this.calculerVariablesTaintees(ast, etat, localsImportesTaintes);
        for (const local of localsImportesTaintes) {
            etat.variablesTaintees.add(local);
        }

        const exportsTaintes = this.extraireExportsTaintes(ast, etat, fichier);
        const resume: ResumeModuleTaint = {
            fichier,
            codeHash: hash,
            variablesTaintees: new Set(etat.variablesTaintees),
            fonctionsPropagation: new Map(etat.fonctionsPropagation),
            exportsTaintes
        };

        this.cacheModules.set(cleModule, resume);
        if (this.cacheModules.size > 300) {
            const [premiere] = this.cacheModules.keys();
            if (premiere) {
                this.cacheModules.delete(premiere);
            }
        }
        pileResolution.delete(fichier);

        return resume;
    }

    private calculerVariablesTaintees(ast: t.File, etat: EtatTaintFichier, localsImportesTaintes: Set<string>): void {
        let progression = true;
        let iterations = 0;

        while (progression && iterations < 6) {
            progression = false;
            iterations++;

            traverse(ast, {
                VariableDeclarator: (chemin) => {
                    const noeud = chemin.node;
                    if (!t.isIdentifier(noeud.id) || !noeud.init || !t.isExpression(noeud.init)) {
                        return;
                    }

                    if (this.expressionTainteSansContexte(noeud.init, etat, new Set())) {
                        if (!etat.variablesTaintees.has(noeud.id.name)) {
                            etat.variablesTaintees.add(noeud.id.name);
                            progression = true;
                        }
                    }
                },
                AssignmentExpression: (chemin) => {
                    const noeud = chemin.node;
                    if (!t.isIdentifier(noeud.left) || !t.isExpression(noeud.right)) {
                        return;
                    }

                    if (this.expressionTainteSansContexte(noeud.right, etat, new Set())) {
                        if (!etat.variablesTaintees.has(noeud.left.name)) {
                            etat.variablesTaintees.add(noeud.left.name);
                            progression = true;
                        }
                    }
                }
            });

            for (const local of localsImportesTaintes) {
                if (!etat.variablesTaintees.has(local)) {
                    etat.variablesTaintees.add(local);
                    progression = true;
                }
            }
        }
    }

    private calculerFonctionsPropagation(ast: t.File, etat: EtatTaintFichier): void {
        const fonctions = new Map<string, t.FunctionDeclaration | t.FunctionExpression | t.ArrowFunctionExpression>();

        traverse(ast, {
            FunctionDeclaration: (chemin) => {
                if (chemin.node.id?.name) {
                    fonctions.set(chemin.node.id.name, chemin.node);
                }
            },
            VariableDeclarator: (chemin) => {
                if (
                    t.isIdentifier(chemin.node.id) &&
                    chemin.node.init &&
                    (t.isFunctionExpression(chemin.node.init) || t.isArrowFunctionExpression(chemin.node.init))
                ) {
                    fonctions.set(chemin.node.id.name, chemin.node.init);
                }
            }
        });

        for (const [nom, fonction] of fonctions.entries()) {
            const indexesPropages = new Set<number>();
            const nomsParams = fonction.params
                .map((param) => (t.isIdentifier(param) ? param.name : null));

            nomsParams.forEach((nomParam, indexParam) => {
                if (!nomParam) {
                    return;
                }

                const localsTaintes = new Set<string>([nomParam]);

                const inspecterNoeud = (noeud: t.Node): void => {
                    if (t.isVariableDeclarator(noeud) && t.isIdentifier(noeud.id) && noeud.init && t.isExpression(noeud.init)) {
                        if (this.expressionDependDesLocaux(noeud.init, localsTaintes, etat)) {
                            localsTaintes.add(noeud.id.name);
                        }
                    }

                    if (t.isAssignmentExpression(noeud) && t.isIdentifier(noeud.left) && t.isExpression(noeud.right)) {
                        if (this.expressionDependDesLocaux(noeud.right, localsTaintes, etat)) {
                            localsTaintes.add(noeud.left.name);
                        }
                    }

                    if (t.isReturnStatement(noeud) && noeud.argument && t.isExpression(noeud.argument)) {
                        if (this.expressionDependDesLocaux(noeud.argument, localsTaintes, etat)) {
                            indexesPropages.add(indexParam);
                        }
                    }
                };

                if (t.isBlockStatement(fonction.body)) {
                    traverse(t.file(t.program(fonction.body.body as t.Statement[])), {
                        enter: (chemin) => inspecterNoeud(chemin.node)
                    });
                } else if (this.expressionDependDesLocaux(fonction.body, localsTaintes, etat)) {
                    indexesPropages.add(indexParam);
                }
            });

            if (indexesPropages.size > 0) {
                etat.fonctionsPropagation.set(nom, indexesPropages);
            }
        }
    }

    private parserModule(code: string): t.File {
        return babelParser.parse(code, {
            sourceType: 'module',
            plugins: ['typescript', 'jsx', 'dynamicImport', 'classProperties', 'optionalChaining', 'objectRestSpread']
        });
    }

    private extraireImports(ast: t.File, fichier: string): ImportBinding[] {
        const imports: ImportBinding[] = [];
        const dossier = path.dirname(fichier);

        traverse(ast, {
            ImportDeclaration: (chemin) => {
                const source = chemin.node.source.value;
                const sourcePath = this.resoudreModuleLocal(dossier, source);
                if (!sourcePath) {
                    return;
                }

                for (const specifier of chemin.node.specifiers) {
                    if (t.isImportSpecifier(specifier)) {
                        imports.push({
                            localName: specifier.local.name,
                            importedName: t.isIdentifier(specifier.imported) ? specifier.imported.name : specifier.imported.value,
                            sourcePath
                        });
                    } else if (t.isImportDefaultSpecifier(specifier)) {
                        imports.push({
                            localName: specifier.local.name,
                            importedName: 'default',
                            sourcePath
                        });
                    } else if (t.isImportNamespaceSpecifier(specifier)) {
                        imports.push({
                            localName: specifier.local.name,
                            importedName: '*',
                            sourcePath
                        });
                    }
                }
            },
            VariableDeclarator: (chemin) => {
                if (
                    !t.isCallExpression(chemin.node.init) ||
                    !t.isIdentifier(chemin.node.init.callee) ||
                    chemin.node.init.callee.name !== 'require' ||
                    chemin.node.init.arguments.length !== 1
                ) {
                    return;
                }
                const arg = chemin.node.init.arguments[0];
                if (!t.isStringLiteral(arg)) {
                    return;
                }
                const sourcePath = this.resoudreModuleLocal(dossier, arg.value);
                if (!sourcePath) {
                    return;
                }

                if (t.isIdentifier(chemin.node.id)) {
                    imports.push({
                        localName: chemin.node.id.name,
                        importedName: 'default',
                        sourcePath
                    });
                } else if (t.isObjectPattern(chemin.node.id)) {
                    for (const prop of chemin.node.id.properties) {
                        if (!t.isObjectProperty(prop) || !t.isIdentifier(prop.value)) {
                            continue;
                        }
                        if (t.isIdentifier(prop.key)) {
                            imports.push({
                                localName: prop.value.name,
                                importedName: prop.key.name,
                                sourcePath
                            });
                        }
                    }
                }
            }
        });

        return imports;
    }

    private resoudreImportsTaintes(imports: ImportBinding[], pileResolution: Set<string>): Set<string> {
        const taintes = new Set<string>();
        for (const imp of imports) {
            try {
                const code = fs.readFileSync(imp.sourcePath, 'utf8');
                const resume = this.construireResumeModule(imp.sourcePath, code, undefined, pileResolution);
                if (
                    imp.importedName === '*' ? resume.exportsTaintes.size > 0 :
                        resume.exportsTaintes.has(imp.importedName)
                ) {
                    taintes.add(imp.localName);
                }
            } catch {
                // Ignore: module inaccessible or parse error
            }
        }
        return taintes;
    }

    private extraireExportsTaintes(ast: t.File, etat: EtatTaintFichier, fichierCourant: string): Set<string> {
        const exportsTaintes = new Set<string>();
        const dossierCourant = path.dirname(fichierCourant);
        traverse(ast, {
            ExportNamedDeclaration: (chemin) => {
                const declaration = chemin.node.declaration;
                if (declaration && t.isVariableDeclaration(declaration)) {
                    for (const decl of declaration.declarations) {
                        if (t.isIdentifier(decl.id) && etat.variablesTaintees.has(decl.id.name)) {
                            exportsTaintes.add(decl.id.name);
                        }
                    }
                } else if (declaration && t.isFunctionDeclaration(declaration) && declaration.id) {
                    if (etat.variablesTaintees.has(declaration.id.name)) {
                        exportsTaintes.add(declaration.id.name);
                    }
                }

                for (const specifier of chemin.node.specifiers) {
                    if (t.isExportSpecifier(specifier) && t.isIdentifier(specifier.local)) {
                        if (etat.variablesTaintees.has(specifier.local.name)) {
                            if (t.isIdentifier(specifier.exported)) {
                                exportsTaintes.add(specifier.exported.name);
                            } else {
                                exportsTaintes.add(specifier.exported.value);
                            }
                        }
                    }
                }

                if (chemin.node.source && t.isStringLiteral(chemin.node.source)) {
                    const sourcePath = this.resoudreModuleLocal(dossierCourant, chemin.node.source.value);
                    if (!sourcePath) {
                        return;
                    }
                    try {
                        const code = fs.readFileSync(sourcePath, 'utf8');
                        const resume = this.construireResumeModule(sourcePath, code);
                        for (const specifier of chemin.node.specifiers) {
                            if (!t.isExportSpecifier(specifier)) {
                                continue;
                            }
                            const nomImporte = specifier.local.name;
                            const nomExpose = t.isIdentifier(specifier.exported) ? specifier.exported.name : specifier.exported.value;
                            if (resume.exportsTaintes.has(nomImporte)) {
                                exportsTaintes.add(nomExpose);
                            }
                        }
                    } catch {
                        // Ignore resolution errors
                    }
                }
            },
            ExportAllDeclaration: (chemin) => {
                if (!t.isStringLiteral(chemin.node.source)) {
                    return;
                }
                const sourcePath = this.resoudreModuleLocal(dossierCourant, chemin.node.source.value);
                if (!sourcePath) {
                    return;
                }
                try {
                    const code = fs.readFileSync(sourcePath, 'utf8');
                    const resume = this.construireResumeModule(sourcePath, code);
                    for (const nom of resume.exportsTaintes) {
                        exportsTaintes.add(nom);
                    }
                } catch {
                    // Ignore resolution errors
                }
            },
            ExportDefaultDeclaration: (chemin) => {
                const declaration = chemin.node.declaration;
                if (t.isIdentifier(declaration) && etat.variablesTaintees.has(declaration.name)) {
                    exportsTaintes.add('default');
                    return;
                }
                if (t.isExpression(declaration) && this.expressionTainteSansContexte(declaration, etat, new Set())) {
                    exportsTaintes.add('default');
                }
            },
            AssignmentExpression: (chemin) => {
                if (!t.isMemberExpression(chemin.node.left) || !t.isExpression(chemin.node.right)) {
                    return;
                }

                const nomGauche = this.obtenirNomComplet(chemin.node.left);
                if (nomGauche === 'module.exports') {
                    if (this.expressionTainteSansContexte(chemin.node.right, etat, new Set())) {
                        exportsTaintes.add('default');
                    }
                    return;
                }
                if (!nomGauche.startsWith('exports.')) {
                    return;
                }
                const exportName = nomGauche.slice('exports.'.length);
                if (this.expressionTainteSansContexte(chemin.node.right, etat, new Set())) {
                    exportsTaintes.add(exportName);
                }
            }
        });

        return exportsTaintes;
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

        const [nomPackage, ...reste] = source.split('/');
        const basePackage = packages.get(nomPackage);
        if (!basePackage) {
            return null;
        }

        const suffix = reste.join('/');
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

    private expressionDependDesLocaux(
        expression: t.Expression,
        localsTaintes: Set<string>,
        etat: EtatTaintFichier
    ): boolean {
        if (t.isIdentifier(expression)) {
            return localsTaintes.has(expression.name) || etat.variablesTaintees.has(expression.name);
        }

        if (t.isStringLiteral(expression) || t.isNumericLiteral(expression) || t.isBooleanLiteral(expression) || t.isNullLiteral(expression)) {
            return false;
        }

        if (t.isMemberExpression(expression)) {
            const nom = this.obtenirNomComplet(expression).toLowerCase();
            if (sourcesUtilisateurs.some((source) => nom.includes(source))) {
                return true;
            }
            return t.isExpression(expression.object) && this.expressionDependDesLocaux(expression.object, localsTaintes, etat);
        }

        if (t.isTemplateLiteral(expression)) {
            return expression.expressions.some((exp) => t.isExpression(exp) && this.expressionDependDesLocaux(exp, localsTaintes, etat));
        }

        if (t.isBinaryExpression(expression)) {
            const gaucheTainte = t.isExpression(expression.left)
                ? this.expressionDependDesLocaux(expression.left, localsTaintes, etat)
                : false;
            const droiteTainte = t.isExpression(expression.right)
                ? this.expressionDependDesLocaux(expression.right, localsTaintes, etat)
                : false;
            return gaucheTainte || droiteTainte;
        }

        if (t.isCallExpression(expression)) {
            const nomAppel = this.obtenirNomComplet(expression.callee).toLowerCase();
            if (sanitizersConnus.some((sanitizer) => nomAppel.includes(sanitizer))) {
                return false;
            }

            if (t.isMemberExpression(expression.callee)
                && t.isExpression(expression.callee.object)
                && this.expressionDependDesLocaux(expression.callee.object, localsTaintes, etat)) {
                return true;
            }

            if (t.isIdentifier(expression.callee)) {
                const propagation = etat.fonctionsPropagation.get(expression.callee.name);
                if (propagation) {
                    for (const index of propagation) {
                        const arg = expression.arguments[index];
                        if (arg && t.isExpression(arg) && this.expressionDependDesLocaux(arg, localsTaintes, etat)) {
                            return true;
                        }
                    }
                }
            }

            return expression.arguments.some((arg) => t.isExpression(arg) && this.expressionDependDesLocaux(arg, localsTaintes, etat));
        }

        if (t.isConditionalExpression(expression)) {
            return this.expressionDependDesLocaux(expression.consequent, localsTaintes, etat) ||
                this.expressionDependDesLocaux(expression.alternate, localsTaintes, etat);
        }

        if (t.isObjectExpression(expression)) {
            return expression.properties.some((prop) =>
                t.isObjectProperty(prop) &&
                t.isExpression(prop.value) &&
                this.expressionDependDesLocaux(prop.value, localsTaintes, etat)
            );
        }

        if (t.isArrayExpression(expression)) {
            return expression.elements.some((element) => element && t.isExpression(element) && this.expressionDependDesLocaux(element, localsTaintes, etat));
        }

        return false;
    }

    private estExpressionTainteInterne(
        expression: t.Expression,
        contexteNoeud: NoeudAvecContexte,
        etat: EtatTaintFichier,
        dejaVus: Set<string>
    ): boolean {
        if (t.isStringLiteral(expression) || t.isNumericLiteral(expression) || t.isBooleanLiteral(expression) || t.isNullLiteral(expression)) {
            return false;
        }

        if (t.isIdentifier(expression)) {
            if (etat.variablesTaintees.has(expression.name)) {
                return true;
            }
            const cle = `id:${expression.name}`;
            if (dejaVus.has(cle)) {
                return false;
            }
            dejaVus.add(cle);

            const declaration = contexteNoeud.portee.get(expression.name);
            if (declaration && t.isVariableDeclarator(declaration) && declaration.init && t.isExpression(declaration.init)) {
                return this.estExpressionTainteInterne(declaration.init, contexteNoeud, etat, dejaVus);
            }
            if (/^(req|request|event|ctx)$/i.test(expression.name)) {
                return true;
            }
            return /(input|payload|param|query|body|prompt|message|content)/i.test(expression.name);
        }

        if (t.isMemberExpression(expression)) {
            const nomMembre = this.obtenirNomComplet(expression).toLowerCase();
            if (sourcesUtilisateurs.some((source) => nomMembre.includes(source))) {
                return true;
            }

            if (t.isExpression(expression.object)) {
                return this.estExpressionTainteInterne(expression.object, contexteNoeud, etat, dejaVus);
            }
            return false;
        }

        if (t.isTemplateLiteral(expression)) {
            return expression.expressions.some((exp) => t.isExpression(exp) && this.estExpressionTainteInterne(exp, contexteNoeud, etat, dejaVus));
        }

        if (t.isBinaryExpression(expression)) {
            const gaucheTainte = t.isExpression(expression.left)
                ? this.estExpressionTainteInterne(expression.left, contexteNoeud, etat, dejaVus)
                : false;
            const droiteTainte = t.isExpression(expression.right)
                ? this.estExpressionTainteInterne(expression.right, contexteNoeud, etat, dejaVus)
                : false;
            return gaucheTainte || droiteTainte;
        }

        if (t.isCallExpression(expression)) {
            const nomAppel = this.obtenirNomComplet(expression.callee).toLowerCase();
            if (sanitizersConnus.some((sanitizer) => nomAppel.includes(sanitizer))) {
                return false;
            }

            if (t.isMemberExpression(expression.callee)
                && t.isExpression(expression.callee.object)
                && this.estExpressionTainteInterne(expression.callee.object, contexteNoeud, etat, dejaVus)) {
                return true;
            }

            if (t.isIdentifier(expression.callee)) {
                const propagation = etat.fonctionsPropagation.get(expression.callee.name);
                if (propagation) {
                    for (const index of propagation) {
                        const arg = expression.arguments[index];
                        if (arg && t.isExpression(arg) && this.estExpressionTainteInterne(arg, contexteNoeud, etat, dejaVus)) {
                            return true;
                        }
                    }
                }
            }

            return expression.arguments.some((arg) => t.isExpression(arg) && this.estExpressionTainteInterne(arg, contexteNoeud, etat, dejaVus));
        }

        if (t.isObjectExpression(expression)) {
            return expression.properties.some((prop) => {
                if (t.isSpreadElement(prop)) {
                    return true;
                }
                return t.isObjectProperty(prop)
                    && t.isExpression(prop.value)
                    && this.estExpressionTainteInterne(prop.value, contexteNoeud, etat, dejaVus);
            });
        }

        if (t.isArrayExpression(expression)) {
            return expression.elements.some((element) => element && t.isExpression(element) && this.estExpressionTainteInterne(element, contexteNoeud, etat, dejaVus));
        }

        if (t.isConditionalExpression(expression)) {
            return this.estExpressionTainteInterne(expression.consequent, contexteNoeud, etat, dejaVus)
                || this.estExpressionTainteInterne(expression.alternate, contexteNoeud, etat, dejaVus);
        }

        return false;
    }

    private expressionTainteSansContexte(
        expression: t.Expression,
        etat: EtatTaintFichier,
        dejaVus: Set<string>
    ): boolean {
        const contexteSimule: NoeudAvecContexte = {
            noeud: expression,
            chemin: null as unknown as NoeudAvecContexte['chemin'],
            parents: [],
            portee: new Map(),
            position: {
                debut: { ligne: 0, colonne: 0, index: 0 },
                fin: { ligne: 0, colonne: 0, index: 0 }
            }
        };

        return this.estExpressionTainteInterne(expression, contexteSimule, etat, dejaVus);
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
}

export const moteurTaintInterFonctions = new MoteurTaintInterFonctions();
