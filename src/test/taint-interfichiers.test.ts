import * as assert from 'assert';
import * as fs from 'fs';
import * as os from 'os';
import * as path from 'path';
import { ParseurAST } from '../analyseur/ParseurAST';
import { ContexteAnalyse, Vulnerabilite } from '../types/Vulnerabilite';
import { reglePrismaRawUnsafe } from '../regles/PrismaRawUnsafe';
import { regleMongoNoSqlInjection } from '../regles/MongoNoSqlInjection';

suite('Taint Interfichiers', () => {
    test('propage la taint depuis un module importe (ESM) vers Prisma raw unsafe', () => {
        const dossier = fs.mkdtempSync(path.join(os.tmpdir(), 'sentinel-taint-esm-'));
        const sourcePath = path.join(dossier, 'source.ts');
        const mainPath = path.join(dossier, 'main.ts');

        const codeSource = [
            'export function getUserId(req: any) {',
            '  return req.query.id;',
            '}'
        ].join('\n');
        const codeMain = [
            "import { getUserId } from './source';",
            'const prisma: any = {};',
            'const userId = getUserId(req);',
            "prisma.$queryRawUnsafe('SELECT * FROM users WHERE id = ' + userId);"
        ].join('\n');

        fs.writeFileSync(sourcePath, codeSource, 'utf8');
        fs.writeFileSync(mainPath, codeMain, 'utf8');

        try {
            const parseur = new ParseurAST();
            const ast = parseur.parser(codeMain, mainPath);
            const noeuds = parseur.extraireNoeudsAvecContexte(ast, 'CallExpression');
            const contexteAnalyse: ContexteAnalyse = {
                fichier: mainPath,
                contenu: codeMain,
                ast,
                configuration: {
                    reglesActives: [reglePrismaRawUnsafe.id],
                    severiteMinimale: 'BASSE',
                    ignorerFichiers: []
                },
                metadata: {
                    langage: 'typescript'
                }
            };

            const vulns: Vulnerabilite[] = [];
            for (const noeud of noeuds) {
                vulns.push(...reglePrismaRawUnsafe.analyser(noeud.noeud, noeud, contexteAnalyse));
            }

            assert.ok(vulns.some((v) => v.idRegle === 'prisma-raw-unsafe'));
        } finally {
            fs.rmSync(dossier, { recursive: true, force: true });
        }
    });

    test('propage la taint depuis require() vers un sink Mongo', () => {
        const dossier = fs.mkdtempSync(path.join(os.tmpdir(), 'sentinel-taint-cjs-'));
        const sourcePath = path.join(dossier, 'source.js');
        const mainPath = path.join(dossier, 'main.js');

        const codeSource = [
            'function extractFilter(req) {',
            '  return req.body.filter;',
            '}',
            'module.exports = { extractFilter };'
        ].join('\n');
        const codeMain = [
            "const { extractFilter } = require('./source');",
            'const users = {};',
            'const filter = extractFilter(req);',
            'users.findOne(filter);'
        ].join('\n');

        fs.writeFileSync(sourcePath, codeSource, 'utf8');
        fs.writeFileSync(mainPath, codeMain, 'utf8');

        try {
            const parseur = new ParseurAST();
            const ast = parseur.parser(codeMain, mainPath);
            const noeuds = parseur.extraireNoeudsAvecContexte(ast, 'CallExpression');
            const contexteAnalyse: ContexteAnalyse = {
                fichier: mainPath,
                contenu: codeMain,
                ast,
                configuration: {
                    reglesActives: [regleMongoNoSqlInjection.id],
                    severiteMinimale: 'BASSE',
                    ignorerFichiers: []
                },
                metadata: {
                    langage: 'javascript'
                }
            };

            const vulns: Vulnerabilite[] = [];
            for (const noeud of noeuds) {
                vulns.push(...regleMongoNoSqlInjection.analyser(noeud.noeud, noeud, contexteAnalyse));
            }

            assert.ok(vulns.some((v) => v.idRegle === 'mongo-nosql-injection'));
        } finally {
            fs.rmSync(dossier, { recursive: true, force: true });
        }
    });

    test('propage la taint via re-export (barrel) vers Prisma raw unsafe', () => {
        const dossier = fs.mkdtempSync(path.join(os.tmpdir(), 'sentinel-taint-reexport-'));
        const sourcePath = path.join(dossier, 'source.ts');
        const barrelPath = path.join(dossier, 'index.ts');
        const mainPath = path.join(dossier, 'main.ts');

        const codeSource = [
            'export function getUnsafe(req: any) {',
            '  return req.params.id;',
            '}'
        ].join('\n');
        const codeBarrel = "export { getUnsafe } from './source';";
        const codeMain = [
            "import { getUnsafe } from './index';",
            'const prisma: any = {};',
            'const id = getUnsafe(req);',
            "prisma.$queryRawUnsafe('SELECT * FROM users WHERE id = ' + id);"
        ].join('\n');

        fs.writeFileSync(sourcePath, codeSource, 'utf8');
        fs.writeFileSync(barrelPath, codeBarrel, 'utf8');
        fs.writeFileSync(mainPath, codeMain, 'utf8');

        try {
            const parseur = new ParseurAST();
            const ast = parseur.parser(codeMain, mainPath);
            const noeuds = parseur.extraireNoeudsAvecContexte(ast, 'CallExpression');
            const contexteAnalyse: ContexteAnalyse = {
                fichier: mainPath,
                contenu: codeMain,
                ast,
                configuration: {
                    reglesActives: [reglePrismaRawUnsafe.id],
                    severiteMinimale: 'BASSE',
                    ignorerFichiers: []
                },
                metadata: { langage: 'typescript' }
            };

            const vulns: Vulnerabilite[] = [];
            for (const noeud of noeuds) {
                vulns.push(...reglePrismaRawUnsafe.analyser(noeud.noeud, noeud, contexteAnalyse));
            }

            assert.ok(vulns.some((v) => v.idRegle === 'prisma-raw-unsafe'));
        } finally {
            fs.rmSync(dossier, { recursive: true, force: true });
        }
    });

    test('propage la taint via alias @/ vers un sink Mongo', () => {
        const dossier = fs.mkdtempSync(path.join(os.tmpdir(), 'sentinel-taint-alias-'));
        const srcDir = path.join(dossier, 'src');
        fs.mkdirSync(srcDir, { recursive: true });
        const pkgPath = path.join(dossier, 'package.json');
        const sourcePath = path.join(srcDir, 'source.ts');
        const mainPath = path.join(srcDir, 'main.ts');

        const codeSource = [
            'export function buildFilter(req: any) {',
            '  return req.body.filter;',
            '}'
        ].join('\n');
        const codeMain = [
            "import { buildFilter } from '@/source';",
            'const users: any = {};',
            'const filter = buildFilter(req);',
            'users.findOne(filter);'
        ].join('\n');

        fs.writeFileSync(pkgPath, '{"name":"tmp","version":"1.0.0"}', 'utf8');
        fs.writeFileSync(sourcePath, codeSource, 'utf8');
        fs.writeFileSync(mainPath, codeMain, 'utf8');

        try {
            const parseur = new ParseurAST();
            const ast = parseur.parser(codeMain, mainPath);
            const noeuds = parseur.extraireNoeudsAvecContexte(ast, 'CallExpression');
            const contexteAnalyse: ContexteAnalyse = {
                fichier: mainPath,
                contenu: codeMain,
                ast,
                configuration: {
                    reglesActives: [regleMongoNoSqlInjection.id],
                    severiteMinimale: 'BASSE',
                    ignorerFichiers: []
                },
                metadata: { langage: 'typescript' }
            };

            const vulns: Vulnerabilite[] = [];
            for (const noeud of noeuds) {
                vulns.push(...regleMongoNoSqlInjection.analyser(noeud.noeud, noeud, contexteAnalyse));
            }

            assert.ok(vulns.some((v) => v.idRegle === 'mongo-nosql-injection'));
        } finally {
            fs.rmSync(dossier, { recursive: true, force: true });
        }
    });

    test('propage la taint via tsconfig paths alias vers Prisma raw unsafe', () => {
        const dossier = fs.mkdtempSync(path.join(os.tmpdir(), 'sentinel-taint-tsconfig-paths-'));
        const srcDir = path.join(dossier, 'src');
        const sharedDir = path.join(dossier, 'shared');
        fs.mkdirSync(srcDir, { recursive: true });
        fs.mkdirSync(sharedDir, { recursive: true });

        const tsconfigPath = path.join(dossier, 'tsconfig.json');
        const sourcePath = path.join(sharedDir, 'input.ts');
        const mainPath = path.join(srcDir, 'main.ts');

        fs.writeFileSync(tsconfigPath, JSON.stringify({
            compilerOptions: {
                baseUrl: '.',
                paths: {
                    '@shared/*': ['shared/*']
                }
            }
        }), 'utf8');

        fs.writeFileSync(sourcePath, [
            'export function unsafeFromReq(req: any) {',
            '  return req.query.id;',
            '}'
        ].join('\n'), 'utf8');

        const codeMain = [
            "import { unsafeFromReq } from '@shared/input';",
            'const prisma: any = {};',
            'const id = unsafeFromReq(req);',
            "prisma.$queryRawUnsafe('SELECT * FROM users WHERE id = ' + id);"
        ].join('\n');
        fs.writeFileSync(mainPath, codeMain, 'utf8');

        try {
            const parseur = new ParseurAST();
            const ast = parseur.parser(codeMain, mainPath);
            const noeuds = parseur.extraireNoeudsAvecContexte(ast, 'CallExpression');
            const contexteAnalyse: ContexteAnalyse = {
                fichier: mainPath,
                contenu: codeMain,
                ast,
                configuration: {
                    reglesActives: [reglePrismaRawUnsafe.id],
                    severiteMinimale: 'BASSE',
                    ignorerFichiers: []
                },
                metadata: { langage: 'typescript' }
            };

            const vulns: Vulnerabilite[] = [];
            for (const noeud of noeuds) {
                vulns.push(...reglePrismaRawUnsafe.analyser(noeud.noeud, noeud, contexteAnalyse));
            }

            assert.ok(vulns.some((v) => v.idRegle === 'prisma-raw-unsafe'));
        } finally {
            fs.rmSync(dossier, { recursive: true, force: true });
        }
    });

    test('propage la taint via import package monorepo workspace vers Mongo', () => {
        const dossier = fs.mkdtempSync(path.join(os.tmpdir(), 'sentinel-taint-monorepo-'));
        const packagesDir = path.join(dossier, 'packages');
        const appDir = path.join(packagesDir, 'app', 'src');
        const sharedDir = path.join(packagesDir, 'shared', 'src');
        fs.mkdirSync(appDir, { recursive: true });
        fs.mkdirSync(sharedDir, { recursive: true });

        fs.writeFileSync(path.join(dossier, 'package.json'), JSON.stringify({
            name: 'monorepo-root',
            private: true,
            workspaces: ['packages/*']
        }), 'utf8');

        fs.writeFileSync(path.join(packagesDir, 'shared', 'package.json'), JSON.stringify({
            name: '@acme/shared',
            version: '1.0.0'
        }), 'utf8');
        fs.writeFileSync(path.join(packagesDir, 'app', 'package.json'), JSON.stringify({
            name: '@acme/app',
            version: '1.0.0'
        }), 'utf8');

        fs.writeFileSync(path.join(sharedDir, 'input.ts'), [
            'export function buildFilter(req: any) {',
            '  return req.body.filter;',
            '}'
        ].join('\n'), 'utf8');

        const mainPath = path.join(appDir, 'main.ts');
        const codeMain = [
            "import { buildFilter } from '@acme/shared/input';",
            'const users: any = {};',
            'const filter = buildFilter(req);',
            'users.findOne(filter);'
        ].join('\n');
        fs.writeFileSync(mainPath, codeMain, 'utf8');

        try {
            const parseur = new ParseurAST();
            const ast = parseur.parser(codeMain, mainPath);
            const noeuds = parseur.extraireNoeudsAvecContexte(ast, 'CallExpression');
            const contexteAnalyse: ContexteAnalyse = {
                fichier: mainPath,
                contenu: codeMain,
                ast,
                configuration: {
                    reglesActives: [regleMongoNoSqlInjection.id],
                    severiteMinimale: 'BASSE',
                    ignorerFichiers: []
                },
                metadata: { langage: 'typescript' }
            };

            const vulns: Vulnerabilite[] = [];
            for (const noeud of noeuds) {
                vulns.push(...regleMongoNoSqlInjection.analyser(noeud.noeud, noeud, contexteAnalyse));
            }

            assert.ok(vulns.some((v) => v.idRegle === 'mongo-nosql-injection'));
        } finally {
            fs.rmSync(dossier, { recursive: true, force: true });
        }
    });
});
