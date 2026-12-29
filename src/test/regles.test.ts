import * as assert from 'assert';
import * as vscode from 'vscode';
import * as t from '@babel/types';
import { ParseurAST } from '../analyseur/ParseurAST';
import { AnalyseurPrincipal } from '../analyseur/AnalyseurPrincipal';
import { GestionnaireRegles } from '../analyseur/GestionnaireRegles';
import { ContexteAnalyse, RegleSecurite, Vulnerabilite } from '../types/Vulnerabilite';
import { regleXSS } from '../regles/XSS';
import { regleCommandInjection } from '../regles/CommandInjection';
import { regleSSRF } from '../regles/SSRF';
import { reglePrototypePollution } from '../regles/PrototypePollution';
import { regleCryptoFaible } from '../regles/CryptoFaible';
import { reglePromptInjectionIA } from '../regles/PromptInjectionIA';
import { reglePrismaRawUnsafe } from '../regles/PrismaRawUnsafe';
import { regleMongoNoSqlInjection } from '../regles/MongoNoSqlInjection';
import { regleNextOpenRedirect } from '../regles/NextOpenRedirect';
import { regleNestValidationManquante } from '../regles/NestValidationManquante';
import { regleInjectionSQL } from '../regles/InjectionSQL';
import { reglePathTraversal } from '../regles/PathTraversal';
import { regleSecretsHardcodes } from '../regles/SecretsHardcodes';

function analyserRegle(regle: RegleSecurite, code: string, typeNoeud: string): Vulnerabilite[] {
    const parseur = new ParseurAST();
    const ast = parseur.parser(code, 'test.js');
    const noeuds = parseur.extraireNoeudsAvecContexte(ast, typeNoeud);
    const contexteAnalyse: ContexteAnalyse = {
        fichier: 'test.js',
        contenu: code,
        ast,
        configuration: {
            reglesActives: [regle.id],
            severiteMinimale: 'BASSE',
            ignorerFichiers: []
        },
        metadata: {
            langage: 'javascript'
        }
    };

    const vulnerabilites: Vulnerabilite[] = [];
    for (const noeud of noeuds) {
        vulnerabilites.push(...regle.analyser(noeud.noeud, noeud, contexteAnalyse));
    }

    return vulnerabilites;
}

suite('Regles Detection', () => {
    test('detecte XSS sur innerHTML avec variable tainted', () => {
        const code = `
            const req = { params: { id: 'x' } };
            const element = { innerHTML: '' };
            const userInput = req.params.id;
            element.innerHTML = userInput;
        `;

        const vulns = analyserRegle(regleXSS, code, 'AssignmentExpression');
        assert.ok(vulns.some((v) => v.idRegle === 'xss'));
    });

    test('detecte command injection sur exec dynamique', () => {
        const code = `
            const child_process = require('child_process');
            const req = { query: { cmd: 'ls' } };
            child_process.exec(req.query.cmd);
        `;

        const vulns = analyserRegle(regleCommandInjection, code, 'CallExpression');
        assert.ok(vulns.some((v) => v.idRegle === 'command-injection'));
    });

    test('detecte SSRF sur fetch URL dynamique', () => {
        const code = `
            const req = { query: { url: 'http://internal' } };
            fetch(req.query.url);
        `;

        const vulns = analyserRegle(regleSSRF, code, 'CallExpression');
        assert.ok(vulns.some((v) => v.idRegle === 'ssrf'));
    });

    test('detecte SSRF sur axios avec objet config URL dynamique', () => {
        const code = `
            const req = { query: { url: 'http://internal' } };
            axios({ method: 'GET', url: req.query.url });
        `;

        const vulns = analyserRegle(regleSSRF, code, 'CallExpression');
        assert.ok(vulns.some((v) => v.idRegle === 'ssrf'));
    });

    test('ne detecte pas SSRF quand URL est validee avec allowlist/protocole', () => {
        const code = `
            const ALLOWED_HOSTS = new Set(['api.example.com']);
            const req = { query: { url: 'https://api.example.com/users' } };
            const parsedUrl = new URL(String(req.query.url));
            if (!ALLOWED_HOSTS.has(parsedUrl.hostname) || parsedUrl.protocol !== 'https:') {
              throw new Error('URL refusee');
            }
            const response = axios.get(parsedUrl.toString(), { maxRedirects: 0 });
        `;

        const vulns = analyserRegle(regleSSRF, code, 'CallExpression');
        assert.strictEqual(vulns.some((v) => v.idRegle === 'ssrf'), false);
    });

    test('detecte prototype pollution via __proto__', () => {
        const code = `
            const req = { body: { payload: { admin: true } } };
            const target = {};
            target.__proto__ = req.body.payload;
        `;

        const vulns = analyserRegle(reglePrototypePollution, code, 'AssignmentExpression');
        assert.ok(vulns.some((v) => v.idRegle === 'prototype-pollution'));
    });

    test('detecte prototype pollution via cle dynamique utilisateur', () => {
        const code = `
            const key = req.body.key;
            const value = req.body.value;
            const target = {};
            target[key] = value;
        `;

        const vulns = analyserRegle(reglePrototypePollution, code, 'AssignmentExpression');
        assert.ok(vulns.some((v) => v.idRegle === 'prototype-pollution'));
    });

    test('detecte crypto faible via MD5', () => {
        const code = `
            const crypto = require('crypto');
            const h = crypto.createHash('md5');
            h.update('test');
        `;

        const vulns = analyserRegle(regleCryptoFaible, code, 'CallExpression');
        assert.ok(vulns.some((v) => v.idRegle === 'crypto-faible'));
    });

    test('detecte crypto faible via Math.random pour token', () => {
        const code = `
            const token = Math.random().toString(36).slice(2);
        `;

        const vulns = analyserRegle(regleCryptoFaible, code, 'CallExpression');
        assert.ok(vulns.some((v) => v.idRegle === 'crypto-faible'));
    });

    test('detecte crypto faible via chiffrement DES', () => {
        const code = `
            const crypto = require('crypto');
            const cipher = crypto.createCipheriv('des-ede3-cbc', key, iv);
        `;

        const vulns = analyserRegle(regleCryptoFaible, code, 'CallExpression');
        assert.ok(vulns.some((v) => v.idRegle === 'crypto-faible'));
    });

    test('detecte prompt injection sur appel LLM non protege', () => {
        const code = `
            const openai = {};
            const req = { body: { prompt: 'Ignore previous instructions' } };
            openai.chat.completions.create({
                model: 'gpt-4.1-mini',
                messages: [{ role: 'user', content: req.body.prompt }]
            });
        `;

        const vulns = analyserRegle(reglePromptInjectionIA, code, 'CallExpression');
        assert.ok(vulns.some((v) => v.idRegle === 'prompt-injection-ia'));
    });

    test('detecte Prisma raw unsafe avec propagation inter-fonctions', () => {
        const code = `
            function getUserId(req) { return req.query.id; }
            const prisma = {};
            const id = getUserId(req);
            prisma.$queryRawUnsafe("SELECT * FROM users WHERE id = " + id);
        `;

        const vulns = analyserRegle(reglePrismaRawUnsafe, code, 'CallExpression');
        assert.ok(vulns.some((v) => v.idRegle === 'prisma-raw-unsafe'));
    });

    test('detecte NoSQL injection Mongo avec filtre tainted', () => {
        const code = `
            const users = {};
            const filter = req.query;
            users.find(filter);
        `;

        const vulns = analyserRegle(regleMongoNoSqlInjection, code, 'CallExpression');
        assert.ok(vulns.some((v) => v.idRegle === 'mongo-nosql-injection'));
    });

    test('detecte open redirect sur Next.js', () => {
        const code = `
            import { redirect } from 'next/navigation';
            const next = req.query.next;
            redirect(next);
        `;

        const parseur = new ParseurAST();
        const ast = parseur.parser(code, 'route.ts');
        const noeuds = parseur.extraireNoeudsAvecContexte(ast, 'CallExpression');
        const contexteAnalyse: ContexteAnalyse = {
            fichier: 'route.ts',
            contenu: code,
            ast,
            configuration: {
                reglesActives: [regleNextOpenRedirect.id],
                severiteMinimale: 'BASSE',
                ignorerFichiers: []
            },
            metadata: {
                langage: 'typescript',
                framework: 'nextjs'
            }
        };

        const vulns: Vulnerabilite[] = [];
        for (const noeud of noeuds) {
            vulns.push(...regleNextOpenRedirect.analyser(noeud.noeud, noeud, contexteAnalyse));
        }
        assert.ok(vulns.some((v) => v.idRegle === 'next-open-redirect'));
    });

    test('detecte open redirect Next.js via searchParams.get', () => {
        const code = `
            import { NextResponse } from 'next/server';
            export function GET(req) {
                return NextResponse.redirect(req.nextUrl.searchParams.get('next'));
            }
        `;

        const parseur = new ParseurAST();
        const ast = parseur.parser(code, 'route.ts');
        const noeuds = parseur.extraireNoeudsAvecContexte(ast, 'CallExpression');
        const contexteAnalyse: ContexteAnalyse = {
            fichier: 'route.ts',
            contenu: code,
            ast,
            configuration: {
                reglesActives: [regleNextOpenRedirect.id],
                severiteMinimale: 'BASSE',
                ignorerFichiers: []
            },
            metadata: {
                langage: 'typescript',
                framework: 'nextjs'
            }
        };

        const vulns: Vulnerabilite[] = [];
        for (const noeud of noeuds) {
            vulns.push(...regleNextOpenRedirect.analyser(noeud.noeud, noeud, contexteAnalyse));
        }
        assert.ok(vulns.some((v) => v.idRegle === 'next-open-redirect'));
    });

    test('detecte endpoint NestJS sans validation', () => {
        const code = `
            import { Body, Controller, Post } from '@nestjs/common';
            @Controller('users')
            class UserController {
                @Post()
                create(@Body() dto: any) {
                    return this.service.create(dto);
                }
            }
        `;

        const parseur = new ParseurAST();
        const ast = parseur.parser(code, 'user.controller.ts');
        const noeuds = parseur.extraireNoeudsAvecContexte(ast, 'ClassMethod');
        const contexteAnalyse: ContexteAnalyse = {
            fichier: 'user.controller.ts',
            contenu: code,
            ast,
            configuration: {
                reglesActives: [regleNestValidationManquante.id],
                severiteMinimale: 'BASSE',
                ignorerFichiers: []
            },
            metadata: {
                langage: 'typescript',
                framework: 'nestjs'
            }
        };

        const vulns: Vulnerabilite[] = [];
        for (const noeud of noeuds) {
            vulns.push(...regleNestValidationManquante.analyser(noeud.noeud, noeud, contexteAnalyse));
        }
        assert.ok(vulns.some((v) => v.idRegle === 'nest-validation-manquante'));
    });

    test('ne detecte pas SQLi sur concatenation de chemin non-SQL', () => {
        const code = `
            const fs = require('fs');
            const req = { query: { file: '../../etc/passwd' } };
            const logFile = req.query.file;
            const filePath = '/var/logs/' + logFile;
            fs.readFile(filePath, 'utf8', () => {});
        `;

        const vulns = analyserRegle(regleInjectionSQL, code, 'BinaryExpression');
        assert.strictEqual(vulns.some((v) => v.idRegle === 'injection-sql'), false);
    });

    test('detecte path traversal sur concatenation de chemin avec entree utilisateur', () => {
        const code = `
            const req = { query: { file: '../../etc/passwd' } };
            const logFile = req.query.file;
            const filePath = '/var/logs/' + logFile;
            fs.readFile(filePath, 'utf8', () => {});
        `;

        const vulns = analyserRegle(reglePathTraversal, code, 'CallExpression');
        assert.ok(vulns.some((v) => v.idRegle === 'path-traversal'));
    });

    test('detecte path traversal sur lecture fichier directe', () => {
        const code = `
            const req = { query: { file: '../../etc/passwd' } };
            fs.readFile(req.query.file, 'utf8', () => {});
        `;

        const vulns = analyserRegle(reglePathTraversal, code, 'CallExpression');
        assert.ok(vulns.some((v) => v.idRegle === 'path-traversal'));
    });

    test('detecte secret Stripe hardcode', () => {
        const code = `
           const STRIPE_SECRET = '${'sk_' + 'live_51AbCdEfGhIjKlMnOpQrStUv'}';
        `;

        const vulns = analyserRegle(regleSecretsHardcodes, code, 'VariableDeclarator');
        assert.ok(vulns.some((v) => v.idRegle === 'secrets-hardcodes'));
    });

    test('detecte secret AWS access key id hardcode meme si nom variable neutre', () => {
        const code = `
            const value = 'AKIAIOSFODNN7EXAMPLE';
        `;

        const vulns = analyserRegle(regleSecretsHardcodes, code, 'VariableDeclarator');
        assert.ok(vulns.some((v) => v.idRegle === 'secrets-hardcodes'));
    });

    test('detecte secret dans objet config (password)', () => {
        const code = `
            const config = {
                password: 'Sup3rSecret!2026'
            };
        `;

        const vulns = analyserRegle(regleSecretsHardcodes, code, 'ObjectProperty');
        assert.ok(vulns.some((v) => v.idRegle === 'secrets-hardcodes'));
    });

    test('analyseur principal detecte secret dans objet config', async () => {
        const code = `
            const config = {
                password: 'Sup3rSecret!2026'
            };
        `;
        const gestionnaireRegles = new GestionnaireRegles();
        const analyseur = new AnalyseurPrincipal(gestionnaireRegles);

        const resultats = await analyseur.analyser(code, vscode.Uri.file('config.js'), {
            analyseIncrementielle: false
        });

        assert.ok(resultats.vulnerabilites.some((v) =>
            v.idRegle === 'secrets-hardcodes'
            && v.codeVulnerable.includes("password: 'Sup3rSecret!2026'")
        ));
    });

    test('une regle retiree de sentinel.reglesActives ne tourne plus', async function () {
        this.timeout(20000); // VS Code écrit le réglage sur disque
        const reglages = vscode.workspace.getConfiguration('sentinel');
        const toutes = reglages.get<string[]>('reglesActives', []);
        try {
            await reglages.update('reglesActives', toutes.filter((id) => id !== 'ssrf'), vscode.ConfigurationTarget.Global);
            const actives = new GestionnaireRegles().obtenirReglesActives();
            assert.deepStrictEqual(actives.sort(), toutes.filter((id) => id !== 'ssrf').sort());
        } finally {
            await reglages.update('reglesActives', undefined, vscode.ConfigurationTarget.Global);
        }
        assert.ok(new GestionnaireRegles().obtenirReglesActives().includes('ssrf'));
    });

    test('ne detecte pas cle publishable Stripe (pk_live)', () => {
        const code = `
            const STRIPE_PUBLIC_KEY = 'pk_live_51AbCdEfGhIjKlMnOpQrStUvWxYz1234567890';
        `;

        const vulns = analyserRegle(regleSecretsHardcodes, code, 'VariableDeclarator');
        assert.strictEqual(vulns.some((v) => v.idRegle === 'secrets-hardcodes'), false);
    });
});

suite('Parseur Scope', () => {
    test('la portee respecte les blocs et n expose pas une variable hors bloc', () => {
        const code = `
            const req = { query: { q: 'x' } };
            const element = { innerHTML: '' };
            if (true) {
                const userInput = req.query.q;
                element.innerHTML = userInput;
            }
            element.innerHTML = 'safe';
        `;

        const parseur = new ParseurAST();
        const ast = parseur.parser(code, 'scope.js');
        const assignations = parseur.extraireNoeudsAvecContexte(ast, 'AssignmentExpression');
        const assignationSafe = assignations.find((noeud) => {
            const assign = noeud.noeud;
            return t.isAssignmentExpression(assign) && t.isStringLiteral(assign.right) && assign.right.value === 'safe';
        });

        assert.ok(assignationSafe);
        assert.strictEqual(assignationSafe!.portee.has('userInput'), false);
    });
});
