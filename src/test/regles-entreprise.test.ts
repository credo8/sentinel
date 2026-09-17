import * as assert from 'assert';
import { ParseurAST } from '../analyseur/ParseurAST';
import { ContexteAnalyse, RegleSecurite, Vulnerabilite } from '../types/Vulnerabilite';
import { reglePrismaRawUnsafe } from '../regles/PrismaRawUnsafe';
import { regleSSRF } from '../regles/SSRF';
import { regleCommandInjection } from '../regles/CommandInjection';
import { reglePromptInjectionIA } from '../regles/PromptInjectionIA';
import { regleNextOpenRedirect } from '../regles/NextOpenRedirect';
import { regleMongoNoSqlInjection } from '../regles/MongoNoSqlInjection';
import { regleInjectionSQL } from '../regles/InjectionSQL';
import { regleXSS } from '../regles/XSS';
import { regleSecretsHardcodes } from '../regles/SecretsHardcodes';
import { reglePathTraversal } from '../regles/PathTraversal';
import { regleCryptoFaible } from '../regles/CryptoFaible';
import { reglePrototypePollution } from '../regles/PrototypePollution';

function analyserRegle(
    regle: RegleSecurite,
    code: string,
    typeNoeud: string,
    metadata: Partial<ContexteAnalyse['metadata']> = {}
): Vulnerabilite[] {
    const parseur = new ParseurAST();
    const ast = parseur.parser(code, 'enterprise.test.ts');
    const noeuds = parseur.extraireNoeudsAvecContexte(ast, typeNoeud);
    const contexteAnalyse: ContexteAnalyse = {
        fichier: 'enterprise.test.ts',
        contenu: code,
        ast,
        configuration: {
            reglesActives: [regle.id],
            severiteMinimale: 'BASSE',
            ignorerFichiers: []
        },
        metadata: {
            langage: 'typescript',
            ...metadata
        }
    };

    const vulnerabilites: Vulnerabilite[] = [];
    for (const noeud of noeuds) {
        vulnerabilites.push(...regle.analyser(noeud.noeud, noeud, contexteAnalyse));
    }
    return vulnerabilites;
}

suite('Regles Realistes Entreprise', () => {
    test('API route Prisma detecte raw unsafe avec propagation inter-fonctions', () => {
        const code = `
            export async function GET(req) {
                function getTenantId(r) { return r.nextUrl.searchParams.get('tenantId'); }
                const tenantId = getTenantId(req);
                return prisma.$queryRawUnsafe("SELECT * FROM accounts WHERE tenant = '" + tenantId + "'");
            }
        `;

        const vulns = analyserRegle(reglePrismaRawUnsafe, code, 'CallExpression');
        assert.ok(vulns.some((v) => v.idRegle === 'prisma-raw-unsafe'));
    });

    test('Webhook detecte SSRF sur callback URL non validee', () => {
        const code = `
            export async function webhookHandler(req) {
                const payload = req.body;
                const callbackUrl = payload.callbackUrl;
                await axios.post(callbackUrl, { status: 'processed' });
            }
        `;

        const vulns = analyserRegle(regleSSRF, code, 'CallExpression');
        assert.ok(vulns.some((v) => v.idRegle === 'ssrf'));
    });

    test('Worker detecte command injection sur job queue', () => {
        const code = `
            export async function processJob(job) {
                const command = job.data.command;
                return child_process.exec(command);
            }
        `;

        const vulns = analyserRegle(regleCommandInjection, code, 'CallExpression');
        assert.ok(vulns.some((v) => v.idRegle === 'command-injection'));
    });

    test('Agent IA detecte prompt injection sur messages utilisateur', () => {
        const code = `
            export async function runAgent(event) {
                const userMessage = event.body.message;
                return openai.responses.create({
                    model: 'gpt-4.1-mini',
                    input: [{ role: 'user', content: userMessage }]
                });
            }
        `;

        const vulns = analyserRegle(reglePromptInjectionIA, code, 'CallExpression');
        assert.ok(vulns.some((v) => v.idRegle === 'prompt-injection-ia'));
    });

    test('Next.js route detecte open redirect en contexte framework', () => {
        const code = `
            import { redirect } from 'next/navigation';
            export async function POST(req) {
                const next = req.query.next;
                redirect(next);
            }
        `;

        const vulns = analyserRegle(regleNextOpenRedirect, code, 'CallExpression', {
            framework: 'nextjs'
        });
        assert.ok(vulns.some((v) => v.idRegle === 'next-open-redirect'));
    });

    test('Service Mongo detecte NoSQL injection sur filtre webhook', () => {
        const code = `
            export async function consumeWebhook(req) {
                const filter = req.body.filter;
                return users.findOne(filter);
            }
        `;

        const vulns = analyserRegle(regleMongoNoSqlInjection, code, 'CallExpression');
        assert.ok(vulns.some((v) => v.idRegle === 'mongo-nosql-injection'));
    });

    test('Scenario bancaire realiste detecte les 10 failles principales attendues', () => {
        const code = `
            const crypto = require('crypto');
            const fs = require('fs');
            const { exec } = require('child_process');
            const axios = require('axios');
            const { PrismaClient } = require('@prisma/client');
            const prisma = new PrismaClient();

            app.get('/api/users/:id', (req, res) => {
              const userId = req.params.id;
              const query = \`SELECT * FROM users WHERE id = \${userId}\`;
              db.query(query, (err, result) => {
                res.json(result);
              });
            });

            function displayUserComment(comment) {
              document.getElementById('comments-panel').innerHTML = comment;
            }

            const STRIPE_API_KEY = 'sk_live_abc';

            app.get('/api/logs', (req, res) => {
              const logFile = req.query.file;
              const filePath = '/var/logs/' + logFile;
              fs.readFile(filePath, 'utf8', (err, data) => res.send(data));
            });

            app.post('/api/evaluate', (req, res) => {
              const expression = req.body.expression;
              const result = eval(expression);
              res.json({ result });
            });

            function hashPassword(password) {
              return crypto.createHash('md5').update(password).digest('hex');
            }

            app.get('/api/ping', (req, res) => {
              const host = req.query.host;
              exec(\`ping -c 4 \${host}\`, (error, stdout) => res.send(stdout));
            });

            app.get('/api/fetch', async (req, res) => {
              const url = req.query.url;
              const response = await axios.get(url);
              res.json(response.data);
            });

            app.post('/api/config', (req, res) => {
              const config = {};
              Object.assign(config, req.body);
              res.json(config);
            });

            app.get('/api/search', async (req, res) => {
              const search = req.query.q;
              const users = await prisma.$queryRawUnsafe(\`SELECT * FROM users WHERE name LIKE '%\${search}%'\`);
              res.json(users);
            });
        `;

        const checks: Array<{ id: string; regle: RegleSecurite; nodeType: string }> = [
            { id: 'injection-sql', regle: regleInjectionSQL, nodeType: 'CallExpression' },
            { id: 'xss', regle: regleXSS, nodeType: 'AssignmentExpression' },
            { id: 'secrets-hardcodes', regle: regleSecretsHardcodes, nodeType: 'VariableDeclarator' },
            { id: 'path-traversal', regle: reglePathTraversal, nodeType: 'BinaryExpression' },
            { id: 'xss', regle: regleXSS, nodeType: 'CallExpression' }, // eval
            { id: 'crypto-faible', regle: regleCryptoFaible, nodeType: 'CallExpression' },
            { id: 'command-injection', regle: regleCommandInjection, nodeType: 'CallExpression' },
            { id: 'ssrf', regle: regleSSRF, nodeType: 'CallExpression' },
            { id: 'prototype-pollution', regle: reglePrototypePollution, nodeType: 'CallExpression' },
            { id: 'prisma-raw-unsafe', regle: reglePrismaRawUnsafe, nodeType: 'CallExpression' }
        ];

        for (const check of checks) {
            const vulns = analyserRegle(check.regle, code, check.nodeType);
            assert.ok(vulns.some((v) => v.idRegle === check.id), `regle non detectee: ${check.id}`);
        }
    });
});
