import * as assert from 'assert';
import * as fs from 'fs';
import * as path from 'path';
import { analyserTexte } from '../analyseur/AnalyseCode';

/** [règle, cas, code vulnérable, code sûr équivalent] */
const EXEMPLES: Array<[string, string, string, string]> = [
    // Next.js
    ['next-open-redirect', 'server action',
        `import { redirect } from 'next/navigation'; export async function a(f) { 'use server'; redirect(f.get('suite')); }`,
        `import { redirect } from 'next/navigation'; export async function a(f) { 'use server'; redirect('/profil/' + f.get('id')); }`],
    ['next-open-redirect', 'middleware',
        `export function middleware(request) { return NextResponse.redirect(new URL(request.nextUrl.searchParams.get('next'), request.url)); }`,
        `export function middleware(request) { return NextResponse.redirect(new URL('/connexion', request.url)); }`],
    ['ssrf', 'route handler',
        `export async function GET(request) { const u = request.nextUrl.searchParams.get('u'); return fetch(u); }`,
        'export async function GET(request) { const id = request.nextUrl.searchParams.get("id"); return fetch(`${process.env.API}/users/${id}`); }'],
    ['xss', 'dangerouslySetInnerHTML',
        `export default async function Page({ searchParams }) { return <p dangerouslySetInnerHTML={{ __html: searchParams.q }} />; }`,
        `export default async function Page({ searchParams }) { return <p dangerouslySetInnerHTML={{ __html: DOMPurify.sanitize(searchParams.q) }} />; }`],
    ['path-traversal', 'route dynamique',
        `export async function GET(req, { params }) { const { nom } = await params; return fs.readFile('docs/' + nom); }`,
        `export async function GET(req, { params }) { const { nom } = await params; return fs.readFile('docs/' + path.basename(nom)); }`],
    // NestJS
    ['injection-sql', 'contrôleur',
        'class C { @Get(":id") un(@Param("id") id: string) { return this.db.query(`SELECT * FROM t WHERE id = ${id}`); } }',
        'class C { @Get(":id") un(@Param("id", ParseIntPipe) id: number) { return this.db.query(`SELECT * FROM t WHERE id = ${id}`); } }'],
    ['command-injection', 'contrôleur',
        `class C { @Post() go(@Body() dto: Dto) { child_process.exec('convert ' + dto.nom); } }`,
        `class C { @Post() go(@Body() dto: Dto) { child_process.execFile('convert', [dto.nom]); } }`],
    ['mongo-nosql-injection', 'modèle Mongoose',
        `class S { @Post() login(@Body() dto) { return this.userModel.findOne({ email: dto.email }); } }`,
        `class S { @Post() login(@Body() dto) { return this.userModel.findOne({ email: String(dto.email) }); } }`],
    // Prisma
    ['prisma-raw-unsafe', '$queryRawUnsafe',
        'app.get("/", (req, res) => prisma.$queryRawUnsafe(`SELECT * FROM u WHERE nom = \'${req.query.nom}\'`));',
        'app.get("/", (req, res) => prisma.$queryRawUnsafe("SELECT * FROM u WHERE nom = $1", req.query.nom));'],
    ['prisma-raw-unsafe', 'Prisma.raw',
        'app.get("/", (req, res) => prisma.$queryRaw`SELECT * FROM u ORDER BY ${Prisma.raw(req.query.tri)}`);',
        'app.get("/", (req, res) => { const tri = req.query.tri; if (!["nom", "age"].includes(tri)) return; return prisma.$queryRaw`SELECT * FROM u ORDER BY ${Prisma.raw(tri)}`; });'],
    // IA
    ['prompt-injection-ia', 'consigne système (OpenAI)',
        'app.post("/", (req) => openai.chat.completions.create({ messages: [{ role: "system", content: `Tu es ${req.body.role}` }] }));',
        'app.post("/", (req) => openai.chat.completions.create({ messages: [{ role: "system", content: "Tu es un assistant" }] }));'],
    ['prompt-injection-ia', 'consigne système (Vercel AI SDK)',
        'export async function POST(req) { const { style } = await req.json(); return streamText({ model, system: `Réponds en ${style}` }); }',
        'export async function POST(req) { const { messages } = await req.json(); return streamText({ model, system: "Réponds poliment", messages }); }'],
];

/** Code courant qui déclenchait des alertes à cause du seul nom des variables */
const SANS_ALERTE: Array<[string, string]> = [
    ['noms de fichiers', 'function charger(file, path) { return fs.readFileSync(path.join(__dirname, file)); }'],
    ['noms d’URL', 'async function appeler(url, target) { await fetch(url); page.goto(target); }'],
    ['Map.get', 'const m = new Map(); app.get("/", (req, res) => res.json(m.get(req.query.id)));'],
    ['commande CQRS', 'class C { @Post() go(@Body() dto: Dto) { return this.commandBus.execute(dto); } }'],
    ['héritage', 'function A() {} A.prototype = Object.create(B.prototype); A.prototype.constructor = A;'],
    ['attribut JSX', 'export default function P({ params }) { return <a className={`x ${params.id}`} href={`/p/${params.id}`}>ok</a>; }'],
    ['Prisma typé', 'app.get("/", (req) => prisma.user.findMany({ where: { nom: String(req.query.nom) } }));'],
];

// Au-dessus du seuil par défaut de l'extension
const alertes = (code: string): string[] =>
    analyserTexte(code, 'exemple.tsx').filter((v) => v.severite !== 'BASSE').map((v) => v.idRegle);

suite('Exemples vulnérables et sûrs', () => {
    for (const [regle, cas, vulnerable, sur] of EXEMPLES) {
        test(`${regle} : ${cas}`, () => {
            assert.ok(alertes(vulnerable).includes(regle), 'la version vulnérable doit être signalée');
            assert.ok(!alertes(sur).includes(regle), 'la version sûre ne doit pas l’être');
        });
    }
    for (const [cas, code] of SANS_ALERTE) {
        test(`aucune alerte : ${cas}`, () => assert.deepStrictEqual(alertes(code), []));
    }

    test('reste silencieux sur des bibliothèques réelles', function () {
        this.timeout(60000);
        const racine = path.resolve(__dirname, '../../node_modules');
        const fichiers = ['mocha/lib', 'ajv/lib'].flatMap((d) => fs.readdirSync(path.join(racine, d), { recursive: true })
            .map((f) => path.join(racine, d, String(f)))).filter((f) => /(?<!\.d)\.(js|ts)$/.test(f));
        const trouvees = fichiers.flatMap((f) => analyserTexte(fs.readFileSync(f, 'utf8'), f))
            .filter((v) => v.severite !== 'BASSE').map((v) => `${v.idRegle} ${path.basename(v.fichier)}:${v.ligne}`);
        assert.ok(fichiers.length > 90, `${fichiers.length} fichiers lus`);
        assert.ok(trouvees.length <= 2, trouvees.join('\n'));
    });
});
