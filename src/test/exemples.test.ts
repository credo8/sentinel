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
    ['next-open-redirect', 'navigation côté client',
        `const r = useRouter(); const p = useSearchParams(); function f() { r.push(p.get('retour')); }`,
        `const r = useRouter(); const p = useSearchParams(); function f() { r.push('/profil/' + p.get('id')); }`],
    ['injection-sql', 'Drizzle sql.raw',
        'export async function GET(req) { const tri = new URL(req.url).searchParams.get("tri"); return db.execute(sql.raw(`SELECT * FROM t ORDER BY ${tri}`)); }',
        'export async function GET(req) { const n = new URL(req.url).searchParams.get("n"); return db.execute(sql`SELECT * FROM t WHERE nom = ${n}`); }'],
    ['path-traversal', 'route dynamique',
        `export async function GET(req, { params }) { const { nom } = await params; return fs.readFile('docs/' + nom); }`,
        `export async function GET(req, { params }) { const { nom } = await params; return fs.readFile('docs/' + path.basename(nom)); }`],
    // NestJS
    ['injection-sql', 'contrôleur',
        'class C { @Get(":id") un(@Param("id") id: string) { return this.db.query(`SELECT * FROM t WHERE id = ${id}`); } }',
        'class C { @Get(":id") un(@Param("id", ParseIntPipe) id: number) { return this.db.query(`SELECT * FROM t WHERE id = ${id}`); } }'],
    ['injection-sql', 'service appelé depuis un autre fichier',
        'class S { trouver(nom: string) { return this.dataSource.query(`SELECT * FROM u WHERE nom = \'${nom}\'`); } }',
        'class S { trouver(nom: string) { return this.dataSource.query("SELECT * FROM u WHERE nom = $1", [nom]); } }'],
    ['injection-sql', 'QueryBuilder TypeORM',
        'class C { @Get() un(@Query("n") n: string) { return this.repo.createQueryBuilder("u").where(`u.nom = \'${n}\'`).getOne(); } }',
        'class C { @Get() un(@Query("n") n: string) { return this.repo.createQueryBuilder("u").where("u.nom = :n", { n }).getOne(); } }'],
    ['ssrf', 'HttpService',
        'class C { @Get() lire(@Query("url") url: string) { return this.httpService.get(url); } }',
        'class C { @Get() lire(@Query("id") id: string) { return this.httpService.get(`https://api.exemple.com/${id}`); } }'],
    ['path-traversal', 'StreamableFile',
        'class C { @Get(":f") lire(@Param("f") f: string) { return new StreamableFile(createReadStream(join(process.cwd(), f))); } }',
        'class C { @Get(":f") lire(@Param("f") f: string) { return new StreamableFile(createReadStream(join(process.cwd(), basename(f)))); } }'],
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
    ['nest-validation-manquante', 'objet du client enregistré entier',
        'export async function PATCH(req) { const corps = await req.json(); return prisma.user.update({ where: { id: 1 }, data: { ...corps } }); }',
        'export async function PATCH(req) { const corps = schema.parse(await req.json()); return prisma.user.update({ where: { id: 1 }, data: corps }); }'],
    // IA
    ['command-injection', 'outil appelé par le modèle',
        'const t = tool({ inputSchema: z.object({ cmd: z.string() }), execute: async ({ cmd }) => execSync(cmd) });',
        'const t = tool({ inputSchema: z.object({ f: z.string() }), execute: async ({ f }) => execFileSync("wc", ["--", f]) });'],
    ['ssrf', 'outil appelé par le modèle',
        'const t = tool({ parameters: z.object({ url: z.string() }), execute: async ({ url }) => fetch(url) });',
        'const t = tool({ parameters: z.object({ id: z.string() }), execute: async ({ id }) => fetch(`https://api.exemple.com/${id}`) });'],
    ['xss', 'réponse du modèle affichée en HTML',
        'const { text } = await generateText({ model, prompt: "x" }); el.innerHTML = text;',
        'const { text } = await generateText({ model, prompt: "x" }); el.textContent = text;'],
    ['prompt-injection-ia', 'clé dans le navigateur',
        'const c = new OpenAI({ apiKey: cle, dangerouslyAllowBrowser: true });',
        'const c = new OpenAI({ apiKey: process.env.OPENAI_API_KEY });'],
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
    ['appels au modèle enchaînés', 'const { text } = await generateText({ model, prompt: "a" }); await generateText({ model, system: "b", prompt: text });'],
    ['DTO NestJS typé', 'class C { @Post() x(@Body() d: CreerDto) { return this.prisma.user.create({ data: d }); } }'],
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

    test('un montant du client est signalé une seule fois, sous son vrai nom', () => {
        const code = 'router.post("/checkout", (req, res) => {\n  const { balance } = req.body;\n  pay(balance);\n});';
        const vulns = analyserTexte(code, 'x.js').filter((v) => v.idRegle === 'nest-validation-manquante');
        assert.deepStrictEqual(vulns.map((v) => v.ligne), [2]);
        assert.match(vulns[0].message, /"balance"/);
    });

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
