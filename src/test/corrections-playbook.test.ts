import * as assert from 'assert';
import { appliquerModifications, genererModifications, OptionCorrection } from '../correction/TransformationsAST';

/** [règle, code, résultat attendu ou null si la correction doit être refusée, ligne, option] */
type Cas = [string, string, string | null, number?, OptionCorrection?];

const cas: Cas[] = [
    // SQL : la requête de l'utilisateur est conservée, chaque valeur devient un paramètre
    ['injection-sql', "db.query(`DELETE FROM carts WHERE uid = ${uid} AND sku LIKE '%${sku}%'`, cb);",
        "db.query('DELETE FROM carts WHERE uid = ? AND sku LIKE ?', [uid, `%${sku}%`], cb);"],
    ['injection-sql', "db.query('SELECT * FROM t WHERE a = \\'' + a + '\\' AND b = ' + b);",
        "db.query('SELECT * FROM t WHERE a = ? AND b = ?', [a, b]);"],
    ['injection-sql', "import { Pool } from 'pg';\npool.query(`INSERT INTO t (a, b) VALUES (${a}, ${b})`);",
        "import { Pool } from 'pg';\npool.query('INSERT INTO t (a, b) VALUES ($1, $2)', [a, b]);", 2],
    ['injection-sql', 'db.query(`SELECT * FROM ${table} WHERE id = 1`);', null],
    ['injection-sql', 'db.query(`SELECT * FROM t ORDER BY a, ${colonne}`);', null],
    ['injection-sql', 'db.query(query, cb);', null],
    ['prisma-raw-unsafe', "const r = await prisma.$queryRawUnsafe(`SELECT * FROM p WHERE name LIKE '%${search}%'`);",
        'const r = await prisma.$queryRaw`SELECT * FROM p WHERE name LIKE ${`%${search}%`}`;'],

    ['command-injection', 'exec(`ping -c 4 ${host}`, (e, out) => res.send(out));',
        "require('child_process').execFile('ping', ['-c', '4', String(host)], (e, out) => res.send(out));"],
    ['command-injection', 'exec(`cat ${f} | wc -l`);', null],
    ['path-traversal', 'fs.readFile(`./factures/${id}.txt`, cb);',
        "fs.readFile(`./factures/${require('path').basename(String(id || ''))}.txt`, cb);"],
    ['ssrf', 'const g = () => fetch(u);', null],

    ['mongo-nosql-injection', 'const u = await User.findOne({ email: req.body.email, actif: true });',
        'const u = await User.findOne({ email: { $eq: req.body.email }, actif: true });'],
    ['mongo-nosql-injection', 'users.deleteMany(req.body);', null],
    ['prototype-pollution', 'const x = Object.assign({}, req.body);', null],
    ['prompt-injection-ia', "openai.responses.create({ model: 'm', input: userMessage });",
        "openai.responses.create({ model: 'm', input: String(userMessage || '').trim().slice(0, 4000) });"],
    ['nest-validation-manquante', 'app.useGlobalPipes(new ValidationPipe({ transform: true }));',
        'app.useGlobalPipes(new ValidationPipe({ whitelist: true, forbidNonWhitelisted: true, transform: true }));'],

    // XSS : le reste de la fonction n'est pas touché
    ['xss', 'function f(c) {\n  el.innerHTML = c;\n  autre();\n}', 'function f(c) {\n  el.textContent = c;\n  autre();\n}', 2],
    ['xss', "const v = eval(x);", null],

    // Crypto : un mot de passe ou un chiffrement ne se migre pas automatiquement
    ['crypto-faible', "const etag = crypto.createHash('md5').update(body).digest('hex');",
        "const etag = crypto.createHash('sha256').update(body).digest('hex');"],
    ['crypto-faible', "function hashPassword(p) {\n  return crypto.createHash('md5').update(p).digest('hex');\n}", null, 2],
    ['crypto-faible', "const c = crypto.createCipheriv('des-ede3-cbc', k, iv);", null],
    ['crypto-faible', 'const n = Math.floor(Math.random() * 10);',
        "const n = Math.floor((require('crypto').randomInt(2 ** 47) / 2 ** 47) * 10);"],

    ['secrets-hardcodes', "connect({ user: 'admin', password: 'Sup3r!2026' });",
        "connect({ user: 'admin', password: process.env.PASSWORD });"],
    ['secrets-hardcodes', "function f() {\n  const jwtSecret = 'abcdefghijkl1234';\n}", null, 2, 'secret-manager'],

    ['regle-inconnue', 'faire(x);', null],
    ['injection-sql', 'code { invalide', null]
];

suite('Corrections : conserver le code ou refuser', () => {
    for (const [regle, code, attendu, ligne = 1, option] of cas) {
        test(`${regle} : ${attendu === null ? 'refuse' : 'corrige'} ${code.split('\n')[ligne - 1].trim()}`, () => {
            const modifications = genererModifications(regle, code, ligne, option);
            assert.strictEqual(modifications && appliquerModifications(code, modifications), attendu);
        });
    }
});
