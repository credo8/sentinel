import * as assert from 'assert';
import { filtrerIgnorees } from '../types/Vulnerabilite';
import { ParseurAST } from '../analyseur/ParseurAST';
import { regleCommandInjection } from '../regles/CommandInjection';
import { regleMongoNoSqlInjection } from '../regles/MongoNoSqlInjection';
import { regleSSRF } from '../regles/SSRF';

function compter(regle: any, type: string, code: string): number {
    const parseur = new ParseurAST();
    const ast = parseur.parser(code, 'a.js');
    return parseur.extraireNoeudsAvecContexte(ast, type as any).flatMap((n: any) => regle.analyser(n.noeud, n, {
        fichier: 'a.js', contenu: code, ast,
        configuration: { reglesActives: [regle.id], severiteMinimale: 'BASSE', ignorerFichiers: [] },
        metadata: { langage: 'javascript' }
    })).length;
}

const ssrf = (code: string): number => compter(regleSSRF, 'CallExpression', code);

suite('Analyse entre fonctions', () => {
    test('suit une entrée utilisateur à travers une fonction du projet', () => {
        assert.ok(ssrf('function lire(r) { return r.query.zz; }\nfunction h(req) { fetch(lire(req)); }') > 0);
    });

    test('ne signale pas une fonction qui renvoie une constante', () => {
        assert.strictEqual(ssrf("function lire(r) { return 'https://exemple.fr'; }\nfunction h(req) { fetch(lire(req)); }"), 0);
    });

    test('ne prend pas une requête SQL ou du HTML pour une commande', () => {
        const commande = (code: string): number => compter(regleCommandInjection, 'TemplateLiteral', `function h(req) { ${code} }`);
        assert.strictEqual(commande('const query = `SELECT * FROM t WHERE id = ${req.query.id};`;'), 0);
        assert.strictEqual(commande('const page = `<p>&nbsp;${req.query.nom}</p>`;'), 0);
        assert.ok(commande('const cmd = `ping ${req.query.hote}`;') > 0);
    });

    test('ne prend pas createHash().update() pour une requête MongoDB', () => {
        const mongo = (code: string): number => compter(regleMongoNoSqlInjection, 'CallExpression', `function h(req) { ${code} }`);
        assert.strictEqual(mongo("crypto.createHash('sha256').update(req.body.x).digest('hex');"), 0);
        assert.ok(mongo('users.update(req.body, x);') > 0);
    });
});

suite('Commentaires sentinel-ignore', () => {
    const vuln = (ligne: number, idRegle = 'xss'): any => ({ ligne, idRegle });
    const restantes = (code: string, ...v: any[]): number => filtrerIgnorees(code, v).length;

    test('ignore la ligne visée, et seulement pour la règle nommée', () => {
        assert.strictEqual(restantes('// sentinel-ignore: xss (2026-01-01)\nx();', vuln(2)), 0);
        assert.strictEqual(restantes('x(); // sentinel-ignore: xss', vuln(1)), 0);
        assert.strictEqual(restantes('// sentinel-ignore: ssrf\nx();', vuln(2)), 1);
        assert.strictEqual(restantes('// sentinel-ignore: xss\nx();\ny();', vuln(3)), 1);
        assert.strictEqual(restantes('// sentinel-ignore: ssrf\n// sentinel-ignore: xss\nx();', vuln(3), vuln(3, 'ssrf')), 0);
    });

    test('ignore une règle dans tout le fichier', () => {
        assert.strictEqual(restantes('// sentinel-ignore-file: xss\n\nx();', vuln(3), vuln(3, 'ssrf')), 1);
    });
});
