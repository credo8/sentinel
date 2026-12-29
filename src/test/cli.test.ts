import * as assert from 'assert';
import * as fs from 'fs';
import * as os from 'os';
import * as path from 'path';
import { executer } from '../cli';

suite('Ligne de commande', () => {
    let dossier: string;
    setup(() => {
        dossier = fs.mkdtempSync(path.join(os.tmpdir(), 'sentinel-cli-'));
        fs.mkdirSync(path.join(dossier, 'node_modules'));
        fs.writeFileSync(path.join(dossier, 'node_modules', 'x.js'), 'eval(req.body.x);');
        fs.writeFileSync(path.join(dossier, 'faille.js'), 'app.get("/", (req, res) => {\n  fetch(req.query.u);\n});');
        fs.writeFileSync(path.join(dossier, 'sain.js'), 'const x = 1;');
    });
    teardown(() => fs.rmSync(dossier, { recursive: true, force: true }));

    const lancer = (...args: string[]): { code: number; sortie: string; erreurs: string } => {
        let sortie = '', erreurs = '';
        const code = executer(args, (t) => { sortie += t; }, (t) => { erreurs += t; });
        return { code, sortie, erreurs };
    };

    test('échoue quand le seuil est atteint et ignore node_modules', () => {
        const { code, sortie } = lancer(dossier, '--format', 'json');
        const alertes = JSON.parse(sortie);
        assert.strictEqual(code, 1);
        assert.deepStrictEqual(alertes.map((a: any) => [a.regle, a.ligne]), [['ssrf', 2]]);
        assert.strictEqual(lancer(dossier, '--seuil', 'aucun').code, 0);
        assert.strictEqual(lancer(path.join(dossier, 'sain.js')).code, 0);
    });

    test('écrit un rapport SARIF que GitHub sait lire', () => {
        const rapport = path.join(dossier, 'r.sarif');
        assert.strictEqual(lancer(dossier, '--format', 'sarif', '--sortie', rapport).code, 1);
        const { version, runs: [run] } = JSON.parse(fs.readFileSync(rapport, 'utf8'));
        const [resultat] = run.results;
        const { artifactLocation, region } = resultat.locations[0].physicalLocation;
        assert.strictEqual(version, '2.1.0');
        assert.ok(run.tool.driver.rules.some((r: any) => r.id === resultat.ruleId));
        assert.strictEqual(resultat.level, 'error');
        assert.deepStrictEqual(region, { startLine: 2, startColumn: 3 });
        assert.ok(!artifactLocation.uri.includes('\\'));
    });

    test('ne passe pas au vert quand un fichier ou une option est illisible', () => {
        fs.rmSync(path.join(dossier, 'faille.js'));
        fs.writeFileSync(path.join(dossier, 'casse.js'), 'const = ;');
        const { code, erreurs } = lancer(dossier);
        assert.strictEqual(code, 2);
        assert.match(erreurs, /casse\.js/);
        assert.strictEqual(lancer('--seuil', 'enorme').code, 2);
        assert.strictEqual(lancer(path.join(dossier, 'absent')).code, 2);
    });
});
