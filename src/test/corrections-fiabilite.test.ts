import * as assert from 'assert';
import * as fs from 'fs';
import * as os from 'os';
import * as path from 'path';
import * as vscode from 'vscode';
import { FournisseurActionsCode } from '../correction/FournisseurActionsCode';
import { Correction, creerVulnerabilite, Vulnerabilite } from '../types/Vulnerabilite';

async function ouvrirDocumentJS(contenu: string): Promise<vscode.TextDocument> {
    const document = await vscode.workspace.openTextDocument({
        language: 'javascript',
        content: contenu
    });
    await vscode.window.showTextDocument(document);
    return document;
}

function creerVuln(
    document: vscode.TextDocument,
    idRegle: string,
    ligne1Based: number,
    texteCible: string
): Vulnerabilite {
    const ligne = ligne1Based - 1;
    const texteLigne = document.lineAt(ligne).text;
    const colonne = Math.max(0, texteLigne.indexOf(texteCible));

    return creerVulnerabilite({
        idRegle,
        nom: idRegle,
        categorie: 'test',
        severite: 'HAUTE',
        confidence: 90,
        fichier: document.fileName,
        ligne: ligne1Based,
        colonne,
        endColonne: colonne + texteCible.length,
        message: 'test',
        descriptionDetaillee: 'test',
        impactSecurite: 'test',
        scenarioAttaque: 'test',
        contexteCode: texteLigne,
        codeVulnerable: texteCible
    });
}

async function creerDossierTemporaire(): Promise<string> {
    return fs.promises.mkdtemp(path.join(os.tmpdir(), 'sentinel-env-'));
}

async function supprimerDossierTemporaire(dossier: string): Promise<void> {
    await fs.promises.rm(dossier, { recursive: true, force: true });
}

suite('Corrections Fiabilite', function () {
    this.timeout(20000);

    test('accepte une correction XSS coherente', async () => {
        const fournisseur = new FournisseurActionsCode();
        const document = await ouvrirDocumentJS('element.innerHTML = userInput;');
        const vuln = creerVuln(document, 'xss', 1, 'element.innerHTML = userInput;');
        const correction: Correction = {
            description: 'Remplacer par textContent',
            code: 'element.textContent = userInput;',
            type: 'remplacement'
        };

        const plage = (fournisseur as any).calculerPlageCorrection(document, vuln);
        const validation = (fournisseur as any).validerCorrectionApplicable(document, plage, vuln, correction);

        assert.strictEqual(validation.valide, true);
        fournisseur.dispose();
    });

    test('refuse une correction secrets hardcodes sans process.env', async () => {
        const fournisseur = new FournisseurActionsCode();
        const document = await ouvrirDocumentJS("const apiKey = 'sk_live_123456';");
        const vuln = creerVuln(document, 'secrets-hardcodes', 1, "const apiKey = 'sk_live_123456';");
        const correctionInvalide: Correction = {
            description: 'Mauvaise correction',
            code: "const apiKey = 'safe';",
            type: 'remplacement'
        };

        const plage = (fournisseur as any).calculerPlageCorrection(document, vuln);
        const validation = (fournisseur as any).validerCorrectionApplicable(document, plage, vuln, correctionInvalide);

        assert.strictEqual(validation.valide, false);
        assert.ok((validation.raison || '').toLowerCase().includes('env'));
        fournisseur.dispose();
    });

    test('corrigerVulnerabilite applique une correction valide', async () => {
        const fournisseur = new FournisseurActionsCode();
        const document = await ouvrirDocumentJS('element.innerHTML = userInput;');
        const vuln = creerVuln(document, 'xss', 1, 'element.innerHTML = userInput;');
        const correction: Correction = {
            description: 'Remplacer par textContent',
            code: 'element.textContent = userInput;',
            type: 'remplacement'
        };

        const succes = await fournisseur.appliquerCorrection(document, vuln, correction, { sansConfirmation: true });

        assert.strictEqual(succes, true);
        assert.ok(document.getText().includes('textContent'));
        fournisseur.dispose();
    });

    test('corrigerVulnerabilite refuse une correction SSRF incoherente', async () => {
        const fournisseur = new FournisseurActionsCode();
        const document = await ouvrirDocumentJS('request(req.query.url);');
        const vuln = creerVuln(document, 'ssrf', 1, 'request(req.query.url);');
        const correctionInvalide: Correction = {
            description: 'Mauvaise correction',
            code: 'request(req.query.url);',
            type: 'remplacement'
        };

        const succes = await fournisseur.appliquerCorrection(document, vuln, correctionInvalide, { sansConfirmation: true });

        assert.strictEqual(succes, false);
        assert.ok(document.getText().includes('request(req.query.url);'));
        fournisseur.dispose();
    });

    test('corrige SSRF fetch avec allowlist de host', async () => {
        const fournisseur = new FournisseurActionsCode();
        const ligne = 'const response = await fetch(req.query.url);';
        const document = await ouvrirDocumentJS(ligne);
        const vuln = creerVuln(document, 'ssrf', 1, ligne);
        const correction: Correction = {
            description: 'Valider strictement les URL avec allowlist de domaines/schemas',
            code: "const url = new URL(candidate); if (!ALLOWED_HOSTS.has(url.hostname)) throw new Error('Host refuse');",
            type: 'remplacement'
        };

        const succes = await fournisseur.appliquerCorrection(document, vuln, correction, { sansConfirmation: true });

        assert.strictEqual(succes, true);
        const code = document.getText();
        assert.ok(code.includes('const ALLOWED_HOSTS = new Set'));
        assert.ok(code.includes('!ALLOWED_HOSTS.has(parsedUrl.hostname)'));
        assert.ok(code.includes("fetch(parsedUrl.toString(), { redirect: 'error' });"));
        fournisseur.dispose();
    });

    test('corrige secret Semgrep en conservant le nom de variable', async () => {
        const fournisseur = new FournisseurActionsCode();
        const ligne = "const STRIPE_API_KEY = 'sk_live_123456';";
        const document = await ouvrirDocumentJS(ligne);
        const vuln = creerVuln(document, 'semgrep-generic.secrets.detected-stripe-api-key', 1, ligne);
        const correction: Correction = {
            description: 'Deplacer secret vers variable d environnement',
            code: "const apiKey = process.env.API_KEY || '';",
            type: 'remplacement'
        };

        const succes = await fournisseur.appliquerCorrection(document, vuln, correction, { sansConfirmation: true });

        assert.strictEqual(succes, true);
        assert.ok(document.getText().includes('const STRIPE_API_KEY = process.env.STRIPE_API_KEY;'));
        fournisseur.dispose();
    });

    test('corrige secret hardcode option 1 avec process.env et verification', async () => {
        const fournisseur = new FournisseurActionsCode();
        const ligne = "const STRIPE_API_KEY = 'sk_live_123456';";
        const document = await ouvrirDocumentJS(ligne);
        const vuln = creerVuln(document, 'secrets-hardcodes', 1, ligne);
        const correction: Correction = {
            description: 'Secret Option 1: variable d environnement + verification',
            code: 'const STRIPE_API_KEY = process.env.STRIPE_API_KEY;',
            type: 'remplacement'
        };

        const succes = await fournisseur.appliquerCorrection(document, vuln, correction, { sansConfirmation: true });

        assert.strictEqual(succes, true);
        const code = document.getText();
        assert.ok(code.includes('const STRIPE_API_KEY = process.env.STRIPE_API_KEY;'));
        assert.ok(code.includes("if (!STRIPE_API_KEY) {"));
        assert.ok(code.includes("console.error('ERREUR: STRIPE_API_KEY non definie');"));
        fournisseur.dispose();
    });

    test('corrige secret hardcode option 2 avec secret manager', async () => {
        const fournisseur = new FournisseurActionsCode();
        const ligne = "const STRIPE_API_KEY = 'sk_live_123456';";
        const document = await ouvrirDocumentJS(ligne);
        const vuln = creerVuln(document, 'secrets-hardcodes', 1, ligne);
        const correction: Correction = {
            description: 'Secret Option 2: gestionnaire de secrets production',
            code: "const STRIPE_API_KEY = await secretManager.getSecret('stripe_api_key');",
            type: 'remplacement'
        };

        const succes = await fournisseur.appliquerCorrection(document, vuln, correction, { sansConfirmation: true });

        assert.strictEqual(succes, true);
        assert.ok(document.getText().includes("const STRIPE_API_KEY = await secretManager.getSecret('stripe_api_key');"));
        fournisseur.dispose();
    });

    test('corrige secret dans propriete objet sans transformer en declaration const', async () => {
        const fournisseur = new FournisseurActionsCode();
        const contenu = [
            'const config = {',
            "  password: 'Sup3rSecret!2026',",
            '  region: "eu-west-1"',
            '};'
        ].join('\n');
        const document = await ouvrirDocumentJS(contenu);
        const ligneSecret = document.lineAt(1).text;
        const vuln = creerVuln(document, 'secrets-hardcodes', 2, ligneSecret);
        const correction: Correction = {
            description: 'Secret Option 1: variable d environnement + verification',
            code: 'const password = process.env.PASSWORD;',
            type: 'remplacement'
        };

        const succes = await fournisseur.appliquerCorrection(document, vuln, correction, { sansConfirmation: true });

        assert.strictEqual(succes, true);
        const code = document.getText();
        assert.ok(code.includes('  password: process.env.PASSWORD,'));
        assert.ok(!code.includes('const password = process.env.PASSWORD;'));
        assert.ok(!code.includes('Sup3rSecret!2026'));
        fournisseur.dispose();
    });

    test('corrige secret dans affectation membre en conservant la cible', async () => {
        const fournisseur = new FournisseurActionsCode();
        const ligne = "config.apiKey = 'sk_live_1234567890abcdef';";
        const document = await ouvrirDocumentJS(ligne);
        const vuln = creerVuln(document, 'secrets-hardcodes', 1, ligne);
        const correction: Correction = {
            description: 'Secret Option 2: gestionnaire de secrets production',
            code: "const apiKey = await secretManager.getSecret('api_key');",
            type: 'remplacement'
        };

        const succes = await fournisseur.appliquerCorrection(document, vuln, correction, { sansConfirmation: true });

        assert.strictEqual(succes, true);
        assert.ok(document.getText().includes("config.apiKey = await secretManager.getSecret('api_key');"));
        assert.ok(!document.getText().includes('sk_live_1234567890abcdef'));
        fournisseur.dispose();
    });

    test('assistance env cree .env et ajoute .env dans .gitignore', async () => {
        const fournisseur = new FournisseurActionsCode();
        const dossier = await creerDossierTemporaire();

        try {
            const resultat = await (fournisseur as any).appliquerAssistanceEnv(
                vscode.Uri.file(dossier),
                { nomEnv: 'STRIPE_API_KEY', valeur: 'sk_live_1234567890abcdef' }
            );

            const env = await fs.promises.readFile(path.join(dossier, '.env'), 'utf8');
            const gitignore = await fs.promises.readFile(path.join(dossier, '.gitignore'), 'utf8');

            assert.deepStrictEqual(resultat, {
                envModifie: true,
                envDejaPresent: false,
                gitignoreModifie: true
            });
            assert.ok(env.includes('STRIPE_API_KEY=sk_live_1234567890abcdef'));
            assert.ok(gitignore.split(/\r?\n/).includes('.env'));
        } finally {
            fournisseur.dispose();
            await supprimerDossierTemporaire(dossier);
        }
    });

    test('assistance env conserve une variable deja presente', async () => {
        const fournisseur = new FournisseurActionsCode();
        const dossier = await creerDossierTemporaire();

        try {
            await fs.promises.writeFile(path.join(dossier, '.env'), 'STRIPE_API_KEY=existant\n', 'utf8');
            await fs.promises.writeFile(path.join(dossier, '.gitignore'), 'node_modules\n', 'utf8');

            const resultat = await (fournisseur as any).appliquerAssistanceEnv(
                vscode.Uri.file(dossier),
                { nomEnv: 'STRIPE_API_KEY', valeur: 'sk_live_nouvellevaleur' }
            );

            const env = await fs.promises.readFile(path.join(dossier, '.env'), 'utf8');
            const gitignore = await fs.promises.readFile(path.join(dossier, '.gitignore'), 'utf8');

            assert.deepStrictEqual(resultat, {
                envModifie: false,
                envDejaPresent: true,
                gitignoreModifie: true
            });
            assert.strictEqual(env, 'STRIPE_API_KEY=existant\n');
            assert.ok(gitignore.split(/\r?\n/).includes('.env'));
        } finally {
            fournisseur.dispose();
            await supprimerDossierTemporaire(dossier);
        }
    });

    test('corrige SQLi contextuellement sur db.query(query, callback)', async () => {
        const fournisseur = new FournisseurActionsCode();
        const contenu = [
            'const query = `SELECT * FROM users WHERE id = ${userId}`;',
            'db.query(query, (err, result) => {',
            '  res.json(result);',
            '});'
        ].join('\n');
        const document = await ouvrirDocumentJS(contenu);
        const ligne2 = document.lineAt(1).text;
        const vuln = creerVuln(document, 'injection-sql', 2, ligne2);
        const correction: Correction = {
            description: 'Utiliser requete parametree',
            code: "db.query('SELECT * FROM users WHERE id = ?', [userId]);",
            type: 'remplacement'
        };

        const succes = await fournisseur.appliquerCorrection(document, vuln, correction, { sansConfirmation: true });

        assert.strictEqual(succes, true);
        assert.ok(document.getText().includes("db.query('SELECT * FROM users WHERE id = ?', [userId],"));
        fournisseur.dispose();
    });

    test('corrige SQLi Express avec validation userId et gestion d erreur', async () => {
        const fournisseur = new FournisseurActionsCode();
        const contenu = [
            "app.get('/api/users/:id', (req, res) => {",
            '  const userId = req.params.id;',
            "  const query = 'SELECT * FROM users WHERE id = ?';",
            '  db.query(query, (err, result) => {',
            '    res.json(result);',
            '  });',
            '});'
        ].join('\n');
        const document = await ouvrirDocumentJS(contenu);
        const ligneDbQuery = document.lineAt(3).text;
        const vuln = creerVuln(document, 'injection-sql', 4, ligneDbQuery);
        const correction: Correction = {
            description: 'Utiliser requete parametree',
            code: "db.query('SELECT * FROM users WHERE id = ?', [userId]);",
            type: 'remplacement'
        };

        const succes = await fournisseur.appliquerCorrection(document, vuln, correction, { sansConfirmation: true });

        assert.strictEqual(succes, true);
        const codeCorrige = document.getText();
        assert.ok(codeCorrige.includes('const userId = parseInt(req.params.id, 10);'));
        assert.ok(codeCorrige.includes("return res.status(400).json({ error: 'ID invalide' });"));
        assert.ok(codeCorrige.includes("db.query('SELECT * FROM users WHERE id = ?', [userId], (err, result) => {"));
        assert.ok(codeCorrige.includes("if (err) return res.status(500).json({ error: 'Erreur serveur' });"));
        fournisseur.dispose();
    });

    test('corrige SQLi quand la detection cible la ligne const query (remplacement du bloc dessous)', async () => {
        const fournisseur = new FournisseurActionsCode();
        const contenu = [
            "app.get('/api/users/:id', (req, res) => {",
            '  const userId = req.params.id;',
            '  const query = `SELECT * FROM users WHERE id = ${userId}`;',
            '  db.query(query, (err, result) => {',
            '    res.json(result);',
            '  });',
            '});'
        ].join('\n');
        const document = await ouvrirDocumentJS(contenu);
        const ligneQuery = document.lineAt(2).text;
        const vuln = creerVuln(document, 'injection-sql', 3, ligneQuery);
        const correction: Correction = {
            description: 'Utiliser requete parametree',
            code: "db.query('SELECT * FROM users WHERE id = ?', [userId]);",
            type: 'remplacement'
        };

        const succes = await fournisseur.appliquerCorrection(document, vuln, correction, { sansConfirmation: true });

        assert.strictEqual(succes, true);
        const codeCorrige = document.getText();
        assert.ok(codeCorrige.includes("app.get('/api/users/:id', (req, res) => {"));
        assert.ok(codeCorrige.includes('  const userId = parseInt(req.params.id, 10);'));
        assert.ok(codeCorrige.includes("  if (isNaN(userId)) {"));
        assert.ok(codeCorrige.includes("    return res.status(400).json({ error: 'ID invalide' });"));
        assert.ok(codeCorrige.includes("  db.query('SELECT * FROM users WHERE id = ?', [userId], (err, result) => {"));
        assert.ok(codeCorrige.includes("    if (err) return res.status(500).json({ error: 'Erreur serveur' });"));
        assert.ok(!codeCorrige.includes('const userId = req.params.id;'));
        fournisseur.dispose();
    });

    test('corrige path traversal contextuellement sur concatenation de chemin', async () => {
        const fournisseur = new FournisseurActionsCode();
        const ligne = "const filePath = '/var/logs/' + logFile;";
        const document = await ouvrirDocumentJS(ligne);
        const vuln = creerVuln(document, 'path-traversal', 1, ligne);
        const correction: Correction = {
            description: 'Valider et normaliser le chemin',
            code: 'const safe = path.basename(userInput); const fullPath = path.join(baseDir, safe);',
            type: 'remplacement'
        };

        const succes = await fournisseur.appliquerCorrection(document, vuln, correction, { sansConfirmation: true });

        assert.strictEqual(succes, true);
        assert.ok(document.getText().includes("require('path').join('/var/logs/', require('path').basename(String(logFile || '')))"));
        fournisseur.dispose();
    });

    test('corrige path traversal sur path.join multi-arguments', async () => {
        const fournisseur = new FournisseurActionsCode();
        const ligne = "const filePath = path.join(__dirname, 'uploads', req.query.file);";
        const document = await ouvrirDocumentJS(ligne);
        const vuln = creerVuln(document, 'path-traversal', 1, ligne);
        const correction: Correction = {
            description: 'Valider le nom de fichier et normaliser le chemin avant usage',
            code: 'const safe = path.basename(userInput); const fullPath = path.join(baseDir, safe);',
            type: 'remplacement'
        };

        const succes = await fournisseur.appliquerCorrection(document, vuln, correction, { sansConfirmation: true });

        assert.strictEqual(succes, true);
        assert.ok(document.getText().includes("const filePath = path.join(__dirname, 'uploads', path.basename(String(req.query.file || '')));"));
        fournisseur.dispose();
    });

    test('corrige command injection exec variable avec allowlist', async () => {
        const fournisseur = new FournisseurActionsCode();
        const ligne = 'exec(req.query.cmd, (err, stdout) => { res.send(stdout); });';
        const document = await ouvrirDocumentJS(ligne);
        const vuln = creerVuln(document, 'command-injection', 1, ligne);
        const correction: Correction = {
            description: 'Utiliser execFile avec liste blanche',
            code: "const safeCmd = ALLOWLIST[cmd]; if (!safeCmd) throw new Error('Commande refusee'); execFile(safeCmd, [], { shell: false });",
            type: 'remplacement'
        };

        const succes = await fournisseur.appliquerCorrection(document, vuln, correction, { sansConfirmation: true });

        assert.strictEqual(succes, true);
        const code = document.getText();
        assert.ok(code.includes('const COMMAND_ALLOWLIST = new Map'));
        assert.ok(code.includes("COMMAND_ALLOWLIST.get(String(req.query.cmd || ''))"));
        assert.ok(code.includes("execFile(safeCommand, [], { shell: false }, (err, stdout) => {"));
        fournisseur.dispose();
    });

    test('corrige crypto Math.random token sans produire NaN', async () => {
        const fournisseur = new FournisseurActionsCode();
        const ligne = 'const token = Math.random().toString(36).slice(2);';
        const document = await ouvrirDocumentJS(ligne);
        const vuln = creerVuln(document, 'crypto-faible', 1, ligne);
        const correction: Correction = {
            description: 'Utiliser randomBytes pour les tokens',
            code: "const token = require('crypto').randomBytes(32).toString('hex');",
            type: 'remplacement'
        };

        const succes = await fournisseur.appliquerCorrection(document, vuln, correction, { sansConfirmation: true });

        assert.strictEqual(succes, true);
        const code = document.getText();
        assert.ok(code.includes("require('crypto').randomBytes(32).toString('hex')"));
        assert.ok(!code.includes("Number('0.'"));
        assert.ok(!code.includes('Math.random()'));
        fournisseur.dispose();
    });

    test('corrige prototype pollution sur ecriture par cle dynamique', async () => {
        const fournisseur = new FournisseurActionsCode();
        const ligne = 'target[key] = req.body.value;';
        const document = await ouvrirDocumentJS(ligne);
        const vuln = creerVuln(document, 'prototype-pollution', 1, ligne);
        const correction: Correction = {
            description: 'Bloquer les cles dangereuses',
            code: "if (blockedKeys.has(key)) throw new Error('Cle interdite');",
            type: 'remplacement'
        };

        const succes = await fournisseur.appliquerCorrection(document, vuln, correction, { sansConfirmation: true });

        assert.strictEqual(succes, true);
        const code = document.getText();
        assert.ok(code.includes("['__proto__', 'prototype', 'constructor'].includes(String(key))"));
        assert.ok(code.includes('target[key] = req.body.value;'));
        fournisseur.dispose();
    });

    test('corrige open redirect en bloquant les URLs protocol-relative', async () => {
        const fournisseur = new FournisseurActionsCode();
        const ligne = 'redirect(req.query.next);';
        const document = await ouvrirDocumentJS(ligne);
        const vuln = creerVuln(document, 'next-open-redirect', 1, ligne);
        const correction: Correction = {
            description: 'Limiter les redirections aux chemins internes',
            code: 'redirect(safeTarget);',
            type: 'remplacement'
        };

        const succes = await fournisseur.appliquerCorrection(document, vuln, correction, { sansConfirmation: true });

        assert.strictEqual(succes, true);
        const code = document.getText();
        assert.ok(code.includes("!rawTarget.startsWith('//')"));
        assert.ok(code.includes("!rawTarget.includes('\\\\')"));
        assert.ok(code.includes('redirect(safeTarget);'));
        fournisseur.dispose();
    });

    test('corrige XSS option 1 avec textContent', async () => {
        const fournisseur = new FournisseurActionsCode();
        const contenu = [
            'function displayUserComment(comment) {',
            "  document.getElementById('comments-panel').innerHTML = comment;",
            '}'
        ].join('\n');
        const document = await ouvrirDocumentJS(contenu);
        const ligneVuln = document.lineAt(1).text;
        const vuln = creerVuln(document, 'xss', 2, ligneVuln);
        const correction: Correction = {
            description: 'Option 1: textContent (sans HTML)',
            code: 'element.textContent = contenu;',
            type: 'remplacement'
        };

        const succes = await fournisseur.appliquerCorrection(document, vuln, correction, { sansConfirmation: true });
        assert.strictEqual(succes, true);
        const code = document.getText();
        assert.ok(code.includes("document.getElementById('comments-panel').textContent = comment;"));
        fournisseur.dispose();
    });

    test('corrige XSS option 2 avec escapeHtml', async () => {
        const fournisseur = new FournisseurActionsCode();
        const contenu = [
            'function displayUserComment(comment) {',
            "  document.getElementById('comments-panel').innerHTML = comment;",
            '}'
        ].join('\n');
        const document = await ouvrirDocumentJS(contenu);
        const ligneVuln = document.lineAt(1).text;
        const vuln = creerVuln(document, 'xss', 2, ligneVuln);
        const correction: Correction = {
            description: 'Option 2: HTML autorise, echapper avec escapeHtml',
            code: 'element.innerHTML = escapeHtml(comment);',
            type: 'remplacement'
        };

        const succes = await fournisseur.appliquerCorrection(document, vuln, correction, { sansConfirmation: true });
        assert.strictEqual(succes, true);
        const code = document.getText();
        assert.ok(code.includes('function escapeHtml(str) {'));
        assert.ok(code.includes("document.getElementById('comments-panel').innerHTML = escapeHtml(comment);"));
        fournisseur.dispose();
    });

    test('corrige XSS option 3 avec DOMPurify', async () => {
        const fournisseur = new FournisseurActionsCode();
        const contenu = [
            'function displayUserComment(comment) {',
            "  document.getElementById('comments-panel').innerHTML = comment;",
            '}'
        ].join('\n');
        const document = await ouvrirDocumentJS(contenu);
        const ligneVuln = document.lineAt(1).text;
        const vuln = creerVuln(document, 'xss', 2, ligneVuln);
        const correction: Correction = {
            description: 'Option 3: DOMPurify (HTML riche recommande)',
            code: "const clean = DOMPurify.sanitize(comment);",
            type: 'remplacement'
        };

        const succes = await fournisseur.appliquerCorrection(document, vuln, correction, { sansConfirmation: true });
        assert.strictEqual(succes, true);
        const code = document.getText();
        assert.ok(code.includes("const DOMPurify = require('dompurify');"));
        assert.ok(code.includes('const clean = DOMPurify.sanitize(comment);'));
        assert.ok(code.includes("document.getElementById('comments-panel').innerHTML = clean;"));
        fournisseur.dispose();
    });
});
