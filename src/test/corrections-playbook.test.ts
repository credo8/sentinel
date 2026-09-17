import * as assert from 'assert';
import { FournisseurActionsCode } from '../correction/FournisseurActionsCode';
import { Correction, creerVulnerabilite, Vulnerabilite } from '../types/Vulnerabilite';

function vulnPourRegle(idRegle: string): Vulnerabilite {
    return creerVulnerabilite({
        idRegle,
        nom: idRegle,
        categorie: 'test',
        severite: 'HAUTE',
        confidence: 90,
        fichier: 'test.js',
        ligne: 1,
        colonne: 0,
        message: 'test',
        descriptionDetaillee: 'test',
        impactSecurite: 'test',
        scenarioAttaque: 'test',
        contexteCode: 'test',
        codeVulnerable: 'test'
    });
}

suite('Corrections Playbook Entreprise', () => {
    const correctionBase: Correction = {
        description: 'correction',
        code: 'fallback',
        type: 'remplacement'
    };

    test('genere correction SQL contextuelle', () => {
        const fournisseur = new FournisseurActionsCode();
        const correction = (fournisseur as any).genererCorrectionContextuelle(
            vulnPourRegle('injection-sql'),
            correctionBase,
            'db.query(query, (err, result) => {'
        ) as Correction;
        assert.ok(correction.code.includes("db.query('SELECT * FROM users WHERE id = ?', [userId],"));
        fournisseur.dispose();
    });

    test('genere correction XSS contextuelle', () => {
        const fournisseur = new FournisseurActionsCode();
        const correction = (fournisseur as any).genererCorrectionContextuelle(
            vulnPourRegle('xss'),
            correctionBase,
            'element.innerHTML = userInput;'
        ) as Correction;
        assert.ok(correction.code.includes('textContent'));
        fournisseur.dispose();
    });

    test('genere correction Path contextuelle', () => {
        const fournisseur = new FournisseurActionsCode();
        const correction = (fournisseur as any).genererCorrectionContextuelle(
            vulnPourRegle('path-traversal'),
            correctionBase,
            "const filePath = '/var/logs/' + logFile;"
        ) as Correction;
        assert.ok(correction.code.includes("require('path').join"));
        fournisseur.dispose();
    });

    test('genere correction Command contextuelle', () => {
        const fournisseur = new FournisseurActionsCode();
        const correction = (fournisseur as any).genererCorrectionContextuelle(
            vulnPourRegle('command-injection'),
            correctionBase,
            'exec(`ping -c 4 ${host}`, (error, stdout) => {'
        ) as Correction;
        assert.ok(correction.code.toLowerCase().includes('execfile'));
        fournisseur.dispose();
    });

    test('genere correction SSRF contextuelle', () => {
        const fournisseur = new FournisseurActionsCode();
        const correction = (fournisseur as any).genererCorrectionContextuelle(
            vulnPourRegle('ssrf'),
            correctionBase,
            'const response = await axios.get(url);'
        ) as Correction;
        assert.ok(correction.code.includes('new URL'));
        fournisseur.dispose();
    });

    test('genere correction Prototype contextuelle', () => {
        const fournisseur = new FournisseurActionsCode();
        const correction = (fournisseur as any).genererCorrectionContextuelle(
            vulnPourRegle('prototype-pollution'),
            correctionBase,
            'Object.assign(config, req.body);'
        ) as Correction;
        assert.ok(correction.code.includes('blockedKeys'));
        fournisseur.dispose();
    });

    test('genere correction Crypto contextuelle', () => {
        const fournisseur = new FournisseurActionsCode();
        const correction = (fournisseur as any).genererCorrectionContextuelle(
            vulnPourRegle('crypto-faible'),
            correctionBase,
            "return crypto.createHash('md5').update(password).digest('hex');"
        ) as Correction;
        assert.ok(correction.code.includes("createHash('sha256')"));
        fournisseur.dispose();
    });

    test('genere correction Prompt IA contextuelle', () => {
        const fournisseur = new FournisseurActionsCode();
        const correction = (fournisseur as any).genererCorrectionContextuelle(
            vulnPourRegle('prompt-injection-ia'),
            correctionBase,
            "openai.responses.create({ model: 'gpt-4.1-mini', input: userMessage });"
        ) as Correction;
        assert.ok(correction.code.includes('sanitizePrompt'));
        fournisseur.dispose();
    });

    test('genere correction Prisma contextuelle', () => {
        const fournisseur = new FournisseurActionsCode();
        const correction = (fournisseur as any).genererCorrectionContextuelle(
            vulnPourRegle('prisma-raw-unsafe'),
            correctionBase,
            "prisma.$queryRawUnsafe(`SELECT * FROM users WHERE name LIKE '%${search}%'`)"
        ) as Correction;
        assert.ok(correction.code.includes('findMany'));
        fournisseur.dispose();
    });

    test('genere correction Mongo contextuelle', () => {
        const fournisseur = new FournisseurActionsCode();
        const correction = (fournisseur as any).genererCorrectionContextuelle(
            vulnPourRegle('mongo-nosql-injection'),
            correctionBase,
            'users.findOne(filter);'
        ) as Correction;
        assert.ok(correction.code.includes('safeFilter') || correction.code.includes('findOne({'));
        fournisseur.dispose();
    });

    test('genere correction Open Redirect contextuelle', () => {
        const fournisseur = new FournisseurActionsCode();
        const correction = (fournisseur as any).genererCorrectionContextuelle(
            vulnPourRegle('next-open-redirect'),
            correctionBase,
            'redirect(next);'
        ) as Correction;
        assert.ok(correction.code.includes('safeTarget'));
        fournisseur.dispose();
    });

    test('genere correction Nest Validation contextuelle', () => {
        const fournisseur = new FournisseurActionsCode();
        const correction = (fournisseur as any).genererCorrectionContextuelle(
            vulnPourRegle('nest-validation-manquante'),
            correctionBase,
            '@Body() dto: any'
        ) as Correction;
        assert.ok(correction.code.includes('ValidationPipe'));
        fournisseur.dispose();
    });
});

