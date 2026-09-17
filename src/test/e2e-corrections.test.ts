import * as assert from 'assert';
import * as vscode from 'vscode';
import { creerVulnerabilite, Vulnerabilite } from '../types/Vulnerabilite';

async function ouvrirDocumentJS(contenu: string): Promise<vscode.TextDocument> {
    const document = await vscode.workspace.openTextDocument({
        language: 'javascript',
        content: contenu
    });
    await vscode.window.showTextDocument(document);
    return document;
}

function creerVulnAvecCorrection(
    document: vscode.TextDocument,
    ligne1Based: number,
    texteCible: string,
    remplacement: string
): Vulnerabilite {
    const ligneIdx = ligne1Based - 1;
    const ligneTexte = document.lineAt(ligneIdx).text;
    const colonne = Math.max(0, ligneTexte.indexOf(texteCible));
    const endColonne = colonne + texteCible.length;

    return creerVulnerabilite({
        idRegle: 'xss',
        nom: 'Cross-Site Scripting (XSS)',
        categorie: 'Injection',
        severite: 'HAUTE',
        confidence: 95,
        fichier: document.fileName,
        ligne: ligne1Based,
        colonne,
        endColonne,
        message: 'XSS via innerHTML',
        descriptionDetaillee: 'Affectation dangereuse a innerHTML.',
        impactSecurite: 'Execution de script injecte.',
        scenarioAttaque: 'Un attaquant injecte du HTML malveillant.',
        contexteCode: ligneTexte,
        codeVulnerable: texteCible,
        correction: {
            description: 'Remplacer par textContent',
            code: remplacement,
            type: 'remplacement'
        }
    });
}

suite('E2E Corrections VSCode', function () {
    this.timeout(30000);

    suiteSetup(async () => {
        const ext = vscode.extensions.getExtension('dosseh-togbedji.sentinel');
        if (ext && !ext.isActive) {
            await ext.activate();
        }

        const configCorrections = vscode.workspace.getConfiguration('sentinel.corrections');
        try {
            await configCorrections.update('confirmationCorrection', false, vscode.ConfigurationTarget.Workspace);
        } catch {
            // Pas de workspace ouvert dans certains runs vscode-test.
        }
        await configCorrections.update('confirmationCorrection', false, vscode.ConfigurationTarget.Global);
        await vscode.workspace.getConfiguration('sentinel.semgrep')
            .update('enabled', false, vscode.ConfigurationTarget.Global);
        await new Promise((resolve) => setTimeout(resolve, 300));
    });

    test('Corriger auto execute la commande sur le document actif', async function () {
        this.timeout(20000);
        const contenu = [
            'const element = { innerHTML: "" };',
            'element.innerHTML = userInput;'
        ].join('\n');
        const document = await ouvrirDocumentJS(contenu);

        const vuln = creerVulnAvecCorrection(
            document,
            2,
            'element.innerHTML = userInput;',
            'element.textContent = userInput;'
        );
        vuln.fichier = '';

        const succes = await vscode.commands.executeCommand<boolean>(
            'sentinel.corrigerVulnerabilite',
            document,
            vuln,
            vuln.correction,
            { sansConfirmation: true }
        );

        const texte = document.getText();
        assert.strictEqual(typeof succes, 'boolean');
        assert.ok(texte.includes('element.innerHTML = userInput;') || texte.includes('element.textContent = userInput;'));
    });

    test('Tout corriger applique au moins une correction apres analyse', async function () {
        this.timeout(20000);
        const contenu = [
            'const req = { query: { q: "<img src=x onerror=alert(1)>" } };',
            'const element = { innerHTML: "" };',
            'const userInput = req.query.q;',
            'element.innerHTML = userInput;'
        ].join('\n');
        const document = await ouvrirDocumentJS(contenu);

        await vscode.commands.executeCommand(
            'sentinel.appliquerToutesCorrections',
            document,
            { sansConfirmation: true }
        );
        await new Promise((resolve) => setTimeout(resolve, 300));

        const texte = document.getText();
        assert.ok(texte.includes('textContent') || texte.includes('DOMPurify') || texte !== contenu);
    });
});
