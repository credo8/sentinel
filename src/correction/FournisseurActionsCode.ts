// src/correction/FournisseurActionsCode.ts
import * as vscode from 'vscode';
import { 
    Vulnerabilite, 
    Correction,
    Severite 
} from '../types/Vulnerabilite';
import { appliquerModifications, decalageLignes, genererModifications, Modification, OptionCorrection } from './TransformationsAST';

/**
 * Type d'action de code disponible
 */
type TypeActionCode = 
    | 'corriger_vulnerabilite' 
    | 'ignorer_vulnerabilite' 
    | 'apprendre_plus' 
    | 'appliquer_tous_corrections'
    | 'desactiver_regle';

/**
 * Configuration des actions de code
 */
interface ConfigurationActionsCode {
    correctionsAutomatiques: boolean;
    confirmationCorrection: boolean;
    appliquerTousCorrections: boolean;
    ignorerAvecCommentaire: boolean;
    formatCommentaire: string;
    backupAvantCorrection: boolean;
    assistanceEnv: boolean;
    ajouterEnvGitignore: boolean;
}

/**
 * Resultat d'une transformation de code
 */
export interface ResultatTransformation {
    succes: boolean;
    corrigees: number;
    codeOriginal: string;
    codeTransforme: string;
    modifications: Array<{
        ligne: number;
        colonne: number;
        ancienTexte: string;
        nouveauTexte: string;
    }>;
    erreurs: string[];
}

interface DonneesAssistanceEnv {
    nomEnv: string;
    valeur: string;
}

interface ResultatAssistanceEnv {
    envModifie: boolean;
    envDejaPresent: boolean;
    gitignoreModifie: boolean;
}

/**
 * Fournisseur d'actions de code (Quick Fixes) pour Sentinel
 * Propose et applique des corrections automatiques aux vulnerabilites
 */
export class FournisseurActionsCode implements vscode.CodeActionProvider {
    private vulnerabilitesParFichier: Map<string, Vulnerabilite[]> = new Map();
    private configuration: ConfigurationActionsCode;
    private abonnementConfiguration: vscode.Disposable | undefined;
    private historiqueCorrections: Array<{
        date: Date;
        fichier: string;
        vulnerabilite: string;
        action: string;
        succes: boolean;
    }> = [];

    // Expressions rgulires pour dtecter et transformer le code
    private regexTransformations = {
        // Injection SQL
        sqlConcatToParam: /(\w+)\.(query|execute|run)\((['"`])(.*?)\3\s*\+\s*(\w+)\)/g,
        sqlTemplateToParam: /(\w+)\.(query|execute|run)\(`(.*?\$\{.*?\}.*?)`\)/g,
        
        // XSS
        innerHTMLToTextContent: /(\w+)\.innerHTML\s*=\s*(\w+)/g,
        innerHTMLToSanitized: /(\w+)\.innerHTML\s*=\s*(\w+)/g,
        
        // Donnes sensibles
        hardcodedToEnv: /const\s+(\w+)\s*=\s*['"](.*?)['"]/g
    };

    constructor() {
        this.configuration = this.chargerConfiguration();
        
        // S'abonner aux changements de configuration
        this.abonnementConfiguration = vscode.workspace.onDidChangeConfiguration(e => {
            if (e.affectsConfiguration('sentinel.corrections')) {
                this.configuration = this.chargerConfiguration();
            }
        });
    }

    /**
     * Fournit les actions de code disponibles pour une plage donne
     */
    provideCodeActions(
        document: vscode.TextDocument,
        range: vscode.Range | vscode.Selection,
        context: vscode.CodeActionContext,
        token: vscode.CancellationToken
    ): vscode.CodeAction[] {
        const actions: vscode.CodeAction[] = [];
        
        // Vrifier si on a des vulnerabilites pour ce fichier
        const vulnerabilites = this.vulnerabilitesParFichier.get(document.uri.toString());
        if (!vulnerabilites || vulnerabilites.length === 0) {
            return actions;
        }

        // Trouver les vulnerabilites dans la plage selectionnee
        const vulnerabilitesDansPlage = this.trouverVulnerabilitesDansPlage(
            vulnerabilites, 
            range, 
            document
        );

        // Ajouter les actions pour chaque vulnerabilite
        for (const vuln of vulnerabilitesDansPlage) {
            const actionsVuln = this.creerActionsPourVulnerabilite(vuln, document, range);
            actions.push(...actionsVuln);
        }

        // Ajouter des actions globales si plusieurs vulnerabilites
        if (vulnerabilitesDansPlage.length > 1) {
            actions.push(...this.creerActionsGlobales(vulnerabilitesDansPlage, document));
        }

        // Ajouter des actions basées sur les diagnostics VSCode (fallback uniquement
        // si la vulnérabilité n'a pas déjà été trouvée via trouverVulnerabilitesDansPlage)
        const idVulnsDejaTrouves = new Set(
            vulnerabilitesDansPlage.map(v => `${v.idRegle}:${v.ligne}`)
        );
        for (const diagnostic of context.diagnostics) {
            if (diagnostic.source === 'Sentinel Security') {
                const idKey = `${diagnostic.code}:${diagnostic.range.start.line + 1}`;
                if (!idVulnsDejaTrouves.has(idKey)) {
                    const actionsDiagnostic = this.creerActionsPourDiagnostic(diagnostic, document);
                    actions.push(...actionsDiagnostic);
                }
            }
        }

        return actions;
    }

    /**
     * Dfinit les vulnerabilites pour un fichier
     */
    definirVulnerabilites(uri: vscode.Uri, vulnerabilites: Vulnerabilite[]): void {
        this.vulnerabilitesParFichier.set(uri.toString(), vulnerabilites);
    }

    /**
     * Efface les vulnerabilites pour un fichier
     */
    effacerVulnerabilites(uri: vscode.Uri): void {
        this.vulnerabilitesParFichier.delete(uri.toString());
    }

    /**
     * Obtient l'historique des corrections
     */
    obtenirHistoriqueCorrections(): Array<{
        date: Date;
        fichier: string;
        vulnerabilite: string;
        action: string;
        succes: boolean;
    }> {
        return [...this.historiqueCorrections];
    }

    /**
     * Nettoie l'historique des corrections
     */
    nettoyerHistorique(): void {
        this.historiqueCorrections = [];
    }

    /**
     * Applique une correction automatique
     */
    async appliquerCorrection(
        document: vscode.TextDocument,
        vulnerabilite: Vulnerabilite,
        correction: Correction | undefined,
        options?: { sansConfirmation?: boolean }
    ): Promise<boolean> {
        try {
            // Demander confirmation si configuré
            if (this.configuration.confirmationCorrection && !options?.sansConfirmation) {
                const reponse = await vscode.window.showWarningMessage(
                    `Corriger la vulnerabilite "${vulnerabilite.nom}" ?`,
                    'Corriger',
                    'Annuler',
                    'Voir les details'
                );
                
                if (reponse !== 'Corriger') {
                    if (reponse === 'Voir les details' && correction) {
                        this.afficherDetailsCorrection(vulnerabilite, correction);
                    }
                    return false;
                }
            }

            const code = document.getText();
            const modifications = this.preparerCorrection(code, vulnerabilite, vulnerabilite.ligne, correction);
            const edit = new vscode.WorkspaceEdit();
            for (const m of modifications) {
                edit.replace(
                    document.uri,
                    new vscode.Range(document.positionAt(m.debut), document.positionAt(m.fin)),
                    m.texte
                );
            }
            const succes = await vscode.workspace.applyEdit(edit);

            if (succes) {
                await this.proposerAssistanceEnv(document, vulnerabilite, code, modifications, options);

                // Enregistrer dans l'historique
                this.historiqueCorrections.push({
                    date: new Date(),
                    fichier: document.fileName,
                    vulnerabilite: vulnerabilite.nom,
                    action: 'correction_automatique',
                    succes: true
                });
                
                return true;
            } else {
                throw new Error('Echec de l\'application de la modification');
            }
            
        } catch (erreur) {
            console.error('Erreur correction automatique:', erreur);
            
            this.historiqueCorrections.push({
                date: new Date(),
                fichier: document.fileName,
                vulnerabilite: vulnerabilite.nom,
                action: 'correction_automatique',
                succes: false
            });
            
            vscode.window.showWarningMessage(
                `Sentinel : ${erreur instanceof Error ? erreur.message : 'Erreur inconnue'}`
            );
            
            return false;
        }
    }

    /**
     * Calcule les modifications d'une correction, ou lève une erreur expliquant le refus
     */
    private preparerCorrection(
        code: string,
        vulnerabilite: Vulnerabilite,
        ligne: number,
        correction?: Correction
    ): Modification[] {
        const texteLigne = code.split(/\r?\n/)[ligne - 1]?.trim() ?? '';
        const codeVulnerable = vulnerabilite.codeVulnerable?.trim() ?? '';
        if (!texteLigne || (!codeVulnerable.includes(texteLigne) && !texteLigne.includes(codeVulnerable.split(/\r?\n/)[0].trim()))) {
            throw new Error('le code a changé depuis la détection, relancez l\'analyse.');
        }

        const id = vulnerabilite.idRegle.toLowerCase();
        const modifications = genererModifications(id, code, ligne, correction && (
            id.includes('xss') ? this.determinerModeCorrectionXss(correction) : this.determinerModeCorrectionSecret(correction)
        ));
        if (!modifications) {
            throw new Error('pas de correction automatique fiable pour ce code, suivez les indications affichées.');
        }
        return modifications;
    }

    /**
     * Ignore une vulnerabilite avec un commentaire
     */
    async ignorerVulnerabilite(
        document: vscode.TextDocument,
        vulnerabilite: Vulnerabilite
    ): Promise<boolean> {
        try {
            // Demander la raison de l'ignorance
            const raison = await vscode.window.showInputBox({
                prompt: 'Raison pour ignorer cette vulnerabilite :',
                placeHolder: 'Ex: Faux positif, deja corrige ailleurs, etc.',
                validateInput: (text) => {
                    if (!text || text.trim().length < 5) {
                        return 'Veuillez fournir une raison valide (minimum 5 caractres)';
                    }
                    return null;
                }
            });
            
            if (!raison) {
                return false;
            }

            // Creer le commentaire
            const commentaire = this.formaterCommentaireIgnorance(vulnerabilite, raison);
            
            // Creer un WorkspaceEdit
            const edit = new vscode.WorkspaceEdit();
            
            // Ajouter le commentaire avant la ligne vulnrable
            const position = new vscode.Position(vulnerabilite.ligne - 1, 0);
            edit.insert(document.uri, position, commentaire + '\n');
            
            // Appliquer la modification
            const succes = await vscode.workspace.applyEdit(edit);
            
            if (succes) {
                this.historiqueCorrections.push({
                    date: new Date(),
                    fichier: document.fileName,
                    vulnerabilite: vulnerabilite.nom,
                    action: 'ignorer_avec_commentaire',
                    succes: true
                });
                
                vscode.window.showInformationMessage(
                    `Vulnérabilité "${vulnerabilite.nom}" ignore avec commentaire`
                );
                
                return true;
            }
            
            return false;
            
        } catch (erreur) {
            console.error('Erreur ignorance vulnerabilite:', erreur);
            return false;
        }
    }

    /**
     * Applique toutes les corrections disponibles dans un fichier
     */
    async appliquerToutesCorrections(
        document: vscode.TextDocument,
        options?: { sansConfirmation?: boolean }
    ): Promise<ResultatTransformation> {
        const resultat: ResultatTransformation = {
            succes: false,
            corrigees: 0,
            codeOriginal: document.getText(),
            codeTransforme: '',
            modifications: [],
            erreurs: []
        };
        
        try {
            const vulnerabilites = this.vulnerabilitesParFichier.get(document.uri.toString());
            if (!vulnerabilites || vulnerabilites.length === 0) {
                return resultat;
            }

            if (this.configuration.confirmationCorrection && !options?.sansConfirmation) {
                const confirmation = await vscode.window.showWarningMessage(
                    `Appliquer toutes les corrections (${vulnerabilites.length} vulnerabilites) ?`,
                    'Appliquer tout',
                    'Annuler',
                    'Voir la liste'
                );

                if (confirmation !== 'Appliquer tout') {
                    if (confirmation === 'Voir la liste') {
                        this.afficherListeCorrections(vulnerabilites);
                    }
                    return resultat;
                }
            }

            const vulnAvecCorrection = vulnerabilites
                .filter((v) => v.correction)
                .sort((a, b) => {
                    if (a.ligne !== b.ligne) {
                        return b.ligne - a.ligne;
                    }
                    return b.colonne - a.colonne;
                });

            let corrigees = 0;
            // Chaque correction part du code déjà corrigé : ni chevauchement ni garde déclarée deux fois
            let code = resultat.codeOriginal;
            const lignes = new Map(vulnAvecCorrection.map((v) => [v, v.ligne]));
            for (const vuln of vulnAvecCorrection) {
                try {
                    const ligne = lignes.get(vuln)!;
                    const modifications = this.preparerCorrection(code, vuln, ligne, vuln.correction);
                    for (const [autre, ligneAutre] of lignes) {
                        lignes.set(autre, ligneAutre + decalageLignes(code, modifications, ligneAutre));
                    }
                    resultat.modifications.push(...modifications.map((m) => ({
                        ligne,
                        colonne: m.debut - (code.lastIndexOf('\n', m.debut - 1) + 1),
                        ancienTexte: code.slice(m.debut, m.fin),
                        nouveauTexte: m.texte
                    })));
                    code = appliquerModifications(code, modifications);
                    corrigees++;
                } catch (erreur) {
                    resultat.erreurs.push(
                        `${vuln.nom} (ligne ${vuln.ligne}) : ${erreur instanceof Error ? erreur.message : 'Erreur inconnue'}`
                    );
                }
            }

            if (corrigees > 0) {
                const edit = new vscode.WorkspaceEdit();
                edit.replace(
                    document.uri,
                    new vscode.Range(document.positionAt(0), document.positionAt(resultat.codeOriginal.length)),
                    code
                );
                resultat.succes = await vscode.workspace.applyEdit(edit);
                resultat.codeTransforme = document.getText();
                if (resultat.succes) {
                    this.historiqueCorrections.push({
                        date: new Date(),
                        fichier: document.fileName,
                        vulnerabilite: 'multiple',
                        action: 'appliquer_toutes_corrections',
                        succes: true
                    });
                } else {
                    resultat.erreurs.push('Echec de l application des modifications groupes.');
                }
            }

            resultat.corrigees = resultat.succes ? corrigees : 0;
        } catch (erreur) {
            resultat.erreurs.push(
                `Erreur generale: ${erreur instanceof Error ? erreur.message : 'Erreur inconnue'}`
            );
        }
        
        return resultat;
    }

    /**
     * Trouve les vulnerabilites dans une plage donne
     */
    private trouverVulnerabilitesDansPlage(
        vulnerabilites: Vulnerabilite[],
        range: vscode.Range,
        document: vscode.TextDocument
    ): Vulnerabilite[] {
        const resultats: Vulnerabilite[] = [];

        for (const vuln of vulnerabilites) {
            const ligneVuln = vuln.ligne - 1; // Conversion index 0-based
            // Vérifier uniquement la ligne : quand le curseur est en position simple
            // (start.character == end.character), la vérification de colonne stricte
            // empêche toujours les actions d'apparaître si le curseur n'est pas
            // exactement sur la colonne de la vulnérabilité.
            if (ligneVuln >= range.start.line && ligneVuln <= range.end.line) {
                resultats.push(vuln);
            }
        }

        return resultats;
    }

    /**
     * Cree les actions pour une vulnerabilite specifique
     */
    private creerActionsPourVulnerabilite(
        vulnerabilite: Vulnerabilite,
        document: vscode.TextDocument,
        range: vscode.Range
    ): vscode.CodeAction[] {
        const actions: vscode.CodeAction[] = [];
        
        // Action: Corriger la vulnerabilite
        if (this.configuration.correctionsAutomatiques) {
            const correctionsDisponibles = this.obtenirCorrectionsDisponibles(vulnerabilite);
            for (const correction of correctionsDisponibles) {
                const actionCorrection = this.creerActionCorrection(vulnerabilite, document, correction);
                actions.push(actionCorrection);
            }
        }
        
        // Action: Ignorer la vulnerabilite
        if (this.configuration.ignorerAvecCommentaire) {
            const actionIgnorer = this.creerActionIgnorer(vulnerabilite, document);
            actions.push(actionIgnorer);
        }
        
        // Action: Apprendre plus
        if (vulnerabilite.ressources && vulnerabilite.ressources.length > 0) {
            const actionApprendre = this.creerActionApprendre(vulnerabilite);
            actions.push(actionApprendre);
        }
        
        // Action: Dsactiver cette regle
        const actionDesactiver = this.creerActionDesactiverRegle(vulnerabilite);
        actions.push(actionDesactiver);
        
        return actions;
    }

    /**
     * Cree des actions globales pour plusieurs vulnerabilites
     */
    private creerActionsGlobales(
        vulnerabilites: Vulnerabilite[],
        document: vscode.TextDocument
    ): vscode.CodeAction[] {
        const actions: vscode.CodeAction[] = [];

        // Toujours proposer "Appliquer toutes les corrections" dès qu'au moins 2 vulns
        // ont une correction disponible — la config appliquerTousCorrections contrôle
        // uniquement la confirmation avant application (pas la visibilité de l'action).
        const avecCorrections = vulnerabilites.filter(v => v.correction);
        if (avecCorrections.length >= 2) {
            const actionToutesCorrections = new vscode.CodeAction(
                `Sentinel: Appliquer toutes les corrections (${avecCorrections.length})`,
                vscode.CodeActionKind.QuickFix
            );

            actionToutesCorrections.command = {
                title: 'Appliquer toutes les corrections',
                command: 'sentinel.appliquerToutesCorrections',
                arguments: [document]
            };

            actionToutesCorrections.isPreferred = false;
            actions.push(actionToutesCorrections);
        }

        return actions;
    }

    /**
     * Cree des actions basees sur un diagnostic VSCode.
     * Retrouve la vulnerabilite correspondante pour fournir des actions réelles.
     */
    private creerActionsPourDiagnostic(
        diagnostic: vscode.Diagnostic,
        document: vscode.TextDocument
    ): vscode.CodeAction[] {
        const vulnerabilites = this.vulnerabilitesParFichier.get(document.uri.toString());
        if (!vulnerabilites) {
            return [];
        }

        // Retrouver la vulnérabilité correspondant à ce diagnostic par idRegle + ligne
        const vuln = vulnerabilites.find(v =>
            v.idRegle === diagnostic.code &&
            v.ligne - 1 === diagnostic.range.start.line
        );

        if (!vuln) {
            return [];
        }

        return this.creerActionsPourVulnerabilite(vuln, document, diagnostic.range);
    }

    /**
     * Cree une action de correction
     */
    private creerActionCorrection(
        vulnerabilite: Vulnerabilite,
        document: vscode.TextDocument,
        correction: Correction
    ): vscode.CodeAction {
        const titre = `Corriger: ${correction.description}`;
        const action = new vscode.CodeAction(titre, vscode.CodeActionKind.QuickFix);
        
        // Dfinir la commande pour appliquer la correction
        action.command = {
            title: 'Corriger la vulnerabilite',
            command: 'sentinel.corrigerVulnerabilite',
            arguments: [vulnerabilite, correction]
        };
        
        // Marquer comme preferee si c'est une correction simple
        action.isPreferred = vulnerabilite.severite === 'CRITIQUE' || vulnerabilite.severite === 'HAUTE';
        
        // Ajouter des mtadonnees
        action.diagnostics = [this.creerDiagnosticPourVulnerabilite(vulnerabilite, document)];
        
        return action;
    }

    private obtenirCorrectionsDisponibles(vulnerabilite: Vulnerabilite): Correction[] {
        const corrections: Correction[] = [];
        if (vulnerabilite.correction) {
            corrections.push(vulnerabilite.correction);
        }
        if (vulnerabilite.correctionsAlternatives && vulnerabilite.correctionsAlternatives.length > 0) {
            corrections.push(...vulnerabilite.correctionsAlternatives);
        }

        const id = vulnerabilite.idRegle.toLowerCase();
        if (id.includes('xss')) {
            corrections.push(...this.genererCorrectionsAlternativesXss(vulnerabilite));
        }
        if (id.includes('secrets-hardcodes') || (id.startsWith('semgrep-') && /secret|apikey|api_key|token|password/.test(id))) {
            corrections.push(...this.genererCorrectionsAlternativesSecrets(vulnerabilite));
        }

        const vues = new Set<string>();
        return corrections.filter((correction) => {
            const cle = `${correction.description}::${correction.code}`;
            if (vues.has(cle)) {
                return false;
            }
            vues.add(cle);
            return true;
        });
    }

    private genererCorrectionsAlternativesXss(_vulnerabilite: Vulnerabilite): Correction[] {
        return [
            {
                description: 'XSS Option 1: remplacer par textContent (sans HTML)',
                code: 'element.textContent = contenu;',
                type: 'remplacement'
            },
            {
                description: 'XSS Option 2: conserver HTML mais echapper avec escapeHtml',
                code: [
                    'function escapeHtml(str) {',
                    "  if (!str) return '';",
                    '  return str',
                    "    .replace(/&/g, '&amp;')",
                    "    .replace(/</g, '&lt;')",
                    "    .replace(/>/g, '&gt;')",
                    "    .replace(/\"/g, '&quot;')",
                    "    .replace(/'/g, '&#39;');",
                    '}',
                    '',
                    'function render(comment) {',
                    '  element.innerHTML = escapeHtml(comment);',
                    '}'
                ].join('\n'),
                type: 'remplacement'
            },
            {
                description: 'XSS Option 3: HTML riche avec DOMPurify',
                code: [
                    "const DOMPurify = require('dompurify');",
                    '',
                    'function render(comment) {',
                    '  const clean = DOMPurify.sanitize(comment);',
                    '  element.innerHTML = clean;',
                    '}'
                ].join('\n'),
                type: 'remplacement'
            }
        ];
    }

    private genererCorrectionsAlternativesSecrets(vulnerabilite: Vulnerabilite): Correction[] {
        const nomVariable = this.extraireNomVariableDepuisCode(vulnerabilite.codeVulnerable)
            || this.extraireNomVariableDepuisMessage(vulnerabilite.message)
            || 'SECRET_VALUE';
        const nomEnv = this.formaterNomEnv(nomVariable);

        return [
            {
                description: 'Secret Option 1: variable d environnement + verification',
                code: [
                    `const ${nomVariable} = process.env.${nomEnv};`,
                    '',
                    `if (!${nomVariable}) {`,
                    `  console.error('ERREUR: ${nomEnv} non definie');`,
                    '  process.exit(1);',
                    '}'
                ].join('\n'),
                type: 'remplacement'
            },
            {
                description: 'Secret Option 2: gestionnaire de secrets production',
                code: `const ${nomVariable} = await secretManager.getSecret('${nomEnv.toLowerCase()}');`,
                type: 'remplacement'
            }
        ];
    }

    /**
     * Cree une action d'ignorance
     */
    private creerActionIgnorer(
        vulnerabilite: Vulnerabilite,
        document: vscode.TextDocument
    ): vscode.CodeAction {
        const action = new vscode.CodeAction(
            'Ignorer cette vulnerabilite',
            vscode.CodeActionKind.QuickFix
        );
        
        action.command = {
            title: 'Ignorer la vulnerabilite',
            command: 'sentinel.ignorerVulnerabilite',
            arguments: [document, vulnerabilite]
        };
        
        action.isPreferred = false;
        
        return action;
    }

    /**
     * Cree une action d'apprentissage
     */
    private creerActionApprendre(vulnerabilite: Vulnerabilite): vscode.CodeAction {
        const action = new vscode.CodeAction(
            'En savoir plus sur cette vulnerabilite',
            vscode.CodeActionKind.Empty
        );
        
        // Ouvrir la premire ressource
        if (vulnerabilite.ressources && vulnerabilite.ressources.length > 0) {
            action.command = {
                title: 'Ouvrir la documentation',
                command: 'vscode.open',
                arguments: [vscode.Uri.parse(vulnerabilite.ressources[0].url)]
            };
        }
        
        return action;
    }

    /**
     * Cree une action pour dsactiver une regle
     */
    private creerActionDesactiverRegle(vulnerabilite: Vulnerabilite): vscode.CodeAction {
        const action = new vscode.CodeAction(
            'Dsactiver la regle ' + vulnerabilite.idRegle,
            vscode.CodeActionKind.Empty
        );
        
        action.command = {
            title: 'Dsactiver la regle',
            command: 'sentinel.desactiverRegle',
            arguments: [vulnerabilite.idRegle]
        };
        
        return action;
    }

    /**
     * Cree un diagnostic VSCode pour une vulnerabilite
     */
    private creerDiagnosticPourVulnerabilite(
        vulnerabilite: Vulnerabilite,
        document: vscode.TextDocument
    ): vscode.Diagnostic {
        const range = this.calculerPlageCorrection(document, vulnerabilite);
        const severity = this.convertirSeveriteVSCode(vulnerabilite.severite);
        
        const diagnostic = new vscode.Diagnostic(range, vulnerabilite.message, severity);
        diagnostic.source = 'Sentinel Security';
        diagnostic.code = vulnerabilite.idRegle;
        
        return diagnostic;
    }

    /**
     * Calcule la plage pour une correction
     */
    private calculerPlageCorrection(
        document: vscode.TextDocument,
        vulnerabilite: Vulnerabilite
    ): vscode.Range {
        const ligneDebut = Math.max(0, Math.min(document.lineCount - 1, vulnerabilite.ligne - 1));
        const ligneFin = Math.max(
            ligneDebut,
            Math.min(document.lineCount - 1, (vulnerabilite.endLigne ?? vulnerabilite.ligne) - 1)
        );
        const texteLigneDebut = document.lineAt(ligneDebut).text;
        const texteLigneFin = document.lineAt(ligneFin).text;

        let colonneDebut = Math.max(0, vulnerabilite.colonne ?? 0);
        let colonneFin = vulnerabilite.endColonne ?? (colonneDebut + 1);

        colonneDebut = Math.min(colonneDebut, texteLigneDebut.length);
        const limiteFin = ligneDebut === ligneFin ? texteLigneDebut.length : texteLigneFin.length;
        colonneFin = Math.max(colonneDebut + 1, Math.min(colonneFin, limiteFin));

        const pattern = vulnerabilite.codeVulnerable?.trim();
        if (pattern && pattern.length > 0) {
            if (pattern.length <= texteLigneDebut.length) {
                const indexPattern = texteLigneDebut.indexOf(pattern);
                if (indexPattern >= 0) {
                    return new vscode.Range(
                        new vscode.Position(ligneDebut, indexPattern),
                        new vscode.Position(ligneDebut, indexPattern + pattern.length)
                    );
                }
            }

            if (ligneFin > ligneDebut) {
                const bloc = document.getText(new vscode.Range(
                    new vscode.Position(ligneDebut, 0),
                    new vscode.Position(ligneFin, texteLigneFin.length)
                ));
                const indexBloc = bloc.indexOf(pattern);
                if (indexBloc >= 0) {
                    const start = document.positionAt(document.offsetAt(new vscode.Position(ligneDebut, 0)) + indexBloc);
                    const end = document.positionAt(document.offsetAt(start) + pattern.length);
                    return new vscode.Range(start, end);
                }
            }
        }

        if (colonneDebut === colonneFin && texteLigneDebut.length > colonneDebut) {
            colonneFin = colonneDebut + 1;
        }

        return new vscode.Range(
            new vscode.Position(ligneDebut, colonneDebut),
            new vscode.Position(ligneFin, colonneFin)
        );
    }

    private determinerModeCorrectionXss(correction: Correction): OptionCorrection {
        const corpus = `${correction.description}\n${correction.code}`.toLowerCase();
        if (corpus.includes('dompurify')) {
            return 'dompurify';
        }
        if (corpus.includes('escapehtml') || corpus.includes('html autorise')) {
            return 'escape-html';
        }
        return 'textcontent';
    }

    private determinerModeCorrectionSecret(correction: Correction): OptionCorrection {
        const corpus = `${correction.description}\n${correction.code}`.toLowerCase();
        if (corpus.includes('secretmanager') || corpus.includes('key vault') || corpus.includes('vault')) {
            return 'secret-manager';
        }
        return 'env';
    }

    private extraireNomVariableDepuisCode(code: string): string | null {
        const match = code.match(/(?:const|let|var)\s+([A-Za-z_$][\w$]*)/);
        if (match?.[1]) {
            return match[1];
        }
        const proprieteQuotee = code.match(/['"]([^'"]+)['"]\s*:/);
        if (proprieteQuotee?.[1]) {
            return proprieteQuotee[1];
        }
        const proprieteSimple = code.match(/\b([A-Za-z_$][\w$]*)\s*:/);
        if (proprieteSimple?.[1]) {
            return proprieteSimple[1];
        }
        const assignationMembre = code.match(/(?:\.([A-Za-z_$][\w$]*)|\[['"]([^'"]+)['"]\])\s*=/);
        if (assignationMembre?.[1] || assignationMembre?.[2]) {
            return assignationMembre[1] || assignationMembre[2];
        }
        return null;
    }

    private extraireNomVariableDepuisMessage(message: string): string | null {
        const entreGuillemets = message.match(/"([A-Za-z_$][\w$]*)"/);
        if (entreGuillemets?.[1]) {
            return entreGuillemets[1];
        }
        const variableMention = message.match(/\b([A-Z][A-Z0-9_]{4,}|[a-z][\w$]*(?:Key|Token|Secret|Password))\b/);
        if (variableMention?.[1]) {
            return variableMention[1];
        }
        return null;
    }

    private formaterNomEnv(nomVariable: string): string {
        return nomVariable
            .replace(/([a-z0-9])([A-Z])/g, '$1_$2')
            .replace(/[^A-Za-z0-9]+/g, '_')
            .replace(/^_+|_+$/g, '')
            .toUpperCase();
    }

    private async proposerAssistanceEnv(
        document: vscode.TextDocument,
        vulnerabilite: Vulnerabilite,
        code: string,
        modifications: Modification[],
        options?: { sansConfirmation?: boolean }
    ): Promise<void> {
        if (!this.configuration.assistanceEnv || options?.sansConfirmation) {
            return;
        }

        const donnees = this.extraireDonneesAssistanceEnv(vulnerabilite, code, modifications);
        if (!donnees) {
            return;
        }

        const dossierWorkspace = this.obtenirDossierWorkspace(document);
        if (!dossierWorkspace) {
            vscode.window.showInformationMessage(
                `Sentinel: ajoutez manuellement ${donnees.nomEnv}=<valeur> dans votre fichier .env`
            );
            return;
        }

        const reponse = await vscode.window.showWarningMessage(
            `Ajouter ${donnees.nomEnv} au fichier .env local et verifier .gitignore ?`,
            { modal: true },
            'Ajouter a .env',
            'Ignorer'
        );

        if (reponse !== 'Ajouter a .env') {
            return;
        }

        try {
            const resultat = await this.appliquerAssistanceEnv(dossierWorkspace.uri, donnees);
            if (resultat.envDejaPresent) {
                vscode.window.showInformationMessage(
                    `Sentinel: ${donnees.nomEnv} existe deja dans .env, valeur conservee.`
                );
                return;
            }

            const detailsGitignore = resultat.gitignoreModifie ? ' .env ajoute a .gitignore.' : '';
            vscode.window.showInformationMessage(
                `Sentinel: ${donnees.nomEnv} ajoute a .env.${detailsGitignore}`
            );
        } catch (erreur) {
            vscode.window.showWarningMessage(
                `Sentinel: assistance .env impossible - ${erreur instanceof Error ? erreur.message : 'erreur inconnue'}`
            );
        }
    }

    private extraireDonneesAssistanceEnv(
        vulnerabilite: Vulnerabilite,
        code: string,
        modifications: Modification[]
    ): DonneesAssistanceEnv | null {
        const id = vulnerabilite.idRegle.toLowerCase();
        const estSecret = id.includes('secrets-hardcodes')
            || (id.startsWith('semgrep-') && /secret|apikey|api_key|token|password/.test(id));
        if (!estSecret) {
            return null;
        }

        const remplacement = modifications.find((m) => m.texte.startsWith('process.env.'));
        return remplacement
            ? {
                nomEnv: remplacement.texte.slice('process.env.'.length),
                valeur: code.slice(remplacement.debut + 1, remplacement.fin - 1)
            }
            : null;
    }

    private obtenirDossierWorkspace(document: vscode.TextDocument): vscode.WorkspaceFolder | undefined {
        if (document.uri.scheme === 'file') {
            const dossier = vscode.workspace.getWorkspaceFolder(document.uri);
            if (dossier) {
                return dossier;
            }
        }
        return vscode.workspace.workspaceFolders?.[0];
    }

    private async appliquerAssistanceEnv(
        racineWorkspace: vscode.Uri,
        donnees: DonneesAssistanceEnv
    ): Promise<ResultatAssistanceEnv> {
        const gitignoreModifie = this.configuration.ajouterEnvGitignore
            ? await this.garantirEnvDansGitignore(racineWorkspace)
            : false;
        const resultatEnv = await this.ajouterSecretDansEnv(racineWorkspace, donnees);

        return {
            gitignoreModifie,
            envModifie: resultatEnv.modifie,
            envDejaPresent: resultatEnv.dejaPresent
        };
    }

    private async garantirEnvDansGitignore(racineWorkspace: vscode.Uri): Promise<boolean> {
        const uriGitignore = vscode.Uri.joinPath(racineWorkspace, '.gitignore');
        const contenuActuel = await this.lireFichierTexte(uriGitignore);
        const contenu = contenuActuel ?? '';

        if (/^\.env\s*$/m.test(contenu)) {
            return false;
        }

        const eol = this.detecterFinLigne(contenu);
        const prochainContenu = this.ajouterLigneFinFichier(contenu, '.env', eol);
        await this.ecrireFichierTexte(uriGitignore, prochainContenu);
        return true;
    }

    private async ajouterSecretDansEnv(
        racineWorkspace: vscode.Uri,
        donnees: DonneesAssistanceEnv
    ): Promise<{ modifie: boolean; dejaPresent: boolean }> {
        const uriEnv = vscode.Uri.joinPath(racineWorkspace, '.env');
        const contenuActuel = await this.lireFichierTexte(uriEnv);
        const contenu = contenuActuel ?? '';
        const regexVariable = new RegExp(`^(?:export\\s+)?${this.echapperRegex(donnees.nomEnv)}\\s*=`, 'm');

        if (regexVariable.test(contenu)) {
            return { modifie: false, dejaPresent: true };
        }

        const eol = this.detecterFinLigne(contenu);
        const ligne = `${donnees.nomEnv}=${this.formaterValeurEnv(donnees.valeur)}`;
        const prochainContenu = this.ajouterLigneFinFichier(contenu, ligne, eol);
        await this.ecrireFichierTexte(uriEnv, prochainContenu);
        return { modifie: true, dejaPresent: false };
    }

    private async lireFichierTexte(uri: vscode.Uri): Promise<string | null> {
        try {
            const contenu = await vscode.workspace.fs.readFile(uri);
            return Buffer.from(contenu).toString('utf8');
        } catch {
            return null;
        }
    }

    private async ecrireFichierTexte(uri: vscode.Uri, contenu: string): Promise<void> {
        await vscode.workspace.fs.writeFile(uri, Buffer.from(contenu, 'utf8'));
    }

    private ajouterLigneFinFichier(contenu: string, ligne: string, eol: string): string {
        if (!contenu || contenu.length === 0) {
            return `${ligne}${eol}`;
        }

        const separateur = contenu.endsWith('\n') ? '' : eol;
        return `${contenu}${separateur}${ligne}${eol}`;
    }

    private detecterFinLigne(contenu: string): string {
        return contenu.includes('\r\n') ? '\r\n' : '\n';
    }

    private formaterValeurEnv(valeur: string): string {
        if (/^[A-Za-z0-9_./+=:@-]+$/.test(valeur)) {
            return valeur;
        }

        return `"${valeur
            .replace(/\\/g, '\\\\')
            .replace(/"/g, '\\"')
            .replace(/\r/g, '\\r')
            .replace(/\n/g, '\\n')}"`;
    }

    private echapperRegex(valeur: string): string {
        return valeur.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
    }

    /**
     * Formate un commentaire d'ignorance
     */
    private formaterCommentaireIgnorance(
        vulnerabilite: Vulnerabilite,
        raison: string
    ): string {
        const format = this.configuration.formatCommentaire;
        
        return format
            .replace('{id}', vulnerabilite.idRegle)
            .replace('{nom}', vulnerabilite.nom)
            .replace('{raison}', raison)
            .replace('{date}', new Date().toISOString().split('T')[0])
            .replace('{auteur}', 'Sentinel');
    }

    /**
     * Convertit la severite Sentinel en severite VSCode
     */
    private convertirSeveriteVSCode(severite: Severite): vscode.DiagnosticSeverity {
        switch (severite) {
            case 'CRITIQUE': return vscode.DiagnosticSeverity.Error;
            case 'HAUTE': return vscode.DiagnosticSeverity.Warning;
            case 'MOYENNE': return vscode.DiagnosticSeverity.Information;
            case 'BASSE': return vscode.DiagnosticSeverity.Hint;
            default: return vscode.DiagnosticSeverity.Warning;
        }
    }

    /**
     * Affiche les details d'une correction
     */
    private afficherDetailsCorrection(vulnerabilite: Vulnerabilite, correction: Correction): void {
        const message = `### ${vulnerabilite.nom}\n\n` +
                       `**Vulnérabilité:** ${vulnerabilite.message}\n\n` +
                       `**Correction propose:** ${correction.description}\n\n` +
                       `**Code de correction:**\n` +
                       '```javascript\n' +
                       `${correction.code}\n` +
                       '```';
        
        vscode.window.showInformationMessage(message, { modal: true });
    }

    /**
     * Affiche la liste des corrections disponibles
     */
    private afficherListeCorrections(vulnerabilites: Vulnerabilite[]): void {
        const items = vulnerabilites
            .filter(v => v.correction)
            .map(v => ({
                label: `${v.severite}: ${v.nom}`,
                description: v.correction!.description,
                detail: v.message,
                vulnerabilite: v
            }));
        
        vscode.window.showQuickPick(items, {
            placeHolder: 'Selectionnez une vulnerabilite pour voir les details'
        }).then(selection => {
            if (selection && selection.vulnerabilite.correction) {
                this.afficherDetailsCorrection(selection.vulnerabilite, selection.vulnerabilite.correction);
            }
        });
    }

    /**
     * Charge la configuration depuis VSCode
     */
    private chargerConfiguration(): ConfigurationActionsCode {
        const config = vscode.workspace.getConfiguration('sentinel.corrections');
        
        return {
            correctionsAutomatiques: config.get('correctionsAutomatiques', true),
            confirmationCorrection: config.get('confirmationCorrection', true),
            appliquerTousCorrections: config.get('appliquerTousCorrections', false),
            ignorerAvecCommentaire: config.get('ignorerAvecCommentaire', true),
            formatCommentaire: config.get('formatCommentaire', '// sentinel-ignore: {id} - {raison} ({date})'),
            backupAvantCorrection: config.get('backupAvantCorrection', true),
            assistanceEnv: config.get('assistanceEnv', true),
            ajouterEnvGitignore: config.get('ajouterEnvGitignore', true)
        };
    }

    /**
     * Nettoie les ressources
     */
    dispose(): void {
        this.vulnerabilitesParFichier.clear();
        this.historiqueCorrections = [];
        
        if (this.abonnementConfiguration) {
            this.abonnementConfiguration.dispose();
        }
    }
}

