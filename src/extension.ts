import * as vscode from 'vscode';
import { AnalyseurPrincipal } from './analyseur/AnalyseurPrincipal';
import { GestionnaireDiagnostics } from './interface/GestionnaireDiagnostics';
import { FournisseurHover } from './interface/FournisseurHover';
import { FournisseurActionsCode, ResultatTransformation } from './correction/FournisseurActionsCode';
import { PanneauSecurite } from './interface/PanneauSecurite';
import { ClientSemgrep } from './integration/ClientSemgrep';
import { GestionnaireRegles } from './analyseur/GestionnaireRegles';
import { minimatch } from 'minimatch';
import { filtrerIgnorees, Vulnerabilite } from './types/Vulnerabilite';

let analyseurPrincipal: AnalyseurPrincipal | undefined;
let gestionnaireDiagnostics: GestionnaireDiagnostics | undefined;
let fournisseurHover: FournisseurHover | undefined;
let fournisseurActionsCode: FournisseurActionsCode | undefined;
let panneauSecurite: PanneauSecurite | undefined;
let clientSemgrep: ClientSemgrep | undefined;
let gestionnaireRegles: GestionnaireRegles | undefined;
let canalDiagnostic: vscode.OutputChannel | undefined;
let contexteExtension: vscode.ExtensionContext | undefined;

let abonnementAnalyseAuto: vscode.Disposable | undefined;
let delaiAnalyse: NodeJS.Timeout | undefined;
let analyseProjetEnCours = false;
const fichiersDejaAnalyses = new Set<string>();

function normaliserUri(uri: vscode.Uri): string {
    return uri.with({ path: uri.path.toLowerCase() }).toString();
}
const derniereNotificationParFichier = new Map<string, {
    total: number;
    critiques: number;
    hautes: number;
    timestamp: number;
}>();

type OptionsAnalyseDocument = {
    source?: 'auto' | 'manual';
    forcerSemgrep?: boolean;
};

export function activate(context: vscode.ExtensionContext): void {
    console.log('Extension Sentinel activée - Developpé par DOSSEH Credel & TOGBEDJI Jude');
    contexteExtension = context;

    initialiserComposants(context);
    enregistrerCommandes(context);
    enregistrerFournisseurs(context);
    configurerAnalyseAutomatique();
    configurerObservateursFichiers(context);
    canalDiagnostic = vscode.window.createOutputChannel('Sentinel Diagnostic');
    context.subscriptions.push(canalDiagnostic);

    const statusBarItem = vscode.window.createStatusBarItem(vscode.StatusBarAlignment.Right, 100);
    statusBarItem.text = '$(shield) Sentinel';
    statusBarItem.tooltip = 'Analyseur de securité Sentinel - Pret';
    statusBarItem.command = 'sentinel.afficherPanneauSecurite';
    statusBarItem.show();
    context.subscriptions.push(statusBarItem);

    vscode.window.showInformationMessage('Sentinel - Analyseur de securité activé.');

    panneauSecurite?.setRafraichirCallback(async () => {
        await analyserSelonContexte();
        panneauSecurite?.rafraichir();
    });

   
    setTimeout(() => {
        analyserSelonContexte()
            .catch((erreur) => {
                console.error('Analyse initiale impossible:', erreur);
            })
            .finally(() => {
                panneauSecurite?.marquerAnalyseInitialeTerminee();
                panneauSecurite?.rafraichir();
            });
    }, 1500);
}

function initialiserComposants(context: vscode.ExtensionContext): void {
    gestionnaireRegles = new GestionnaireRegles();
    analyseurPrincipal = new AnalyseurPrincipal(gestionnaireRegles);
    gestionnaireDiagnostics = new GestionnaireDiagnostics();
    fournisseurHover = new FournisseurHover();
    fournisseurActionsCode = new FournisseurActionsCode();
    panneauSecurite = new PanneauSecurite(context);
    clientSemgrep = new ClientSemgrep();
}

function enregistrerCommandes(context: vscode.ExtensionContext): void {
    const commandes = [
        vscode.commands.registerCommand('sentinel.afficherPanneauSecurite', afficherPanneauSecurite),
        vscode.commands.registerCommand('sentinel.analyserProjet', analyserProjetComplet),
        vscode.commands.registerCommand('sentinel.activerAnalyseAuto', activerAnalyseAutomatique),
        vscode.commands.registerCommand('sentinel.desactiverAnalyseAuto', desactiverAnalyseAutomatique),
        vscode.commands.registerCommand('sentinel.corrigerVulnerabilite', corrigerVulnerabilite),
        vscode.commands.registerCommand('sentinel.ignorerVulnerabilite', ignorerVulnerabilite),
        vscode.commands.registerCommand('sentinel.analyserFichierActif', analyserFichierActif),
        vscode.commands.registerCommand('sentinel.analyserFichierActifAvecSemgrep', analyserFichierActifAvecSemgrep),
        vscode.commands.registerCommand('sentinel.exporterRapport', exporterRapportSecurite),
        vscode.commands.registerCommand('sentinel.reinitialiserDiagnostics', reinitialiserDiagnostics),
        vscode.commands.registerCommand('sentinel.appliquerToutesCorrections', appliquerToutesCorrections),
        vscode.commands.registerCommand('sentinel.desactiverRegle', desactiverRegle),
        vscode.commands.registerCommand('sentinel.diagnosticPipelineFichierActif', diagnosticPipelineFichierActif)
    ];

    commandes.forEach(commande => context.subscriptions.push(commande));
}

function enregistrerFournisseurs(context: vscode.ExtensionContext): void {
    if (!fournisseurHover || !fournisseurActionsCode) {
        return;
    }

    const selector: vscode.DocumentSelector = [
        { language: 'javascript', scheme: 'file' },
        { language: 'typescript', scheme: 'file' },
        { language: 'javascriptreact', scheme: 'file' },
        { language: 'typescriptreact', scheme: 'file' }
    ];

    context.subscriptions.push(
        vscode.window.registerWebviewViewProvider('sentinel.panneauSecurite', panneauSecurite!),
        vscode.languages.registerHoverProvider(selector, fournisseurHover),
        vscode.languages.registerCodeActionsProvider(selector, fournisseurActionsCode, {
            providedCodeActionKinds: [vscode.CodeActionKind.QuickFix]
        })
    );
}

function configurerAnalyseAutomatique(): void {
    const configuration = vscode.workspace.getConfiguration('sentinel');
    const activationAuto = configuration.get<boolean>('activationAutomatique', true);

    if (activationAuto) {
        activerAnalyseAutomatique(true); 
    }
}

/** Écrit dans le projet ouvert, jamais dans les réglages personnels ; sans projet, le choix vaut pour la session */
async function enregistrerReglage(cle: string, valeur: unknown): Promise<void> {
    if (vscode.workspace.workspaceFolders?.length) {
        await vscode.workspace.getConfiguration('sentinel').update(cle, valeur, vscode.ConfigurationTarget.Workspace);
    }
}

function activerAnalyseAutomatique(silencieux = false): void {
    if (abonnementAnalyseAuto) {
        if (!silencieux) {
            vscode.window.showInformationMessage('Sentinel: Analyse automatique dejà activée');
        }
        return;
    }

    abonnementAnalyseAuto = vscode.workspace.onDidChangeTextDocument(evenement => {
        if (analyseProjetEnCours) {
            return;
        }
        if (delaiAnalyse) {
            clearTimeout(delaiAnalyse);
        }
        const configuration = vscode.workspace.getConfiguration('sentinel');
        const delai = configuration.get<number>('delaiAnalyse', 500);
        delaiAnalyse = setTimeout(() => {
            analyserDocument(evenement.document, { source: 'auto' });
        }, delai);
    });

    if (!silencieux) {
        enregistrerReglage('activationAutomatique', true)
            .then(() => {
                vscode.window.showInformationMessage('Sentinel: Analyse automatique activée');
            }, (erreur) => {
                console.error('Erreur mise a jour configuration:', erreur);
                vscode.window.showInformationMessage('Sentinel: Analyse automatique activée (configuration non persistante)');
            });
    }
}

function desactiverAnalyseAutomatique(): void {
    if (abonnementAnalyseAuto) {
        abonnementAnalyseAuto.dispose();
        abonnementAnalyseAuto = undefined;
    }

    if (delaiAnalyse) {
        clearTimeout(delaiAnalyse);
        delaiAnalyse = undefined;
    }

    enregistrerReglage('activationAutomatique', false)
        .then(() => {
            vscode.window.showInformationMessage('Sentinel: Analyse automatique desactivée');
        }, (erreur) => {
            console.error('Erreur mise a jour configuration:', erreur);
            vscode.window.showInformationMessage('Sentinel: Analyse automatique desactivée');
        });
}

async function analyserSelonContexte(): Promise<void> {
    const dossiers = vscode.workspace.workspaceFolders;
    if (dossiers && dossiers.length > 0) {
        // Chercher jusqu'à 2 fichiers JS/TS pour savoir s'il y en a plusieurs
        const fichiers = await vscode.workspace.findFiles('**/*.{js,ts,jsx,tsx}', '**/node_modules/**', 2);
        if (fichiers.length > 1) {
            await analyserProjetComplet();
            return;
        }
    }
    const editeurActif = vscode.window.activeTextEditor;
    if (editeurActif) {
        await analyserDocument(editeurActif.document, { source: 'manual' });
    }
}

function configurerObservateursFichiers(context: vscode.ExtensionContext): void {
    const abonnementSauvegarde = vscode.workspace.onDidSaveTextDocument(document => {
        if (!analyseProjetEnCours) {
            fichiersDejaAnalyses.delete(normaliserUri(document.uri));
            analyserDocument(document, { source: 'manual' }).catch(e =>
                console.error('Erreur analyse apres sauvegarde:', e)
            );
        }
    });

    
    const abonnementOuverture = vscode.workspace.onDidOpenTextDocument(document => {
        if (!analyseProjetEnCours && !fichiersDejaAnalyses.has(normaliserUri(document.uri))) {
            analyserDocument(document, { source: 'auto' }).catch(e =>
                console.error('Erreur analyse après ouverture:', e)
            );
        }
    });


    const abonnementFermeture = vscode.workspace.onDidCloseTextDocument(_document => {
        
    });

    context.subscriptions.push(abonnementSauvegarde, abonnementOuverture, abonnementFermeture);
}

async function analyserDocument(
    document: vscode.TextDocument,
    options?: OptionsAnalyseDocument
): Promise<void> {
    if (!analyseurPrincipal || !gestionnaireDiagnostics || !fournisseurHover || !fournisseurActionsCode) {
        console.warn('Composants Sentinel non initialisés');
        return;
    }

    if (!['javascript', 'typescript', 'javascriptreact', 'typescriptreact'].includes(document.languageId)) {
        return;
    }

    const configuration = vscode.workspace.getConfiguration('sentinel');
    const patternsIgnorer = configuration.get<string[]>('ignorerFichiers', []);
    
    
    const cheminRelatif = vscode.workspace.asRelativePath(document.uri);
    for (const pattern of patternsIgnorer) {
        if (minimatch(cheminRelatif, pattern)) {
            return;
        }
    }

    try {
        const vulnerabilities = await analyserDocumentComplet(document, options);
        
        gestionnaireDiagnostics.mettreAJourDiagnostics(document.uri, vulnerabilities);
        fournisseurHover.definirVulnerabilites(document.uri, vulnerabilities);
        fournisseurActionsCode.definirVulnerabilites(document.uri, vulnerabilities);

        if (panneauSecurite) {
            panneauSecurite.mettreAJourVulnerabilites(document.uri, vulnerabilities);
        }

        if (vulnerabilities.length > 0) {
            const severiteMinimale = configuration.get<string>('severiteMinimale', 'MOYENNE') as 'CRITIQUE' | 'HAUTE' | 'MOYENNE' | 'BASSE';
            const vulnsFiltrees = vulnerabilities.filter(v => 
                comparerSeverite(v.severite, severiteMinimale) >= 0
            );
            
            if (vulnsFiltrees.length > 0) {
                afficherNotificationVulnerabilites(vulnsFiltrees, document.fileName);
            }
        }
    } catch (erreur) {
        console.error(`Erreur lors de l'analyse du document ${document.fileName}:`, erreur);
        vscode.window.showErrorMessage(`Sentinel: Erreur d'analyse - ${erreur instanceof Error ? erreur.message : 'Erreur inconnue'}`);
    }
}

function comparerSeverite(severite1: string, severite2: string): number {
    const niveaux: Record<string, number> = {
        'CRITIQUE': 4,
        'HAUTE': 3,
        'MOYENNE': 2,
        'BASSE': 1
    };

    const niveau1 = niveaux[severite1] || 0;
    const niveau2 = niveaux[severite2] || 0;

    return niveau1 - niveau2;
}

function afficherNotificationVulnerabilites(vulnerabilites: any[], nomFichier: string): void {
    const vulnCritiques = vulnerabilites.filter(v => v.severite === 'CRITIQUE').length;
    const vulnHautes = vulnerabilites.filter(v => v.severite === 'HAUTE').length;
    const now = Date.now();
    const precedent = derniereNotificationParFichier.get(nomFichier);

    if (precedent) {
        const memeEtat = precedent.total === vulnerabilites.length
            && precedent.critiques === vulnCritiques
            && precedent.hautes === vulnHautes;
        const notificationRecente = (now - precedent.timestamp) < 30000;

        if (memeEtat && notificationRecente) {
            return;
        }
    }

    derniereNotificationParFichier.set(nomFichier, {
        total: vulnerabilites.length,
        critiques: vulnCritiques,
        hautes: vulnHautes,
        timestamp: now
    });

    let message = `Sentinel: ${vulnerabilites.length} vulnérabilité(s) trouvée(s) dans ${nomFichier}`;
    
    if (vulnCritiques > 0 || vulnHautes > 0) {
        message += ` (${vulnCritiques} critique(s), ${vulnHautes} haute(s))`;
        vscode.window.showWarningMessage(message, 'Afficher les détails', 'Ignorer').then(selection => {
            if (selection === 'Afficher les détails') {
                afficherPanneauSecurite();
            }
        });
    }
}

async function analyserProjetComplet(): Promise<void> {
    if (analyseProjetEnCours) {
        return;
    }
    if (!analyseurPrincipal || !gestionnaireDiagnostics || !fournisseurHover || !fournisseurActionsCode) {
        vscode.window.showErrorMessage('Sentinel: Analyseur non initialisé');
        return;
    }

    const dossierWorkspace = vscode.workspace.workspaceFolders;
    if (!dossierWorkspace || dossierWorkspace.length === 0) {
        vscode.window.showWarningMessage('Sentinel: Aucun dossier de travail ouvert');
        return;
    }

    analyseProjetEnCours = true;
    fichiersDejaAnalyses.clear(); // Nouveau scan : réinitialiser le suivi
    const progressionOptions = {
        location: vscode.ProgressLocation.Notification,
        title: 'Sentinel: Analyse complète du projet',
        cancellable: true
    };

    try { await vscode.window.withProgress(progressionOptions, async (progression, token) => {
        progression.report({ message: 'Recherche des fichiers...' });

        const configuration = vscode.workspace.getConfiguration('sentinel');
        const patternsIgnorer = configuration.get<string[]>('ignorerFichiers', []);
        const exclusionsBase = ['**/node_modules/**', '**/dist/**', '**/.git/**', '**/out/**', '**/build/**'];
        const tousExclus = [...new Set([...exclusionsBase, ...patternsIgnorer])];

        const fichiersUris = await vscode.workspace.findFiles(
            '**/*.{js,ts,jsx,tsx}',
            `{${tousExclus.join(',')}}`
        );

        let totalVulnerabilites = 0;
        let fichiersAnalyse = 0;

        for (const uri of fichiersUris) {
            if (token.isCancellationRequested) {
                break;
            }

            progression.report({ 
                message: `Analyse ${fichiersAnalyse + 1}/${fichiersUris.length} fichiers...`,
                increment: (100 / fichiersUris.length)
            });

            try {
                const document = await vscode.workspace.openTextDocument(uri);
                const vulnerabilities = await analyserDocumentComplet(document, { source: 'manual' });
                
                gestionnaireDiagnostics!.mettreAJourDiagnostics(uri, vulnerabilities);
                fournisseurHover!.definirVulnerabilites(uri, vulnerabilities);
                fournisseurActionsCode!.definirVulnerabilites(uri, vulnerabilities);
                if (panneauSecurite) {
                    panneauSecurite.mettreAJourVulnerabilites(uri, vulnerabilities);
                }
                totalVulnerabilites += vulnerabilities.length;
                fichiersAnalyse++;
                
                fichiersDejaAnalyses.add(normaliserUri(uri));
                derniereNotificationParFichier.set(document.fileName, {
                    total: vulnerabilities.length,
                    critiques: vulnerabilities.filter(v => v.severite === 'CRITIQUE').length,
                    hautes: vulnerabilities.filter(v => v.severite === 'HAUTE').length,
                    timestamp: Date.now()
                });
            } catch (erreur) {
                console.error(`Erreur analyse ${uri.fsPath}:`, erreur);
            }
        }

        progression.report({ message: 'Analyse terminée' });

        let messageFinal = `Sentinel: Analyse terminée. ${fichiersAnalyse} fichiers analysés.`;
        if (totalVulnerabilites > 0) {
            messageFinal += ` ${totalVulnerabilites} vulnérabilité(s) trouvée(s).`;
        } else {
            messageFinal += ' Aucune vulnérabilité trouvée.';
        }

        vscode.window.showInformationMessage(messageFinal, 'Afficher le rapport').then(selection => {
            if (selection === 'Afficher le rapport') {
                afficherPanneauSecurite();
            }
        });
    }); } finally {
        analyseProjetEnCours = false;
    }
}

function afficherPanneauSecurite(): void {
    if (!panneauSecurite) {
        panneauSecurite = new PanneauSecurite(contexteExtension);
    }
    panneauSecurite.afficher();
}

async function analyserFichierActif(): Promise<void> {
    const editeurActif = vscode.window.activeTextEditor;
    if (!editeurActif) {
        vscode.window.showWarningMessage('Sentinel: Aucun fichier actif');
        return;
    }
    await analyserDocument(editeurActif.document, { source: 'manual' });
    vscode.window.showInformationMessage(`Sentinel: Fichier ${editeurActif.document.fileName} analyse`);
}

async function analyserFichierActifAvecSemgrep(): Promise<void> {
    const editeurActif = vscode.window.activeTextEditor;
    if (!editeurActif) {
        vscode.window.showWarningMessage('Sentinel: Aucun fichier actif');
        return;
    }
    await analyserDocument(editeurActif.document, { source: 'manual', forcerSemgrep: true });
    vscode.window.showInformationMessage(`Sentinel: Fichier ${editeurActif.document.fileName} analyse (avec Semgrep)`);
}

async function diagnosticPipelineFichierActif(): Promise<void> {
    if (!analyseurPrincipal) {
        vscode.window.showErrorMessage('Sentinel: Analyseur non initialisé');
        return;
    }

    const editeurActif = vscode.window.activeTextEditor;
    if (!editeurActif) {
        vscode.window.showWarningMessage('Sentinel: Aucun fichier actif');
        return;
    }

    const document = editeurActif.document;
    const horodatage = new Date().toISOString();
    const resultatsLocaux = await analyseurPrincipal.analyser(document.getText(), document.uri);
    const vulnsLocales = resultatsLocaux.vulnerabilites;

    let vulnsSemgrep: Vulnerabilite[] = [];
    if (clientSemgrep) {
        try {
            vulnsSemgrep = await clientSemgrep.analyserFichier(document.fileName, document.getText());
        } catch (erreur) {
            console.warn('Diagnostic Semgrep ignoré pour ce fichier:', erreur);
        }
    }

    const fusion = deduplicerVulnerabilites([...vulnsLocales, ...vulnsSemgrep]);
    const profil = resultatsLocaux.metadata.contexteTechnique;

    const lignes = [
        `[${horodatage}] Diagnostic pipeline - ${document.fileName}`,
        `Langage: ${document.languageId}`,
        `Score local: ${resultatsLocaux.statistiques.scoreSecurite}/100`,
        `Vulnerabilites locales: ${vulnsLocales.length}`,
        `Vulnerabilites Semgrep: ${vulnsSemgrep.length}`,
        `Vulnerabilites totales (dedupliquees): ${fusion.length}`,
        `Repartition severite: ${JSON.stringify(resultatsLocaux.statistiques.parSeverite)}`,
        `Profil technique: ${profil ? JSON.stringify(profil) : 'non disponible'}`,
        `Recommandations prioritaires: ${resultatsLocaux.recommendations.prioriteHaute.length}`
    ];

    if (!canalDiagnostic) {
        canalDiagnostic = vscode.window.createOutputChannel('Sentinel Diagnostic');
    }

    canalDiagnostic.appendLine('');
    for (const ligne of lignes) {
        canalDiagnostic.appendLine(ligne);
    }
    canalDiagnostic.show(true);

    vscode.window.showInformationMessage(
        `Sentinel: Diagnostic pipeline pret (${fusion.length} vulnérabilité(s) détectée(s))`
    );
}
async function corrigerVulnerabilite(...args: any[]): Promise<boolean> {
    if (!fournisseurActionsCode || !gestionnaireDiagnostics) {
        vscode.window.showWarningMessage('Fournisseur de corrections non disponible');
        return false;
    }
    let document: vscode.TextDocument | undefined;
    let vulnerabilite: any;
    let correction: any;
    let options: { sansConfirmation?: boolean } | undefined;
    let appelDepuisDashboard = false;
    if (args.length >= 2 && args[0] && typeof args[0].uri !== 'undefined') {
        document = args[0] as vscode.TextDocument;
        vulnerabilite = args[1];
        correction = args[2];
        options = args[3];
        appelDepuisDashboard = true;
    } else {
        vulnerabilite = args[0];
        correction = args[1];
        options = args[2];
        document = vscode.window.activeTextEditor?.document;
    }
    if ((!document || (vulnerabilite?.fichier && document.fileName !== vulnerabilite.fichier)) && vulnerabilite?.fichier) {
        try {
            const uri = vulnerabilite.fichier.startsWith('file:')
                ? vscode.Uri.parse(vulnerabilite.fichier)
                : vscode.Uri.file(vulnerabilite.fichier);
            document = await vscode.workspace.openTextDocument(uri);
            await vscode.window.showTextDocument(document, { preview: false, preserveFocus: false });
        } catch (erreur) {
            vscode.window.showWarningMessage(`Impossible d'ouvrir le fichier cible pour correction: ${vulnerabilite.fichier}`);
            return false;
        }
    }
    if (!document) {
        vscode.window.showWarningMessage('Aucun editeur actif');
        return false;
    }
    if (vulnerabilite?.idRegle) {
        const succes = await fournisseurActionsCode.appliquerCorrection(
            document,
            vulnerabilite,
            correction || vulnerabilite.correction,
            options
        );
        if (succes) {
            gestionnaireDiagnostics?.supprimerVulnerabilite(document.uri, vulnerabilite);

            panneauSecurite?.notifierCorrectionExterne(vulnerabilite);
            vscode.window.showInformationMessage(
                appelDepuisDashboard ? '✔ Correction appliquée (dashboard)' : '✔ Correction appliquée (éditeur)'
            );
            return true;
        }
        return false;
    } else {
        vscode.window.showWarningMessage('Aucune correction disponible');
        return false;
    }
}
async function ignorerVulnerabilite(...args: any[]): Promise<void> {
    // L'action rapide passe (document, vulnérabilité), le survol et le panneau passent (vulnérabilité)
    const vulnerabilite = args.find((a) => a?.idRegle);
    if (!vulnerabilite) {
        return;
    }

    const choix = ['Ignorer cette occurrence', 'Ignorer cette règle dans ce fichier', 'Ignorer cette règle dans tout le projet'];
    const selection = await vscode.window.showQuickPick(choix, { placeHolder: 'Choisir comment ignorer cette vulnérabilité' });
    if (!selection) {
        return;
    }
    if (selection === choix[2]) {
        await desactiverRegle(vulnerabilite.idRegle);
        return;
    }

    // Depuis le tableau de bord, aucun éditeur n'est actif : partir du fichier de la vulnérabilité
    const document = vulnerabilite.fichier
        ? await vscode.workspace.openTextDocument(vscode.Uri.file(vulnerabilite.fichier))
        : vscode.window.activeTextEditor?.document;
    if (!document) {
        return;
    }

    const date = new Date().toISOString().split('T')[0];
    const ligne = selection === choix[0] ? Math.min(vulnerabilite.ligne, document.lineCount) - 1 : 0;
    const texte = document.lineAt(ligne).text;
    // Un shebang doit rester sur la première ligne
    const position = new vscode.Position(ligne === 0 && texte.startsWith('#!') ? 1 : ligne, 0);
    const commentaire = selection === choix[0]
        ? `${texte.match(/^\s*/)![0]}// sentinel-ignore: ${vulnerabilite.idRegle} (${date})\n`
        : `// sentinel-ignore-file: ${vulnerabilite.idRegle} (${date})\n`;

    const edit = new vscode.WorkspaceEdit();
    edit.insert(document.uri, position, commentaire);
    if (await vscode.workspace.applyEdit(edit)) {
        await analyserDocument(document, { source: 'manual' });
        vscode.window.showInformationMessage(`Vulnérabilité ignorée : ${vulnerabilite.nom}`);
    }
}

async function exporterRapportSecurite(): Promise<void> {
    if (!gestionnaireDiagnostics) {
        return;
    }

    const date = new Date().toISOString().split('T')[0];
    const nomFichier = `rapport-sécurité-sentinel-${date}.json`;

    const options: vscode.SaveDialogOptions = {
        defaultUri: vscode.Uri.file(nomFichier),
        filters: {
            'JSON': ['json'],
            'Tous les fichiers': ['*']
        }
    };

    const uri = await vscode.window.showSaveDialog(options);
    if (!uri) {
        return;
    }

    try {
        const diagnosticsAvecFichier = gestionnaireDiagnostics.obtenirTousDiagnosticsAvecFichier();
        const diagnostics = diagnosticsAvecFichier.map(item => item.diagnostic);
        const rapport = {
            generateur: 'Sentinel Analyseur de sécurité ',
            version: '1.0.0',
            dateGeneration: new Date().toISOString(),
            auteurs: ['DOSSEH Credel', 'TOGBEDJI Jude'],
            statistiques: {
                totalVulnerabilites: diagnostics.length,
                parSeverite: {
                    CRITIQUE: diagnostics.filter(d => d.severity === vscode.DiagnosticSeverity.Error).length,
                    HAUTE: diagnostics.filter(d => d.severity === vscode.DiagnosticSeverity.Warning).length,
                    MOYENNE: diagnostics.filter(d => d.severity === vscode.DiagnosticSeverity.Information).length,
                    BASSE: diagnostics.filter(d => d.severity === vscode.DiagnosticSeverity.Hint).length
                }
            },
            vulnerabilites: diagnosticsAvecFichier.map(item => ({
                fichier: item.fichier,
                message: item.diagnostic.message,
                code: item.diagnostic.code,
                severite: item.diagnostic.severity,
                ligne: item.diagnostic.range.start.line + 1,
                colonne: item.diagnostic.range.start.character
            }))
        };

        const contenu = JSON.stringify(rapport, null, 2);
        await vscode.workspace.fs.writeFile(uri, Buffer.from(contenu, 'utf8'));
        
        vscode.window.showInformationMessage(`Rapport exporté: ${uri.fsPath}`);
    } catch (erreur) {
        vscode.window.showErrorMessage(`Erreur export rapport: ${erreur instanceof Error ? erreur.message : 'Erreur inconnue'}`);
    }
}

function reinitialiserDiagnostics(): void {
    if (gestionnaireDiagnostics) {
        gestionnaireDiagnostics.reinitialiser();
        vscode.window.showInformationMessage('Sentinel: Diagnostics reinitialisés');
    }
}

async function appliquerToutesCorrections(
    document?: vscode.TextDocument,
    options?: { sansConfirmation?: boolean; silencieux?: boolean }
): Promise<ResultatTransformation | undefined> {
    if (!fournisseurActionsCode) {
        vscode.window.showWarningMessage('Fournisseur de corrections non disponible');
        return;
    }

    const cible = document ?? vscode.window.activeTextEditor?.document;
    if (!cible) {
        vscode.window.showWarningMessage('Aucun fichier actif');
        return;
    }

    await analyserDocument(cible, { source: 'manual' }); // corriger l'état actuel du fichier, pas une analyse périmée
    const resultat = await fournisseurActionsCode.appliquerToutesCorrections(cible, options);
    await analyserDocument(cible, { source: 'manual' });
    if (!options?.silencieux) {
        vscode.window.showInformationMessage(
            `Sentinel : ${resultat.corrigees} problème(s) corrigé(s)`
            + (resultat.erreurs.length > 0 ? `, ${resultat.erreurs.length} à traiter à la main.` : '.')
        );
    }
    return resultat;
}

async function desactiverRegle(idDemande?: string): Promise<void> {
    if (!gestionnaireRegles) { return; }
    const idRegle = idDemande ?? (await vscode.window.showQuickPick(
        gestionnaireRegles.obtenirReglesActivesObjets().map((r) => ({ label: r.nom, description: r.id })),
        { placeHolder: 'Règle à désactiver dans ce projet' }
    ))?.description;
    if (!idRegle) { return; }

    gestionnaireRegles.desactiverRegle(idRegle);
    const reglesActives = vscode.workspace.getConfiguration('sentinel').get<string[]>('reglesActives', []);
    await enregistrerReglage('reglesActives', reglesActives.filter((id) => id !== idRegle));
    vscode.window.showInformationMessage(`Sentinel : règle désactivée (${idRegle})`);

    const actif = vscode.window.activeTextEditor?.document;
    if (actif) {
        await analyserDocument(actif, { source: 'manual' });
    }
}

function analyserDocumentComplet(document: vscode.TextDocument): Promise<Vulnerabilite[]>;
function analyserDocumentComplet(document: vscode.TextDocument, options?: OptionsAnalyseDocument): Promise<Vulnerabilite[]>;
async function analyserDocumentComplet(
    document: vscode.TextDocument,
    options?: OptionsAnalyseDocument
): Promise<Vulnerabilite[]> {
    const resultatsLocaux = await analyseurPrincipal!.analyser(document.getText(), document.uri);
    let resultatsSemgrep: Vulnerabilite[] = [];

    const configSemgrep = vscode.workspace.getConfiguration('sentinel.semgrep');
    const semgrepActif = configSemgrep.get<boolean>('enabled', false);
    const modeExecution = configSemgrep.get<string>('executionMode', 'manual');
    const source = options?.source || 'manual';

    const semgrepAutorise = options?.forcerSemgrep === true || (semgrepActif && (
        modeExecution === 'auto'
        || (modeExecution === 'manual' && source === 'manual' && configSemgrep.get<boolean>('runOnManualAnalysis', true))
    ));

    if (clientSemgrep && semgrepAutorise) {
        try {
            resultatsSemgrep = await clientSemgrep.analyserFichier(document.fileName, document.getText());
        } catch (erreur) {
            console.warn('Analyse Semgrep ignorée pour ce fichier:', erreur);
        }
    }

    return filtrerIgnorees(document.getText(), deduplicerVulnerabilites([
        ...resultatsLocaux.vulnerabilites,
        ...resultatsSemgrep
    ]));
}

function deduplicerVulnerabilites(vulnerabilites: Vulnerabilite[]): Vulnerabilite[] {
    const uniques = new Map<string, Vulnerabilite>();
    for (const vuln of vulnerabilites) {
        const cle = vuln.hashDetection || `${vuln.idRegle}:${vuln.fichier}:${vuln.ligne}:${vuln.colonne}`;
        const existant = uniques.get(cle);
        if (!existant) {
            uniques.set(cle, vuln);
            continue;
        }
        if ((vuln.confidence || 0) >= (existant.confidence || 0)) {
            uniques.set(cle, vuln);
        }
    }
    return Array.from(uniques.values()).sort((a, b) => {
        if (a.fichier !== b.fichier) {
            return a.fichier.localeCompare(b.fichier);
        }
        if (a.ligne !== b.ligne) {
            return a.ligne - b.ligne;
        }
        if (a.colonne !== b.colonne) {
            return a.colonne - b.colonne;
        }
        if (a.severite !== b.severite) {
            return comparerSeverite(b.severite, a.severite);
        }
        return a.idRegle.localeCompare(b.idRegle);
    });
}

export function deactivate(): void {
    console.log('Extension Sentinel desactivée');
    analyseProjetEnCours = false;
    
    if (abonnementAnalyseAuto) {
        abonnementAnalyseAuto.dispose();
        abonnementAnalyseAuto = undefined;
    }

    if (delaiAnalyse) {
        clearTimeout(delaiAnalyse);
        delaiAnalyse = undefined;
    }

    if (gestionnaireDiagnostics) {
        gestionnaireDiagnostics.reinitialiser();
    }

    analyseurPrincipal = undefined;
    gestionnaireDiagnostics = undefined;
    fournisseurHover = undefined;
    fournisseurActionsCode = undefined;
    panneauSecurite = undefined;
    clientSemgrep = undefined;
    gestionnaireRegles = undefined;
    if (canalDiagnostic) {
        canalDiagnostic.dispose();
        canalDiagnostic = undefined;
    }
}

