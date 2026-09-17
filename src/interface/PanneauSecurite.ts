// src/interface/PanneauSecurite.ts

import * as vscode from 'vscode';
import * as path from 'path';
import * as fs from 'fs';
import { 
    Vulnerabilite, 
    Severite,
    DonneesPanneauSecurite,
    EtatTriageVulnerabilite,
    StatutTriageVulnerabilite,
    PreferencesUIPanneau
} from '../types/Vulnerabilite';

/**
 * evenements du panneau de securite
 */
interface _EvenementsPanneau {
    'rafraichir': void;
    'exporter': { format: 'json' | 'html' | 'csv' };
    'filtrer': { severite?: Severite; categorie?: string };
    'corriger-tout': void;
    'naviguer-vers': { fichier: string; ligne: number };
    'changer-statut': { id: string; statut: StatutTriageVulnerabilite };
    'toggle-faux-positif': { id: string; valeur: boolean };
    'changer-vue-triage': { vue: 'actives' | 'faux_positifs' | 'acceptees' | 'corrigees' };
    'sauvegarder-preferences-ui': PreferencesUIPanneau;
}

/**
 * Configuration du panneau
 */
interface ConfigurationPanneau {
    theme: 'sombre' | 'clair' | 'auto';
    afficherGraphiques: boolean;
    afficherStatistiques: boolean;
    afficherHistorique: boolean;
    rafraichissementAuto: boolean;
    intervalleRafraichissement: number; // secondes
}

/**
 * Panneau de securite Sentinel
 * Interface webview complete pour visualiser et grer les vulnerabilites
 */
export class PanneauSecurite {
    private panneau: vscode.WebviewPanel | undefined;
    private donnees: DonneesPanneauSecurite;
    private vulnerabilitesParFichier: Map<string, Vulnerabilite[]> = new Map();
    private vulnerabilitesCorrigees: Map<string, Vulnerabilite> = new Map();
    private etatsTriageParHash: Map<string, EtatTriageVulnerabilite> = new Map();
    private historiqueEvenements: DonneesPanneauSecurite['historique'] = [];
    private analyseInitialeTerminee = false;
    private onRafraichirCallback?: () => Promise<void>;
    private configuration: ConfigurationPanneau;
    private intervalleRafraichissement: NodeJS.Timeout | undefined;
    private abonnementConfiguration: vscode.Disposable | undefined;
    private abonnementModifications: vscode.Disposable | undefined;
    private contexteExtension?: vscode.ExtensionContext;
    private readonly clePersistenceTriage = 'sentinel.triageState.v1';
    private readonly clePersistenceUIPrefs = 'sentinel.dashboardPrefs.v1';
    private preferencesUI: PreferencesUIPanneau = {
        vueTriage: 'actives',
        severite: 'all',
        categorie: 'all',
        recherche: ''
    };

    constructor(contexteExtension?: vscode.ExtensionContext) {
        this.contexteExtension = contexteExtension;
        this.donnees = this.creerDonneesVides();
        this.configuration = this.chargerConfiguration();
        this.chargerEtatTriagePersistant();
        this.chargerPreferencesUIPersistantes();
        
        // Initialiser les abonnements
        this.initialiserAbonnements();
    }

    /**
     * Affiche le panneau de securite
     */
    afficher(): void {
        if (this.panneau) {
            this.panneau.reveal();
            this.calculerDonnees();
            this.envoyerDonneesAuWebview();
            return;
        }

        // Creer le panneau webview
        this.panneau = vscode.window.createWebviewPanel(
            'sentinelPanneauSecurite',
            'Tableau de Bord Sentinel',
            vscode.ViewColumn.Two,
            {
                enableScripts: true,
                retainContextWhenHidden: true,
                localResourceRoots: [
                    vscode.Uri.file(path.join(__dirname, '..', '..', 'media'))
                ]
            }
        );

        // Configurer le contenu
        this.panneau.webview.html = this.obtenirHTML();
        
        // Configurer les messages
        this.configurerMessages();

        // Push proactif des données une fois le webview prêt
        // (complète le request-data envoyé par le webview lui-même)
        setTimeout(() => { if (this.panneau) { this.rafraichir(); } }, 500);

        // Configurer la fermeture
        this.panneau.onDidDispose(() => {
            this.panneau = undefined;
            this.arreterRafraichissementAuto();
        });

        // Demarrer le rafraichissement auto si configure
        if (this.configuration.rafraichissementAuto) {
            this.demarrerRafraichissementAuto();
        }
    }

    /**
     * Normalise la clé de fichier : utilise fsPath en minuscules pour éviter les collisions
     * sur Windows (file:///F:/... vs file:///f:/...) qui font perdre les entrées des autres fichiers.
     */
    private normaliserCleFichier(uri: vscode.Uri): string {
        // fsPath est le chemin absolu système (C:\... ou /home/...)
        // .toLowerCase() assure l'unicité sur les FS Windows insensibles à la casse
        return uri.fsPath.toLowerCase();
    }

    /**
     * Met a jour les vulnerabilites pour un fichier
     */
    mettreAJourVulnerabilites(uri: vscode.Uri, vulnerabilites: Vulnerabilite[]): void {
        const cleFichier = this.normaliserCleFichier(uri);

        // Supprimer toute entrée existante avec une clé légèrement différente (même fichier)
        for (const cle of this.vulnerabilitesParFichier.keys()) {
            if (cle !== cleFichier && cle.toLowerCase() === cleFichier) {
                this.vulnerabilitesParFichier.delete(cle);
            }
        }

        const anciennesVulnerabilites = this.vulnerabilitesParFichier.get(cleFichier) || [];

        this.vulnerabilitesParFichier.set(cleFichier, vulnerabilites);
        this.mettreAJourHistoriqueCorrections(anciennesVulnerabilites, vulnerabilites);
        this.calculerDonnees();

        if (this.panneau) {
            this.envoyerDonneesAuWebview();
        }
    }

    /**
     * Appele depuis extension.ts apres la fin de l'analyse initiale complète.
     * Permet à l'historique d'enregistrer les vraies corrections utilisateur.
     */
    marquerAnalyseInitialeTerminee(): void {
        this.analyseInitialeTerminee = true;
    }

    /**
     * Appelé depuis extension.ts quand une correction est appliquée via l'éditeur (code action).
     * Enregistre immédiatement la vulnérabilité comme corrigée dans le dashboard.
     */
    notifierCorrectionExterne(vuln: Vulnerabilite): void {
        if (!vuln?.hashDetection) { return; }
        this.vulnerabilitesCorrigees.set(vuln.hashDetection, { ...vuln });
        this.mettreAJourEtatTriage(vuln.hashDetection, { statut: 'corrigee', fauxPositif: false });
        this.ajouterHistorique('correction_externe', {
            id: vuln.id,
            nom: vuln.nom,
            fichier: vuln.fichier,
            ligne: vuln.ligne
        });
        this.calculerDonnees();
        if (this.panneau) {
            this.envoyerDonneesAuWebview();
        }
    }

    setRafraichirCallback(callback: () => Promise<void>): void {
        this.onRafraichirCallback = callback;
    }

    /**
     * Rafraichit le panneau avec les donnees actuelles
     */
    rafraichir(): void {
        this.calculerDonnees();
        
        if (this.panneau) {
            this.envoyerDonneesAuWebview();
        }
    }

    /**
     * Exporte les donnees du panneau
     */
    async exporter(format: 'json' | 'html' | 'csv'): Promise<void> {
        const date = new Date().toISOString().split('T')[0];
        const nomFichier = `rapport-sentinel-${date}.${format}`;
        
        const options: vscode.SaveDialogOptions = {
            defaultUri: vscode.Uri.file(nomFichier),
            filters: {
                'JSON': ['json'],
                'HTML': ['html'],
                'CSV': ['csv'],
                'Tous': ['*']
            }
        };

        const uri = await vscode.window.showSaveDialog(options);
        if (!uri) {
            return;
        }

        try {
            let contenu: string;
            
            switch (format) {
                case 'json':
                    contenu = JSON.stringify(this.donnees, null, 2);
                    break;
                    
                case 'html':
                    contenu = this.genererRapportHTML();
                    break;
                    
                case 'csv':
                    contenu = this.genererRapportCSV();
                    break;
                    
                default:
                    throw new Error('Format non supporte');
            }

            await fs.promises.writeFile(uri.fsPath, contenu, 'utf8');
            vscode.window.showInformationMessage(`Rapport exporte: ${uri.fsPath}`);
            
        } catch (erreur) {
            vscode.window.showErrorMessage(
                `Erreur export: ${erreur instanceof Error ? erreur.message : 'Erreur inconnue'}`
            );
        }
    }

    /**
     * Navigue vers une vulnerabilite specifique
     */
    async naviguerVersVulnerabilite(fichier: string, ligne: number): Promise<void> {
        const uri = vscode.Uri.file(fichier);
        // Normaliser la casse du chemin (Windows est insensible à la casse : F:\ == f:\)
        const fsPathNorm = uri.fsPath.toLowerCase();

        try {
            // Chercher l'onglet dans TOUS les groupes d'onglets — pas seulement les éditeurs visibles.
            // visibleTextEditors ne retourne que les éditeurs affichés à l'écran ; les onglets en
            // arrière-plan sont invisibles pour cette API et provoquaient l'ouverture d'un doublon.
            let colonneExistante: vscode.ViewColumn | undefined;
            let uriExistante: vscode.Uri | undefined;
            for (const groupe of vscode.window.tabGroups.all) {
                for (const tab of groupe.tabs) {
                    const input = tab.input as { uri?: vscode.Uri } | undefined;
                    if (input?.uri?.fsPath?.toLowerCase() === fsPathNorm) {
                        colonneExistante = groupe.viewColumn;
                        uriExistante = input.uri; // URI exacte du tab (casse d'origine)
                        break;
                    }
                }
                if (colonneExistante !== undefined) { break; }
            }

            // Toujours utiliser l'URI du tab existant quand on en trouve un.
            // Cela évite que VSCode crée un doublon à cause d'une différence de casse
            // dans le chemin (problème courant sur Windows : F:\ vs f:\).
            const uriAOuvrir = uriExistante ?? uri;
            const document = await vscode.workspace.openTextDocument(uriAOuvrir);
            const editor = await vscode.window.showTextDocument(document, {
                // Si le fichier n'est pas encore ouvert, utiliser ViewColumn.One et non
                // ViewColumn.Active : quand le WebView est actif (colonne 2), Active résoudrait
                // vers la colonne 2 et ouvrirait le fichier dans le même groupe que le dashboard.
                viewColumn: colonneExistante ?? vscode.ViewColumn.One,
                preserveFocus: false,
                preview: false,
            });

            const position = new vscode.Position(Math.max(0, ligne - 1), 0);
            const range = new vscode.Range(position, position);
            editor.selection = new vscode.Selection(position, position);
            editor.revealRange(range, vscode.TextEditorRevealType.InCenter);

            const decorationType = vscode.window.createTextEditorDecorationType({
                backgroundColor: 'rgba(255, 0, 0, 0.1)',
                border: '1px solid rgba(255, 0, 0, 0.3)'
            });
            editor.setDecorations(decorationType, [range]);
            setTimeout(() => decorationType.dispose(), 3000);

        } catch {
            vscode.window.showErrorMessage(`Impossible d'ouvrir ${fichier}`);
        }
    }

    /**
     * Applique toutes les corrections disponibles
     */
    async appliquerToutesCorrections(): Promise<void> {
        const vulnerabilites = Array.from(this.vulnerabilitesParFichier.values())
            .flat()
            .filter(v => v.correction && !v.ignoree);
        
        if (vulnerabilites.length === 0) {
            vscode.window.showInformationMessage('Aucune correction disponible');
            return;
        }

        const reponse = await vscode.window.showWarningMessage(
            `Appliquer ${vulnerabilites.length} correction(s) ?`,
            'Appliquer tout',
            'Annuler',
            'Voir la liste'
        );

        if (reponse !== 'Appliquer tout') {
            if (reponse === 'Voir la liste') {
                this.afficherListeCorrections(vulnerabilites);
            }
            return;
        }

        let succes = 0;
        let echecs = 0;

        const groupesParFichier = this.grouperVulnerabilitesParFichier(vulnerabilites);

        for (const [fichier, vulnsFichier] of groupesParFichier.entries()) {
            const uri = this.convertirCheminEnUri(fichier);
            if (!uri) {
                echecs += vulnsFichier.length;
                this.ajouterHistorique('correction_echec', {
                    fichier,
                    raison: 'Chemin de fichier invalide',
                    total: vulnsFichier.length
                });
                continue;
            }

            let document: vscode.TextDocument;
            try {
                document = await vscode.workspace.openTextDocument(uri);
            } catch (erreur) {
                echecs += vulnsFichier.length;
                this.ajouterHistorique('correction_echec', {
                    fichier,
                    raison: erreur instanceof Error ? erreur.message : 'Ouverture du fichier impossible',
                    total: vulnsFichier.length
                });
                continue;
            }

            for (const vuln of vulnsFichier) {
                try {
                    const resultat = await vscode.commands.executeCommand<boolean>(
                        'sentinel.corrigerVulnerabilite',
                        document,
                        vuln,
                        vuln.correction
                    );

                    if (resultat) {
                        succes++;
                        this.mettreAJourEtatTriage(vuln.hashDetection, {
                            statut: 'corrigee',
                            fauxPositif: false
                        });
                        this.ajouterHistorique('correction_appliquee', {
                            id: vuln.id,
                            nom: vuln.nom,
                            fichier: vuln.fichier,
                            ligne: vuln.ligne
                        });
                    } else {
                        echecs++;
                    }
                } catch (erreur) {
                    echecs++;
                    this.ajouterHistorique('correction_echec', {
                        id: vuln.id,
                        nom: vuln.nom,
                        fichier: vuln.fichier,
                        ligne: vuln.ligne,
                        raison: erreur instanceof Error ? erreur.message : 'Erreur inconnue'
                    });
                }
            }
        }

        vscode.window.showInformationMessage(
            `${succes} correction(s) appliquée(s), ${echecs} echec(s)`
        );

        this.rafraichir();
    }

    /**
     * Nettoie les ressources
     */
    dispose(): void {
        if (this.panneau) {
            this.panneau.dispose();
        }
        
        this.arreterRafraichissementAuto();
        
        if (this.abonnementConfiguration) {
            this.abonnementConfiguration.dispose();
        }
        
        if (this.abonnementModifications) {
            this.abonnementModifications.dispose();
        }
        
        this.vulnerabilitesParFichier.clear();
        this.vulnerabilitesCorrigees.clear();
        this.etatsTriageParHash.clear();
        this.historiqueEvenements = [];
    }

    /**
     * Calcule les donnees pour le panneau
     */
    private calculerDonnees(): void {
        // Dédupliquer uniquement par fichier:ligne:idRegle (même règle sur la même ligne).
        // La déduplication par catégorie a été supprimée : elle éliminait à tort des vulnérabilités
        // légitimement distinctes (ex: injection-sql ET prisma-raw-unsafe sur la même ligne)
        // et créait une divergence entre le compteur du dashboard et celui de la notification.
        // La déduplication par hashDetection est déjà appliquée dans deduplicerVulnerabilites()
        // (extension.ts) avant que les données n'arrivent ici.
        const vusSeen = new Set<string>();
        const toutesVulnerabilites = Array.from(this.vulnerabilitesParFichier.values())
            .flat()
            .filter(v => !v.ignoree)
            .filter(v => {
                const fichier = (v.fichier ?? '').toLowerCase().replace(/\\/g, '/');
                const cleRegle = `${fichier}:${v.ligne}:${v.idRegle}`;
                if (vusSeen.has(cleRegle)) { return false; }
                vusSeen.add(cleRegle);
                return true;
            });

        const etatsTriage = new Map<string, EtatTriageVulnerabilite>();
        for (const vuln of toutesVulnerabilites) {
            let etat = this.obtenirOuCreerEtatTriage(vuln);
            // Réinitialiser les états 'corrigee' obsolètes issus d'une session précédente :
            // si la vuln est toujours détectée mais n'a pas été explicitement corrigée ici.
            if (etat.statut === 'corrigee' && !this.vulnerabilitesCorrigees.has(vuln.hashDetection)) {
                this.mettreAJourEtatTriage(vuln.hashDetection, { statut: 'a_revoir' });
                etat = this.etatsTriageParHash.get(vuln.hashDetection)!;
            }
            etatsTriage.set(vuln.hashDetection, etat);
        }

        const vulnerabilitesActives = toutesVulnerabilites.filter((v) => {
            const etat = etatsTriage.get(v.hashDetection);
            return etat?.statut !== 'corrigee';
        });

        const vulnerabilitesCorrigees = Array.from(this.vulnerabilitesCorrigees.values());
        const evolution = this.calculerEvolutionCorrections();
        
        // Calculer les statistiques
        const distribution: Record<Severite, number> = {
            'CRITIQUE': 0,
            'HAUTE': 0,
            'MOYENNE': 0,
            'BASSE': 0
        };
        
        for (const vuln of vulnerabilitesActives) {
            distribution[vuln.severite] = (distribution[vuln.severite] || 0) + 1;
        }
        
        // Calculer le score global
        const scoreGlobal = this.calculerScoreGlobal(vulnerabilitesActives);
        
        // Generer les recommandations
        const recommendations = this.genererRecommandations(vulnerabilitesActives);
        const triage = this.calculerSyntheseTriage(etatsTriage);
        
        this.donnees = {
            scoreGlobal,
            vulnerabilitesActives,
            vulnerabilitesCorrigees,
            statistiques: {
                totalActives: vulnerabilitesActives.length,
                totalCorrigees: vulnerabilitesCorrigees.length,
                evolution,
                distribution
            },
            recommendations,
            historique: [...this.historiqueEvenements],
            triage,
            preferencesUI: { ...this.preferencesUI }
        };
    }

    /**
     * Calcule le score global de securite
     */
    private calculerScoreGlobal(vulnerabilites: Vulnerabilite[]): number {
        if (vulnerabilites.length === 0) {
            return 100;
        }
        
        let penalite = 0;
        const poids: Record<Severite, number> = {
            'CRITIQUE': 10,
            'HAUTE': 5,
            'MOYENNE': 2,
            'BASSE': 1
        };
        
        for (const vuln of vulnerabilites) {
            penalite += poids[vuln.severite] || 1;
        }
        
        // Limiter à 100
        penalite = Math.min(penalite, 100);
        
        return 100 - penalite;
    }

    private genererRecommandations(vulnerabilites: Vulnerabilite[]): {
        immediates: string[];
        aTerme: string[];
    } {
        const immediates: string[] = [];
        const aTerme: string[] = [];

        const score = this.calculerScoreGlobal(vulnerabilites);
        const critiques = vulnerabilites.filter(v => v.severite === 'CRITIQUE');
        const hautes   = vulnerabilites.filter(v => v.severite === 'HAUTE');
        const moyennes = vulnerabilites.filter(v => v.severite === 'MOYENNE');
        const avecCorrection = vulnerabilites.filter(v => v.correction);
        const categories = new Set(vulnerabilites.map(v => v.categorie.toLowerCase()));

        // --- Immédiates : bilan par score ---
        if (score === 100) {
            immediates.push('Aucune vulnerabilite detectee — code securise, beau travail.');
        } else if (score >= 80) {
            immediates.push(`Score excellent (${score}/100) — ${vulnerabilites.length} point(s) mineur(s) a peaufiner avant la mise en production.`);
        } else if (score >= 60) {
            immediates.push(`Score satisfaisant (${score}/100) — corriger les ${hautes.length + critiques.length} vulnerabilite(s) haute(s)/critique(s) pour atteindre 80+.`);
        } else if (score >= 40) {
            immediates.push(`Score insuffisant (${score}/100) — action requise sur ${critiques.length + hautes.length} vulnerabilite(s) critique(s)/haute(s) avant tout deploiement.`);
        } else {
            immediates.push(`Score critique (${score}/100) — ce code presente un risque eleve. Ne pas deployer avant correction complete.`);
        }

        // Critiques : detailler les categories
        if (critiques.length > 0) {
            const cats = [...new Set(critiques.map(v => v.categorie))].join(', ');
            immediates.push(`${critiques.length} vulnerabilite(s) CRITIQUE(S) detectee(s) — categorie(s) : ${cats}.`);
        }

        // Hautes
        if (hautes.length > 0) {
            immediates.push(`${hautes.length} vulnerabilite(s) haute(s) a traiter.`);
        }

        // Corrections auto disponibles
        if (avecCorrection.length > 0) {
            immediates.push(`${avecCorrection.length} correction(s) disponible(s) — cliquer sur "Corriger" dans la liste pour les appliquer.`);
        }

        // Moyennes : sprint
        if (moyennes.length >= 3) {
            immediates.push(`${moyennes.length} vulnerabilites moyennes — prevoir un sprint securite dans les 30 jours.`);
        }

        // --- A terme : recommandations par categorie ---
        if (categories.has('injection sql') || categories.has('sql injection')) {
            aTerme.push('Adopter un ORM parametre (Prisma, TypeORM, Sequelize) pour eliminer definitivement les injections SQL.');
        }
        if (categories.has('xss') || categories.has('cross-site scripting')) {
            aTerme.push('Mettre en place une politique CSP (Content Security Policy) et utiliser textContent au lieu de innerHTML.');
        }
        if (categories.has('secrets') || categories.has('hardcoded secrets') || categories.has('secrets hardcodes')) {
            aTerme.push('Migrer les secrets vers un gestionnaire dedie (HashiCorp Vault, AWS SSM, fichier .env non versionne).');
        }
        if (categories.has('crypto') || categories.has('weak cryptography') || categories.has('cryptographie faible')) {
            aTerme.push('Remplacer les algorithmes faibles par bcrypt/Argon2 (mots de passe) et AES-256-GCM (chiffrement).');
        }
        if (categories.has('path traversal')) {
            aTerme.push('Valider et normaliser tous les chemins avec path.basename() et une whitelist de repertoires autorises.');
        }
        if (categories.has('command injection')) {
            aTerme.push('Remplacer exec/execSync par child_process.spawn avec tableau d arguments pour eviter l injection de commandes.');
        }
        if (categories.has('ssrf')) {
            aTerme.push('Implementer une whitelist d URLs et filtrer les adresses internes (169.254.x.x, 10.x.x.x, 127.x.x.x).');
        }
        if (categories.has('prototype pollution')) {
            aTerme.push('Utiliser Object.create(null) ou valider les cles avant toute fusion d objets pour eviter la pollution de prototype.');
        }
        if (categories.has('input validation') || categories.has('nestjs')) {
            aTerme.push('Activer ValidationPipe globalement dans NestJS et utiliser des DTO typees avec class-validator.');
        }

        // CI/CD SAST si score bas
        if (score < 60) {
            aTerme.push('Integrer une analyse SAST dans la CI/CD (GitHub Actions, GitLab CI) pour bloquer les vulns avant chaque merge.');
        }

        // Conseils generaux selon score
        if (vulnerabilites.length === 0) {
            aTerme.push('Maintenir les dependances a jour avec npm audit et Dependabot.');
            aTerme.push('Envisager des tests de penetration reguliers pour aller au-dela de l analyse statique.');
        } else if (score >= 80) {
            aTerme.push('Maintenir ce niveau : revues de code axees securite et npm audit hebdomadaire.');
        } else {
            aTerme.push('Former l equipe aux bonnes pratiques OWASP Top 10 — de nombreuses vulnerabilites detectees sont evitables a la conception.');
        }

        return { immediates, aTerme };
    }

    /**
     * Obtient le HTML pour le webview
     */
    private obtenirHTML(): string {
        const style = this.obtenirStyles();
        const script = this.obtenirScripts();
        
        return `
            <!DOCTYPE html>
            <html lang="fr">
            <head>
                <meta charset="UTF-8">
                <meta name="viewport" content="width=device-width, initial-scale=1.0">
                <title>Tableau de Bord Sentinel</title>
                <style>${style}</style>
            </head>
            <body>
                <div class="container">
                    <!-- En-tte -->
                    <header class="header">
                        <h1>Sentinel</h1>
                        <div class="header-actions">
                            <button id="btn-rafraichir" class="btn btn-primary">
                                <span class="icon"></span> Rafraichir
                            </button>
                            <button id="btn-exporter" class="btn btn-secondary">
                                <span class="icon"></span> Exporter
                            </button>
                        </div>
                    </header>
                    
                    <!-- Score principal -->
                    <section class="score-section">
                        <div class="score-card">
                            <div class="score-value" id="score-value">--</div>
                            <div class="score-label">Score de Sécurité</div>
                            <div class="score-progress">
                                <div class="progress-bar">
                                    <div class="progress-fill" id="progress-fill"></div>
                                </div>
                            </div>
                            <div class="score-details">
                                <span id="score-details">Chargement...</span>
                            </div>
                            <div class="evolution-bar" id="evolution-bar">
                                <span class="evolution-item">
                                    <span class="evolution-label">Aujourd'hui</span>
                                    <span class="evolution-value" id="evol-jour">0</span>
                                </span>
                                <span class="evolution-sep">·</span>
                                <span class="evolution-item">
                                    <span class="evolution-label">Cette semaine</span>
                                    <span class="evolution-value" id="evol-semaine">0</span>
                                </span>
                                <span class="evolution-sep">·</span>
                                <span class="evolution-item">
                                    <span class="evolution-label">Ce mois</span>
                                    <span class="evolution-value" id="evol-mois">0</span>
                                </span>
                            </div>
                        </div>

                        <div class="stats-cards">
                            <div class="stat-card critical">
                                <div class="stat-value" id="stat-critique">0</div>
                                <div class="stat-label">Critiques</div>
                            </div>
                            <div class="stat-card high">
                                <div class="stat-value" id="stat-haute">0</div>
                                <div class="stat-label">Hautes</div>
                            </div>
                            <div class="stat-card medium">
                                <div class="stat-value" id="stat-moyenne">0</div>
                                <div class="stat-label">Moyennes</div>
                            </div>
                            <div class="stat-card low">
                                <div class="stat-value" id="stat-basse">0</div>
                                <div class="stat-label">Basses</div>
                            </div>
                        </div>
                    </section>

                    <!-- Synthèse triage -->
                    <section class="triage-summary-section" id="triage-summary-section">
                        <div class="triage-summary-bar">
                            <div class="triage-badge badge-revoir">
                                <span class="badge-count" id="triage-a-revoir">0</span>
                                <span class="badge-label">À revoir</span>
                            </div>
                            <div class="triage-badge badge-acceptee">
                                <span class="badge-count" id="triage-acceptees">0</span>
                                <span class="badge-label">Ignorées</span>
                            </div>
                            <div class="triage-badge badge-faux-positif">
                                <span class="badge-count" id="triage-faux-positifs">0</span>
                                <span class="badge-label">Faux positifs</span>
                            </div>

                            <div class="triage-badge badge-corrigee">
                                <span class="badge-count" id="triage-corrigees">0</span>
                                <span class="badge-label">Corrigées</span>
                            </div>
                        </div>
                    </section>

                    
                    <!-- Graphiques (optionnel) -->
                    <section class="charts-section" id="charts-section" style="display: none;">
                        <div class="chart-container">
                            <canvas id="chart-distribution"></canvas>
                        </div>
                        <div class="chart-container">
                            <canvas id="chart-evolution"></canvas>
                        </div>
                    </section>
                    
                    <!-- Liste des vulnerabilites -->
                    <section class="vulnerabilities-section">
                        <div class="section-header">
                            <h2>Vulnérabilités Actives</h2>
                            <div class="filters">
                                <div class="triage-tabs" id="triage-tabs">
                                    <button class="triage-tab active" data-view="actives" type="button">Actives</button>
                                    <button class="triage-tab" data-view="faux_positifs" type="button">Faux positifs</button>
                                    <button class="triage-tab" data-view="ignorees" type="button">Ignorées</button>
                                    <button class="triage-tab" data-view="corrigees" type="button">Corrigées</button>
                                </div>
                                <select id="filter-severite" class="filter-select">
                                    <option value="all">Toutes severitées</option>
                                    <option value="CRITIQUE">Critiques</option>
                                    <option value="HAUTE">Hautes</option>
                                    <option value="MOYENNE">Moyennes</option>
                                    <option value="BASSE">Basses</option>
                                </select>
                                <input type="text" id="filter-search" class="filter-search" placeholder="Rechercher...">
                            </div>
                        </div>
                        
                        <div class="vulnerabilities-list" id="vulnerabilities-list">
                            <div class="loading">Chargement des vulnérabilitées...</div>
                        </div>
                        
                        <div class="pagination" id="pagination">
                            <!-- Genere dynamiquement -->
                        </div>
                    </section>
                    
                    <!-- Recommandations -->
                    <section class="reco-section" id="reco-section">
                        <div class="section-header">
                            <h2>Recommandations <span id="reco-score-badge" class="reco-score-badge"></span></h2>
                        </div>
                        <div class="reco-grid">
                            <div class="reco-col">
                                <div class="reco-col-title">Actions immédiates</div>
                                <ul id="reco-immediates" class="reco-list"></ul>
                            </div>
                            <div class="reco-col">
                                <div class="reco-col-title">À terme</div>
                                <ul id="reco-longterm" class="reco-list"></ul>
                            </div>
                        </div>
                    </section>

                    <!-- Historique des actions -->
                    <section class="historique-section" id="historique-section">
                        <div class="section-header">
                            <h2>Historique des actions</h2>
                            <span class="historique-count" id="historique-count">0 événement(s)</span>
                        </div>
                        <div class="historique-list" id="historique-list">
                            <div class="historique-empty">Aucune action enregistrée.</div>
                        </div>
                    </section>

                    <!-- Pied de page -->
                    <footer class="footer">
                        <div class="footer-text">
                            <div class="footer-title">Analyseur de Sécurité Sentinel</div>
                            <div class="footer-authors">Développé par <strong>DOSSEH Crédel</strong> &amp; <strong>TOGBEDJI Jude</strong></div>
                        </div>
                        <span class="footer-clock" id="last-update">--</span>
                    </footer>
                </div>

                <!-- Modal export -->
                <div id="modal-export" class="modal" style="display: none;">
                    <div class="modal-content">
                        <h3>Exporter le Rapport</h3>
                        <div class="export-options">
                            <button class="export-option" data-format="json">JSON</button>
                            <button class="export-option" data-format="html">HTML</button>
                            <button class="export-option" data-format="csv">CSV</button>
                        </div>
                        <button class="btn btn-secondary" id="btn-cancel-export">Annuler</button>
                    </div>
                </div>
                
                <script>${script}</script>
            </body>
            </html>
        `;
    }

    /**
     * Obtient les styles CSS
     */
    private obtenirStyles(): string {
        return `
            :root {
                --color-critical: #c0392b;
                --color-high: #e67e22;
                --color-medium: #d4ac0d;
                --color-low: #208a5e;
                --color-safe: #1e5f7a;

                --accent: #1e5f7a;
                --accent-secondary: #208a5e;
                --accent-soft: rgba(30, 95, 122, 0.12);
                --accent-glow: rgba(30, 95, 122, 0.25);

                /* Palette principale : bleu/vert clair */
                --bg-primary: #e8f4f0;
                --bg-secondary: #d4ebe5;
                --bg-card: #f0f9f6;
                --bg-card-hover: #e0f4ee;
                --bg-input: #daeef8;
                --text-primary: #0f2e38;
                --text-secondary: #2a6070;
                --border-color: rgba(30, 95, 122, 0.25);
                --border-subtle: rgba(30, 95, 122, 0.12);

                --shadow: 0 2px 12px rgba(30, 95, 122, 0.12);
                --shadow-lg: 0 8px 32px rgba(30, 95, 122, 0.18);
                --glow-critical: 0 0 12px rgba(192, 57, 43, 0.25);
                --border-radius: 12px;

                font-family: "Segoe UI Variable", "Segoe UI", "IBM Plex Sans", "Source Sans 3", sans-serif;
            }

            * {
                margin: 0;
                padding: 0;
                box-sizing: border-box;
            }

            body {
                background:
                    radial-gradient(ellipse at 0% 0%, rgba(30, 95, 122, 0.08) 0%, transparent 55%),
                    radial-gradient(ellipse at 100% 100%, rgba(32, 138, 94, 0.07) 0%, transparent 50%),
                    linear-gradient(160deg, #e8f4f0 0%, #daeef8 60%, #d4ebe5 100%);
                background-attachment: fixed;
                color: var(--text-primary);
                line-height: 1.6;
                padding: 0;
                margin: 0;
                font-size: 14px;
                min-height: 100vh;
            }
            
            .container {
                max-width: 1400px;
                margin: 0 auto;
                padding: 20px;
            }
            
            /* En-tête */
            .header {
                display: flex;
                justify-content: space-between;
                align-items: center;
                margin-bottom: 30px;
                padding: 20px 24px;
                background: rgba(240, 249, 246, 0.85);
                border: 1px solid var(--border-color);
                border-radius: var(--border-radius);
                backdrop-filter: blur(8px);
                box-shadow: var(--shadow);
            }

            .header h1 {
                font-size: 22px;
                font-weight: 700;
                background: linear-gradient(90deg, #1e5f7a, #208a5e);
                -webkit-background-clip: text;
                -webkit-text-fill-color: transparent;
                background-clip: text;
                letter-spacing: -0.3px;
            }
            
            .header-actions {
                display: flex;
                gap: 10px;
            }
            
            /* Boutons */
            .btn {
                padding: 8px 16px;
                border: none;
                border-radius: var(--border-radius);
                cursor: pointer;
                font-size: 14px;
                font-weight: 500;
                display: inline-flex;
                align-items: center;
                gap: 6px;
                transition: all 0.2s;
            }
            
            .btn-primary {
                background: linear-gradient(135deg, #1e5f7a, #155068);
                color: white;
                box-shadow: 0 2px 12px rgba(30, 95, 122, 0.35);
            }

            .btn-primary:hover {
                background: linear-gradient(135deg, #256e8d, #1e5f7a);
                box-shadow: 0 4px 18px rgba(30, 95, 122, 0.5);
                transform: translateY(-1px);
            }

            .btn-secondary {
                background-color: rgba(30, 95, 122, 0.07);
                color: var(--text-primary);
                border: 1px solid var(--border-color);
            }

            .btn-secondary:hover {
                background-color: var(--accent-soft);
                border-color: var(--accent);
            }

            .btn-success {
                background: linear-gradient(135deg, #208a5e, #1a7350);
                color: white;
                box-shadow: 0 2px 12px rgba(32, 138, 94, 0.35);
            }

            .btn-success:hover {
                background: linear-gradient(135deg, #27a370, #208a5e);
                transform: translateY(-1px);
            }

            .btn-link {
                background: none;
                color: var(--text-secondary);
                padding: 4px 8px;
            }

            .btn-link:hover {
                color: var(--text-primary);
                background-color: var(--accent-soft);
            }
            
            /* Score section */
            .score-section {
                display: grid;
                grid-template-columns: 1fr 2fr;
                gap: 30px;
                margin-bottom: 30px;
            }

            @media (max-width: 1024px) {
                .score-section {
                    grid-template-columns: 1fr;
                }
            }
            
            .score-card {
                background: linear-gradient(145deg, rgba(240, 249, 246, 0.98), rgba(212, 235, 229, 0.95));
                border: 1px solid var(--border-color);
                padding: 30px;
                border-radius: var(--border-radius);
                box-shadow: var(--shadow-lg);
                text-align: center;
                position: relative;
                overflow: hidden;
            }

            .score-card::before {
                content: '';
                position: absolute;
                top: -40px;
                left: 50%;
                transform: translateX(-50%);
                width: 180px;
                height: 180px;
                background: radial-gradient(circle, rgba(30,95,122,0.10), transparent 70%);
                pointer-events: none;
            }

            .score-value {
                font-size: 64px;
                font-weight: 800;
                line-height: 1;
                margin-bottom: 8px;
                text-shadow: 0 0 30px currentColor;
                transition: color 0.4s ease;
            }

            .score-label {
                font-size: 15px;
                font-weight: 600;
                letter-spacing: 0.5px;
                text-transform: uppercase;
                color: var(--text-secondary);
                margin-bottom: 20px;
            }

            .score-progress {
                margin: 20px 0;
            }

            .progress-bar {
                height: 8px;
                background-color: rgba(30, 95, 122, 0.08);
                border-radius: 4px;
                overflow: hidden;
                border: 1px solid var(--border-subtle);
            }

            .progress-fill {
                height: 100%;
                background: linear-gradient(90deg, #e53e3e 0%, #f6873f 35%, #ecc94b 60%, #38a169 85%, #00c9a7 100%);
                border-radius: 4px;
                transition: width 0.6s cubic-bezier(0.4,0,0.2,1);
                box-shadow: 0 0 10px rgba(0,201,167,0.4);
            }

            .score-details {
                font-size: 13px;
                color: var(--text-secondary);
                margin-top: 8px;
            }

            .stats-cards {
                display: grid;
                grid-template-columns: repeat(2, 1fr);
                gap: 14px;
            }

            @media (max-width: 768px) {
                .stats-cards {
                    grid-template-columns: 1fr;
                }
            }

            .stat-card {
                background: rgba(240, 249, 246, 0.9);
                border: 1px solid var(--border-subtle);
                padding: 20px;
                border-radius: var(--border-radius);
                box-shadow: var(--shadow);
                text-align: center;
                border-left: 3px solid;
                transition: transform 0.2s, box-shadow 0.2s;
            }

            .stat-card:hover {
                transform: translateY(-2px);
                box-shadow: var(--shadow-lg);
            }

            .stat-card.critical {
                border-left-color: var(--color-critical);
                background: linear-gradient(135deg, rgba(192,57,43,0.08) 0%, rgba(240,249,246,0.9) 60%);
            }
            .stat-card.high {
                border-left-color: var(--color-high);
                background: linear-gradient(135deg, rgba(230,126,34,0.08) 0%, rgba(240,249,246,0.9) 60%);
            }
            .stat-card.medium {
                border-left-color: var(--color-medium);
                background: linear-gradient(135deg, rgba(212,172,13,0.08) 0%, rgba(240,249,246,0.9) 60%);
            }
            .stat-card.low {
                border-left-color: var(--color-low);
                background: linear-gradient(135deg, rgba(32,138,94,0.08) 0%, rgba(240,249,246,0.9) 60%);
            }

            .stat-value {
                font-size: 34px;
                font-weight: 800;
                line-height: 1;
                margin-bottom: 6px;
            }

            .stat-label {
                font-size: 12px;
                font-weight: 600;
                text-transform: uppercase;
                letter-spacing: 0.5px;
                color: var(--text-secondary);
            }
            
            /* Graphiques */
            .charts-section {
                display: grid;
                grid-template-columns: repeat(2, 1fr);
                gap: 30px;
                margin-bottom: 30px;
            }
            
            @media (max-width: 1024px) {
                .charts-section {
                    grid-template-columns: 1fr;
                }
            }
            
            .chart-container {
                background-color: var(--bg-card);
                padding: 20px;
                border-radius: var(--border-radius);
                box-shadow: var(--shadow);
            }
            
            /* Vulnérabilités */
            .vulnerabilities-section {
                background: rgba(240, 249, 246, 0.9);
                border: 1px solid var(--border-subtle);
                padding: 28px;
                border-radius: var(--border-radius);
                box-shadow: var(--shadow-lg);
                margin-bottom: 30px;
                backdrop-filter: blur(6px);
            }
            
            .section-header {
                display: flex;
                justify-content: space-between;
                align-items: center;
                margin-bottom: 20px;
                flex-wrap: wrap;
                gap: 15px;
            }
            
            .section-header h2 {
                font-size: 20px;
                font-weight: 600;
            }
            
            .filters {
                display: flex;
                gap: 10px;
                flex-wrap: wrap;
            }

            .triage-tabs {
                display: inline-flex;
                background: rgba(30, 95, 122, 0.06);
                border: 1px solid var(--border-subtle);
                border-radius: 999px;
                padding: 3px;
                gap: 2px;
            }

            .triage-tab {
                border: none;
                background: transparent;
                color: var(--text-secondary);
                border-radius: 999px;
                padding: 5px 14px;
                cursor: pointer;
                font-size: 12px;
                font-weight: 600;
                transition: all 0.2s;
            }

            .triage-tab:hover {
                color: var(--text-primary);
                background: rgba(255,255,255,0.06);
            }

            .triage-tab.active {
                background: linear-gradient(135deg, #1e5f7a, #155068);
                color: white;
                box-shadow: 0 2px 10px rgba(30,95,122,0.35);
            }

            .filter-select, .filter-search {
                padding: 8px 12px;
                border: 1px solid var(--border-subtle);
                border-radius: var(--border-radius);
                background-color: rgba(255,255,255,0.7);
                color: var(--text-primary);
                font-size: 13px;
                transition: border-color 0.2s;
            }

            .filter-select:focus, .filter-search:focus {
                outline: none;
                border-color: var(--accent);
                box-shadow: 0 0 0 2px var(--accent-glow);
            }

            .filter-search {
                min-width: 200px;
            }
            
            .vulnerabilities-list {
                min-height: 300px;
            }
            
            .vulnerability-item {
                padding: 16px;
                border: 1px solid var(--border-subtle);
                border-radius: var(--border-radius);
                margin-bottom: 10px;
                background: rgba(255,255,255,0.75);
                transition: all 0.2s;
                cursor: pointer;
            }

            .vulnerability-item:hover {
                border-color: var(--border-color);
                background: rgba(30, 95, 122, 0.06);
                transform: translateX(2px);
            }

            .vulnerability-item.critical { border-left: 3px solid var(--color-critical); }
            .vulnerability-item.high { border-left: 3px solid var(--color-high); }
            .vulnerability-item.medium { border-left: 3px solid var(--color-medium); }
            .vulnerability-item.low { border-left: 3px solid var(--color-low); }

            .vulnerability-header {
                display: flex;
                justify-content: space-between;
                align-items: center;
                margin-bottom: 8px;
            }

            .vulnerability-title {
                font-weight: 600;
                font-size: 15px;
            }

            .vulnerability-severity {
                padding: 3px 10px;
                border-radius: 999px;
                font-size: 11px;
                font-weight: 700;
                text-transform: uppercase;
                letter-spacing: 0.5px;
            }

            .severity-critique { background-color: var(--color-critical); color: #fff; box-shadow: var(--glow-critical); }
            .severity-haute    { background-color: var(--color-high);     color: #fff; }
            .severity-moyenne  { background-color: #b8860b;               color: #fff; }
            .severity-basse    { background-color: var(--color-low);      color: #fff; }

            .vulnerability-details {
                font-size: 13px;
                color: var(--text-secondary);
                margin-bottom: 8px;
                line-height: 1.5;
            }

            .vulnerability-file {
                font-family: "Cascadia Code", "Fira Code", "Consolas", monospace;
                background-color: rgba(30, 95, 122, 0.07);
                border: 1px solid var(--border-subtle);
                padding: 2px 8px;
                border-radius: 4px;
                font-size: 11px;
                color: var(--text-secondary);
            }

            .vulnerability-actions {
                display: flex;
                gap: 8px;
                margin-top: 10px;
            }

            .vulnerability-triage {
                display: flex;
                align-items: center;
                gap: 10px;
                margin-top: 8px;
                flex-wrap: wrap;
            }

            .triage-select {
                border: 1px solid var(--border-subtle);
                background: rgba(255,255,255,0.75);
                color: var(--text-primary);
                border-radius: 6px;
                padding: 4px 8px;
                font-size: 12px;
            }


            .pagination {
                display: flex;
                justify-content: center;
                gap: 8px;
                margin-top: 20px;
            }

            .page-btn {
                padding: 6px 14px;
                border: 1px solid var(--border-subtle);
                background: rgba(255,255,255,0.7);
                color: var(--text-secondary);
                border-radius: 6px;
                cursor: pointer;
                font-size: 13px;
                transition: all 0.2s;
            }

            .page-btn.active {
                background: linear-gradient(135deg, #1e5f7a, #155068);
                color: white;
                border-color: transparent;
                box-shadow: 0 2px 10px rgba(30,95,122,0.35);
            }

            .page-btn:hover:not(.active) {
                background: var(--accent-soft);
                border-color: var(--accent);
                color: var(--text-primary);
            }

            /* Évolution corrections */
            .evolution-bar {
                display: flex;
                justify-content: center;
                align-items: center;
                gap: 8px;
                margin-top: 16px;
                padding-top: 14px;
                border-top: 1px solid var(--border-subtle);
                flex-wrap: wrap;
            }
            .evolution-item {
                display: flex;
                flex-direction: column;
                align-items: center;
                gap: 2px;
            }
            .evolution-label {
                font-size: 10px;
                font-weight: 600;
                text-transform: uppercase;
                letter-spacing: 0.4px;
                color: var(--text-secondary);
            }
            .evolution-value {
                font-size: 22px;
                font-weight: 800;
                color: var(--accent-secondary);
                line-height: 1;
            }
            .evolution-sep { color: var(--border-color); font-size: 18px; line-height: 1; margin-top: 8px; }

            /* Synthèse triage */
            .triage-summary-section {
                margin-bottom: 24px;
            }
            .triage-summary-bar {
                display: flex;
                gap: 10px;
                flex-wrap: wrap;
            }
            .triage-badge {
                flex: 1;
                min-width: 100px;
                display: flex;
                flex-direction: column;
                align-items: center;
                padding: 14px 10px;
                border-radius: var(--border-radius);
                border: 1px solid var(--border-subtle);
                background: rgba(240, 249, 246, 0.85);
                gap: 4px;
                transition: transform 0.15s;
            }
            .triage-badge:hover { transform: translateY(-2px); }
            .badge-count {
                font-size: 26px;
                font-weight: 800;
                line-height: 1;
            }
            .badge-label {
                font-size: 11px;
                font-weight: 600;
                text-transform: uppercase;
                letter-spacing: 0.4px;
                color: var(--text-secondary);
            }
            .badge-revoir { border-left: 3px solid #e67e22; }
            .badge-revoir .badge-count { color: #e67e22; }
            .badge-acceptee { border-left: 3px solid #208a5e; }
            .badge-acceptee .badge-count { color: #208a5e; }
            .badge-faux-positif { border-left: 3px solid #7f8c8d; }
            .badge-faux-positif .badge-count { color: #7f8c8d; }

            .badge-corrigee { border-left: 3px solid #1e5f7a; }
            .badge-corrigee .badge-count { color: #1e5f7a; }

            /* Recommandations */
            .reco-section {
                background: rgba(240, 249, 246, 0.9);
                border: 1px solid var(--border-subtle);
                padding: 24px 28px;
                border-radius: var(--border-radius);
                box-shadow: var(--shadow);
                margin-bottom: 24px;
                backdrop-filter: blur(6px);
            }
            .reco-score-badge {
                font-size: 12px;
                padding: 2px 10px;
                border-radius: 999px;
                font-weight: 700;
                vertical-align: middle;
            }
            .reco-grid {
                display: grid;
                grid-template-columns: 1fr 1fr;
                gap: 24px;
            }
            @media (max-width: 768px) { .reco-grid { grid-template-columns: 1fr; } }
            .reco-col-title {
                font-size: 11px;
                font-weight: 700;
                text-transform: uppercase;
                letter-spacing: 0.5px;
                color: var(--text-secondary);
                margin-bottom: 10px;
            }
            .reco-list {
                list-style: none;
                padding: 0;
                margin: 0;
            }
            .reco-list li {
                display: flex;
                align-items: flex-start;
                gap: 8px;
                padding: 8px 12px;
                background: rgba(30,95,122,0.05);
                border-left: 3px solid var(--accent);
                border-radius: 0 6px 6px 0;
                margin-bottom: 7px;
                font-size: 13px;
                color: var(--text-primary);
                line-height: 1.5;
            }
            .reco-list li:hover { background: rgba(30,95,122,0.09); }
            .reco-icon { font-size: 14px; flex-shrink: 0; line-height: 1.5; }
            .reco-empty {
                color: var(--text-secondary);
                font-style: italic;
                font-size: 13px;
                padding: 6px 0;
            }

            /* Historique */
            .historique-section {
                background: rgba(240, 249, 246, 0.9);
                border: 1px solid var(--border-subtle);
                padding: 24px 28px;
                border-radius: var(--border-radius);
                box-shadow: var(--shadow);
                margin-bottom: 24px;
                backdrop-filter: blur(6px);
            }
            .historique-section .section-header {
                margin-bottom: 14px;
            }
            .historique-count {
                font-size: 12px;
                color: var(--text-secondary);
                background: rgba(30,95,122,0.08);
                border: 1px solid var(--border-subtle);
                border-radius: 999px;
                padding: 2px 10px;
                font-weight: 600;
            }
            .historique-list { display: flex; flex-direction: column; gap: 6px; }
            .historique-item {
                display: flex;
                align-items: flex-start;
                gap: 10px;
                padding: 8px 12px;
                background: rgba(255,255,255,0.6);
                border: 1px solid var(--border-subtle);
                border-radius: 8px;
                font-size: 12px;
            }
            .historique-icon { font-size: 14px; flex-shrink: 0; }
            .historique-action { font-weight: 600; color: var(--text-primary); }
            .historique-details { color: var(--text-secondary); margin-top: 1px; }
            .historique-date {
                margin-left: auto;
                font-size: 11px;
                color: var(--text-secondary);
                white-space: nowrap;
                flex-shrink: 0;
            }
            .historique-empty {
                color: var(--text-secondary);
                font-style: italic;
                font-size: 13px;
                padding: 10px 0;
            }

            /* Pied de page */
            .footer {
                display: flex;
                justify-content: space-between;
                align-items: center;
                padding: 16px 24px;
                border-top: 1px solid var(--border-subtle);
                background: linear-gradient(90deg, rgba(30,95,122,0.06) 0%, rgba(32,138,94,0.04) 100%);
                border-radius: 0 0 var(--border-radius) var(--border-radius);
                flex-wrap: wrap;
                gap: 10px;
            }

            .footer-text {
                display: flex;
                flex-direction: column;
                gap: 2px;
            }

            .footer-title {
                font-size: 13px;
                font-weight: 700;
                color: var(--text-primary);
                letter-spacing: -0.2px;
            }

            .footer-authors {
                font-size: 11px;
                color: var(--text-secondary);
            }

            .footer-clock {
                font-size: 12px;
                color: var(--text-secondary);
                font-variant-numeric: tabular-nums;
                letter-spacing: 0.2px;
            }

            /* Modals */
            .modal {
                position: fixed;
                top: 0;
                left: 0;
                width: 100%;
                height: 100%;
                background-color: rgba(0, 0, 0, 0.65);
                backdrop-filter: blur(4px);
                display: flex;
                align-items: center;
                justify-content: center;
                z-index: 1000;
            }

            .modal-content {
                background: linear-gradient(145deg, #f0f9f6, #d4ebe5);
                border: 1px solid var(--border-color);
                padding: 30px;
                border-radius: var(--border-radius);
                box-shadow: var(--shadow-lg);
                max-width: 500px;
                width: 90%;
            }

            .modal h3 {
                margin-bottom: 20px;
                font-size: 18px;
                font-weight: 700;
            }

            .export-options {
                display: grid;
                grid-template-columns: repeat(3, 1fr);
                gap: 12px;
                margin-bottom: 20px;
            }

            .export-option {
                padding: 14px;
                border: 1px solid var(--border-subtle);
                border-radius: var(--border-radius);
                background: rgba(255,255,255,0.7);
                cursor: pointer;
                text-align: center;
                font-weight: 600;
                font-size: 13px;
                transition: all 0.2s;
            }

            .export-option:hover {
                border-color: var(--accent);
                background: var(--accent-soft);
                color: var(--text-primary);
                transform: translateY(-2px);
                box-shadow: 0 4px 14px rgba(30,95,122,0.18);
            }

            .form-group {
                margin-bottom: 14px;
            }

            .form-group label {
                display: block;
                margin-bottom: 5px;
                font-weight: 500;
                font-size: 13px;
                color: var(--text-secondary);
            }

            .form-group input[type="checkbox"] {
                margin-right: 8px;
                accent-color: var(--accent);
            }

            .form-group input[type="number"],
            .form-group select {
                width: 100%;
                padding: 8px 12px;
                border: 1px solid var(--border-subtle);
                border-radius: var(--border-radius);
                background-color: rgba(255,255,255,0.8);
                color: var(--text-primary);
                font-size: 13px;
            }

            .form-group input:focus,
            .form-group select:focus {
                outline: none;
                border-color: var(--accent);
                box-shadow: 0 0 0 2px var(--accent-glow);
            }

            .form-actions {
                display: flex;
                gap: 10px;
                margin-top: 20px;
            }

            /* États */
            .loading {
                text-align: center;
                padding: 50px;
                color: var(--text-secondary);
                font-size: 14px;
            }

            .loading::before {
                content: '';
                display: block;
                width: 36px;
                height: 36px;
                border: 3px solid var(--border-subtle);
                border-top-color: var(--accent);
                border-radius: 50%;
                margin: 0 auto 16px;
                animation: spin 0.8s linear infinite;
            }

            @keyframes spin {
                to { transform: rotate(360deg); }
            }

            .empty-state {
                text-align: center;
                padding: 60px 20px;
                color: var(--text-secondary);
            }

            .empty-state-icon {
                font-size: 48px;
                margin-bottom: 16px;
                opacity: 0.4;
            }

            .hidden {
                display: none !important;
            }

            /* Scrollbar */
            ::-webkit-scrollbar {
                width: 6px;
                height: 6px;
            }
            ::-webkit-scrollbar-track {
                background: var(--bg-primary);
            }
            ::-webkit-scrollbar-thumb {
                background: rgba(30,95,122,0.35);
                border-radius: 3px;
            }
            ::-webkit-scrollbar-thumb:hover {
                background: rgba(30,95,122,0.6);
            }

            /* Selection */
            ::selection {
                background: rgba(30,95,122,0.25);
                color: var(--text-primary);
            }

        `;
    }

    /**
     * Obtient les scripts JavaScript
     */
    private obtenirScripts(): string {
        return `
            const vscode = acquireVsCodeApi();
            let currentData = null;
            let currentPage = 1;
            const itemsPerPage = 10;
            let currentTriageView = 'actives';
            let uiPrefsApplied = false;
            
            // Gestion des messages depuis l'extension
            window.addEventListener('message', event => {
                try {
                    const message = event.data;
                    switch (message.type) {
                        case 'update-data':
                            currentData = message.data;
                            if (!uiPrefsApplied) {
                                applyUIPreferencesFromData();
                                uiPrefsApplied = true;
                            }
                            updateDashboard();
                            break;
                        case 'show-message':
                            showMessage(message.content, message.severity);
                            break;
                    }
                } catch(e) {
                    console.error('Sentinel dashboard message error:', e);
                }
            });

            // Initialisation — résistant à la situation où DOMContentLoaded est déjà passé
            function initApp() {
                initializeEventListeners();
                vscode.postMessage({ type: 'request-data' });
                // Relance si aucune donnée reçue après 2 s (race condition au chargement)
                setTimeout(() => {
                    if (!currentData) { vscode.postMessage({ type: 'request-data' }); }
                }, 2000);
            }
            if (document.readyState === 'loading') {
                document.addEventListener('DOMContentLoaded', initApp);
            } else {
                initApp();
            }
            
            function initializeEventListeners() {
                document.getElementById('btn-rafraichir').addEventListener('click', () => {
                    vscode.postMessage({ type: 'rafraichir' });
                });

                document.getElementById('btn-exporter').addEventListener('click', () => {
                    showModal('modal-export');
                });

                // Filtres
                document.querySelectorAll('.triage-tab').forEach((tab) => {
                    tab.addEventListener('click', () => {
                        setTriageView(tab.dataset.view || 'actives');
                        filterVulnerabilities();
                    });
                });
                document.getElementById('filter-severite').addEventListener('change', filterVulnerabilities);
                document.getElementById('filter-search').addEventListener('input', filterVulnerabilities);

                // Modal export
                document.getElementById('btn-cancel-export').addEventListener('click', () => {
                    hideModal('modal-export');
                });
                document.querySelectorAll('.export-option').forEach(btn => {
                    btn.addEventListener('click', () => {
                        vscode.postMessage({ type: 'exporter', format: btn.dataset.format });
                        hideModal('modal-export');
                    });
                });
                document.querySelectorAll('.modal').forEach(modal => {
                    modal.addEventListener('click', (e) => {
                        if (e.target === modal) modal.style.display = 'none';
                    });
                });

                setTriageView('actives');
                startClock();
            }
            
            function updateDashboard() {
                if (!currentData) return;
                try {
                    updateScore();
                    updateStatistics();
                    updateEvolution();
                    updateTriageSummary();
                    updateVulnerabilitiesList();
                    updateRecommendations();
                    updateHistorique();
                } catch(e) {
                    console.error('Sentinel updateDashboard error:', e);
                }
            }

            function startClock() {
                function tick() {
                    const el = document.getElementById('last-update');
                    if (!el) return;
                    const now = new Date();
                    const date = now.toLocaleDateString('fr-FR', { day: '2-digit', month: '2-digit', year: 'numeric' });
                    const time = now.toLocaleTimeString('fr-FR', { hour: '2-digit', minute: '2-digit', second: '2-digit' });
                    el.textContent = date + '  ' + time;
                }
                tick();
                setInterval(tick, 1000);
            }

            function updateScore() {
                const score = currentData.scoreGlobal;
                const scoreElement = document.getElementById('score-value');
                const progressElement = document.getElementById('progress-fill');
                const detailsElement = document.getElementById('score-details');
                
                if (scoreElement) {
                    scoreElement.textContent = score;
                    
                    // Couleur selon le score
                    if (score >= 80) scoreElement.style.color = 'var(--color-safe)';
                    else if (score >= 60) scoreElement.style.color = 'var(--color-low)';
                    else if (score >= 40) scoreElement.style.color = 'var(--color-medium)';
                    else if (score >= 20) scoreElement.style.color = 'var(--color-high)';
                    else scoreElement.style.color = 'var(--color-critical)';
                }
                
                if (progressElement) {
                    progressElement.style.width = score + '%';
                }
                
                if (detailsElement) {
                    const total = currentData.statistiques.totalActives;
                    const corrigees = currentData.statistiques.totalCorrigees;
                    detailsElement.textContent = \`\${total} vulnerabilité(s) active(s), \${corrigees} corrigée(s)\`;
                }
            }
            
            function updateStatistics() {
                const stats = currentData.statistiques.distribution;
                
                document.getElementById('stat-critique').textContent = stats.CRITIQUE || 0;
                document.getElementById('stat-haute').textContent = stats.HAUTE || 0;
                document.getElementById('stat-moyenne').textContent = stats.MOYENNE || 0;
                document.getElementById('stat-basse').textContent = stats.BASSE || 0;
            }


            function updateVulnerabilitiesList() {
                const listElement = document.getElementById('vulnerabilities-list');
                if (!listElement || !currentData.vulnerabilitesActives) return;
                
                // Appliquer les filtres par onglet
                const vueTriage = currentTriageView;
                let baseVulns = [...currentData.vulnerabilitesActives];
                if (vueTriage === 'corrigees') {
                    baseVulns = [...(currentData.vulnerabilitesCorrigees || [])];
                } else if (vueTriage === 'faux_positifs') {
                    baseVulns = baseVulns.filter(v => Boolean(currentData.triage?.parHash?.[v.hashDetection]?.fauxPositif));
                } else if (vueTriage === 'ignorees') {
                    baseVulns = baseVulns.filter(v => currentData.triage?.parHash?.[v.hashDetection]?.statut === 'acceptee');
                } else {
                    // 'actives' : exclure ignorées (acceptee) et faux positifs
                    baseVulns = baseVulns.filter(v => {
                        const t = currentData.triage?.parHash?.[v.hashDetection];
                        return !t?.fauxPositif && t?.statut !== 'acceptee';
                    });
                }

                let filteredVulns = [...baseVulns];
                const severityFilter = document.getElementById('filter-severite').value;
                const searchFilter = document.getElementById('filter-search').value.toLowerCase();

                if (severityFilter !== 'all') {
                    filteredVulns = filteredVulns.filter(v => v.severite === severityFilter);
                }

                if (searchFilter) {
                    filteredVulns = filteredVulns.filter(v =>
                        v.nom.toLowerCase().includes(searchFilter) ||
                        v.message.toLowerCase().includes(searchFilter) ||
                        v.fichier.toLowerCase().includes(searchFilter)
                    );
                }
                
                // Pagination
                const totalPages = Math.ceil(filteredVulns.length / itemsPerPage);
                if (totalPages === 0) {
                    currentPage = 1;
                } else if (currentPage > totalPages) {
                    currentPage = totalPages;
                } else if (currentPage < 1) {
                    currentPage = 1;
                }
                const startIndex = (currentPage - 1) * itemsPerPage;
                const endIndex = startIndex + itemsPerPage;
                const pageVulns = filteredVulns.slice(startIndex, endIndex);
                
                // Generer le HTML
                if (pageVulns.length === 0) {
                    listElement.innerHTML = '<div class="loading">Aucune vulnérabilité trouvée</div>';
                } else {
                    listElement.innerHTML = pageVulns.map(vuln => createVulnerabilityItem(vuln)).join('');
                }
                
                // Mettre a jour la pagination
                updatePagination(filteredVulns.length, totalPages);
            }
            
            function createVulnerabilityItem(vuln) {
                const severityClass = 'severity-' + vuln.severite.toLowerCase();
                const severityText = {
                    'CRITIQUE': 'Critique',
                    'HAUTE': 'Haute',
                    'MOYENNE': 'Moyenne',
                    'BASSE': 'Basse'
                }[vuln.severite] || vuln.severite;
                const safeNom = escapeHtml(vuln.nom);
                const safeMessage = escapeHtml(vuln.message);
                const safeFichier = escapeHtml(vuln.fichier);
                const safeId = escapeHtml(vuln.id);

                const triage = currentData.triage?.parHash?.[vuln.hashDetection] || {
                    statut: 'a_revoir',
                    fauxPositif: false,
                    sla: { enRetard: false, echeance: new Date().toISOString() }
                };
                const estFauxPositif = Boolean(triage.fauxPositif);

                // En-tête commun — data-file/data-line pour éviter l'échappement des chemins Windows
                const header = [
                    '<div class="vulnerability-item ' + vuln.severite.toLowerCase() + '"',
                    ' data-file="' + safeFichier + '" data-line="' + vuln.ligne + '"',
                    ' onclick="navigateToVulnerability(this.dataset.file, this.dataset.line)">',
                    '  <div class="vulnerability-header">',
                    '    <div class="vulnerability-title">' + safeNom + '</div>',
                    '    <span class="vulnerability-severity ' + severityClass + '">' + severityText + '</span>',
                    '  </div>',
                    '  <div class="vulnerability-details">' + safeMessage + '</div>',
                    '  <div class="vulnerability-file">' + safeFichier + ':' + vuln.ligne + '</div>',
                ].join('');

                // Section Corrigées : statique, aucun contrôle
                if (currentTriageView === 'corrigees') {
                    return header + '  <div class="vulnerability-triage"><span style="color:var(--color-low);font-weight:600;">✔ Corrigée</span></div></div>';
                }

                // Section Ignorées : badge + bouton retour
                if (currentTriageView === 'ignorees') {
                    return [
                        header,
                        '  <div class="vulnerability-triage">',
                        '    <span style="color:var(--color-medium);font-weight:600;">⊘ Ignorée</span>',
                        '  </div>',
                        '  <div class="vulnerability-actions">',
                        '    <button class="btn btn-secondary btn-sm" onclick="event.stopPropagation(); restoreFromIgnored(\\'' + safeId + '\\')">Remettre dans Actives</button>',
                        '  </div>',
                        '</div>'
                    ].join('');
                }

                // Section Faux positifs : badge + bouton retour
                if (currentTriageView === 'faux_positifs') {
                    return [
                        header,
                        '  <div class="vulnerability-triage">',
                        '    <span style="color:var(--color-high);font-weight:600;">⊘ Faux positif</span>',
                        '  </div>',
                        '  <div class="vulnerability-actions">',
                        '    <button class="btn btn-secondary btn-sm" onclick="event.stopPropagation(); toggleFalsePositive(\\'' + safeId + '\\', false)">Retirer des faux positifs</button>',
                        '  </div>',
                        '</div>'
                    ].join('');
                }

                // Section Actives : case faux positif + corriger + ignorer
                return [
                    header,
                    '  <div class="vulnerability-triage">',
                    '    <label onclick="event.stopPropagation();">',
                    '      <input type="checkbox"' + (estFauxPositif ? ' checked' : '') + ' onchange="toggleFalsePositive(\\'' + safeId + '\\', this.checked)">',
                    '      Faux positif',
                    '    </label>',
                    '  </div>',
                    '  <div class="vulnerability-actions">',
                    '    <button class="btn btn-primary btn-sm" onclick="event.stopPropagation(); fixVulnerability(\\'' + safeId + '\\')">Corriger</button>',
                    '    <button class="btn btn-secondary btn-sm" onclick="event.stopPropagation(); ignoreVulnerability(\\'' + safeId + '\\')">Ignorer</button>',
                    '  </div>',
                    '</div>'
                ].join('');
            }

            
            function updatePagination(totalItems, totalPages) {
                const paginationElement = document.getElementById('pagination');
                if (!paginationElement) return;
                
                if (totalPages <= 1) {
                    paginationElement.innerHTML = '';
                    return;
                }
                
                let html = '';
                
                // Bouton precedent
                html += \`<button class="page-btn" \${currentPage === 1 ? 'disabled' : ''} 
                         onclick="changePage(\${currentPage - 1})">&laquo; Precedent</button>\`;
                
                // Pages
                const startPage = Math.max(1, currentPage - 2);
                const endPage = Math.min(totalPages, currentPage + 2);
                
                for (let i = startPage; i <= endPage; i++) {
                    html += \`<button class="page-btn \${i === currentPage ? 'active' : ''}" 
                             onclick="changePage(\${i})">\${i}</button>\`;
                }
                
                // Bouton suivant
                html += \`<button class="page-btn" \${currentPage === totalPages ? 'disabled' : ''} 
                         onclick="changePage(\${currentPage + 1})">Suivant &raquo;</button>\`;
                
                paginationElement.innerHTML = html;
            }
            
            function updateCharts() {
                // Implmentation simplifiee des graphiques
                // Dans une version complete, on utiliserait Chart.js
                const chartsSection = document.getElementById('charts-section');
                if (chartsSection) {
                    chartsSection.style.display = 'grid';
                }
            }

            function setTriageView(view) {
                currentTriageView = view;
                document.querySelectorAll('.triage-tab').forEach((tab) => {
                    tab.classList.toggle('active', tab.dataset.view === view);
                });
            }

            function applyUIPreferencesFromData() {
                const prefs = currentData?.preferencesUI;
                if (!prefs) { return; }
                const severite = document.getElementById('filter-severite');
                const recherche = document.getElementById('filter-search');
                if (severite && ['all', 'CRITIQUE', 'HAUTE', 'MOYENNE', 'BASSE'].includes(prefs.severite)) {
                    severite.value = prefs.severite;
                }
                if (recherche && typeof prefs.recherche === 'string') {
                    recherche.value = prefs.recherche;
                }
                const vue = ['actives', 'faux_positifs', 'ignorees', 'corrigees'].includes(prefs.vueTriage)
                    ? prefs.vueTriage
                    : 'actives';
                setTriageView(vue);
            }

            function saveUIPreferences() {
                vscode.postMessage({
                    type: 'sauvegarder-preferences-ui',
                    vueTriage: currentTriageView,
                    severite: document.getElementById('filter-severite').value,
                    categorie: 'all',
                    recherche: document.getElementById('filter-search').value
                });
            }
            
            function filterVulnerabilities() {
                currentPage = 1;
                saveUIPreferences();
                updateVulnerabilitiesList();
            }
            
            function changePage(page) {
                currentPage = page;
                updateVulnerabilitiesList();
                window.scrollTo({ top: 0, behavior: 'smooth' });
            }
            
            function navigateToVulnerability(file, line) {
                vscode.postMessage({
                    type: 'naviguer-vers',
                    fichier: file,
                    ligne: line
                });
            }
            
            function fixVulnerability(id) {
                vscode.postMessage({
                    type: 'corriger-vulnerabilite',
                    id: id
                });
            }
            
            function ignoreVulnerability(id) {
                // Déplace la vulnérabilité dans l'onglet Ignorées (statut = acceptee)
                vscode.postMessage({ type: 'changer-statut', id: id, statut: 'acceptee' });
            }

            function restoreFromIgnored(id) {
                // Remet la vulnérabilité dans Actives
                vscode.postMessage({ type: 'changer-statut', id: id, statut: 'a_revoir' });
            }

            function changeVulnerabilityStatus(id, statut) {
                vscode.postMessage({
                    type: 'changer-statut',
                    id: id,
                    statut: statut
                });
            }

            function toggleFalsePositive(id, valeur) {
                vscode.postMessage({
                    type: 'toggle-faux-positif',
                    id: id,
                    valeur: valeur
                });
            }

            function updateEvolution() {
                const evol = currentData.statistiques && currentData.statistiques.evolution;
                if (!evol) return;
                const jour = document.getElementById('evol-jour');
                const semaine = document.getElementById('evol-semaine');
                const mois = document.getElementById('evol-mois');
                if (jour) jour.textContent = evol.jour || 0;
                if (semaine) semaine.textContent = evol.semaine || 0;
                if (mois) mois.textContent = evol.mois || 0;
            }

            function updateTriageSummary() {
                const triage = currentData.triage;
                const compteurs = triage && triage.compteurs;
                const el = (id) => document.getElementById(id);
                if (compteurs) {
                    if (el('triage-a-revoir')) el('triage-a-revoir').textContent = compteurs.aRevoir || 0;
                    if (el('triage-acceptees')) el('triage-acceptees').textContent = compteurs.acceptees || 0;
                    if (el('triage-faux-positifs')) el('triage-faux-positifs').textContent = compteurs.fauxPositifs || 0;
                }
                const totalCorrigees = currentData.statistiques && currentData.statistiques.totalCorrigees;
                if (el('triage-corrigees')) el('triage-corrigees').textContent = totalCorrigees || 0;
            }

            function updateRecommendations() {
                const reco = currentData.recommendations;
                if (!reco) return;
                const badge = document.getElementById('reco-score-badge');
                if (badge) {
                    const score = currentData.scoreGlobal;
                    badge.textContent = score + '/100';
                    badge.style.background = score >= 80 ? 'rgba(32,138,94,0.15)' : score >= 60 ? 'rgba(230,180,0,0.15)' : score >= 40 ? 'rgba(220,100,0,0.15)' : 'rgba(210,50,50,0.15)';
                    badge.style.color = score >= 80 ? 'var(--color-safe)' : score >= 60 ? 'var(--color-low)' : score >= 40 ? 'var(--color-medium)' : 'var(--color-critical)';
                }
                const renderList = (listId, items) => {
                    const ul = document.getElementById(listId);
                    if (!ul) return;
                    if (!items || items.length === 0) {
                        ul.innerHTML = '<div class="reco-empty">Aucune recommandation.</div>';
                        return;
                    }
                    ul.innerHTML = items.map(text => \`<li><span class="reco-icon">▸</span><span>\${escapeHtml(text)}</span></li>\`).join('');
                };
                renderList('reco-immediates', reco.immediates);
                renderList('reco-longterm', reco.aTerme);
            }

            function updateHistorique() {
                const historique = currentData.historique;
                const list = document.getElementById('historique-list');
                const count = document.getElementById('historique-count');
                if (!list) return;
                if (!historique || historique.length === 0) {
                    list.innerHTML = '<div class="historique-empty">Aucune action enregistrée.</div>';
                    if (count) count.textContent = '0 événement(s)';
                    return;
                }
                if (count) count.textContent = historique.length + ' événement(s)';

                const actionMeta = {
                    'correction_appliquee':  { icon: '✔', label: 'Correction appliquée (dashboard)' },
                    'correction_externe':    { icon: '✔', label: 'Correction appliquée (éditeur)' },
                    'correction_fichier':    { icon: '✔', label: 'Correction détectée dans le fichier' },
                    'correction_echec':      { icon: '✗', label: 'Échec de correction' },
                    'triage_statut':         { icon: '↻', label: 'Statut modifié' },
                    'triage_faux_positif':   { icon: '⊘', label: 'Faux positif' },
                    'analyse_complete':      { icon: '🔍', label: 'Analyse complète' },
                };

                const statutLabel = { 'acceptee': 'Ignorée', 'a_revoir': 'Active', 'corrigee': 'Corrigée' };
                list.innerHTML = historique.slice(0, 50).map(item => {
                    // Pour "Ignorer" : triage_statut avec statut=acceptee → label spécifique
                    let meta = actionMeta[item.action] || { icon: '•', label: escapeHtml(item.action) };
                    if (item.action === 'triage_statut' && item.details?.statut === 'acceptee') {
                        meta = { icon: '⊘', label: 'Vulnérabilité ignorée' };
                    } else if (item.action === 'triage_statut' && item.details?.statut === 'a_revoir') {
                        meta = { icon: '↺', label: 'Remise dans Actives' };
                    }
                    const d = new Date(item.date);
                    const dateStr = d.toLocaleDateString('fr-FR', { day: '2-digit', month: '2-digit' })
                        + ' ' + d.toLocaleTimeString('fr-FR', { hour: '2-digit', minute: '2-digit' });
                    const det = item.details;
                    let detailStr = '';
                    if (det) {
                        if (det.nom) { detailStr = escapeHtml(det.nom); }
                        if (det.fichier) { detailStr += (detailStr ? ' — ' : '') + escapeHtml(det.fichier.split(/[\\/]/).pop() || det.fichier) + (det.ligne ? ':' + det.ligne : ''); }
                        if (det.statut) { detailStr += (detailStr ? ' → ' : '') + (statutLabel[det.statut] || escapeHtml(det.statut)); }
                        if (det.raison) { detailStr += (detailStr ? ' : ' : '') + escapeHtml(det.raison); }
                    }
                    return \`<div class="historique-item">
                        <span class="historique-icon">\${meta.icon}</span>
                        <div style="flex:1;min-width:0;">
                            <div class="historique-action">\${meta.label}</div>
                            \${detailStr ? '<div class="historique-details">' + detailStr + '</div>' : ''}
                        </div>
                        <span class="historique-date">\${dateStr}</span>
                    </div>\`;
                }).join('');
            }

            function escapeHtml(value) {
                return String(value)
                    .replaceAll('&', '&amp;')
                    .replaceAll('<', '&lt;')
                    .replaceAll('>', '&gt;')
                    .replaceAll('"', '&quot;')
                    .replaceAll("'", '&#39;');
            }

            function showModal(modalId) {
                const modal = document.getElementById(modalId);
                if (modal) {
                    modal.style.display = 'flex';
                }
            }
            
            function hideModal(modalId) {
                const modal = document.getElementById(modalId);
                if (modal) {
                    modal.style.display = 'none';
                }
            }
            
            function showMessage(content, severity = 'info') {
                console.warn('[Sentinel]', severity, content);
            }
        `;
    }

    /**
     * Envoie les donnees au webview
     */
    private envoyerDonneesAuWebview(): void {
        if (!this.panneau) {
            return;
        }

        this.panneau.webview.postMessage({
            type: 'update-data',
            data: this.donnees
        });
    }

    /**
     * Configure les messages du webview
     */
    private configurerMessages(): void {
        if (!this.panneau) {
            return;
        }

        this.panneau.webview.onDidReceiveMessage(
            async (message) => {
                switch (message.type) {
                    case 'request-data':
                        this.calculerDonnees();
                        this.envoyerDonneesAuWebview();
                        break;
                        
                    case 'rafraichir':
                        if (this.onRafraichirCallback) {
                            this.onRafraichirCallback().catch((e) =>
                                console.error('Sentinel: erreur rafraîchissement:', e)
                            );
                        } else {
                            this.rafraichir();
                        }
                        break;
                        
                    case 'exporter':
                        await this.exporter(message.format);
                        break;
                        
                    case 'corriger-vulnerabilite': {
                        const vuln = this.trouverVulnerabiliteParId(message.id);
                        if (vuln && vuln.correction) {
                            const uri = this.convertirCheminEnUri(vuln.fichier);
                            if (!uri) {
                                break;
                            }

                            try {
                                const document = await vscode.workspace.openTextDocument(uri);
                                // Pré-enregistrer avant le scan de re-validation pour éviter correction_fichier
                                this.vulnerabilitesCorrigees.set(vuln.hashDetection, { ...vuln });
                                this.mettreAJourEtatTriage(vuln.hashDetection, { statut: 'corrigee', fauxPositif: false });
                                const succes = await vscode.commands.executeCommand<boolean>(
                                    'sentinel.corrigerVulnerabilite',
                                    document,
                                    vuln,
                                    vuln.correction
                                );

                                if (succes) {
                                    this.ajouterHistorique('correction_appliquee', {
                                        id: vuln.id,
                                        nom: vuln.nom,
                                        fichier: vuln.fichier,
                                        ligne: vuln.ligne
                                    });
                                } else {
                                    this.vulnerabilitesCorrigees.delete(vuln.hashDetection);
                                    this.mettreAJourEtatTriage(vuln.hashDetection, { statut: 'a_revoir', fauxPositif: false });
                                }
                            } catch (erreur) {
                                this.ajouterHistorique('correction_echec', {
                                    id: vuln.id,
                                    nom: vuln.nom,
                                    fichier: vuln.fichier,
                                    ligne: vuln.ligne,
                                    raison: erreur instanceof Error ? erreur.message : 'Erreur inconnue'
                                });
                            }
                        }
                        break;
                    }

                    case 'ignorer-vulnerabilite': {
                        const vuln = this.trouverVulnerabiliteParId(message.id);
                        if (vuln) {
                            await vscode.commands.executeCommand('sentinel.ignorerVulnerabilite', vuln);
                        }
                        break;
                    }

                    case 'changer-statut': {
                        const vuln = this.trouverVulnerabiliteParId(message.id);
                        if (!vuln) {
                            break;
                        }
                        const statut = message.statut as StatutTriageVulnerabilite;
                        if (!['a_revoir', 'acceptee', 'corrigee'].includes(statut)) {
                            break;
                        }
                        this.obtenirOuCreerEtatTriage(vuln);
                        this.mettreAJourEtatTriage(vuln.hashDetection, { statut });
                        // Synchroniser vulnerabilitesCorrigees avec le triage manuel
                        if (statut === 'corrigee') {
                            this.vulnerabilitesCorrigees.set(vuln.hashDetection, { ...vuln });
                        } else {
                            this.vulnerabilitesCorrigees.delete(vuln.hashDetection);
                        }
                        this.ajouterHistorique('triage_statut', {
                            id: vuln.id,
                            nom: vuln.nom,
                            fichier: vuln.fichier,
                            statut
                        });
                        this.rafraichir();
                        break;
                    }

                    case 'toggle-faux-positif': {
                        const vuln = this.trouverVulnerabiliteParId(message.id);
                        if (!vuln) {
                            break;
                        }
                        this.obtenirOuCreerEtatTriage(vuln);
                        const estFauxPositif = Boolean(message.valeur);
                        this.mettreAJourEtatTriage(vuln.hashDetection, {
                            fauxPositif: estFauxPositif
                        });
                        if (estFauxPositif) {
                            // Cochage : ajouter dans l'historique
                            this.ajouterHistorique('triage_faux_positif', {
                                id: vuln.id,
                                nom: vuln.nom,
                                fichier: vuln.fichier,
                                fauxPositif: true
                            });
                        } else {
                            // Décochage : retirer l'entrée précédente de l'historique
                            const idx = this.historiqueEvenements.findIndex(
                                (e) => e.action === 'triage_faux_positif' && (e.details as any)?.id === vuln.id
                            );
                            if (idx !== -1) {
                                this.historiqueEvenements.splice(idx, 1);
                            }
                        }
                        this.rafraichir();
                        break;
                    }

                    case 'sauvegarder-preferences-ui': {
                        this.preferencesUI = {
                            vueTriage: message.vueTriage ?? 'actives',
                            severite: message.severite ?? 'all',
                            categorie: message.categorie ?? 'all',
                            recherche: message.recherche ?? ''
                        };
                        this.sauvegarderPreferencesUIPersistantes();
                        break;
                    }
                        
                    case 'naviguer-vers':
                        await this.naviguerVersVulnerabilite(message.fichier, message.ligne);
                        break;
                        
                    case 'open-help':
                        vscode.env.openExternal(vscode.Uri.parse('https://github.com/dosseh-togbedji/sentinel-vscode'));
                        break;
                }
            },
            undefined
        );
    }

    /**
     * Genere un rapport HTML
     */
    private genererRapportHTML(): string {
        const date = new Date().toLocaleDateString('fr-FR');
        
        return `
            <!DOCTYPE html>
            <html>
            <head>
                <meta charset="UTF-8">
                <title>Rapport de Sécurité Sentinel - ${date}</title>
                <style>
                    body { font-family: Arial, sans-serif; margin: 40px; }
                    .header { text-align: center; margin-bottom: 40px; }
                    .score { font-size: 48px; font-weight: bold; text-align: center; margin: 20px 0; }
                    .stats { display: flex; justify-content: center; gap: 20px; margin: 30px 0; }
                    .stat-card { padding: 20px; border-radius: 8px; color: white; text-align: center; }
                    .critical { background: #dc3545; }
                    .high { background: #fd7e14; }
                    .medium { background: #ffc107; }
                    .low { background: #28a745; }
                    .vulnerability { border: 1px solid #ddd; padding: 15px; margin: 10px 0; border-radius: 5px; }
                    .footer { margin-top: 40px; text-align: center; color: #666; font-size: 12px; }
                </style>
            </head>
            <body>
                <div class="header">
                    <h1>Rapport de Sécurité Sentinel</h1>
                    <p>Génerer le ${date}</p>
                    <p>Développé par DOSSEH Credel & TOGBEDJI Jude</p>
                </div>
                
                <div class="score">
                    Score: ${this.donnees.scoreGlobal}/100
                </div>
                
                <div class="stats">
                    <div class="stat-card critical">
                        ${this.donnees.statistiques.distribution.CRITIQUE || 0}<br>
                        Critiques
                    </div>
                    <div class="stat-card high">
                        ${this.donnees.statistiques.distribution.HAUTE || 0}<br>
                        Hautes
                    </div>
                    <div class="stat-card medium">
                        ${this.donnees.statistiques.distribution.MOYENNE || 0}<br>
                        Moyennes
                    </div>
                    <div class="stat-card low">
                        ${this.donnees.statistiques.distribution.BASSE || 0}<br>
                        Basses
                    </div>
                </div>
                
                <h2>Vulnérabilités Actives (${this.donnees.statistiques.totalActives})</h2>
                ${this.donnees.vulnerabilitesActives.map(v => `
                    <div class="vulnerability">
                        <h3>${v.nom} - ${v.severite}</h3>
                        <p><strong>Fichier:</strong> ${v.fichier}:${v.ligne}</p>
                        <p><strong>Description:</strong> ${v.message}</p>
                        ${v.correction ? `<p><strong>Correction:</strong> ${v.correction.description}</p>` : ''}
                    </div>
                `).join('')}
                
                <div class="footer">
                    <p>Rapport généré par Sentinel Analyseur de sécurité</p>
                    <p>Pour plus d'informations: https://github.com/dosseh-togbedji/sentinel-vscode</p>
                </div>
            </body>
            </html>
        `;
    }

    /**
     * Genere un rapport CSV
     */
    private genererRapportCSV(): string {
        const lignes: string[] = [];
        
        // En-tte
        lignes.push('Nom,Severite,Categorie,Fichier,Ligne,Message,Correction');
        
        // Donnes
        for (const vuln of this.donnees.vulnerabilitesActives) {
            const correction = vuln.correction ? vuln.correction.description.replace(/,/g, ';') : '';
            lignes.push(
                `"${vuln.nom}",${vuln.severite},${vuln.categorie},"${vuln.fichier}",${vuln.ligne},"${vuln.message}","${correction}"`
            );
        }
        
        return lignes.join('\n');
    }

    private mettreAJourHistoriqueCorrections(
        anciennesVulnerabilites: Vulnerabilite[],
        nouvellesVulnerabilites: Vulnerabilite[]
    ): void {
        const nouvellesActives = nouvellesVulnerabilites.filter((v) => !v.ignoree);
        const nouveauxHash = new Set(nouvellesActives.map((v) => v.hashDetection));

        for (const vuln of nouvellesActives) {
            this.obtenirOuCreerEtatTriage(vuln);
            // Si une vuln marquée corrigée réapparaît dans le scan, réinitialiser son état
            if (this.vulnerabilitesCorrigees.has(vuln.hashDetection) && this.analyseInitialeTerminee) {
                this.vulnerabilitesCorrigees.delete(vuln.hashDetection);
                this.mettreAJourEtatTriage(vuln.hashDetection, { statut: 'a_revoir' });
            }
        }

        // Détecter les vulns qui ont disparu du scan → corrigées directement dans le fichier
        if (this.analyseInitialeTerminee) {
            // Empreinte contenu : idRegle + fichier + codeVulnerable (indépendante du numéro de ligne)
            // Permet de distinguer une vraie correction d'un simple décalage de lignes
            const nouvellesParEmpreinte = new Set(
                nouvellesActives.map((v) => `${v.idRegle}|${v.fichier}|${v.codeVulnerable ?? ''}`)
            );

            for (const vuln of anciennesVulnerabilites) {
                if (nouveauxHash.has(vuln.hashDetection)) { continue; }
                // Déjà enregistrée via notifierCorrectionExterne ou un scan précédent
                if (this.vulnerabilitesCorrigees.has(vuln.hashDetection)) { continue; }
                const etat = this.etatsTriageParHash.get(vuln.hashDetection);
                // Ignorée ou faux positif intentionnellement : ne pas marquer corrigée
                if (etat?.statut === 'acceptee' || etat?.fauxPositif) { continue; }
                // Même règle + même fichier + même code encore présents → décalage de lignes, pas une correction
                const empreinte = `${vuln.idRegle}|${vuln.fichier}|${vuln.codeVulnerable ?? ''}`;
                if (nouvellesParEmpreinte.has(empreinte)) { continue; }
                // Vraiment disparue : correction manuelle dans le fichier
                // On met à jour le compteur sans émettre d'événement dans l'historique
                this.vulnerabilitesCorrigees.set(vuln.hashDetection, { ...vuln });
                this.mettreAJourEtatTriage(vuln.hashDetection, { statut: 'corrigee' });
            }
        }
    }

    private grouperVulnerabilitesParFichier(vulnerabilites: Vulnerabilite[]): Map<string, Vulnerabilite[]> {
        const groupes = new Map<string, Vulnerabilite[]>();

        for (const vuln of vulnerabilites) {
            const groupe = groupes.get(vuln.fichier) || [];
            groupe.push(vuln);
            groupes.set(vuln.fichier, groupe);
        }

        return groupes;
    }

    private convertirCheminEnUri(fichier: string): vscode.Uri | null {
        if (!fichier || fichier.trim().length === 0) {
            return null;
        }

        if (fichier.startsWith('file:')) {
            return vscode.Uri.parse(fichier);
        }

        return vscode.Uri.file(fichier);
    }

    private ajouterHistorique(action: string, details: any): void {
        this.historiqueEvenements.unshift({
            date: new Date(),
            action,
            details
        });

        const LIMITE_HISTORIQUE = 200;
        if (this.historiqueEvenements.length > LIMITE_HISTORIQUE) {
            this.historiqueEvenements.length = LIMITE_HISTORIQUE;
        }
    }

    private calculerEvolutionCorrections(): { jour: number; semaine: number; mois: number } {
        const maintenant = Date.now();
        const unJour = 24 * 60 * 60 * 1000;
        const uneSemaine = 7 * unJour;
        const unMois = 30 * unJour;

        let jour = 0;
        let semaine = 0;
        let mois = 0;

        const actionsCorrection = new Set(['correction_appliquee', 'correction_externe', 'correction_fichier']);
        for (const entree of this.historiqueEvenements) {
            if (!actionsCorrection.has(entree.action)) { continue; }
            const age = maintenant - new Date(entree.date).getTime();
            if (age <= unMois) { mois++; }
            if (age <= uneSemaine) { semaine++; }
            if (age <= unJour) { jour++; }
        }

        return { jour, semaine, mois };
    }

    private obtenirOuCreerEtatTriage(vulnerabilite: Vulnerabilite): EtatTriageVulnerabilite {
        const existant = this.etatsTriageParHash.get(vulnerabilite.hashDetection);
        if (existant) {
            return existant;
        }

        const etat: EtatTriageVulnerabilite = {
            hashDetection: vulnerabilite.hashDetection,
            statut: 'a_revoir',
            fauxPositif: false,
            dateMiseAJour: new Date()
        };
        this.etatsTriageParHash.set(vulnerabilite.hashDetection, etat);
        return etat;
    }

    private mettreAJourEtatTriage(
        hashDetection: string,
        patch: Partial<Pick<EtatTriageVulnerabilite, 'statut' | 'fauxPositif' | 'commentaire'>>
    ): void {
        const actuel = this.etatsTriageParHash.get(hashDetection);
        if (!actuel) {
            return;
        }
        const prochain: EtatTriageVulnerabilite = {
            ...actuel,
            ...patch,
            dateMiseAJour: new Date()
        };
        this.etatsTriageParHash.set(hashDetection, prochain);
        this.sauvegarderEtatTriagePersistant();
    }

    private chargerEtatTriagePersistant(): void {
        if (!this.contexteExtension) {
            return;
        }

        const store = vscode.workspace.workspaceFolders?.length
            ? this.contexteExtension.workspaceState
            : this.contexteExtension.globalState;

        const sauvegarde = store.get<Record<string, {
            hashDetection: string;
            statut: StatutTriageVulnerabilite;
            fauxPositif: boolean;
            dateMiseAJour: string;
            commentaire?: string;
        }>>(this.clePersistenceTriage);

        if (!sauvegarde) {
            return;
        }

        for (const entree of Object.values(sauvegarde)) {
            if (!entree?.hashDetection) {
                continue;
            }
            this.etatsTriageParHash.set(entree.hashDetection, {
                hashDetection: entree.hashDetection,
                statut: entree.statut,
                fauxPositif: entree.fauxPositif,
                dateMiseAJour: new Date(entree.dateMiseAJour),
                commentaire: entree.commentaire
            });
        }
    }

    private sauvegarderEtatTriagePersistant(): void {
        if (!this.contexteExtension) {
            return;
        }
        const store = vscode.workspace.workspaceFolders?.length
            ? this.contexteExtension.workspaceState
            : this.contexteExtension.globalState;

        const serialise: Record<string, any> = {};
        for (const [hash, etat] of this.etatsTriageParHash.entries()) {
            serialise[hash] = {
                hashDetection: etat.hashDetection,
                statut: etat.statut,
                fauxPositif: etat.fauxPositif,
                dateMiseAJour: etat.dateMiseAJour.toISOString(),
                commentaire: etat.commentaire
            };
        }

        void store.update(this.clePersistenceTriage, serialise);
    }

    private chargerPreferencesUIPersistantes(): void {
        if (!this.contexteExtension) {
            return;
        }
        const store = vscode.workspace.workspaceFolders?.length
            ? this.contexteExtension.workspaceState
            : this.contexteExtension.globalState;
        const prefs = store.get<PreferencesUIPanneau>(this.clePersistenceUIPrefs);
        if (!prefs) {
            return;
        }
        this.preferencesUI = {
            vueTriage: prefs.vueTriage ?? 'actives',
            severite: prefs.severite ?? 'all',
            categorie: prefs.categorie ?? 'all',
            recherche: prefs.recherche ?? ''
        };
    }

    private sauvegarderPreferencesUIPersistantes(): void {
        if (!this.contexteExtension) {
            return;
        }
        const store = vscode.workspace.workspaceFolders?.length
            ? this.contexteExtension.workspaceState
            : this.contexteExtension.globalState;
        void store.update(this.clePersistenceUIPrefs, this.preferencesUI);
    }

    private calculerSyntheseTriage(etatsTriage: Map<string, EtatTriageVulnerabilite>): DonneesPanneauSecurite['triage'] {
        const compteurs = {
            aRevoir: 0,
            acceptees: 0,
            corrigees: 0,
            fauxPositifs: 0
        };
        const parHash: Record<string, EtatTriageVulnerabilite> = {};

        for (const [hash, etat] of etatsTriage.entries()) {
            if (etat.fauxPositif) {
                // Les faux positifs ont leur propre catégorie, ne pas les compter dans aRevoir
                compteurs.fauxPositifs++;
            } else if (etat.statut === 'a_revoir') {
                compteurs.aRevoir++;
            } else if (etat.statut === 'acceptee') {
                compteurs.acceptees++;
            } else if (etat.statut === 'corrigee') {
                compteurs.corrigees++;
            }

            parHash[hash] = etat;
        }

        return { parHash, compteurs };
    }

    /**
     * Affiche la liste des corrections
     */
    private afficherListeCorrections(vulnerabilites: Vulnerabilite[]): void {
        const items = vulnerabilites.map(v => ({
            label: `${v.severite}: ${v.nom}`,
            description: v.fichier,
            detail: v.message,
            vulnerabilite: v
        }));
        
        vscode.window.showQuickPick(items, {
            placeHolder: 'Sélectionnez une vulnérabilité pour voir les details'
        });
    }

    /**
     * Cre des donnees vides pour le panneau
     */
    private trouverVulnerabiliteParId(id: string): Vulnerabilite | undefined {
        for (const liste of this.vulnerabilitesParFichier.values()) {
            const vuln = liste.find(v => v.id === id);
            if (vuln) {
                return vuln;
            }
        }

        return undefined;
    }

    private creerDonneesVides(): DonneesPanneauSecurite {
        return {
            scoreGlobal: 100,
            vulnerabilitesActives: [],
            vulnerabilitesCorrigees: [],
            statistiques: {
                totalActives: 0,
                totalCorrigees: 0,
                evolution: { jour: 0, semaine: 0, mois: 0 },
                distribution: { 'CRITIQUE': 0, 'HAUTE': 0, 'MOYENNE': 0, 'BASSE': 0 }
            },
            recommendations: {
                immediates: ['Aucune action immediate nécessaire'],
                aTerme: ['Continuer les bonnes pratiques de securité']
            },
            historique: [],
            triage: {
                parHash: {},
                compteurs: {
                    aRevoir: 0,
                    acceptees: 0,
                    corrigees: 0,
                    fauxPositifs: 0
                }
            },
            preferencesUI: { ...this.preferencesUI }
        };
    }

    /**
     * Charge la configuration depuis VSCode
     */
    private chargerConfiguration(): ConfigurationPanneau {
        const config = vscode.workspace.getConfiguration('sentinel.panneau');
        
        return {
            theme: config.get('theme', 'auto') as 'sombre' | 'clair' | 'auto',
            afficherGraphiques: config.get('afficherGraphiques', true),
            afficherStatistiques: config.get('afficherStatistiques', true),
            afficherHistorique: config.get('afficherHistorique', false),
            rafraichissementAuto: config.get('rafraichissementAuto', true),
            intervalleRafraichissement: config.get('intervalleRafraichissement', 30)
        };
    }


    /**
     * Initialise les abonnements aux evenements
     */
    private initialiserAbonnements(): void {
        // Configuration
        this.abonnementConfiguration = vscode.workspace.onDidChangeConfiguration(e => {
            if (e.affectsConfiguration('sentinel.panneau')) {
                this.configuration = this.chargerConfiguration();
                this.rafraichir();
            }
        });
        
        // Modifications de documents
        this.abonnementModifications = vscode.workspace.onDidChangeTextDocument(() => {
            // On pourrait rafrachir automatiquement ici
        });
    }

    /**
     * Dmarre le rafrachissement automatique
     */
    private demarrerRafraichissementAuto(): void {
        this.arreterRafraichissementAuto();
        
        this.intervalleRafraichissement = setInterval(() => {
            this.rafraichir();
        }, this.configuration.intervalleRafraichissement * 1000);
    }

    /**
     * Arrte le rafrachissement automatique
     */
    private arreterRafraichissementAuto(): void {
        if (this.intervalleRafraichissement) {
            clearInterval(this.intervalleRafraichissement);
            this.intervalleRafraichissement = undefined;
        }
    }
}






