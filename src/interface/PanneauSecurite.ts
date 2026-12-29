// src/interface/PanneauSecurite.ts

import * as vscode from 'vscode';
import * as crypto from 'crypto';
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
export class PanneauSecurite implements vscode.WebviewViewProvider {
    private panneau: vscode.WebviewPanel | undefined;
    /** Webviews ouvertes : onglet et vue latérale */
    private readonly webviews = new Set<vscode.Webview>();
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
            { retainContextWhenHidden: true }
        );
        const { webview } = this.panneau;
        this.installerWebview(webview);

        // Configurer la fermeture
        this.panneau.onDidDispose(() => {
            this.panneau = undefined;
            this.webviews.delete(webview);
            this.arreterRafraichissementAuto();
        });

        // Demarrer le rafraichissement auto si configure
        if (this.configuration.rafraichissementAuto) {
            this.demarrerRafraichissementAuto();
        }
    }

    /**
     * Remplit la vue de la barre latérale (appelé par VS Code)
     */
    resolveWebviewView(vue: vscode.WebviewView): void {
        this.installerWebview(vue.webview);
        vue.onDidDispose(() => this.webviews.delete(vue.webview));
    }

    private installerWebview(webview: vscode.Webview): void {
        const media = vscode.Uri.joinPath(this.contexteExtension!.extensionUri, 'media');
        webview.options = { enableScripts: true, localResourceRoots: [media] };
        this.configurerMessages(webview);
        webview.html = this.obtenirHTML(webview, media);
        this.webviews.add(webview);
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

        this.envoyerDonneesAuWebview();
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
        this.envoyerDonneesAuWebview();
    }

    setRafraichirCallback(callback: () => Promise<void>): void {
        this.onRafraichirCallback = callback;
    }

    /**
     * Rafraichit le panneau avec les donnees actuelles
     */
    rafraichir(): void {
        this.calculerDonnees();
        
        this.envoyerDonneesAuWebview();
    }

    /**
     * Exporte les donnees du panneau
     */
    async exporter(): Promise<void> {
        const format = await vscode.window.showQuickPick(['html', 'csv', 'json'], { placeHolder: 'Format du rapport' });
        if (!format) {
            return;
        }
        const date = new Date().toISOString().split('T')[0];
        const nomFichier = `rapport-sentinel-${date}.${format}`;
        
        const options: vscode.SaveDialogOptions = {
            defaultUri: vscode.Uri.file(nomFichier),
            filters: {
                [format.toUpperCase()]: [format],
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
    async appliquerToutesCorrections(fichier?: string): Promise<void> {
        const vulnerabilites = this.donnees.vulnerabilitesActives.filter((v) =>
            v.correction && (!fichier || v.fichier === fichier) && this.estATraiter(this.etatsTriageParHash.get(v.hashDetection)));
        if (vulnerabilites.length === 0) {
            vscode.window.showInformationMessage('Aucune correction disponible');
            return;
        }

        const fichiers = new Set(vulnerabilites.map((v) => v.fichier));
        const reponse = await vscode.window.showWarningMessage(
            `Corriger automatiquement ${vulnerabilites.length} problème(s) dans ${fichiers.size} fichier(s) ?`,
            { modal: true, detail: 'Les cas sans correction fiable sont laissés intacts. Les fichiers modifiés ne sont pas enregistrés : relisez-les avant.' },
            'Corriger'
        );
        if (reponse !== 'Corriger') {
            return;
        }

        let corrigees = 0;
        let refusees = 0;
        for (const chemin of fichiers) {
            try {
                const document = await vscode.workspace.openTextDocument(this.convertirCheminEnUri(chemin)!);
                const resultat = await vscode.commands.executeCommand<{ corrigees: number; erreurs: string[] } | undefined>(
                    'sentinel.appliquerToutesCorrections',
                    document,
                    { sansConfirmation: true, silencieux: true }
                );
                corrigees += resultat?.corrigees ?? 0;
                refusees += resultat?.erreurs.length ?? 0;
            } catch (erreur) {
                refusees++;
                this.ajouterHistorique('correction_echec', {
                    fichier: chemin,
                    raison: erreur instanceof Error ? erreur.message : 'Ouverture du fichier impossible'
                });
            }
        }

        vscode.window.showInformationMessage(
            `Sentinel : ${corrigees} problème(s) corrigé(s)${refusees > 0 ? `, ${refusees} à traiter à la main` : ''}.`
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
        
        const aTraiter = vulnerabilitesActives.filter((v) => this.estATraiter(etatsTriage.get(v.hashDetection)));
        for (const vuln of aTraiter) {
            distribution[vuln.severite] = (distribution[vuln.severite] || 0) + 1;
        }
        
        // Calculer le score global
        const scoreGlobal = this.calculerScoreGlobal(aTraiter);
        
        // Generer les recommandations
        const recommendations = this.genererRecommandations(aTraiter);
        const triage = this.calculerSyntheseTriage(etatsTriage);
        
        this.donnees = {
            scoreGlobal,
            vulnerabilitesActives,
            vulnerabilitesCorrigees,
            statistiques: {
                totalActives: aTraiter.length,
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

    /** Ni ignorée ni faux positif */
    private estATraiter(etat: EtatTriageVulnerabilite | undefined): boolean {
        return !etat?.fauxPositif && etat?.statut !== 'acceptee';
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
    private obtenirHTML(webview: vscode.Webview, media: vscode.Uri): string {
        const nonce = crypto.randomBytes(16).toString('base64');
        const uri = (fichier: string): vscode.Uri => webview.asWebviewUri(vscode.Uri.joinPath(media, fichier));

        return `<!DOCTYPE html>
<html lang="fr">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src ${webview.cspSource}; script-src 'nonce-${nonce}'">
    <link rel="stylesheet" href="${uri('panneau.css')}">
    <title>Tableau de bord Sentinel</title>
</head>
<body>
    <header>
        <div class="score" title="Score de sécurité, calculé sur les problèmes à traiter"><span id="score">–</span><small> /100</small></div>
        <div class="verdict" role="status"><h1 id="titre">Chargement…</h1><p id="resume"></p></div>
        <div class="boutons">
            <button class="principal" id="analyser" data-action="analyser">Analyser</button>
            <button class="secondaire" id="corriger-tout" data-action="corriger-tout" disabled>Tout corriger</button>
            <button class="secondaire" data-action="exporter">Exporter</button>
        </div>
    </header>
    <div class="severites" id="severites" role="group" aria-label="Filtrer par sévérité"></div>
    <div class="barre">
        <div class="onglets" id="onglets" role="group" aria-label="État des problèmes"></div>
        <input type="search" id="recherche" placeholder="Rechercher" aria-label="Rechercher un problème">
    </div>
    <main id="liste"></main>
    <section class="annexe">
        <details><summary>Conseils</summary><ul id="conseils"></ul></details>
        <details><summary>Historique</summary><ul id="historique"></ul></details>
    </section>
    <footer>Sentinel, développé par DOSSEH Crédel et TOGBEDJI Jude</footer>
    <script nonce="${nonce}" src="${uri('panneau.js')}"></script>
</body>
</html>`;
    }

    /**
     * Envoie les donnees au webview
     */
    private envoyerDonneesAuWebview(): void {
        const chemins: Record<string, string> = {};
        for (const { fichier } of [...this.donnees.vulnerabilitesActives, ...this.donnees.vulnerabilitesCorrigees]) {
            const uri = this.convertirCheminEnUri(fichier);
            chemins[fichier] = uri ? vscode.workspace.asRelativePath(uri) : fichier;
        }
        for (const webview of this.webviews) {
            void webview.postMessage({ type: 'update-data', data: { ...this.donnees, chemins, analysee: this.analyseInitialeTerminee } });
        }
    }

    /**
     * Configure les messages du webview
     */
    private configurerMessages(webview: vscode.Webview): void {
        webview.onDidReceiveMessage(
            async (message) => {
                switch (message.type) {
                    case 'request-data':
                        this.calculerDonnees();
                        this.envoyerDonneesAuWebview();
                        break;
                        
                    case 'rafraichir':
                        try {
                            await this.onRafraichirCallback?.();
                        } catch (e) {
                            console.error('Sentinel: erreur rafraîchissement:', e);
                        }
                        this.rafraichir();
                        void webview.postMessage({ type: 'analyse-terminee' });
                        break;

                    case 'corriger-tout':
                        await this.appliquerToutesCorrections(message.fichier);
                        break;

                    case 'exporter':
                        await this.exporter();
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
        // Le rapport contient du code et des chemins analysés : tout échapper
        const e = (texte: unknown): string => String(texte ?? '').replace(/[&<>"']/g, (c) => `&#${c.charCodeAt(0)};`);
        const aTraiter = this.donnees.vulnerabilitesActives.filter((v) => this.estATraiter(this.etatsTriageParHash.get(v.hashDetection)));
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
                    <p>Généré le ${date}</p>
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
                ${aTraiter.map(v => `
                    <div class="vulnerability">
                        <h3>${e(v.nom)} - ${e(v.severite)}</h3>
                        <p><strong>Fichier:</strong> ${e(v.fichier)}:${v.ligne}</p>
                        <p><strong>Description:</strong> ${e(v.message)}</p>
                        ${v.correction ? `<p><strong>Correction:</strong> ${e(v.correction.description)}</p>` : ''}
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
        // Une cellule commençant par = + - @ serait exécutée comme formule par un tableur
        const cellule = (texte: unknown): string =>
            `"${String(texte ?? '').replace(/^(?=[=+\-@\t\r])/, "'").replace(/"/g, '""')}"`;

        lignes.push('Nom,Severite,Categorie,Fichier,Ligne,Message,Correction');
        
        // Donnes
        for (const vuln of this.donnees.vulnerabilitesActives) {
            if (!this.estATraiter(this.etatsTriageParHash.get(vuln.hashDetection))) { continue; }
            lignes.push([
                vuln.nom, vuln.severite, vuln.categorie, vuln.fichier, vuln.ligne, vuln.message, vuln.correction?.description
            ].map(cellule).join(','));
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






