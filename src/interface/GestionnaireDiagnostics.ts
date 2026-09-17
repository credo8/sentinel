// src/interface/GestionnaireDiagnostics.ts

import * as vscode from 'vscode';
import { 
    Vulnerabilite, 
    Severite,
    DiagnosticSentinel 
} from '../types/Vulnerabilite';

/**
 * Configuration d'affichage des diagnostics
 */
interface ConfigurationDiagnostics {
    couleurs: {
        critique: string;
        haute: string;
        moyenne: string;
        basse: string;
    };
    icones: {
        critique: string;
        haute: string;
        moyenne: string;
        basse: string;
    };
    afficherLignes: boolean;
    afficherBordure: boolean;
    taillePolice: number;
    animationNouveau: boolean;
    delaiAnimation: number;
}

/**
 * Etat d'un diagnostic
 */
interface EtatDiagnostic {
    diagnostic: vscode.Diagnostic;
    vulnerabilite: Vulnerabilite;
    visible: boolean;
    dateCreation: Date;
    dateDerniereModif: Date;
    compteurAffichage: number;
}

/**
 * Gestionnaire des diagnostics VSCode
 * Gre l'affichage, le style et l'interaction des diagnostics de securite
 */
export class GestionnaireDiagnostics {
    private collectionDiagnostics: vscode.DiagnosticCollection;
    private diagnosticsParFichier: Map<string, EtatDiagnostic[]> = new Map();
    private configuration: ConfigurationDiagnostics;
    private abonnementConfiguration: vscode.Disposable | undefined;
    private barreEtat: vscode.StatusBarItem;
    
    // Cache pour les diagnostics recents (eviter les flashs)
    private cacheDiagnostics: Map<string, {diagnostic: vscode.Diagnostic, timestamp: number}> = new Map();
    private readonly TTL_CACHE = 5000; // 5 secondes

    constructor() {
        this.collectionDiagnostics = vscode.languages.createDiagnosticCollection('sentinel');
        this.configuration = this.chargerConfiguration();
        
        // Creer la barre d'Etat
        this.barreEtat = vscode.window.createStatusBarItem(vscode.StatusBarAlignment.Right, 90);
        this.barreEtat.text = '$(shield) 0';
        this.barreEtat.tooltip = 'Sentinel: Aucune vulnerabilite';
        this.barreEtat.command = 'sentinel.afficherPanneauSecurite';
        this.barreEtat.show();
        
        // S'abonner aux changements de configuration
        this.abonnementConfiguration = vscode.workspace.onDidChangeConfiguration(e => {
            if (e.affectsConfiguration('sentinel')) {
                this.configuration = this.chargerConfiguration();
                this.rafraichirTousDiagnostics();
            }
        });
    }

    /**
     * Met a jour les diagnostics pour un fichier
     */
    mettreAJourDiagnostics(uri: vscode.Uri, vulnerabilites: Vulnerabilite[]): void {
        const cheminFichier = uri.toString();
        
        // Filtrer par severite minimale
        const severiteMinimale = this.obtenirSeveriteMinimaleConfig();
        const vulnerabilitesFiltrees = vulnerabilites.filter(v => 
            this.comparerSeverite(v.severite, severiteMinimale) >= 0
        );
        
        // Convertir les vulnerabilites en diagnostics VSCode
        const diagnostics: vscode.Diagnostic[] = [];
        const etatsDiagnostics: EtatDiagnostic[] = [];
        
        for (const vuln of vulnerabilitesFiltrees) {
            const diagnostic = this.creerDiagnostic(vuln, uri);
            
            if (diagnostic) {
                diagnostics.push(diagnostic);
                
                etatsDiagnostics.push({
                    diagnostic: diagnostic,
                    vulnerabilite: vuln,
                    visible: true,
                    dateCreation: new Date(),
                    dateDerniereModif: new Date(),
                    compteurAffichage: 1
                });
            }
        }
        
        // Mettre a jour la collection
        if (diagnostics.length > 0) {
            this.collectionDiagnostics.set(uri, diagnostics);
        } else {
            this.collectionDiagnostics.delete(uri);
        }
        
        // Sauvegarder l'Etat
        this.diagnosticsParFichier.set(cheminFichier, etatsDiagnostics);
        
        // Mettre a jour la barre d'Etat
        this.mettreAJourBarreEtat();
        
        // emettre un evenement de mise a jour
        this.emettreEvenementMiseAJour(uri, diagnostics.length);
    }

    /**
     * Supprime un seul diagnostic après correction réussie et met à jour la barre d'état
     * immédiatement, sans attendre la ré-analyse automatique du fichier.
     * Identifie le diagnostic par hashDetection, puis id, puis (idRegle + ligne) en fallback.
     */
    supprimerVulnerabilite(uri: vscode.Uri, vulnerabilite: Vulnerabilite): void {
        const cheminFichier = uri.toString();
        const etats = this.diagnosticsParFichier.get(cheminFichier);
        if (!etats) { return; }

        const index = etats.findIndex(e =>
            (vulnerabilite.hashDetection && e.vulnerabilite.hashDetection === vulnerabilite.hashDetection)
            || (vulnerabilite.id && e.vulnerabilite.id === vulnerabilite.id)
            || (e.vulnerabilite.idRegle === vulnerabilite.idRegle && e.vulnerabilite.ligne === vulnerabilite.ligne)
        );

        if (index === -1) { return; }

        etats.splice(index, 1);
        this.diagnosticsParFichier.set(cheminFichier, etats);
        this.rafraichirDiagnosticsFichier(uri);
        this.mettreAJourBarreEtat();
    }

    /**
     * Efface les diagnostics d'un fichier
     */
    effacerDiagnostics(uri: vscode.Uri): void {
        const cheminFichier = uri.toString();
        
        this.collectionDiagnostics.delete(uri);
        this.diagnosticsParFichier.delete(cheminFichier);
        
        this.mettreAJourBarreEtat();
    }

    /**
     * Rinitialise tous les diagnostics
     */
    reinitialiser(): void {
        this.collectionDiagnostics.clear();
        this.diagnosticsParFichier.clear();
        this.cacheDiagnostics.clear();
        
        this.barreEtat.text = '$(shield) 0';
        this.barreEtat.tooltip = 'Sentinel: Aucune vulnerabilite';
    }

    /**
     * Obtient tous les diagnostics
     */
    obtenirTousDiagnostics(): vscode.Diagnostic[] {
        const tousDiagnostics: vscode.Diagnostic[] = [];
        
        for (const [, diagnostics] of this.diagnosticsParFichier) {
            for (const etat of diagnostics) {
                if (etat.visible) {
                    tousDiagnostics.push(etat.diagnostic);
                }
            }
        }
        
        return tousDiagnostics;
    }

    /**
     * Obtient tous les diagnostics avec leur fichier source reel.
     */
    obtenirTousDiagnosticsAvecFichier(): Array<{ fichier: string; diagnostic: vscode.Diagnostic }> {
        const diagnostics: Array<{ fichier: string; diagnostic: vscode.Diagnostic }> = [];

        for (const [fichier, etats] of this.diagnosticsParFichier) {
            const uri = vscode.Uri.parse(fichier);
            const cheminFichier = uri.scheme === 'file' ? uri.fsPath : fichier;
            for (const etat of etats) {
                if (etat.visible) {
                    diagnostics.push({
                        fichier: cheminFichier,
                        diagnostic: etat.diagnostic
                    });
                }
            }
        }

        return diagnostics;
    }

    /**
     * Obtient les diagnostics pour un fichier
     */
    obtenirDiagnosticsFichier(uri: vscode.Uri): DiagnosticSentinel[] {
        const cheminFichier = uri.toString();
        const etats = this.diagnosticsParFichier.get(cheminFichier);
        
        if (!etats) {
            return [];
        }
        
        return etats
            .filter(etat => etat.visible)
            .map(etat => ({
                vulnerabilite: etat.vulnerabilite,
                diagnosticVSCode: etat.diagnostic,
                actionsDisponibles: this.obtenirActionsDisponibles(etat.vulnerabilite)
            }));
    }

    /**
     * Obtient les statistiques des diagnostics
     */
    obtenirStatistiques(): {
        total: number;
        parSeverite: Record<Severite, number>;
        parFichier: Record<string, number>;
        tendance: 'stable' | 'augmentation' | 'diminution';
    } {
        const parSeverite: Record<Severite, number> = {
            'CRITIQUE': 0,
            'HAUTE': 0,
            'MOYENNE': 0,
            'BASSE': 0
        };
        
        const parFichier: Record<string, number> = {};
        let total = 0;
        
        for (const [fichier, diagnostics] of this.diagnosticsParFichier) {
            const count = diagnostics.filter(d => d.visible).length;
            if (count > 0) {
                parFichier[fichier] = count;
                total += count;
                
                for (const diagnostic of diagnostics) {
                    if (diagnostic.visible) {
                        parSeverite[diagnostic.vulnerabilite.severite] = 
                            (parSeverite[diagnostic.vulnerabilite.severite] || 0) + 1;
                    }
                }
            }
        }
        
        // Calculer la tendance (simplifié)
        const tendance = this.calculerTendance();
        
        return {
            total,
            parSeverite,
            parFichier,
            tendance
        };
    }

    /**
     * Filtre les diagnostics par severite
     */
    filtrerParSeverite(severite: Severite | 'TOUS'): void {
        for (const [fichier, diagnostics] of this.diagnosticsParFichier) {
            for (const etat of diagnostics) {
                etat.visible = severite === 'TOUS' || etat.vulnerabilite.severite === severite;
            }
            
            // Mettre a jour l'affichage
            const uri = vscode.Uri.parse(fichier);
            const diagnosticsVisibles = diagnostics
                .filter(d => d.visible)
                .map(d => d.diagnostic);
            
            if (diagnosticsVisibles.length > 0) {
                this.collectionDiagnostics.set(uri, diagnosticsVisibles);
            } else {
                this.collectionDiagnostics.delete(uri);
            }
        }
        
        this.mettreAJourBarreEtat();
    }

    /**
     * Met en evidence un diagnostic specifique
     */
    mettreEnEvidenceDiagnostic(uri: vscode.Uri, idVulnerabilite: string): void {
        const diagnostics = this.diagnosticsParFichier.get(uri.toString());
        if (!diagnostics) {
            return;
        }
        
        // Trouver le diagnostic
        const diagnostic = diagnostics.find(d => d.vulnerabilite.id === idVulnerabilite);
        if (!diagnostic) {
            return;
        }
        
        // Animer le diagnostic (changement de couleur temporaire)
        this.animerDiagnostic(diagnostic);
        
        // Centrer l'editeur sur la vulnerabilite
        this.centrerSurDiagnostic(uri, diagnostic.diagnostic.range);
    }

    /**
     * Cache temporairement un diagnostic
     */
    cacherDiagnosticTemporairement(uri: vscode.Uri, idVulnerabilite: string): void {
        const diagnostics = this.diagnosticsParFichier.get(uri.toString());
        if (!diagnostics) {
            return;
        }
        
        const diagnostic = diagnostics.find(d => d.vulnerabilite.id === idVulnerabilite);
        if (diagnostic) {
            diagnostic.visible = false;
            this.rafraichirDiagnosticsFichier(uri);
            this.mettreAJourBarreEtat();
        }
    }

    /**
     * Restaure un diagnostic cach?
     */
    restaurerDiagnosticCache(uri: vscode.Uri, idVulnerabilite: string): void {
        const diagnostics = this.diagnosticsParFichier.get(uri.toString());
        if (!diagnostics) {
            return;
        }
        
        const diagnostic = diagnostics.find(d => d.vulnerabilite.id === idVulnerabilite);
        if (diagnostic) {
            diagnostic.visible = true;
            diagnostic.dateDerniereModif = new Date();
            this.rafraichirDiagnosticsFichier(uri);
            this.mettreAJourBarreEtat();
        }
    }

    /**
     * Exporte les diagnostics au format JSON
     */
    exporterDiagnostics(): string {
        const diagnostics: Array<{
            fichier: string;
            vulnerabilite: any;
            diagnostic: any;
            etat: any;
        }> = [];
        
        for (const [fichier, etats] of this.diagnosticsParFichier) {
            for (const etat of etats) {
                if (etat.visible) {
                    diagnostics.push({
                        fichier,
                        vulnerabilite: etat.vulnerabilite,
                        diagnostic: {
                            range: etat.diagnostic.range,
                            message: etat.diagnostic.message,
                            severity: etat.diagnostic.severity,
                            source: etat.diagnostic.source,
                            code: etat.diagnostic.code
                        },
                        etat: {
                            visible: etat.visible,
                            dateCreation: etat.dateCreation,
                            dateDerniereModif: etat.dateDerniereModif,
                            compteurAffichage: etat.compteurAffichage
                        }
                    });
                }
            }
        }
        
        return JSON.stringify({
            metadata: {
                exportDate: new Date().toISOString(),
                totalDiagnostics: diagnostics.length,
                version: '1.0.0'
            },
            diagnostics
        }, null, 2);
    }

    /**
     * Nettoie les diagnostics anciens
     */
    nettoyerDiagnosticsAnciens(): void {
        const maintenant = new Date();
        const delaiMax = 24 * 60 * 60 * 1000; // 24 heures
        
        for (const [fichier, diagnostics] of this.diagnosticsParFichier) {
            const diagnosticsFiltres = diagnostics.filter(d => {
                const age = maintenant.getTime() - d.dateDerniereModif.getTime();
                return age < delaiMax;
            });
            
            if (diagnosticsFiltres.length !== diagnostics.length) {
                this.diagnosticsParFichier.set(fichier, diagnosticsFiltres);
                
                // Mettre a jour l'affichage
                const uri = vscode.Uri.parse(fichier);
                this.rafraichirDiagnosticsFichier(uri);
            }
        }
        
        this.mettreAJourBarreEtat();
    }

    /**
     * Cree un diagnostic VSCode à partir d'une vulnerabilite
     */
    private creerDiagnostic(vulnerabilite: Vulnerabilite, uri: vscode.Uri): vscode.Diagnostic | null {
        // Vrifier le cache pour eviter les recrations inutiles
        const cleCache = `${uri.toString()}:${vulnerabilite.hashDetection}`;
        const cacheEntry = this.cacheDiagnostics.get(cleCache);
        
        if (cacheEntry && (Date.now() - cacheEntry.timestamp) < this.TTL_CACHE) {
            return cacheEntry.diagnostic;
        }
        
        // Creer la plage (range) pour le diagnostic
        const range = this.creerPlageDiagnostic(vulnerabilite);
        
        // Creer le message du diagnostic
        const message = this.formaterMessageDiagnostic(vulnerabilite);
        
        // Dterminer la severite VSCode
        const severity = this.convertirSeveriteVSCode(vulnerabilite.severite);
        
        // Creer le diagnostic
        const diagnostic = new vscode.Diagnostic(range, message, severity);
        
        // Ajouter des mtadonnees
        diagnostic.source = 'Sentinel Security';
        diagnostic.code = {
            value: vulnerabilite.idRegle,
            target: vscode.Uri.parse('https://owasp.org/www-project-top-ten/')
        };
        
        // Ajouter des tags (pour le filtrage dans l'UI VSCode)
        diagnostic.tags = this.obtenirTagsDiagnostic(vulnerabilite);
        
        // Mettre en cache
        this.cacheDiagnostics.set(cleCache, {
            diagnostic,
            timestamp: Date.now()
        });
        
        // Nettoyer le cache si necessaire
        if (this.cacheDiagnostics.size > 100) {
            this.nettoyerCacheDiagnostics();
        }
        
        return diagnostic;
    }

    /**
     * Cree la plage (range) pour un diagnostic
     */
    private creerPlageDiagnostic(vulnerabilite: Vulnerabilite): vscode.Range {
        // Les lignes dans VSCode commencent à 0, donc on soustrait 1
        const ligne = Math.max(0, vulnerabilite.ligne - 1);
        const colonne = Math.max(0, vulnerabilite.colonne);
        
        // Si on a une position de fin, l'utiliser
        if (vulnerabilite.endLigne && vulnerabilite.endColonne) {
            const endLigne = Math.max(0, vulnerabilite.endLigne - 1);
            const endColonne = Math.max(0, vulnerabilite.endColonne);
            
            return new vscode.Range(
                new vscode.Position(ligne, colonne),
                new vscode.Position(endLigne, endColonne)
            );
        }
        
        // Sinon, utiliser une plage par defaut (de la colonne à colonne+10)
        return new vscode.Range(
            new vscode.Position(ligne, colonne),
            new vscode.Position(ligne, colonne + 10)
        );
    }

    /**
     * Formate le message du diagnostic
     */
    private formaterMessageDiagnostic(vulnerabilite: Vulnerabilite): string {
        // Message court dans la tooltip de la vague — le hover fournit le détail complet
        return vulnerabilite.nom;
    }

    /**
     * Convertit la severite Sentinel en severite VSCode
     */
    private convertirSeveriteVSCode(severite: Severite): vscode.DiagnosticSeverity {
        switch (severite) {
            case 'CRITIQUE':
                return vscode.DiagnosticSeverity.Error;
            case 'HAUTE':
                return vscode.DiagnosticSeverity.Warning;
            case 'MOYENNE':
                return vscode.DiagnosticSeverity.Information;
            case 'BASSE':
                return vscode.DiagnosticSeverity.Hint;
            default:
                return vscode.DiagnosticSeverity.Warning;
        }
    }

    /**
     * Obtient les tags pour un diagnostic
     */
    private obtenirTagsDiagnostic(vulnerabilite: Vulnerabilite): vscode.DiagnosticTag[] {
        const tags: vscode.DiagnosticTag[] = [];
        
        // Marquer comme non utilise si c'est un ancien diagnostic
        if (vulnerabilite.ignoree) {
            tags.push(vscode.DiagnosticTag.Unnecessary);
        }
        
        return tags;
    }

    /**
     * Obtient les actions disponibles pour une vulnerabilite
     */
    private obtenirActionsDisponibles(vulnerabilite: Vulnerabilite): string[] {
        const actions: string[] = ['Afficher les details', 'Ignorer'];
        
        if (vulnerabilite.correction) {
            actions.unshift('Corriger automatiquement');
        }
        
        if (vulnerabilite.ressources && vulnerabilite.ressources.length > 0) {
            actions.push('Apprendre plus');
        }
        
        return actions;
    }

    /**
     * Anime un diagnostic (changement de couleur temporaire)
     */
    private animerDiagnostic(etatDiagnostic: EtatDiagnostic): void {
        if (!this.configuration.animationNouveau) {
            return;
        }
        
        const diagnosticOriginal = etatDiagnostic.diagnostic;
        
        // Temporairement changer la severite pour creer un effet visuel
        setTimeout(() => {
            // Creer un nouveau diagnostic avec severite diffrente
            const diagnosticAnime = new vscode.Diagnostic(
                diagnosticOriginal.range,
                diagnosticOriginal.message,
                vscode.DiagnosticSeverity.Error // Plus visible
            );
            
            diagnosticAnime.source = diagnosticOriginal.source;
            diagnosticAnime.code = diagnosticOriginal.code;
            diagnosticAnime.tags = diagnosticOriginal.tags;
            
            // Remplacer temporairement
            etatDiagnostic.diagnostic = diagnosticAnime;
            etatDiagnostic.dateDerniereModif = new Date();
            
            // Restaurer apres un delai
            setTimeout(() => {
                etatDiagnostic.diagnostic = diagnosticOriginal;
                etatDiagnostic.dateDerniereModif = new Date();
            }, this.configuration.delaiAnimation);
            
        }, 100);
    }

    /**
     * Centre l'editeur sur un diagnostic
     */
    private centrerSurDiagnostic(uri: vscode.Uri, range: vscode.Range): void {
        vscode.window.showTextDocument(uri, {
            selection: range,
            preserveFocus: false,
            preview: false
        }).then(editor => {
            // Faire un effet de surbrillance
            const decorationType = vscode.window.createTextEditorDecorationType({
                backgroundColor: 'rgba(255, 255, 0, 0.3)',
                border: '1px solid yellow'
            });
            
            editor.setDecorations(decorationType, [range]);
            
            // Supprimer la dcoration apres 2 secondes
            setTimeout(() => {
                decorationType.dispose();
            }, 2000);
        });
    }

    /**
     * Rafraichit tous les diagnostics
     */
    private rafraichirTousDiagnostics(): void {
        for (const [fichier] of this.diagnosticsParFichier) {
            const uri = vscode.Uri.parse(fichier);
            this.rafraichirDiagnosticsFichier(uri);
        }
    }

    /**
     * Rafraichit les diagnostics d'un fichier
     */
    private rafraichirDiagnosticsFichier(uri: vscode.Uri): void {
        const cheminFichier = uri.toString();
        const diagnostics = this.diagnosticsParFichier.get(cheminFichier);
        
        if (!diagnostics) {
            this.collectionDiagnostics.delete(uri);
            return;
        }
        
        const diagnosticsVisibles = diagnostics
            .filter(d => d.visible)
            .map(d => d.diagnostic);
        
        if (diagnosticsVisibles.length > 0) {
            this.collectionDiagnostics.set(uri, diagnosticsVisibles);
        } else {
            this.collectionDiagnostics.delete(uri);
        }
    }

    /**
     * Met a jour la barre d'Etat
     */
    private mettreAJourBarreEtat(): void {
        const stats = this.obtenirStatistiques();
        
        this.barreEtat.text = `$(shield) ${stats.total}`;
        
        if (stats.total === 0) {
            this.barreEtat.tooltip = 'Sentinel: Aucune vulnerabilite';
            this.barreEtat.backgroundColor = undefined;
        } else {
            const critiques = stats.parSeverite.CRITIQUE || 0;
            const hautes = stats.parSeverite.HAUTE || 0;
            
            let tooltip = `Sentinel: ${stats.total} vulnerabilite(s)`;
            if (critiques > 0 || hautes > 0) {
                tooltip += ` (${critiques} critique(s), ${hautes} haute(s))`;
            }
            
            this.barreEtat.tooltip = tooltip;
            
            // Changer la couleur selon la severite
            if (critiques > 0) {
                this.barreEtat.backgroundColor = new vscode.ThemeColor('errorForeground');
            } else if (hautes > 0) {
                this.barreEtat.backgroundColor = new vscode.ThemeColor('warningForeground');
            } else {
                this.barreEtat.backgroundColor = new vscode.ThemeColor('infoForeground');
            }
        }
    }

    /**
     * Charge la configuration depuis les parametres VSCode
     */
    private chargerConfiguration(): ConfigurationDiagnostics {
        const config = vscode.workspace.getConfiguration('sentinel.diagnostics');
        
        return {
            couleurs: {
                critique: config.get('couleurCritique', '#ff4444'),
                haute: config.get('couleurHaute', '#ffaa00'),
                moyenne: config.get('couleurMoyenne', '#44aaff'),
                basse: config.get('couleurBasse', '#888888')
            },
            icones: {
                critique: config.get('iconeCritique', '$(error)'),
                haute: config.get('iconeHaute', '$(warning)'),
                moyenne: config.get('iconeMoyenne', '$(info)'),
                basse: config.get('iconeBasse', '$(eye)')
            },
            afficherLignes: config.get('afficherLignes', true),
            afficherBordure: config.get('afficherBordure', true),
            taillePolice: config.get('taillePolice', 12),
            animationNouveau: config.get('animationNouveau', true),
            delaiAnimation: config.get('delaiAnimation', 1000)
        };
    }

    /**
     * Obtient la severite minimale depuis la configuration
     */
    private obtenirSeveriteMinimaleConfig(): Severite {
        const config = vscode.workspace.getConfiguration('sentinel');
        return config.get<Severite>('severiteMinimale', 'MOYENNE');
    }

    /**
     * Compare deux severites
     */
    private comparerSeverite(a: Severite, b: Severite): number {
        const niveaux: Record<Severite, number> = {
            'CRITIQUE': 4,
            'HAUTE': 3,
            'MOYENNE': 2,
            'BASSE': 1
        };
        return niveaux[a] - niveaux[b];
    }

    /**
     * Calcule la tendance des diagnostics
     */
    private calculerTendance(): 'stable' | 'augmentation' | 'diminution' {
        // Pour simplifier, on retourne toujours 'stable'
        // Dans une implementation reelle, on comparerait avec l'Etat precedent
        return 'stable';
    }

    /**
     * emet un evenement de mise a jour
     */
    private emettreEvenementMiseAJour(_uri: vscode.Uri, _count: number): void {
        // réservé pour notifier d'autres composants
    }

    /**
     * Nettoie le cache des diagnostics
     */
    private nettoyerCacheDiagnostics(): void {
        const maintenant = Date.now();
        for (const [cle, valeur] of this.cacheDiagnostics.entries()) {
            if (maintenant - valeur.timestamp > this.TTL_CACHE) {
                this.cacheDiagnostics.delete(cle);
            }
        }
    }

    /**
     * Nettoie les ressources
     */
    dispose(): void {
        this.collectionDiagnostics.dispose();
        this.barreEtat.dispose();
        
        if (this.abonnementConfiguration) {
            this.abonnementConfiguration.dispose();
        }
        
        this.diagnosticsParFichier.clear();
        this.cacheDiagnostics.clear();
    }
}

