import { createHash } from 'crypto';

/**
 * Niveaux de sévérité des vulnérabilités selon l'échelle OWASP
 */
export type Severite = 'CRITIQUE' | 'HAUTE' | 'MOYENNE' | 'BASSE';

/**
 * Interface représentant une correction suggérée
 */
export interface Correction {
    description: string;
    code: string;
    type: 'remplacement' | 'insertion' | 'suppression';
    position?: {
        ligne: number;
        colonne: number;
    };
}

/**
 * Ressources d'apprentissage associées à une vulnérabilité
 */
export interface RessourceApprentissage {
    titre: string;
    url: string;
    type: 'documentation' | 'tutoriel' | 'exemple' | 'cheatsheet';
}

/**
 * Métadonnées d'une vulnérabilité OWASP
 */
export interface MetadonneesOWASP {
    idOWASP: string;
    categorieOWASP: string;
    titreOWASP: string;
    descriptionOWASP: string;
    impactPotentiel: string;
    vecteurAttaque: string;
    contreMesures: string[];
}

/**
 * Interface principale représentant une vulnérabilité détectée
 */
export interface Vulnerabilite {
    // Identifiants
    id: string;
    idRegle: string;
    nom: string;
    
    // Classification
    categorie: string;
    severite: Severite;
    confidence: number; // 0-100
    
    // Localisation
    fichier: string;
    ligne: number;
    colonne: number;
    endLigne?: number;
    endColonne?: number;
    
    // Description
    message: string;
    descriptionDetaillee: string;
    impactSecurite: string;
    scenarioAttaque: string;
    
    // Correction
    correction?: Correction;
    correctionsAlternatives?: Correction[];
    
    // Contexte
    contexteCode: string;
    codeVulnerable: string;
    codeSecurise?: string;
    
    // Métadonnées
    metadonneesOWASP?: MetadonneesOWASP;
    ressources?: RessourceApprentissage[];
    
    // Gestion
    ignoree: boolean;
    raisonIgnorance?: string;
    dateDetection: Date;
    hashDetection: string; // Pour éviter les doublons
    
    // Métriques
    complexiteExploitation: 'FAIBLE' | 'MOYENNE' | 'ELEVEE';
    impactMetier: 'FAIBLE' | 'MOYEN' | 'ELEVE';
    cvssScore?: number; // Score CVSS si applicable
}

/**
 * Interface pour les règles de sécurité
 */
// Dans types/Vulnerabilite.ts
export interface RegleSecurite {
    // Identifiants
    id: string;
    nom: string;
    description: string;
    
    // Classification
    categorie: string;
    severiteParDefaut: Severite;
    tags: string[];
    
    // Configuration
    active: boolean;
    priorite: number;
    
    // Métadonnées
    idOWASP?: string;
    idCWE?: string;
    references: string[];
    
    // Méthodes - CORRIGER ICI
    analyser(noeud: any, contexteNoeud: any, contexteAnalyse: any): Vulnerabilite[]; // 3 paramètres
     genererCorrection(vulnerabilite: Vulnerabilite, proprieteDangereuse?: any): Correction | null;
}

/**
 * Interface pour les résultats d'analyse
 */
export interface ResultatsAnalyse {
    vulnerabilites: Vulnerabilite[];
    statistiques: {
        total: number;
        parSeverite: Record<Severite, number>;
        parCategorie: Record<string, number>;
        fichiersAnalyses: number;
        tempsAnalyse: number;
        scoreSecurite: number; // 0-100
    };
    recommendations: {
        prioriteHaute: string[];
        prioriteMoyenne: string[];
        prioriteBasse: string[];
    };
    metadata: {
        dateAnalyse: Date;
        versionSentinel: string;
        configurationUtilisee: any;
        contexteTechnique?: ProfilTechniqueEntreprise;
    };
}

/**
 * Interface pour la configuration d'une règle
 */
export interface ConfigurationRegle {
    id: string;
    active: boolean;
    parametres?: Record<string, any>;
    exclusions?: {
        fichiers?: string[];
        motifs?: string[];
        commentaires?: string[];
    };
}

/**
 * Interface pour le contexte d'analyse
 */
export interface ContexteAnalyse {
    fichier: string;
    contenu: string;
    ast: any;
    configuration: {
        reglesActives: string[];
        severiteMinimale: Severite;
        ignorerFichiers: string[];
    };
    metadata: {
        langage: string;
        framework?: string;
        bibliotheques?: string[];
        profilTechnique?: ProfilTechniqueEntreprise;
    };
}

/**
 * Profil technique full-stack d'un fichier analyse
 */
export interface ProfilTechniqueEntreprise {
    frontend: string[];
    backend: string[];
    basesDeDonnees: string[];
    infraCloud: string[];
    ia: string[];
    auth: string[];
    messaging: string[];
    observabilite: string[];
    orchestrateurs: string[];
    exposeInternet: boolean;
    traiteDonneesSensibles: boolean;
}

/**
 * Interface pour les diagnostics VSCode
 */
export interface DiagnosticSentinel {
    vulnerabilite: Vulnerabilite;
    diagnosticVSCode: any;
    actionsDisponibles: string[];
}

/**
 * Interface pour le panneau de sécurité
 */
export interface DonneesPanneauSecurite {
    scoreGlobal: number;
    vulnerabilitesActives: Vulnerabilite[];
    vulnerabilitesCorrigees: Vulnerabilite[];
    statistiques: {
        totalActives: number;
        totalCorrigees: number;
        evolution: {
            jour: number;
            semaine: number;
            mois: number;
        };
        distribution: Record<Severite, number>;
    };
    recommendations: {
        immediates: string[];
        aTerme: string[];
    };
    historique: {
        date: Date;
        action: string;
        details: any;
    }[];
    triage: {
        parHash: Record<string, EtatTriageVulnerabilite>;
        compteurs: {
            aRevoir: number;
            acceptees: number;
            corrigees: number;
            fauxPositifs: number;
        };
    };
    preferencesUI?: PreferencesUIPanneau;
}

export interface PreferencesUIPanneau {
    vueTriage: 'actives' | 'faux_positifs' | 'acceptees' | 'corrigees';
    severite: 'all' | Severite;
    categorie: string;
    recherche: string;
}

export type StatutTriageVulnerabilite = 'a_revoir' | 'acceptee' | 'corrigee';

export interface EtatTriageVulnerabilite {
    hashDetection: string;
    statut: StatutTriageVulnerabilite;
    fauxPositif: boolean;
    dateMiseAJour: Date;
    commentaire?: string;
}

/**
 * Helper: Convertir sévérité en niveau numérique
 */
export function severiteVersNiveau(severite: Severite): number {
    const niveaux: Record<Severite, number> = {
        'CRITIQUE': 4,
        'HAUTE': 3,
        'MOYENNE': 2,
        'BASSE': 1
    };
    return niveaux[severite] || 0;
}

/**
 * Helper: Comparer deux sévérités
 */
export function comparerSeverite(a: Severite, b: Severite): number {
    return severiteVersNiveau(a) - severiteVersNiveau(b);
}

/**
 * Helper: Générer un hash pour une vulnérabilité
 */
export function genererHashVulnerabilite(vuln: Omit<Vulnerabilite, 'hashDetection'>): string {
    const contenu = [
        vuln.idRegle,
        vuln.fichier,
        vuln.ligne,
        vuln.colonne,
        vuln.endLigne ?? '',
        vuln.endColonne ?? '',
        vuln.message,
        vuln.codeVulnerable
    ].join('|');

    return createHash('sha256').update(contenu).digest('hex');
}

/**
 * Helper: Créer une vulnérabilité avec valeurs par défaut
 */
export function creerVulnerabilite(donnees: Partial<Vulnerabilite>): Vulnerabilite {
    const vulnerabilite: Vulnerabilite = {
        id: donnees.id || `vuln-${Date.now()}-${Math.random().toString(36).substr(2, 9)}`,
        idRegle: donnees.idRegle || 'inconnue',
        nom: donnees.nom || 'Vulnérabilité non nommée',
        categorie: donnees.categorie || 'inconnue',
        severite: donnees.severite || 'MOYENNE',
        confidence: donnees.confidence || 80,
        fichier: donnees.fichier || '',
        ligne: donnees.ligne || 0,
        colonne: donnees.colonne || 0,
        message: donnees.message || '',
        descriptionDetaillee: donnees.descriptionDetaillee || '',
        impactSecurite: donnees.impactSecurite || '',
        scenarioAttaque: donnees.scenarioAttaque || '',
        contexteCode: donnees.contexteCode || '',
        codeVulnerable: donnees.codeVulnerable || '',
        ignoree: false,
        dateDetection: new Date(),
        hashDetection: '',
        complexiteExploitation: 'MOYENNE',
        impactMetier: 'MOYEN'
    };
    
    vulnerabilite.hashDetection = genererHashVulnerabilite(vulnerabilite);
    
    return vulnerabilite;
}

/**
 * Interface pour l'export de rapport
 */
export interface RapportExport {
    metadata: {
        generateur: string;
        version: string;
        dateGeneration: string;
        auteurs: string[];
        projet?: {
            nom: string;
            version?: string;
            dossier: string;
        };
    };
    resume: {
        scoreSecurite: number;
        totalVulnerabilites: number;
        parSeverite: Record<Severite, number>;
        parCategorie: Record<string, number>;
        tauxCorrection: number;
    };
    vulnerabilites: Array<{
        id: string;
        regle: string;
        categorie: string;
        severite: Severite;
        fichier: string;
        ligne: number;
        message: string;
        codeVulnerable: string;
        codeSecurise?: string;
        correctionRecommandee?: string;
        ressources?: Array<{
            titre: string;
            url: string;
        }>;
        statut: 'active' | 'corrigee' | 'ignoree';
    }>;
    recommendations: {
        prioritaires: string[];
        ameliorations: string[];
        ressources: Array<{
            type: string;
            titre: string;
            url: string;
            description: string;
        }>;
    };
    historique?: Array<{
        date: string;
        action: string;
        details: any;
    }>;
}

/**
 * Retire les vulnérabilités couvertes par un commentaire sentinel-ignore (même ligne ou
 * commentaires juste au-dessus) ou sentinel-ignore-file (tout le fichier)
 */
export function filtrerIgnorees(contenu: string, vulnerabilites: Vulnerabilite[]): Vulnerabilite[] {
    if (!contenu.includes('sentinel-ignore')) { return vulnerabilites; }
    const lignes = contenu.split(/\r?\n/);
    const regles = (texte: string, motCle: string): string | undefined =>
        texte.match(new RegExp(`(?://|/\\*)\\s*${motCle}:\\s*([\\w./-]+)`))?.[1];
    const fichier = new Set(lignes.map((l) => regles(l, 'sentinel-ignore-file')));

    return vulnerabilites.filter((v) => {
        if (fichier.has(v.idRegle)) { return false; }
        for (let i = v.ligne - 1; i >= 0; i--) {
            const texte = lignes[i] ?? '';
            if (i < v.ligne - 1 && !/^\s*(\/\/|\/\*)/.test(texte)) { return true; }
            if (regles(texte, 'sentinel-ignore') === v.idRegle) { return false; }
        }
        return true;
    });
}
