import * as vscode from 'vscode';
import * as fs from 'fs';
import * as path from 'path';
import { RegleSecurite } from '../types/Vulnerabilite';
import { REGLES } from './AnalyseCode';

declare const __non_webpack_require__: NodeJS.Require | undefined;

/** Règles intégrées, règles externes, et choix de l'utilisateur (réglage sentinel.reglesActives) */
export class GestionnaireRegles {
    private readonly regles = new Map<string, RegleSecurite>(REGLES.map((r) => [r.id, r]));
    private readonly desactivees = new Set<string>();

    constructor() {
        const dossier = vscode.workspace.getConfiguration('sentinel').get<string>('dossierReglesExternes', '').trim();
        if (dossier) { void this.chargerReglesDepuisDossier(dossier); }
    }

    // shortcut: une règle externe n'est coupée que pour la session, à revoir si leur usage se répand
    desactiverRegle(idRegle: string): void {
        this.desactivees.add(idRegle);
    }

    obtenirReglesActivesObjets(): RegleSecurite[] {
        const choisies = vscode.workspace.getConfiguration('sentinel').get<string[]>('reglesActives');
        return [...this.regles.values()].filter((regle) => {
            const integree = REGLES.some((r) => r.id === regle.id);
            return integree ? !choisies || choisies.includes(regle.id) : !this.desactivees.has(regle.id);
        });
    }

    obtenirReglesActives(): string[] {
        return this.obtenirReglesActivesObjets().map((regle) => regle.id);
    }

    async chargerReglesDepuisDossier(cheminDossier: string): Promise<void> {
        try {
            const dossierAbsolu = this.resoudreCheminRegles(cheminDossier);
            if (!fs.existsSync(dossierAbsolu) || !fs.statSync(dossierAbsolu).isDirectory()) {
                console.warn(`Dossier de regles externes introuvable: ${dossierAbsolu}`);
                return;
            }

            const fichiersRegles = this.listerFichiersRegles(dossierAbsolu);
            let compteur = 0;

            for (const fichierRegle of fichiersRegles) {
                const regles = await this.chargerReglesDepuisModule(fichierRegle);
                for (const regle of regles) {
                    this.regles.set(regle.id, regle);
                    compteur++;
                }
            }

            console.log(`Regles externes chargees: ${compteur} depuis ${dossierAbsolu}`);
        } catch (erreur) {
            console.error(`Erreur chargement regles depuis ${cheminDossier}:`, erreur);
        }
    }

    private resoudreCheminRegles(cheminDossier: string): string {
        if (path.isAbsolute(cheminDossier)) {
            return cheminDossier;
        }

        const racineWorkspace = vscode.workspace.workspaceFolders?.[0]?.uri.fsPath;
        if (racineWorkspace) {
            return path.resolve(racineWorkspace, cheminDossier);
        }

        return path.resolve(process.cwd(), cheminDossier);
    }

    private listerFichiersRegles(dossier: string): string[] {
        const resultats: string[] = [];
        const extensionsSupportees = new Set(['.js', '.cjs', '.mjs']);
        const pile = [dossier];

        while (pile.length > 0) {
            const courant = pile.pop();
            if (!courant) {
                continue;
            }

            const entrees = fs.readdirSync(courant, { withFileTypes: true });
            for (const entree of entrees) {
                const cheminEntree = path.join(courant, entree.name);
                if (entree.isDirectory()) {
                    pile.push(cheminEntree);
                    continue;
                }

                if (extensionsSupportees.has(path.extname(entree.name).toLowerCase())) {
                    resultats.push(cheminEntree);
                }
            }
        }

        return resultats;
    }

    private async chargerReglesDepuisModule(cheminModule: string): Promise<RegleSecurite[]> {
        try {
            const nodeRequire = this.obtenirNodeRequire();

            delete nodeRequire.cache[nodeRequire.resolve(cheminModule)];
            const moduleCharge = nodeRequire(cheminModule);

            const candidats: unknown[] = [];
            if (moduleCharge) {
                candidats.push(moduleCharge);
                if (moduleCharge.default) {
                    candidats.push(moduleCharge.default);
                }
                if (moduleCharge.regle) {
                    candidats.push(moduleCharge.regle);
                }
                if (Array.isArray(moduleCharge.regles)) {
                    candidats.push(...moduleCharge.regles);
                }
            }

            const regles: RegleSecurite[] = [];
            for (const candidat of candidats) {
                if (Array.isArray(candidat)) {
                    for (const element of candidat) {
                        if (this.estRegleSecurite(element)) {
                            regles.push(element);
                        }
                    }
                } else if (this.estRegleSecurite(candidat)) {
                    regles.push(candidat);
                }
            }

            return regles;
        } catch (erreur) {
            console.error(`Erreur chargement module de règles ${cheminModule}:`, erreur);
            return [];
        }
    }

    private obtenirNodeRequire(): NodeJS.Require {
        if (typeof __non_webpack_require__ === 'function') {
            return __non_webpack_require__;
        }

        return eval('require') as NodeJS.Require;
    }

    private estRegleSecurite(candidat: unknown): candidat is RegleSecurite {
        if (!candidat || typeof candidat !== 'object') {
            return false;
        }

        const regle = candidat as Partial<RegleSecurite>;
        return Boolean(
            typeof regle.id === 'string' && regle.id.trim() !== '' &&
            typeof regle.nom === 'string' &&
            typeof regle.categorie === 'string' &&
            typeof regle.analyser === 'function' &&
            typeof regle.genererCorrection === 'function' &&
            ['CRITIQUE', 'HAUTE', 'MOYENNE', 'BASSE'].includes(regle.severiteParDefaut ?? '')
        );
    }
}
