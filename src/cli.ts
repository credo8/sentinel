import * as fs from 'fs';
import * as path from 'path';
import { analyserTexte, REGLES } from './analyseur/AnalyseCode';
import { comparerSeverite, Severite, Vulnerabilite } from './types/Vulnerabilite';

const AIDE = `Usage : sentinel [fichier|dossier]... [options]

  --format texte|json|sarif   format de sortie (défaut : texte)
  --sortie FICHIER            écrit le rapport dans FICHIER
  --seuil SEVERITE            échoue à partir de critique, haute (défaut), moyenne ou basse ;
                              « aucun » n'échoue jamais

Les alertes « basse » ne sont listées qu'avec --seuil basse.
Codes de sortie : 0 rien au-dessus du seuil, 1 seuil atteint, 2 analyse impossible ou incomplète.`;

const DOSSIERS_IGNORES = /^(node_modules|dist|build|out|coverage|vendor|\..+)$/;
const FICHIERS = /(?<!\.d|\.min)\.([cm]?[jt]s|[jt]sx)$/;
const NIVEAUX_SARIF: Record<Severite, { level: string; score: string }> = {
    CRITIQUE: { level: 'error', score: '9.5' },
    HAUTE: { level: 'error', score: '8.0' },
    MOYENNE: { level: 'warning', score: '5.5' },
    BASSE: { level: 'note', score: '2.0' }
};

function lister(cible: string): string[] {
    if (fs.statSync(cible).isFile()) { return [cible]; }
    return fs.readdirSync(cible, { withFileTypes: true }).flatMap((e) => {
        const chemin = path.join(cible, e.name);
        if (e.isDirectory()) { return DOSSIERS_IGNORES.test(e.name) ? [] : lister(chemin); }
        return e.isFile() && FICHIERS.test(e.name) ? [chemin] : [];
    });
}

const relatif = (fichier: string): string => path.relative(process.cwd(), fichier).replace(/\\/g, '/');

function enTexte(vulns: Vulnerabilite[], nbFichiers: number): string {
    const lignes = vulns.map((v) => `${relatif(v.fichier)}:${v.ligne}  ${v.severite}  ${v.idRegle}\n    ${v.message}`);
    return [...lignes, `${vulns.length} problème(s) dans ${nbFichiers} fichier(s) analysé(s)`].join('\n');
}

function enJson(vulns: Vulnerabilite[]): string {
    return JSON.stringify(vulns.map((v) => ({
        regle: v.idRegle, severite: v.severite, fichier: relatif(v.fichier), ligne: v.ligne, colonne: v.colonne + 1,
        message: v.message, correction: v.correction?.description
    })), null, 2);
}

export function enSarif(vulns: Vulnerabilite[]): string {
    return JSON.stringify({
        $schema: 'https://json.schemastore.org/sarif-2.1.0.json',
        version: '2.1.0',
        runs: [{
            tool: {
                driver: {
                    name: 'Sentinel',
                    informationUri: 'https://github.com/credo8/sentinel',
                    rules: REGLES.map((r) => ({
                        id: r.id,
                        shortDescription: { text: r.nom },
                        fullDescription: { text: r.description },
                        properties: { tags: ['security'], 'security-severity': NIVEAUX_SARIF[r.severiteParDefaut].score }
                    }))
                }
            },
            results: vulns.map((v) => ({
                ruleId: v.idRegle,
                level: NIVEAUX_SARIF[v.severite].level,
                message: { text: v.message },
                locations: [{
                    physicalLocation: {
                        artifactLocation: { uri: encodeURI(relatif(v.fichier)) },
                        region: { startLine: v.ligne, startColumn: v.colonne + 1 }
                    }
                }]
            }))
        }]
    }, null, 2);
}

/** Renvoie le code de sortie du processus */
export function executer(args: string[], ecrire: (texte: string) => void, signaler: (texte: string) => void): number {
    const options: Record<string, string> = { format: 'texte', seuil: 'haute', sortie: '' };
    const cibles: string[] = [];
    for (let i = 0; i < args.length; i++) {
        if (args[i] === '--aide' || args[i] === '--help' || args[i] === '-h') { ecrire(AIDE); return 0; }
        if (!args[i].startsWith('--')) { cibles.push(args[i]); continue; }
        const nom = args[i].slice(2);
        if (!Object.hasOwn(options, nom) || args[i + 1] === undefined) { signaler(`Option invalide : ${args[i]}\n\n${AIDE}`); return 2; }
        options[nom] = args[++i];
    }
    const seuil = options.seuil.toUpperCase();
    if (!/^(texte|json|sarif)$/.test(options.format) || !(seuil in NIVEAUX_SARIF || seuil === 'AUCUN')) {
        signaler(`Valeur invalide pour --format ou --seuil\n\n${AIDE}`);
        return 2;
    }

    let fichiers: string[];
    try {
        fichiers = [...new Set((cibles.length > 0 ? cibles : ['.']).flatMap((c) => lister(path.resolve(c))))].sort();
    } catch (erreur) {
        signaler(erreur instanceof Error ? erreur.message : String(erreur));
        return 2;
    }

    let illisibles = 0;
    const vulns = fichiers.flatMap((fichier) => {
        try {
            return analyserTexte(fs.readFileSync(fichier, 'utf8'), fichier).sort((a, b) => a.ligne - b.ligne);
        } catch (erreur) {
            illisibles++;
            signaler(`Non analysé : ${relatif(fichier)} (${erreur instanceof Error ? erreur.message.split('\n')[0] : erreur})`);
            return [];
        }
    }).filter((v) => v.severite !== 'BASSE' || seuil === 'BASSE');

    const rapport = options.format === 'json' ? enJson(vulns) : options.format === 'sarif' ? enSarif(vulns) : enTexte(vulns, fichiers.length);
    if (options.sortie) { fs.writeFileSync(options.sortie, rapport + '\n'); } else { ecrire(rapport); }

    if (seuil !== 'AUCUN' && vulns.some((v) => comparerSeverite(v.severite, seuil as Severite) >= 0)) { return 1; }
    return illisibles > 0 ? 2 : 0;
}

if (require.main === module) {
    process.exitCode = executer(process.argv.slice(2), console.log, console.error);
}
