(() => {
    const vscode = acquireVsCodeApi();
    const $ = (id) => document.getElementById(id);
    const LIBELLES = { CRITIQUE: 'Critique', HAUTE: 'Haute', MOYENNE: 'Moyenne', BASSE: 'Basse' };
    const PLURIELS = { CRITIQUE: 'Critiques', HAUTE: 'Hautes', MOYENNE: 'Moyennes', BASSE: 'Basses' };
    const ORDRE = Object.keys(LIBELLES);
    const VUES = { actives: 'À traiter', faux_positifs: 'Faux positifs', ignorees: 'Ignorées', corrigees: 'Corrigées' };
    const PAS = 200;

    let donnees = null;
    let dernierContenu = '';
    let vue = 'actives';
    let severite = 'all';
    let limite = PAS;
    const deplies = new Set();

    const echapper = (valeur) => String(valeur ?? '').replace(/[&<>"']/g, (c) => `&#${c.charCodeAt(0)};`);
    const pluriel = (n, mot) => `${n} ${mot}${n > 1 ? 's' : ''}`;

    window.addEventListener('message', ({ data }) => {
        if (data.type === 'analyse-terminee') {
            $('analyser').disabled = false;
            $('analyser').textContent = 'Analyser';
            return;
        }
        if (data.type !== 'update-data') { return; }
        // Des données identiques ne redessinent rien : le focus et le défilement sont conservés
        const contenu = JSON.stringify(data.data);
        if (contenu === dernierContenu) { return; }
        dernierContenu = contenu;

        const premiere = donnees === null;
        donnees = data.data;
        if (premiere) {
            const prefs = donnees.preferencesUI ?? {};
            vue = prefs.vueTriage in VUES ? prefs.vueTriage : 'actives';
            severite = prefs.severite in LIBELLES ? prefs.severite : 'all';
            $('recherche').value = prefs.recherche ?? '';
        }
        dessiner();
    });

    function repartir() {
        const triage = (v) => donnees.triage?.parHash?.[v.hashDetection] ?? {};
        const listes = { actives: [], faux_positifs: [], ignorees: [], corrigees: donnees.vulnerabilitesCorrigees };
        for (const v of donnees.vulnerabilitesActives) {
            const t = triage(v);
            listes[t.fauxPositif ? 'faux_positifs' : t.statut === 'acceptee' ? 'ignorees' : 'actives'].push(v);
        }
        return listes;
    }

    function dessiner() {
        const listes = repartir();
        const { scoreGlobal: score, statistiques } = donnees;
        const urgentes = statistiques.distribution.CRITIQUE + statistiques.distribution.HAUTE;

        // Ne jamais annoncer « aucun problème » avant d'avoir analysé
        const enAttente = !donnees.analysee && listes.actives.length === 0;
        $('score').textContent = enAttente ? '–' : score;
        $('titre').textContent = enAttente ? 'Première analyse en cours…' : listes.actives.length === 0 ? 'Aucun problème à traiter'
            : urgentes > 0 ? `${pluriel(urgentes, 'problème')} à corriger avant de livrer`
            : `${pluriel(listes.actives.length, 'problème')} à examiner`;
        $('resume').textContent = statistiques.totalCorrigees ? `${pluriel(statistiques.totalCorrigees, 'correction')} pendant cette session` : '';
        $('corriger-tout').disabled = !listes.actives.some((v) => v.correction);

        $('severites').innerHTML = ORDRE.map((s) => `
            <button class="${s.toLowerCase()} ${statistiques.distribution[s] ? '' : 'zero'}" data-severite="${s}" aria-pressed="${severite === s}" title="Filtrer : ${PLURIELS[s]}">
                <b>${statistiques.distribution[s]}</b><span>${PLURIELS[s]}</span>
            </button>`).join('');
        $('vue').innerHTML = Object.entries(VUES).map(([cle, libelle]) => `
            <option value="${cle}" ${vue === cle ? 'selected' : ''}>${libelle} (${listes[cle].length})</option>`).join('');

        dessinerListe(listes[vue]);

        const { immediates, aTerme } = donnees.recommendations;
        $('conseils').innerHTML = [...immediates, ...aTerme].map((c) => `<li>${echapper(c)}</li>`).join('');
        $('historique').innerHTML = donnees.historique.slice(0, 50).map(evenement).join('') || '<li>Aucune action pour le moment.</li>';
    }

    function dessinerListe(liste) {
        const recherche = $('recherche').value.trim().toLowerCase();
        const visibles = liste.filter((v) => (severite === 'all' || v.severite === severite)
            && (!recherche || `${v.nom} ${v.message} ${chemin(v)}`.toLowerCase().includes(recherche)));

        if (visibles.length === 0) {
            const filtre = liste.length > 0;
            $('liste').innerHTML = `<div class="vide"><strong>${filtre ? 'Aucun résultat pour ce filtre' : 'Rien ici'}</strong>
                ${filtre ? '<button class="lien" data-action="effacer-filtres">Effacer les filtres</button>'
                    : vue !== 'actives' ? '' : donnees.analysee ? 'Aucun problème détecté dans les fichiers analysés.' : 'Les résultats arrivent.'}</div>`;
            return;
        }

        const parFichier = new Map();
        for (const v of visibles.slice(0, limite)) {
            parFichier.set(v.fichier, [...(parFichier.get(v.fichier) ?? []), v]);
        }
        $('liste').innerHTML = [...parFichier].map(([fichier, vulns]) => `
            <div class="fichier">
                <h2>${echapper(chemin(vulns[0]))}</h2><span class="nombre">${vulns.length}</span>
                ${vue === 'actives' && vulns.filter((v) => v.correction).length > 1
                    ? `<button class="lien" data-action="corriger-fichier" data-fichier="${echapper(fichier)}">Corriger ce fichier</button>` : ''}
            </div>
            <ul>${vulns.sort((a, b) => ORDRE.indexOf(a.severite) - ORDRE.indexOf(b.severite) || a.ligne - b.ligne).map(probleme).join('')}</ul>`).join('')
            + (visibles.length > limite ? `<div class="vide"><button class="secondaire" data-action="afficher-plus">Afficher plus (${visibles.length - limite} restants)</button></div>` : '');
    }

    const chemin = (v) => donnees.chemins?.[v.fichier] ?? v.fichier;

    function probleme(v) {
        const id = `data-id="${echapper(v.id)}"`;
        const actions = {
            actives: `${v.correction ? `<button class="principal" data-action="corriger" ${id}>Corriger</button>` : ''}
                <button class="secondaire" data-action="ignorer" ${id}>Ignorer</button>
                <button class="lien" data-action="faux-positif" ${id}>Faux positif</button>`,
            faux_positifs: `<button class="secondaire" data-action="pas-faux-positif" ${id}>Remettre à traiter</button>`,
            ignorees: `<button class="secondaire" data-action="restaurer" ${id}>Remettre à traiter</button>`,
            corrigees: ''
        }[vue];
        const explication = [
            ['Risque', v.impactSecurite], ['Exemple d’attaque', v.scenarioAttaque], ['Correction', v.correction?.description]
        ].filter(([, texte]) => texte).map(([titre, texte]) => `<p><strong>${titre} :</strong> ${echapper(texte)}</p>`).join('');

        return `<li class="probleme"><details data-hash="${echapper(v.hashDetection)}" ${deplies.has(v.hashDetection) ? 'open' : ''}>
            <summary>
                <span class="point ${v.severite.toLowerCase()}" role="img" aria-label="${LIBELLES[v.severite]}" title="${LIBELLES[v.severite]}"></span>
                <span class="nom">${echapper(v.nom)}</span>
                <button class="lien ligne" data-action="aller" ${id} title="Ouvrir dans l’éditeur">ligne ${v.ligne}</button>
            </summary>
            <div class="corps">
                <p>${echapper(v.message)}</p>
                ${actions ? `<div class="suite">${actions}</div>` : ''}
                <div class="explication">${explication}</div>
            </div>
        </details></li>`;
    }

    function evenement({ date, action, details = {} }) {
        const statuts = { acceptee: 'Ignoré', a_revoir: 'Remis à traiter', corrigee: 'Corrigé' };
        const libelle = action === 'correction_echec' ? 'Correction impossible'
            : action.startsWith('correction') ? 'Corrigé'
            : action === 'triage_faux_positif' ? 'Faux positif'
            : statuts[details.statut] ?? action;
        const fichier = details.fichier?.split(/[\\/]/).pop();
        const texte = [libelle, details.nom, fichier && (details.ligne ? `${fichier}:${details.ligne}` : fichier), details.raison];
        return `<li><time>${new Date(date).toLocaleString('fr-FR', { dateStyle: 'short', timeStyle: 'short' })}</time>
            <span>${texte.filter(Boolean).map(echapper).join(' · ')}</span></li>`;
    }

    function filtrer() {
        limite = PAS;
        dessiner();
        vscode.postMessage({
            type: 'sauvegarder-preferences-ui', vueTriage: vue, severite, categorie: 'all', recherche: $('recherche').value
        });
    }

    const actions = {
        'analyser': () => {
            $('analyser').disabled = true;
            $('analyser').textContent = 'Analyse…';
            vscode.postMessage({ type: 'rafraichir' });
        },
        'corriger-tout': () => vscode.postMessage({ type: 'corriger-tout' }),
        'corriger-fichier': ({ fichier }) => vscode.postMessage({ type: 'corriger-tout', fichier }),
        'exporter': () => vscode.postMessage({ type: 'exporter' }),
        'corriger': ({ id }) => vscode.postMessage({ type: 'corriger-vulnerabilite', id }),
        'ignorer': ({ id }) => vscode.postMessage({ type: 'changer-statut', id, statut: 'acceptee' }),
        'restaurer': ({ id }) => vscode.postMessage({ type: 'changer-statut', id, statut: 'a_revoir' }),
        'faux-positif': ({ id }) => vscode.postMessage({ type: 'toggle-faux-positif', id, valeur: true }),
        'pas-faux-positif': ({ id }) => vscode.postMessage({ type: 'toggle-faux-positif', id, valeur: false }),
        'aller': ({ id }) => {
            const v = [...donnees.vulnerabilitesActives, ...donnees.vulnerabilitesCorrigees].find((x) => x.id === id);
            if (v) { vscode.postMessage({ type: 'naviguer-vers', fichier: v.fichier, ligne: v.ligne }); }
        },
        'afficher-plus': () => { limite += PAS; dessiner(); },
        'effacer-filtres': () => { severite = 'all'; $('recherche').value = ''; filtrer(); }
    };

    document.addEventListener('click', (e) => {
        const bouton = e.target.closest('button');
        if (!bouton) { return; }
        e.preventDefault(); // un bouton placé dans un <summary> ne doit pas le replier
        const { action, severite: s } = bouton.dataset;
        if (action) {
            actions[action](bouton.dataset);
        } else if (donnees && s) {
            severite = severite === s ? 'all' : s;
            filtrer();
            document.querySelector(`[data-severite="${s}"]`)?.focus();
        }
    });
    document.addEventListener('toggle', ({ target }) => {
        if (target.dataset?.hash) { deplies[target.open ? 'add' : 'delete'](target.dataset.hash); }
    }, true);
    $('vue').addEventListener('change', ({ target }) => { vue = target.value; filtrer(); });
    $('recherche').addEventListener('input', () => { if (donnees) { filtrer(); } });

    vscode.postMessage({ type: 'request-data' });
})();
