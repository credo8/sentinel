(() => {
    const vscode = acquireVsCodeApi();
    const $ = (id) => document.getElementById(id);
    const LIBELLES = { CRITIQUE: 'Critique', HAUTE: 'Haute', MOYENNE: 'Moyenne', BASSE: 'Basse' };
    const PLURIELS = { CRITIQUE: 'Critiques', HAUTE: 'Hautes', MOYENNE: 'Moyennes', BASSE: 'Basses' };
    const ORDRE = Object.keys(LIBELLES);
    const VUES = { actives: 'À traiter', faux_positifs: 'Faux positifs', ignorees: 'Ignorés', corrigees: 'Corrigés' };
    const PAS = 200;

    const icone = (trace) => `<svg viewBox="0 0 16 16" aria-hidden="true">${trace}</svg>`;
    const ICONES = {
        valide: icone('<path d="M8 1.5 13.5 3.5V8c0 3-2.3 5.2-5.5 6.5C4.800 13.200 2.500 11 2.500 8V3.500Z"/><path d="m5.700 8 1.700 1.700 3-3.200"/>'),
        alerte: icone('<path d="M8 1.500 13.500 3.500V8c0 3-2.300 5.200-5.500 6.500C4.800 13.200 2.500 11 2.500 8V3.500Z"/><path d="M8 5v3.500M8 10.800v.1"/>'),
        corriger: icone('<path d="m9.500 3.500 3 3M3 13l.6-2.900 7.100-7.100a1.200 1.200 0 0 1 1.700 0l.6.600a1.200 1.200 0 0 1 0 1.700l-7.100 7.100Z"/>'),
        ouvrir: icone('<path d="M9.500 2.500h4v4M13.500 2.500 8 8M6.500 3.500h-4v10h10v-4"/>'),
        chevron: icone('<path d="m6 3.500 4.500 4.500L6 12.500"/>')
    };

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
            analyseEnCours(false);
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

    function analyseEnCours(oui) {
        $('analyser').disabled = oui;
        $('analyser').querySelector('span').textContent = oui ? 'Analyse…' : 'Réanalyser';
    }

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
        const { scoreGlobal: score, statistiques: { distribution } } = donnees;
        const restants = listes.actives.length;
        const corriges = listes.corrigees.length;
        const urgents = distribution.CRITIQUE + distribution.HAUTE;
        if (listes[vue].length === 0) { vue = 'actives'; }
        if (severite !== 'all' && !listes[vue].some((v) => v.severite === severite)) { severite = 'all'; }

        // Ne jamais annoncer « aucun problème » avant d'avoir analysé
        const enAttente = !donnees.analysee && restants === 0;
        const niveau = enAttente ? '' : distribution.CRITIQUE ? 'critique' : distribution.HAUTE ? 'haute' : restants ? 'moyenne' : 'ok';
        $('bilan').className = `bilan ${niveau}`;
        $('bilan').innerHTML = `${restants ? ICONES.alerte : ICONES.valide}<div>
            <h1>${enAttente ? 'Analyse du projet en cours…'
                : restants === 0 ? 'Aucun problème à traiter'
                : `${pluriel(restants, 'problème')} à traiter`}</h1>
            <p>${enAttente ? 'Les résultats apparaissent dès qu’ils sont prêts.'
                : [urgents === 0 ? '' : urgents === restants ? 'À corriger avant de livrer' : `dont ${pluriel(urgents, 'urgent')}`, `score de sécurité ${score}/100`].filter(Boolean).join(', ')}</p></div>`;
        $('avancement').hidden = corriges === 0;
        $('avancement').title = `${pluriel(corriges, 'corrigé')}, ${pluriel(restants, 'restant')}`;
        $('avancement').firstElementChild.style.width = `${100 * corriges / (corriges + restants || 1)}%`;

        const corrigeables = listes.actives.filter((v) => v.correction).length;
        $('corriger-tout').hidden = corrigeables === 0;

        const vues = Object.entries(VUES).filter(([cle]) => cle === 'actives' || listes[cle].length > 0);
        $('vues').hidden = vues.length < 2;
        $('vues').innerHTML = vues.map(([cle, libelle]) =>
            `<button data-vue="${cle}" aria-pressed="${vue === cle}">${libelle} <b>${listes[cle].length}</b></button>`).join('');

        const niveaux = ORDRE.map((s) => [s, listes[vue].filter((v) => v.severite === s).length]).filter(([, n]) => n > 0);
        $('severites').hidden = niveaux.length < 2;
        $('severites').innerHTML = niveaux.map(([s, n]) => `
            <button class="${s.toLowerCase()}" data-severite="${s}" aria-pressed="${severite === s}">
                <span class="point"></span>${PLURIELS[s]} <b>${n}</b></button>`).join('');
        $('zone-recherche').hidden = listes[vue].length < 6 && !$('recherche').value;

        if (enAttente) { $('liste').innerHTML = '<div class="attente"></div>'.repeat(3); }
        else { dessinerListe(listes[vue]); }

        const { immediates, aTerme } = donnees.recommendations;
        $('conseils').innerHTML = [...immediates, ...aTerme].map((c) => `<li>${echapper(c)}</li>`).join('');
        $('historique').innerHTML = donnees.historique.slice(0, 50).map(evenement).join('');
        $('zone-historique').hidden = donnees.historique.length === 0;
    }

    function dessinerListe(liste) {
        const recherche = $('recherche').value.trim().toLowerCase();
        const visibles = liste.filter((v) => (severite === 'all' || v.severite === severite)
            && (!recherche || `${v.nom} ${v.message} ${chemin(v)}`.toLowerCase().includes(recherche)));

        if (visibles.length === 0) {
            $('liste').innerHTML = liste.length > 0
                ? `<div class="vide"><strong>Aucun problème ne correspond</strong><button class="secondaire" data-action="effacer-filtres">Effacer les filtres</button></div>`
                : `<div class="vide">${ICONES.valide}<strong>Rien à corriger</strong>Sentinel continue de vérifier votre code pendant que vous écrivez.</div>`;
            return;
        }

        const parFichier = new Map();
        for (const v of visibles.slice(0, limite)) {
            parFichier.set(v.fichier, [...(parFichier.get(v.fichier) ?? []), v]);
        }
        $('liste').innerHTML = [...parFichier].map(([fichier, vulns]) => {
            const relatif = chemin(vulns[0]).replace(/\\/g, '/');
            const coupe = relatif.lastIndexOf('/') + 1;
            return `<div class="fichier">
                <h2>${echapper(relatif.slice(coupe))} <span>${echapper(relatif.slice(0, coupe - 1))}</span></h2>
                ${vue === 'actives' && parFichier.size > 1 && vulns.filter((v) => v.correction).length > 1
                    ? `<button class="discret" data-action="corriger-fichier" data-fichier="${echapper(fichier)}">Corriger ce fichier</button>` : ''}
            </div>
            <ul>${vulns.sort((a, b) => ORDRE.indexOf(a.severite) - ORDRE.indexOf(b.severite) || a.ligne - b.ligne).map(probleme).join('')}</ul>`;
        }).join('')
            + (visibles.length > limite ? `<div class="vide"><button class="secondaire" data-action="afficher-plus">Afficher plus (${visibles.length - limite} restants)</button></div>` : '');
    }

    const chemin = (v) => donnees.chemins?.[v.fichier] ?? v.fichier;

    function probleme(v) {
        const id = `data-id="${echapper(v.id)}"`;
        const actions = {
            actives: `${v.correction ? `<button class="secondaire" data-action="corriger" ${id}>${ICONES.corriger}Corriger</button>` : ''}
                <span class="droite"><button class="discret" data-action="ignorer" ${id} title="Accepter ce risque : il ne comptera plus dans le score">Ignorer</button>
                <button class="discret" data-action="faux-positif" ${id} title="Sentinel s’est trompé : ce code est sûr">Faux positif</button></span>`,
            faux_positifs: `<button class="secondaire" data-action="pas-faux-positif" ${id}>Remettre à traiter</button>`,
            ignorees: `<button class="secondaire" data-action="restaurer" ${id}>Remettre à traiter</button>`,
            corrigees: ''
        }[vue];
        const explication = [
            ['Ce que vous risquez', v.impactSecurite], ['Exemple d’attaque', v.scenarioAttaque], ['Comment corriger', v.correction?.description]
        ].filter(([, texte]) => texte).map(([titre, texte]) => `<dt>${titre}</dt><dd>${echapper(texte)}</dd>`).join('');

        const [titre] = v.nom.replace(/ \(\w+\)$/, '').split(' — ');
        let code = (v.codeVulnerable || '').split('\n').find((l) => l.trim())?.trim() ?? '';
        if (v.idRegle === 'secrets-hardcodes') { code = code.replace(/(['"`]).+\1/, '$1••••••$1'); } // jamais de secret hors de l'éditeur

        return `<li class="probleme ${v.severite.toLowerCase()}">
            <div class="titre"><h3>${echapper(titre)}</h3><span class="niveau"><span class="point"></span>${LIBELLES[v.severite]}</span></div>
            <p class="message">${echapper(v.message)}</p>
            <button class="code" data-action="aller" ${id} title="Ouvrir la ligne ${v.ligne} dans l’éditeur">
                <span>${v.ligne}</span><code>${echapper(code) || 'Voir dans l’éditeur'}</code>${ICONES.ouvrir}</button>
            ${explication ? `<details class="explication" data-hash="${echapper(v.hashDetection)}" ${deplies.has(v.hashDetection) ? 'open' : ''}>
                <summary>${ICONES.chevron}Pourquoi c’est dangereux</summary><dl>${explication}</dl></details>` : ''}
            ${actions ? `<div class="actions">${actions}</div>` : ''}
        </li>`;
    }

    /** Un clic malheureux sur « Ignorer » ou « Faux positif » se rattrape sans chercher */
    let retrait;
    function proposerAnnulation(texte, message) {
        clearTimeout(retrait);
        $('annuler').hidden = false;
        $('annuler').firstElementChild.textContent = texte;
        $('annuler').lastElementChild.onclick = () => { $('annuler').hidden = true; vscode.postMessage(message); };
        retrait = setTimeout(() => { $('annuler').hidden = true; }, 8000);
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
            analyseEnCours(true);
            vscode.postMessage({ type: 'rafraichir' });
        },
        'corriger-tout': () => vscode.postMessage({ type: 'corriger-tout' }),
        'corriger-fichier': ({ fichier }) => vscode.postMessage({ type: 'corriger-tout', fichier }),
        'exporter': () => vscode.postMessage({ type: 'exporter' }),
        'corriger': ({ id }) => vscode.postMessage({ type: 'corriger-vulnerabilite', id }),
        'ignorer': ({ id }) => {
            vscode.postMessage({ type: 'changer-statut', id, statut: 'acceptee' });
            proposerAnnulation('Problème ignoré', { type: 'changer-statut', id, statut: 'a_revoir' });
        },
        'restaurer': ({ id }) => vscode.postMessage({ type: 'changer-statut', id, statut: 'a_revoir' }),
        'faux-positif': ({ id }) => {
            vscode.postMessage({ type: 'toggle-faux-positif', id, valeur: true });
            proposerAnnulation('Marqué comme faux positif', { type: 'toggle-faux-positif', id, valeur: false });
        },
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
        const { action, vue: v, severite: s } = bouton.dataset;
        if (action) {
            actions[action](bouton.dataset);
        } else if (donnees && (v || s)) {
            if (v) { vue = v; } else { severite = severite === s ? 'all' : s; }
            filtrer();
            document.querySelector(v ? `[data-vue="${v}"]` : `[data-severite="${s}"]`)?.focus();
        }
    });
    document.addEventListener('toggle', ({ target }) => {
        if (target.dataset?.hash) { deplies[target.open ? 'add' : 'delete'](target.dataset.hash); }
    }, true);
    $('recherche').addEventListener('input', () => { if (donnees) { filtrer(); } });

    vscode.postMessage({ type: 'request-data' });
})();
