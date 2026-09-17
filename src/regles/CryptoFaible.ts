import * as t from '@babel/types';
import {
    RegleSecurite,
    Vulnerabilite,
    Correction,
    Severite,
    creerVulnerabilite,
    MetadonneesOWASP,
    RessourceApprentissage
} from '../types/Vulnerabilite';
import { NoeudAvecContexte } from '../analyseur/ParseurAST';
import { ContexteAnalyse } from '../types/Vulnerabilite';

/**
 * Types de faiblesses cryptographiques détectées
 */
type TypeCryptoFaible =
    | 'algorithme_hash_faible'
    | 'hash_mdp_brut'
    | 'chiffrement_symetrique_faible'
    | 'mode_ecb'
    | 'createcipher_deprecated'
    | 'iv_court_ou_statique'
    | 'aleatoire_non_cryptographique'
    | 'cle_rsa_courte'
    | 'dh_groupe_court'
    | 'bcrypt_facteur_faible'
    | 'cle_codee_en_dur';

/**
 * Règle de détection de cryptographie faible ou incorrecte
 *
 * Détecte l'utilisation d'algorithmes cryptographiques obsolètes ou mal configurés :
 * MD5, SHA-1 (pour mots de passe), DES/3DES/RC4, mode ECB, Math.random() pour
 * la sécurité, IV statique, tailles de clés insuffisantes, etc.
 *
 * Référence OWASP : A02:2021 – Cryptographic Failures
 * CWE : CWE-327 (algorithme brisé), CWE-338 (aléatoire non sécurisé)
 */
export class RegleCryptoFaible implements RegleSecurite {
    // Identifiants
    id = 'crypto-faible';
    nom = 'Cryptographie faible ou incorrecte';
    description =
        'Détecte l\'utilisation d\'algorithmes cryptographiques obsolètes, de modes d\'opération ' +
        'dangereux, d\'aléatoire non cryptographique ou de clés trop courtes';

    // Classification
    categorie = 'CryptoFaible';
    severiteParDefaut: Severite = 'HAUTE';
    tags = [
        'crypto', 'chiffrement', 'hash', 'owasp-a02', 'cwe-327', 'cwe-338',
        'md5', 'sha1', 'des', 'ecb', 'math-random', 'rsa'
    ];

    // Configuration
    active = true;
    priorite = 87;

    // Métadonnées
    idOWASP = 'A02:2021';
    idCWE = 'CWE-327';
    references = [
        'https://owasp.org/Top10/A02_2021-Cryptographic_Failures/',
        'https://cheatsheetseries.owasp.org/cheatsheets/Cryptographic_Storage_Cheat_Sheet.html',
        'https://cheatsheetseries.owasp.org/cheatsheets/Password_Storage_Cheat_Sheet.html',
        'https://nodejs.org/api/crypto.html',
        'https://www.npmjs.com/package/argon2'
    ];

    // ---------------------------------------------------------------------------
    // Algorithmes de hachage faibles
    // ---------------------------------------------------------------------------

    /** Algorithmes de hachage considérés comme insuffisants pour toute utilisation sécurisée */
    private algorithmeHashFaibles = new Set([
        'md5', 'md4', 'md2',
        'sha1', 'sha',
        'ripemd160', 'ripemd',
        'whirlpool'
    ]);

    /** Algorithmes de hachage insuffisants pour les mots de passe mais acceptables pour l'intégrité */
    private hashInsuffisantsMdp = new Set([
        'sha256', 'sha384', 'sha512',
        'sha3-256', 'sha3-384', 'sha3-512'
    ]);

    // ---------------------------------------------------------------------------
    // Algorithmes de chiffrement symétrique faibles
    // ---------------------------------------------------------------------------

    /** Algorithmes de chiffrement symétrique considérés comme brisés ou dépréciés */
    private algorithmesChiffrementFaibles = new Set([
        'des', 'des-ede', 'des3', 'des-ede3',
        'des-cbc', 'des-ecb', 'des-cfb', 'des-ofb',
        'rc2', 'rc4', 'rc4-40',
        'bf', 'blowfish',
        'cast', 'cast5',
        'idea'
    ]);

    /** Modes d'opération ECB — déterministe, jamais sécurisé */
    private patternsECB = [
        /aes.*ecb/i, /des.*ecb/i, /-ecb$/i
    ];

    // ---------------------------------------------------------------------------
    // IV (vecteur d'initialisation) suspects
    // ---------------------------------------------------------------------------

    /** Valeurs d'IV statiques connues — jamais sécurisées */
    private ivStatiquesSuspects = [
        '0000000000000000',
        '00000000000000000000000000000000',
        'aaaaaaaaaaaaaaaa',
        '1234567890123456',
        'abcdefghijklmnop',
        '0102030405060708',
        '\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00'
    ];

    // ---------------------------------------------------------------------------
    // Contextes d'utilisation de Math.random() — toujours non sécurisé
    // ---------------------------------------------------------------------------

    /** Patterns de noms de variables indiquant un usage sécuritaire de Math.random() */
    private patternsUsageCryptographique: RegExp[] = [
        /token/i, /secret/i, /password/i, /passwd/i, /mdp/i,
        /csrf/i, /nonce/i, /otp/i, /code/i, /pin/i,
        /session/i, /salt/i, /key/i, /iv/i, /seed/i,
        /auth/i, /secure/i, /random.*id/i, /uuid/i
    ];

    // ===========================================================================
    // Méthode principale d'analyse
    // ===========================================================================

    analyser(noeud: any, contexteNoeud: NoeudAvecContexte, contexteAnalyse: ContexteAnalyse): Vulnerabilite[] {
        const vulnerabilites: Vulnerabilite[] = [];

        if (t.isCallExpression(noeud)) {
            const vulns = this.analyserAppelFonction(noeud, contexteNoeud, contexteAnalyse);
            vulnerabilites.push(...vulns);
        }

        // IV statique : Buffer.from('...') ou Buffer.alloc() avec zéros
        if (t.isCallExpression(noeud)) {
            const vuln = this.analyserIVStatique(noeud, contexteNoeud, contexteAnalyse);
            if (vuln) { vulnerabilites.push(vuln); }
        }

        // Littéraux string qui sont des IV statiques dans un contexte crypto
        if (t.isStringLiteral(noeud)) {
            const vuln = this.analyserStringLiteralCrypto(noeud, contexteNoeud, contexteAnalyse);
            if (vuln) { vulnerabilites.push(vuln); }
        }

        return vulnerabilites;
    }

    // ===========================================================================
    // Analyse des appels de fonctions cryptographiques
    // ===========================================================================

    private analyserAppelFonction(
        appel: t.CallExpression,
        contexteNoeud: NoeudAvecContexte,
        contexteAnalyse: ContexteAnalyse
    ): Vulnerabilite[] {
        const vulnerabilites: Vulnerabilite[] = [];
        const nomMethode = this.obtenirNomCompletAppel(appel.callee);
        const nomCourt = nomMethode.includes('.') ? nomMethode.split('.').pop()! : nomMethode;

        // -----------------------------------------------------------------------
        // crypto.createHash('md5') / crypto.createHash('sha1')
        // -----------------------------------------------------------------------
        if ((nomMethode === 'crypto.createHash' || nomCourt === 'createHash') && appel.arguments.length > 0) {
            const algo = this.extraireStringLiteral(appel.arguments[0] as t.Node);
            if (algo !== null) {
                const algoNorm = algo.toLowerCase();

                if (this.algorithmeHashFaibles.has(algoNorm)) {
                    vulnerabilites.push(this.construireVulnerabilite(
                        appel, 'algorithme_hash_faible', contexteNoeud, contexteAnalyse,
                        `crypto.createHash('${algo}') — algorithme de hachage ${algo.toUpperCase()} cryptographiquement brisé`,
                        { algorithme: algo }
                    ));
                } else if (this.hashInsuffisantsMdp.has(algoNorm)) {
                    // SHA-256/512 pour mots de passe — détecter si dans un contexte password
                    if (this.estDansContexteMotDePasse(contexteNoeud, contexteAnalyse)) {
                        vulnerabilites.push(this.construireVulnerabilite(
                            appel, 'hash_mdp_brut', contexteNoeud, contexteAnalyse,
                            `crypto.createHash('${algo}') utilisé pour hacher un mot de passe — utiliser bcrypt ou argon2 à la place`,
                            { algorithme: algo }
                        ));
                    }
                }
            }
        }

        // -----------------------------------------------------------------------
        // crypto.createCipher (déprécié depuis Node.js 14) et algorithmes faibles
        // -----------------------------------------------------------------------
        if (
            (nomMethode === 'crypto.createCipher' || nomCourt === 'createCipher' ||
             nomMethode === 'crypto.createCipheriv' || nomCourt === 'createCipheriv') &&
            appel.arguments.length > 0
        ) {
            const algo = this.extraireStringLiteral(appel.arguments[0] as t.Node);
            if (algo !== null) {
                const algoNorm = algo.toLowerCase();
                const estDeprecated = nomCourt === 'createCipher';

                // Algorithme symétrique faible
                if (this.algorithmesChiffrementFaibles.has(algoNorm)) {
                    vulnerabilites.push(this.construireVulnerabilite(
                        appel, 'chiffrement_symetrique_faible', contexteNoeud, contexteAnalyse,
                        `createCipher('${algo}') — algorithme de chiffrement ${algo.toUpperCase()} brisé ou déprécié`,
                        { algorithme: algo }
                    ));
                } else if (this.estModeECB(algoNorm)) {
                    // Mode ECB — déterministe, jamais sécurisé
                    vulnerabilites.push(this.construireVulnerabilite(
                        appel, 'mode_ecb', contexteNoeud, contexteAnalyse,
                        `createCipher('${algo}') — mode ECB déterministe, ne garantit pas la confidentialité`,
                        { algorithme: algo }
                    ));
                } else if (estDeprecated) {
                    // createCipher() (sans iv) — déprécié
                    vulnerabilites.push(this.construireVulnerabilite(
                        appel, 'createcipher_deprecated', contexteNoeud, contexteAnalyse,
                        'crypto.createCipher() est déprécié depuis Node.js 14 — utiliser createCipheriv() avec un IV aléatoire',
                        { algorithme: algo }
                    ));
                }
            }
        }

        // -----------------------------------------------------------------------
        // crypto.randomBytes(n) — vérifier si n < 16 pour IV AES
        // -----------------------------------------------------------------------
        if ((nomMethode === 'crypto.randomBytes' || nomCourt === 'randomBytes') && appel.arguments.length > 0) {
            const taille = this.extraireNombreLiteral(appel.arguments[0] as t.Node);
            if (taille !== null && taille < 16 && this.estDansContexteIV(contexteNoeud)) {
                vulnerabilites.push(this.construireVulnerabilite(
                    appel, 'iv_court_ou_statique', contexteNoeud, contexteAnalyse,
                    `crypto.randomBytes(${taille}) — IV trop court pour AES, utiliser au minimum 16 octets (128 bits)`,
                    { taille }
                ));
            }
        }

        // -----------------------------------------------------------------------
        // crypto.generateKeyPair('rsa', { modulusLength: n }) — clé RSA trop courte
        // -----------------------------------------------------------------------
        if (
            (nomMethode === 'crypto.generateKeyPair' || nomCourt === 'generateKeyPair' ||
             nomMethode === 'crypto.generateKeyPairSync' || nomCourt === 'generateKeyPairSync') &&
            appel.arguments.length >= 2
        ) {
            const typeAlgo = this.extraireStringLiteral(appel.arguments[0] as t.Node);
            if (typeAlgo?.toLowerCase() === 'rsa' && t.isObjectExpression(appel.arguments[1])) {
                const modulusLength = this.extraireProprietéNombre(appel.arguments[1] as t.ObjectExpression, 'modulusLength');
                if (modulusLength !== null && modulusLength < 2048) {
                    vulnerabilites.push(this.construireVulnerabilite(
                        appel, 'cle_rsa_courte', contexteNoeud, contexteAnalyse,
                        `Clé RSA de ${modulusLength} bits — trop courte, utiliser au minimum 2048 bits (recommandé 4096)`,
                        { taille: modulusLength }
                    ));
                }
            }
        }

        // -----------------------------------------------------------------------
        // crypto.createDiffieHellman(n) — groupe DH trop court
        // -----------------------------------------------------------------------
        if (
            (nomMethode === 'crypto.createDiffieHellman' || nomCourt === 'createDiffieHellman') &&
            appel.arguments.length > 0
        ) {
            const tailleDH = this.extraireNombreLiteral(appel.arguments[0] as t.Node);
            if (tailleDH !== null && tailleDH < 2048) {
                vulnerabilites.push(this.construireVulnerabilite(
                    appel, 'dh_groupe_court', contexteNoeud, contexteAnalyse,
                    `createDiffieHellman(${tailleDH}) — groupe DH de ${tailleDH} bits inférieur au minimum recommandé de 2048 bits`,
                    { taille: tailleDH }
                ));
            }
        }

        // -----------------------------------------------------------------------
        // bcrypt.hash(password, rounds) — facteur de coût trop faible (< 10)
        // -----------------------------------------------------------------------
        if (
            (nomMethode === 'bcrypt.hash' || nomMethode === 'bcryptjs.hash' || nomCourt === 'hash') &&
            appel.arguments.length >= 2
        ) {
            const rounds = this.extraireNombreLiteral(appel.arguments[1] as t.Node);
            if (rounds !== null && rounds < 10) {
                vulnerabilites.push(this.construireVulnerabilite(
                    appel, 'bcrypt_facteur_faible', contexteNoeud, contexteAnalyse,
                    `bcrypt.hash() avec facteur de coût ${rounds} — trop faible, utiliser au minimum 10 (recommandé 12)`,
                    { facteur: rounds }
                ));
            }
        }

        // -----------------------------------------------------------------------
        // md5(), sha1() de packages externes
        // -----------------------------------------------------------------------
        if ((nomCourt === 'md5' || nomCourt === 'sha1' || nomCourt === 'sha') && appel.arguments.length > 0) {
            vulnerabilites.push(this.construireVulnerabilite(
                appel, 'algorithme_hash_faible', contexteNoeud, contexteAnalyse,
                `${nomCourt}() — algorithme de hachage ${nomCourt.toUpperCase()} cryptographiquement brisé`,
                { algorithme: nomCourt }
            ));
        }

        // -----------------------------------------------------------------------
        // Math.random() dans un contexte cryptographique/sécuritaire
        // -----------------------------------------------------------------------
        if (nomMethode === 'Math.random' || nomCourt === 'random') {
            if (
                nomMethode === 'Math.random' &&
                this.estDansContexteCryptographique(contexteNoeud, contexteAnalyse)
            ) {
                vulnerabilites.push(this.construireVulnerabilite(
                    appel, 'aleatoire_non_cryptographique', contexteNoeud, contexteAnalyse,
                    'Math.random() utilisé dans un contexte de sécurité — générateur non cryptographique, prédictible',
                    {}
                ));
            }
        }

        return vulnerabilites;
    }

    // ===========================================================================
    // Analyse de l'IV statique via Buffer.from() ou Buffer.alloc()
    // ===========================================================================

    private analyserIVStatique(
        appel: t.CallExpression,
        contexteNoeud: NoeudAvecContexte,
        contexteAnalyse: ContexteAnalyse
    ): Vulnerabilite | null {
        const nomMethode = this.obtenirNomCompletAppel(appel.callee);

        // Buffer.from('0000000000000000') — IV statique
        if (nomMethode === 'Buffer.from' && appel.arguments.length > 0) {
            const valeur = this.extraireStringLiteral(appel.arguments[0] as t.Node);
            if (
                valeur !== null &&
                this.ivStatiquesSuspects.some(iv => valeur.includes(iv) || iv.includes(valeur)) &&
                this.estDansContexteIV(contexteNoeud)
            ) {
                return this.construireVulnerabilite(
                    appel, 'iv_court_ou_statique', contexteNoeud, contexteAnalyse,
                    'IV statique codé en dur dans Buffer.from() — l\'IV doit être aléatoire et unique pour chaque chiffrement',
                    { valeur }
                );
            }
        }

        // Buffer.alloc(n, 0) dans un contexte IV — IV de zéros
        if (nomMethode === 'Buffer.alloc' && appel.arguments.length >= 2) {
            const valeurRemplissage = this.extraireNombreLiteral(appel.arguments[1] as t.Node);
            if (valeurRemplissage === 0 && this.estDansContexteIV(contexteNoeud)) {
                return this.construireVulnerabilite(
                    appel, 'iv_court_ou_statique', contexteNoeud, contexteAnalyse,
                    'Buffer.alloc(n, 0) utilisé comme IV — un IV de zéros est statique et non sécurisé',
                    {}
                );
            }
        }

        return null;
    }

    // ===========================================================================
    // Analyse des littéraux chaîne dans un contexte cryptographique
    // ===========================================================================

    private analyserStringLiteralCrypto(
        literal: t.StringLiteral,
        contexteNoeud: NoeudAvecContexte,
        contexteAnalyse: ContexteAnalyse
    ): Vulnerabilite | null {
        const valeur = literal.value;
        if (!valeur || valeur.length < 4) { return null; }

        // Détecter les clés AES codées en dur dans un contexte crypto
        if (
            (valeur.length === 16 || valeur.length === 24 || valeur.length === 32) &&
            this.estDansContexteCleCrypto(contexteNoeud) &&
            this.ressembleACleCodeeEnDur(valeur)
        ) {
            return this.construireVulnerabilite(
                literal, 'cle_codee_en_dur', contexteNoeud, contexteAnalyse,
                'Clé de chiffrement codée en dur dans le code source — exposée dans le dépôt Git',
                { valeur: valeur.substring(0, 4) + '...' }
            );
        }

        return null;
    }

    // ===========================================================================
    // Détection de contextes spécifiques
    // ===========================================================================

    /** Détecte si le nœud est dans un contexte de traitement de mot de passe */
    private estDansContexteMotDePasse(
        contexteNoeud: NoeudAvecContexte,
        contexteAnalyse: ContexteAnalyse
    ): boolean {
        const lignesVoisines = this.obtenirLignesVoisines(contexteNoeud, contexteAnalyse, 5);
        const patternsMdp = [
            /password/i, /passwd/i, /mot.*de.*passe/i, /mdp/i,
            /bcrypt/i, /argon/i, /hashPassword/i, /hashMdp/i
        ];
        return patternsMdp.some(p => p.test(lignesVoisines));
    }

    /** Détecte si le nœud est dans un contexte d'IV (vecteur d'initialisation) */
    private estDansContexteIV(contexteNoeud: NoeudAvecContexte): boolean {
        for (const parent of contexteNoeud.parents) {
            if (t.isVariableDeclarator(parent) && t.isIdentifier(parent.id)) {
                const nom = parent.id.name.toLowerCase();
                if (/\biv\b|ivec|initvec|vector|nonce/i.test(nom)) { return true; }
            }
            if (t.isAssignmentExpression(parent) && t.isIdentifier(parent.left)) {
                const nom = parent.left.name.toLowerCase();
                if (/\biv\b|ivec|initvec|vector|nonce/i.test(nom)) { return true; }
            }
            // Si le parent est un appel à createCipheriv et le nœud est le 3ème arg
            if (t.isCallExpression(parent)) {
                const nom = this.obtenirNomCompletAppel(parent.callee);
                if (nom.includes('createCipheriv') || nom.includes('createDecipheriv')) { return true; }
            }
        }
        return false;
    }

    /** Détecte si le nœud est dans un contexte de clé cryptographique */
    private estDansContexteCleCrypto(contexteNoeud: NoeudAvecContexte): boolean {
        for (const parent of contexteNoeud.parents) {
            if (t.isVariableDeclarator(parent) && t.isIdentifier(parent.id)) {
                const nom = parent.id.name.toLowerCase();
                if (/key|cle|secret|cipher|encrypt|decrypt|aes|des|hmac/i.test(nom)) { return true; }
            }
            if (t.isCallExpression(parent)) {
                const nom = this.obtenirNomCompletAppel(parent.callee);
                if (
                    nom.includes('createCipheriv') ||
                    nom.includes('createHmac') ||
                    nom.includes('createSign') ||
                    nom.includes('encrypt') ||
                    nom.includes('decrypt')
                ) { return true; }
            }
        }
        return false;
    }

    /** Détecte si Math.random() est utilisé dans un contexte de sécurité */
    private estDansContexteCryptographique(
        contexteNoeud: NoeudAvecContexte,
        contexteAnalyse: ContexteAnalyse
    ): boolean {
        // Vérifier les noms de variables parentes et les noms de fonctions contenantes
        for (const parent of contexteNoeud.parents) {
            if (t.isVariableDeclarator(parent) && t.isIdentifier(parent.id)) {
                const id = parent.id as t.Identifier;
                if (this.patternsUsageCryptographique.some(p => p.test(id.name))) {
                    return true;
                }
            }
            if (t.isAssignmentExpression(parent) && t.isIdentifier(parent.left)) {
                const left = parent.left as t.Identifier;
                if (this.patternsUsageCryptographique.some(p => p.test(left.name))) {
                    return true;
                }
            }
            // Vérifier le nom de la fonction contenante (ex: generateResetToken, createNonce)
            if (
                (t.isFunctionDeclaration(parent) || t.isFunctionExpression(parent)) &&
                parent.id && t.isIdentifier(parent.id)
            ) {
                if (this.patternsUsageCryptographique.some(p => p.test(parent.id!.name))) {
                    return true;
                }
            }
        }

        // Vérifier le contexte de code environnant (rayon élargi à 5 lignes)
        const lignesVoisines = this.obtenirLignesVoisines(contexteNoeud, contexteAnalyse, 5);
        return this.patternsUsageCryptographique.some(p => p.test(lignesVoisines));
    }

    private obtenirLignesVoisines(
        contexteNoeud: NoeudAvecContexte,
        contexteAnalyse: ContexteAnalyse,
        rayon: number
    ): string {
        const lignes = contexteAnalyse.contenu.split('\n');
        const debut = Math.max(0, contexteNoeud.position.debut.ligne - 1 - rayon);
        const fin = Math.min(lignes.length, contexteNoeud.position.debut.ligne + rayon);
        return lignes.slice(debut, fin).join('\n');
    }

    private estModeECB(algo: string): boolean {
        return this.patternsECB.some(p => p.test(algo));
    }

    private ressembleACleCodeeEnDur(valeur: string): boolean {
        // Clé qui ressemble à une clé codée en dur (pattern répétitif, hex, etc.)
        const patternsCleCodee = [
            /^[0-9a-fA-F]+$/,          // Hex pur
            /^[A-Za-z0-9+/]+=*$/,       // Base64
            /(.)\1{3,}/,                 // Caractères répétés (0000..., aaaa...)
            /^[a-z0-9_\-]+$/,            // Clé simple lowercase
            /123456|password|secret|key/i
        ];
        return patternsCleCodee.some(p => p.test(valeur));
    }

    // ===========================================================================
    // Utilitaires d'extraction de valeurs littérales
    // ===========================================================================

    private extraireStringLiteral(noeud: t.Node): string | null {
        if (t.isStringLiteral(noeud)) { return noeud.value; }
        if (t.isTemplateLiteral(noeud) && noeud.expressions.length === 0 && noeud.quasis.length === 1) {
            return noeud.quasis[0].value.raw;
        }
        return null;
    }

    private extraireNombreLiteral(noeud: t.Node): number | null {
        if (t.isNumericLiteral(noeud)) { return noeud.value; }
        return null;
    }

    private extraireProprietéNombre(objet: t.ObjectExpression, nomProp: string): number | null {
        for (const prop of objet.properties) {
            if (
                t.isObjectProperty(prop) &&
                t.isIdentifier(prop.key) &&
                prop.key.name === nomProp &&
                t.isNumericLiteral(prop.value)
            ) {
                return prop.value.value;
            }
        }
        return null;
    }

    // ===========================================================================
    // Utilitaires AST
    // ===========================================================================

    private obtenirNomCompletMembre(membre: t.MemberExpression): string {
        const parties: string[] = [];
        let courant: t.Node = membre;
        while (t.isMemberExpression(courant)) {
            if (t.isIdentifier(courant.property)) { parties.unshift(courant.property.name); }
            else if (t.isStringLiteral(courant.property)) { parties.unshift(courant.property.value); }
            courant = courant.object;
        }
        if (t.isIdentifier(courant)) { parties.unshift(courant.name); }
        return parties.join('.');
    }

    private obtenirNomCompletAppel(callee: t.Node): string {
        if (t.isIdentifier(callee)) { return callee.name; }
        if (t.isMemberExpression(callee)) { return this.obtenirNomCompletMembre(callee); }
        return '';
    }

    // ===========================================================================
    // Construction de la vulnérabilité
    // ===========================================================================

    private construireVulnerabilite(
        _noeud: t.Node,
        type: TypeCryptoFaible,
        contexteNoeud: NoeudAvecContexte,
        contexteAnalyse: ContexteAnalyse,
        message: string,
        parametres: Record<string, unknown>
    ): Vulnerabilite {
        const metadonneesOWASP: MetadonneesOWASP = {
            idOWASP: 'A02:2021',
            categorieOWASP: 'Cryptographic Failures',
            titreOWASP: 'Défaillances cryptographiques',
            descriptionOWASP:
                'Les défaillances cryptographiques surviennent lorsque des algorithmes faibles, ' +
                'des configurations incorrectes ou un aléatoire non sécurisé sont utilisés pour ' +
                'protéger des données sensibles. Cela expose les données à des attaques de force ' +
                'brute, de collision ou de prédiction.',
            impactPotentiel:
                'Déchiffrement de données sensibles, récupération de mots de passe hashés via rainbow tables, ' +
                'falsification de signatures, contournement d\'authentification, ' +
                'prédiction de jetons de session ou de CSRF',
            vecteurAttaque:
                'Un attaquant obtenant la base de données peut casser les hash MD5/SHA-1 en quelques minutes ' +
                'avec des rainbow tables ou des GPU. Un IV statique permet les attaques par blocs connus.',
            contreMesures: [
                'Utiliser bcrypt (coût >= 12) ou argon2id pour les mots de passe',
                'Utiliser AES-256-GCM avec un IV aléatoire de 16 octets pour le chiffrement',
                'Utiliser crypto.randomBytes(32) pour les clés et crypto.randomBytes(16) pour les IV',
                'Utiliser crypto.randomInt() ou crypto.randomUUID() pour les tokens sécurisés',
                'Clés RSA >= 2048 bits (recommandé 4096 bits)',
                'Ne jamais coder les clés en dur dans le code source — utiliser les variables d\'environnement',
                'Migrer de createCipher() vers createCipheriv() avec un IV généré aléatoirement'
            ]
        };

        const ressources: RessourceApprentissage[] = [
            {
                titre: 'OWASP A02:2021 – Cryptographic Failures',
                url: 'https://owasp.org/Top10/A02_2021-Cryptographic_Failures/',
                type: 'documentation'
            },
            {
                titre: 'OWASP Password Storage Cheat Sheet',
                url: 'https://cheatsheetseries.owasp.org/cheatsheets/Password_Storage_Cheat_Sheet.html',
                type: 'cheatsheet'
            },
            {
                titre: 'OWASP Cryptographic Storage Cheat Sheet',
                url: 'https://cheatsheetseries.owasp.org/cheatsheets/Cryptographic_Storage_Cheat_Sheet.html',
                type: 'cheatsheet'
            },
            {
                titre: 'Node.js Crypto API',
                url: 'https://nodejs.org/api/crypto.html',
                type: 'documentation'
            }
        ];

        const ligneCode = contexteAnalyse.contenu.split('\n')[contexteNoeud.position.debut.ligne - 1]?.trim() ?? '';
        const { severite, confidence, cvss, idCWE } = this.calculerMetriques(type, parametres);

        const vuln = creerVulnerabilite({
            idRegle: this.id,
            nom: `${this.nom} — ${this.obtenirNomType(type)}`,
            categorie: this.categorie,
            severite,
            confidence,
            fichier: contexteAnalyse.fichier,
            ligne: contexteNoeud.position.debut.ligne,
            colonne: contexteNoeud.position.debut.colonne,
            endLigne: contexteNoeud.position.fin.ligne,
            endColonne: contexteNoeud.position.fin.colonne,
            message,
            descriptionDetaillee: this.obtenirDescriptionDetaillee(type, parametres),
            impactSecurite: this.obtenirImpact(type),
            scenarioAttaque: this.obtenirScenarioAttaque(type, parametres),
            contexteCode: ligneCode,
            codeVulnerable: ligneCode,
            codeSecurise: this.obtenirExempleSecurise(type),
            metadonneesOWASP,
            ressources,
            complexiteExploitation: type === 'algorithme_hash_faible' ? 'FAIBLE' : 'MOYENNE',
            impactMetier: 'ELEVE',
            cvssScore: cvss
        });

        // Ajouter l'idCWE spécifique au type
        (vuln as any).idCWE = idCWE;

        vuln.correction = this.genererCorrection(vuln) ?? undefined;
        vuln.correctionsAlternatives = this.genererCorrectionsAlternatives(type);

        return vuln;
    }

    // ===========================================================================
    // Calcul des métriques selon le type
    // ===========================================================================

    private calculerMetriques(
        type: TypeCryptoFaible,
        parametres: Record<string, unknown>
    ): { severite: Severite; confidence: number; cvss: number; idCWE: string } {
        switch (type) {
            case 'algorithme_hash_faible':
                return { severite: 'HAUTE', confidence: 95, cvss: 7.5, idCWE: 'CWE-327' };
            case 'hash_mdp_brut':
                return { severite: 'CRITIQUE', confidence: 85, cvss: 8.5, idCWE: 'CWE-916' };
            case 'chiffrement_symetrique_faible':
                return { severite: 'CRITIQUE', confidence: 95, cvss: 8.5, idCWE: 'CWE-327' };
            case 'mode_ecb':
                return { severite: 'HAUTE', confidence: 95, cvss: 7.5, idCWE: 'CWE-327' };
            case 'createcipher_deprecated':
                return { severite: 'MOYENNE', confidence: 90, cvss: 6.0, idCWE: 'CWE-327' };
            case 'iv_court_ou_statique':
                return { severite: 'HAUTE', confidence: 90, cvss: 7.5, idCWE: 'CWE-329' };
            case 'aleatoire_non_cryptographique':
                return { severite: 'HAUTE', confidence: 85, cvss: 7.5, idCWE: 'CWE-338' };
            case 'cle_rsa_courte': {
                const taille = parametres['taille'] as number ?? 1024;
                const sev: Severite = taille < 1024 ? 'CRITIQUE' : 'HAUTE';
                return { severite: sev, confidence: 95, cvss: taille < 1024 ? 9.0 : 7.5, idCWE: 'CWE-326' };
            }
            case 'dh_groupe_court':
                return { severite: 'HAUTE', confidence: 90, cvss: 7.0, idCWE: 'CWE-326' };
            case 'bcrypt_facteur_faible':
                return { severite: 'MOYENNE', confidence: 90, cvss: 6.5, idCWE: 'CWE-916' };
            case 'cle_codee_en_dur':
                return { severite: 'CRITIQUE', confidence: 80, cvss: 9.0, idCWE: 'CWE-321' };
            default:
                return { severite: 'HAUTE', confidence: 80, cvss: 7.0, idCWE: 'CWE-327' };
        }
    }

    private obtenirNomType(type: TypeCryptoFaible): string {
        switch (type) {
            case 'algorithme_hash_faible':          return 'Algorithme de hachage faible (MD5/SHA-1)';
            case 'hash_mdp_brut':                   return 'Hash brut pour mot de passe (utiliser bcrypt/argon2)';
            case 'chiffrement_symetrique_faible':   return 'Chiffrement symétrique faible (DES/RC4)';
            case 'mode_ecb':                        return 'Mode de chiffrement ECB non sécurisé';
            case 'createcipher_deprecated':         return 'createCipher() déprécié — utiliser createCipheriv()';
            case 'iv_court_ou_statique':            return 'IV trop court ou statique';
            case 'aleatoire_non_cryptographique':   return 'Math.random() dans un contexte de sécurité';
            case 'cle_rsa_courte':                  return 'Clé RSA trop courte';
            case 'dh_groupe_court':                 return 'Groupe Diffie-Hellman trop court';
            case 'bcrypt_facteur_faible':            return 'Facteur de coût bcrypt insuffisant';
            case 'cle_codee_en_dur':                return 'Clé cryptographique codée en dur';
            default:                                 return 'Faiblesse cryptographique';
        }
    }

    // ===========================================================================
    // Descriptions, impacts, scénarios et exemples sécurisés
    // ===========================================================================

    private obtenirDescriptionDetaillee(type: TypeCryptoFaible, parametres: Record<string, unknown>): string {
        const algo = parametres['algorithme'] as string ?? '';
        const taille = parametres['taille'] as number ?? 0;
        const facteur = parametres['facteur'] as number ?? 0;

        switch (type) {
            case 'algorithme_hash_faible':
                return (
                    `L'algorithme ${algo.toUpperCase()} est cryptographiquement brisé. ` +
                    'MD5 et SHA-1 sont vulnérables aux attaques par collision (démontré en 2017 par SHAttered). ' +
                    'Des rainbow tables couvrant l\'espace MD5/SHA-1 complet sont disponibles publiquement. ' +
                    'Ne pas utiliser pour des signatures, des intégrités critiques ou des mots de passe.'
                );
            case 'hash_mdp_brut':
                return (
                    `crypto.createHash('${algo}') est un hash cryptographique rapide, non adapté au stockage ` +
                    'de mots de passe. Les fonctions de hachage de mots de passe (bcrypt, argon2, scrypt) ' +
                    'sont intentionnellement lentes et incluent un sel automatique pour résister aux ' +
                    'attaques GPU et aux rainbow tables.'
                );
            case 'chiffrement_symetrique_faible':
                return (
                    `${algo.toUpperCase()} est un algorithme de chiffrement obsolète. ` +
                    'DES a une taille de clé de 56 bits (cassable en quelques heures en 2024). ' +
                    '3DES est déprécié par le NIST depuis 2019 (attaque Sweet32). ' +
                    'RC4 et RC2 ont des biais statistiques bien documentés permettant le déchiffrement.'
                );
            case 'mode_ecb':
                return (
                    'Le mode ECB (Electronic Codebook) chiffre chaque bloc de 16 octets de manière ' +
                    'identique : deux blocs de texte clair identiques produisent le même texte chiffré. ' +
                    'Cela révèle des patterns dans les données (visible sur des images — "ECB penguin"). ' +
                    'Utiliser AES-256-GCM ou AES-256-CBC avec HMAC à la place.'
                );
            case 'createcipher_deprecated':
                return (
                    'crypto.createCipher() dérive la clé depuis le mot de passe sans IV ni sel ' +
                    'en utilisant l\'algorithme MD5 déprécié (EVP_BytesToKey d\'OpenSSL). ' +
                    'Cette API est dépréciée depuis Node.js 14 et supprimée dans Node.js 22. ' +
                    'Utiliser createCipheriv() avec une clé dérivée via scrypt ou PBKDF2.'
                );
            case 'iv_court_ou_statique':
                return (
                    'Un IV (vecteur d\'initialisation) doit être aléatoire et unique pour chaque ' +
                    'opération de chiffrement. Un IV statique ou trop court permet les attaques ' +
                    'par blocs connus (known-plaintext attack) et compromet la confidentialité de ' +
                    'tous les messages chiffrés avec la même clé. AES nécessite 16 octets (128 bits).'
                );
            case 'aleatoire_non_cryptographique':
                return (
                    'Math.random() utilise un PRNG (Pseudo-Random Number Generator) non cryptographique ' +
                    'basé sur un algorithme déterministe. Il est prédictible par un attaquant connaissant ' +
                    'la graine (seed). Ne jamais utiliser pour des tokens de session, des CSRF tokens, ' +
                    'des OTP, des clés ou tout élément nécessitant de l\'imprévisibilité.'
                );
            case 'cle_rsa_courte':
                return (
                    `Une clé RSA de ${taille} bits est insuffisante. Les clés RSA-512 ont été ` +
                    'factorisées depuis 1999. RSA-1024 est considéré insuffisant par le NIST depuis 2015. ' +
                    'Utiliser RSA-2048 au minimum, RSA-4096 recommandé pour les nouvelles applications.'
                );
            case 'dh_groupe_court':
                return (
                    `Un groupe Diffie-Hellman de ${taille} bits est vulnérable aux attaques ` +
                    'Logjam (2015) et à la factorisation d\'entiers discrets. Les navigateurs modernes ' +
                    'rejettent les paramètres DH inférieurs à 1024 bits. Recommandation NIST : 2048 bits minimum.'
                );
            case 'bcrypt_facteur_faible':
                return (
                    `Un facteur de coût bcrypt de ${facteur} est trop rapide pour protéger contre ` +
                    'les attaques de force brute GPU. Avec un GPU moderne (RTX 4090), ' +
                    `un facteur ${facteur} permet ~100 000 tentatives/seconde. ` +
                    'Le facteur 12 limite à ~100 tentatives/seconde (recommandation OWASP 2024).'
                );
            case 'cle_codee_en_dur':
                return (
                    'Une clé cryptographique codée en dur dans le code source est exposée à toute ' +
                    'personne ayant accès au dépôt Git (historique inclus). Elle ne peut pas être ' +
                    'tournée sans déploiement et compromet tous les chiffrements passés et futurs. ' +
                    'Utiliser les variables d\'environnement ou un gestionnaire de secrets (Vault, AWS Secrets Manager).'
                );
            default:
                return 'Faiblesse cryptographique détectée nécessitant une correction.';
        }
    }

    private obtenirImpact(type: TypeCryptoFaible): string {
        switch (type) {
            case 'algorithme_hash_faible':
                return 'Collisions de hash exploitables, attaques par rainbow tables, usurpation d\'identité.';
            case 'hash_mdp_brut':
                return 'Récupération des mots de passe en clair via rainbow tables ou attaque GPU en quelques secondes.';
            case 'chiffrement_symetrique_faible':
                return 'Déchiffrement des données sensibles, compromission de la confidentialité complète.';
            case 'mode_ecb':
                return 'Révélation de patterns dans les données chiffrées, attaques par blocs connus.';
            case 'aleatoire_non_cryptographique':
                return 'Prédiction des tokens de session/CSRF, contournement d\'authentification, usurpation de session.';
            case 'cle_rsa_courte':
                return 'Factorisation de la clé RSA et déchiffrement de toutes les communications chiffrées.';
            case 'cle_codee_en_dur':
                return 'Compromission complète du chiffrement — toutes les données chiffrées avec cette clé sont lisibles.';
            default:
                return 'Compromission de la confidentialité ou de l\'intégrité des données.';
        }
    }

    private obtenirScenarioAttaque(type: TypeCryptoFaible, parametres: Record<string, unknown>): string {
        const algo = parametres['algorithme'] as string ?? '';
        const facteur = parametres['facteur'] as number ?? 0;

        switch (type) {
            case 'algorithme_hash_faible':
                return (
                    `L'attaquant obtient la base de données contenant des hash ${algo.toUpperCase()}. ` +
                    'Avec hashcat et un GPU RTX 4090, il peut tester >10 milliards de hash MD5/seconde. ' +
                    'Un mot de passe de 8 caractères (alphanumériques) est cracké en quelques secondes. ' +
                    'Des services comme CrackStation.net offrent des rainbow tables de 15 Go couvrant des milliards de hash.'
                );
            case 'hash_mdp_brut':
                return (
                    'L\'attaquant obtient les hash SHA-256 des mots de passe. Contrairement à bcrypt, ' +
                    'SHA-256 n\'inclut pas de sel natif et est ultra-rapide : >8 milliards de hash/seconde ' +
                    'sur GPU. Un dictionnaire de 100 millions de mots de passe courants est testé en <1 seconde.'
                );
            case 'chiffrement_symetrique_faible':
                return (
                    'L\'attaquant capture le trafic chiffré avec DES/3DES. DES (56 bits) peut être ' +
                    'brisé en force brute en quelques heures avec du matériel spécialisé (FPGA). ' +
                    'L\'attaque Sweet32 (CVE-2016-2183) permet le déchiffrement de 3DES avec ~68 Go de données chiffrées.'
                );
            case 'mode_ecb':
                return (
                    'L\'attaquant observe deux messages chiffrés. Si des blocs de 16 octets identiques ' +
                    'apparaissent dans le texte chiffré, le texte clair correspondant est identique. ' +
                    'Pour une image bitmap chiffrée en AES-ECB, la structure de l\'image reste visible ' +
                    '(comme le "pingouin ECB" célèbre dans la cryptographie).'
                );
            case 'aleatoire_non_cryptographique':
                return (
                    'L\'attaquant observe plusieurs tokens générés avec Math.random() (ex: en analysant ' +
                    'des ressources publiques comme des CSRF tokens dans les formulaires HTML). ' +
                    'En connaissant quelques valeurs, il peut reconstituer l\'état interne du PRNG V8 ' +
                    'et prédire tous les tokens futurs — y compris les tokens de réinitialisation de mot de passe.'
                );
            case 'bcrypt_facteur_faible':
                return (
                    `Avec un facteur bcrypt de ${facteur}, un GPU RTX 4090 peut tester ` +
                    `~${facteur <= 4 ? '5 millions' : '100 000'} mots de passe/seconde. ` +
                    'Une attaque de dictionnaire sur les 10 millions de mots de passe les plus courants ' +
                    `se termine en ${facteur <= 4 ? '2 secondes' : '100 secondes'}.`
                );
            case 'cle_codee_en_dur':
                return (
                    'L\'attaquant clone le dépôt Git (ou accède à l\'historique) et trouve la clé dans ' +
                    'le code source. Il peut alors déchiffrer toutes les données stockées ou transmises ' +
                    'avec cette clé, sans besoin d\'autre compromission. Un leak via GitHub est permanent.'
                );
            default:
                return 'Exploitation de la faiblesse cryptographique pour compromettre la confidentialité des données.';
        }
    }

    private obtenirExempleSecurise(type: TypeCryptoFaible): string {
        switch (type) {
            case 'algorithme_hash_faible':
                return [
                    "import crypto from 'crypto';",
                    '',
                    'const hash = crypto.createHash(\'sha256\').update(données).digest(\'hex\');',
                    '',
                    'const hmac = crypto.createHmac(\'sha256\', clé).update(données).digest(\'hex\');'
                ].join('\n');
            case 'hash_mdp_brut':
                return [
                    "import argon2 from 'argon2';",
                    '',
                    'const hash = await argon2.hash(motDePasse, {',
                    '    type: argon2.argon2id,',
                    '    memoryCost: 65536,',
                    '    timeCost: 3,',
                    '    parallelism: 4',
                    '});',
                    '',
                    'const valide = await argon2.verify(hash, motDePasseSaisi);'
                ].join('\n');
            case 'chiffrement_symetrique_faible':
            case 'mode_ecb':
            case 'createcipher_deprecated':
            case 'iv_court_ou_statique':
                return [
                    "import crypto from 'crypto';",
                    '',
                    'function chiffrer(texteClairBuf: Buffer, clé: Buffer): { texteChiffré: Buffer; iv: Buffer; tag: Buffer } {',
                    '    const iv = crypto.randomBytes(16);',
                    '    const cipher = crypto.createCipheriv(\'aes-256-gcm\', clé, iv);',
                    '    const chiffré = Buffer.concat([cipher.update(texteClairBuf), cipher.final()]);',
                    '    const tag = cipher.getAuthTag();',
                    '    return { texteChiffré: chiffré, iv, tag };',
                    '}',
                    '',
                    'function déchiffrer(chiffré: Buffer, clé: Buffer, iv: Buffer, tag: Buffer): Buffer {',
                    '    const decipher = crypto.createDecipheriv(\'aes-256-gcm\', clé, iv);',
                    '    decipher.setAuthTag(tag);',
                    '    return Buffer.concat([decipher.update(chiffré), decipher.final()]);',
                    '}',
                    '',
                    'const clé = crypto.randomBytes(32);'
                ].join('\n');
            case 'aleatoire_non_cryptographique':
                return [
                    "import crypto from 'crypto';",
                    '',
                    'const token = crypto.randomBytes(32).toString(\'hex\');',
                    '',
                    'const uuid = crypto.randomUUID();',
                    '',
                    'const otp = crypto.randomInt(100000, 999999);'
                ].join('\n');
            case 'cle_rsa_courte':
                return [
                    "import crypto from 'crypto';",
                    '',
                    'const { publicKey, privateKey } = crypto.generateKeyPairSync(\'rsa\', {',
                    '    modulusLength: 4096,',
                    '    publicKeyEncoding: { type: \'spki\', format: \'pem\' },',
                    '    privateKeyEncoding: { type: \'pkcs8\', format: \'pem\' }',
                    '});',
                    '',
                    'const { publicKey: pubEC, privateKey: privEC } = crypto.generateKeyPairSync(\'ec\', {',
                    '    namedCurve: \'P-384\'',
                    '});'
                ].join('\n');
            case 'bcrypt_facteur_faible':
                return [
                    "import bcrypt from 'bcrypt';",
                    '',
                    'const ROUNDS = 12;',
                    'const hash = await bcrypt.hash(motDePasse, ROUNDS);',
                    '',
                    'const valide = await bcrypt.compare(motDePasseSaisi, hash);'
                ].join('\n');
            case 'cle_codee_en_dur':
                return [
                    'const clé = Buffer.from(process.env.ENCRYPTION_KEY!, \'hex\');',
                    'if (!clé || clé.length !== 32) {',
                    '    throw new Error(\'Variable d\'environnement ENCRYPTION_KEY manquante ou invalide\');',
                    '}'
                ].join('\n');
            default:
                return [
                    "import crypto from 'crypto';"
                ].join('\n');
        }
    }

    // ===========================================================================
    // Génération des corrections
    // ===========================================================================

    genererCorrection(vulnerabilite: Vulnerabilite, _proprieteDangereuse?: any): Correction | null {
        const nom = vulnerabilite.nom.toLowerCase();

        if (nom.includes('mot de passe') || nom.includes('hash_mdp') || nom.includes('bcrypt')) {
            return {
                description: 'Remplacer le hash rapide par argon2id ou bcrypt pour les mots de passe',
                code: [
                    "import argon2 from 'argon2';",
                    '',
                    'const hashSécurisé = await argon2.hash(motDePasse, {',
                    '    type: argon2.argon2id, memoryCost: 65536, timeCost: 3, parallelism: 4',
                    '});',
                    'const estValide = await argon2.verify(hashSécurisé, motDePasseSaisi);'
                ].join('\n'),
                type: 'remplacement',
                position: { ligne: vulnerabilite.ligne, colonne: vulnerabilite.colonne }
            };
        }

        if (nom.includes('math.random') || nom.includes('aléatoire')) {
            return {
                description: 'Remplacer Math.random() par crypto.randomBytes() ou crypto.randomInt()',
                code: [
                    "import crypto from 'crypto';",
                    'const token = crypto.randomBytes(32).toString(\'hex\');',
                    'const code = crypto.randomInt(100000, 999999);'
                ].join('\n'),
                type: 'remplacement',
                position: { ligne: vulnerabilite.ligne, colonne: vulnerabilite.colonne }
            };
        }

        if (nom.includes('ecb') || nom.includes('chiffrement') || nom.includes('iv') || nom.includes('createcipher')) {
            return {
                description: 'Migrer vers AES-256-GCM avec createCipheriv() et un IV aléatoire',
                code: [
                    "import crypto from 'crypto';",
                    'const iv = crypto.randomBytes(16);',
                    'const cipher = crypto.createCipheriv(\'aes-256-gcm\', clé256bits, iv);'
                ].join('\n'),
                type: 'remplacement',
                position: { ligne: vulnerabilite.ligne, colonne: vulnerabilite.colonne }
            };
        }

        return {
            description: 'Utiliser un algorithme cryptographique moderne recommandé par le NIST/OWASP',
            code: [
                "import crypto from 'crypto';"
            ].join('\n'),
            type: 'remplacement',
            position: { ligne: vulnerabilite.ligne, colonne: vulnerabilite.colonne }
        };
    }

    private genererCorrectionsAlternatives(type: TypeCryptoFaible): Correction[] {
        const corrections: Correction[] = [];

        // ---- Hachage de mots de passe ----
        if (type === 'hash_mdp_brut' || type === 'bcrypt_facteur_faible') {
            corrections.push({
                description: 'argon2 — gagnant de la compétition Password Hashing Competition, résistant aux GPUs',
                code: [
                    `import argon2 from 'argon2';`,
                    ``,
                    `async function hacherMotDePasse(mdp: string): Promise<string> {`,
                    `  return argon2.hash(mdp, {`,
                    `    type: argon2.argon2id,`,
                    `    memoryCost: 65536,`,
                    `    timeCost: 3,`,
                    `    parallelism: 1`,
                    `  });`,
                    `}`,
                    ``,
                    `async function verifierMotDePasse(hash: string, mdp: string): Promise<boolean> {`,
                    `  return argon2.verify(hash, mdp);`,
                    `}`
                ].join('\n'),
                type: 'remplacement'
            });

            corrections.push({
                description: 'scrypt natif Node.js — alternative NIST SP 800-132 sans dépendance externe',
                code: [
                    `import { scrypt, randomBytes, timingSafeEqual } from 'crypto';`,
                    `import { promisify } from 'util';`,
                    `const scryptAsync = promisify(scrypt);`,
                    ``,
                    `const PARAMS = { N: 32768, r: 8, p: 1, keylen: 64 };`,
                    ``,
                    `async function hacherMotDePasse(mdp: string): Promise<string> {`,
                    `  const sel = randomBytes(16);`,
                    `  const hash = await scryptAsync(mdp, sel, PARAMS.keylen) as Buffer;`,
                    `  return sel.toString('hex') + ':' + hash.toString('hex');`,
                    `}`,
                    ``,
                    `async function verifierMotDePasse(stocke: string, mdp: string): Promise<boolean> {`,
                    `  const [selHex, hashHex] = stocke.split(':');`,
                    `  const sel = Buffer.from(selHex, 'hex');`,
                    `  const hashStocke = Buffer.from(hashHex, 'hex');`,
                    `  const hashTente = await scryptAsync(mdp, sel, PARAMS.keylen) as Buffer;`,
                    `  return timingSafeEqual(hashStocke, hashTente); // résistant aux timing attacks`,
                    `}`
                ].join('\n'),
                type: 'remplacement'
            });
        }

        // ---- Hash faible (MD5/SHA-1) pour intégrité ou signatures ----
        if (type === 'algorithme_hash_faible') {
            corrections.push({
                description: 'Remplacer MD5/SHA-1 par SHA-256 ou SHA-3 pour l\'intégrité et les signatures',
                code: [
                    `import { createHash, createHmac } from 'crypto';`,
                    ``,
                    `const empreinte = createHash('sha256').update(data).digest('hex');`,
                    ``,
                    `const empreinteSig = createHash('sha512').update(data).digest('hex');`,
                    ``,
                    `const mac = createHmac('sha256', process.env.HMAC_SECRET!)`,
                    `  .update(data)`,
                    `  .digest('hex');`
                ].join('\n'),
                type: 'remplacement'
            });
        }

        // ---- Chiffrement symétrique faible (DES/3DES/RC4) ----
        if (type === 'chiffrement_symetrique_faible') {
            corrections.push({
                description: 'AES-256-GCM — standard moderne avec authentification intégrée (AEAD)',
                code: [
                    `import { randomBytes, createCipheriv, createDecipheriv } from 'crypto';`,
                    ``,
                    `const ALGO = 'aes-256-gcm';`,
                    `const CLE = Buffer.from(process.env.AES_KEY!, 'hex'); // 32 octets = 256 bits`,
                    ``,
                    `function chiffrer(clair: string): { iv: string; chiffre: string; tag: string } {`,
                    `  const iv = randomBytes(12);`,
                    `  const cipher = createCipheriv(ALGO, CLE, iv);`,
                    `  const chiffre = Buffer.concat([cipher.update(clair, 'utf8'), cipher.final()]);`,
                    `  return {`,
                    `    iv: iv.toString('base64'),`,
                    `    chiffre: chiffre.toString('base64'),`,
                    `    tag: cipher.getAuthTag().toString('base64')`,
                    `  };`,
                    `}`,
                    ``,
                    `function dechiffrer(iv: string, chiffre: string, tag: string): string {`,
                    `  const decipher = createDecipheriv(ALGO, CLE, Buffer.from(iv, 'base64'));`,
                    `  decipher.setAuthTag(Buffer.from(tag, 'base64'));`,
                    `  return Buffer.concat([`,
                    `    decipher.update(Buffer.from(chiffre, 'base64')),`,
                    `    decipher.final()`,
                    `  ]).toString('utf8');`,
                    `}`
                ].join('\n'),
                type: 'remplacement'
            });
        }

        // ---- Mode ECB ----
        if (type === 'mode_ecb') {
            corrections.push({
                description: 'Remplacer AES-ECB par AES-GCM — ECB ne masque pas les patterns dans les données',
                code: [
                    `import { randomBytes, createCipheriv, createDecipheriv } from 'crypto';`,
                    ``,
                    `const CLE = Buffer.from(process.env.AES_256_KEY!, 'hex');`,
                    ``,
                    `function chiffrerGCM(clair: Buffer): { iv: Buffer; data: Buffer; tag: Buffer } {`,
                    `  const iv = randomBytes(12);`,
                    `  const c = createCipheriv('aes-256-gcm', CLE, iv);`,
                    `  const data = Buffer.concat([c.update(clair), c.final()]);`,
                    `  return { iv, data, tag: c.getAuthTag() };`,
                    `}`
                ].join('\n'),
                type: 'remplacement'
            });
        }

        // ---- createCipher déprécié ----
        if (type === 'createcipher_deprecated') {
            corrections.push({
                description: 'Remplacer createCipher() par createCipheriv() avec IV aléatoire explicite',
                code: [
                    `import { randomBytes, createCipheriv, createDecipheriv, scryptSync } from 'crypto';`,
                    ``,
                    `const sel = randomBytes(16);`,
                    `const CLE = scryptSync(process.env.MASTER_PASSWORD!, sel, 32);`,
                    `const iv = randomBytes(16);`,
                    ``,
                    `const chiffre = createCipheriv('aes-256-cbc', CLE, iv);`,
                    `const sortie = Buffer.concat([`,
                    `  sel,`,
                    `  iv,`,
                    `  chiffre.update(plaintext),`,
                    `  chiffre.final()`,
                    `]);`
                ].join('\n'),
                type: 'remplacement'
            });
        }

        // ---- IV court ou statique ----
        if (type === 'iv_court_ou_statique') {
            corrections.push({
                description: 'IV aléatoire cryptographiquement sûr à chaque chiffrement — jamais réutiliser un IV',
                code: [
                    `import { randomBytes, createCipheriv } from 'crypto';`,
                    ``,
                    `function chiffrer(plaintext: string, cleHex: string): string {`,
                    `  const cle = Buffer.from(cleHex, 'hex');`,
                    `  const iv = randomBytes(12);`,
                    `  const cipher = createCipheriv('aes-256-gcm', cle, iv);`,
                    `  const chiffre = Buffer.concat([cipher.update(plaintext, 'utf8'), cipher.final()]);`,
                    `  const tag = cipher.getAuthTag();`,
                    `  return Buffer.concat([iv, tag, chiffre]).toString('base64');`,
                    `}`
                ].join('\n'),
                type: 'remplacement'
            });
        }

        // ---- Aléatoire non cryptographique ----
        if (type === 'aleatoire_non_cryptographique') {
            corrections.push({
                description: 'Remplacer Math.random() par crypto.randomBytes() ou crypto.randomInt() pour tout usage sécuritaire',
                code: [
                    `import { randomBytes, randomInt, randomUUID } from 'crypto';`,
                    ``,
                    `const token = randomBytes(32).toString('hex');`,
                    ``,
                    `const sessionId = randomUUID();`,
                    ``,
                    `const otp = randomInt(100000, 999999).toString();`,
                    ``,
                    `function genererIdentifiant(octets = 16): string {`,
                    `  return randomBytes(octets).toString('base64url');`,
                    `}`
                ].join('\n'),
                type: 'remplacement'
            });
        }

        // ---- Clé RSA courte ----
        if (type === 'cle_rsa_courte') {
            corrections.push({
                description: 'Ed25519 / X25519 — courbes modernes plus rapides et plus sûres que RSA',
                code: [
                    `import { generateKeyPairSync, createSign, createVerify } from 'crypto';`,
                    ``,
                    `const { publicKey, privateKey } = generateKeyPairSync('ed25519', {`,
                    `  privateKeyEncoding: { type: 'pkcs8', format: 'pem' },`,
                    `  publicKeyEncoding: { type: 'spki', format: 'pem' }`,
                    `});`,
                    ``,
                    `const signe = createSign('Ed25519').update(data).sign(privateKey).toString('base64');`,
                    ``,
                    `const valide = createVerify('Ed25519').update(data).verify(publicKey, signe, 'base64');`,
                    ``,
                    `const alice = generateKeyPairSync('x25519');`,
                    `const bob = generateKeyPairSync('x25519');`,
                    ``,
                    `const rsaConfig = { modulusLength: 4096, publicExponent: 65537 };`
                ].join('\n'),
                type: 'remplacement'
            });
        }

        // ---- DH groupe court ----
        if (type === 'dh_groupe_court') {
            corrections.push({
                description: 'Remplacer DH avec groupe court par ECDH sur P-256 ou X25519',
                code: [
                    `import { generateKeyPairSync, diffieHellman } from 'crypto';`,
                    ``,
                    `// ✗ DH avec groupe 1024 bits — cassé (Logjam attack) :`,
                    `// const dh = crypto.createDiffieHellman(1024); // vulnérable`,
                    `// const dh = crypto.createDiffieHellman(2048); // insuffisant à long terme`,
                    ``,
                    `// ✓ X25519 — ECDH sur courbe Curve25519 (recommandation NIST, RFC 7748) :`,
                    `const alice = generateKeyPairSync('x25519');`,
                    `const bob = generateKeyPairSync('x25519');`,
                    ``,
                    `// Calculer le secret partagé`,
                    `const secretPartage = diffieHellman({`,
                    `  privateKey: alice.privateKey,`,
                    `  publicKey: bob.publicKey`,
                    `});`,
                    ``,
                    `// ✓ ECDH sur P-256 (alternative compatible TLS 1.3) :`,
                    `const { privateKey: privECDH } = generateKeyPairSync('ec', {`,
                    `  namedCurve: 'P-256'`,
                    `});`
                ].join('\n'),
                type: 'remplacement'
            });
        }

        // ---- Clé codée en dur ----
        if (type === 'cle_codee_en_dur') {
            corrections.push({
                description: 'Dériver les clés cryptographiques depuis des variables d\'environnement avec HKDF',
                code: [
                    `import { hkdfSync, randomBytes } from 'crypto';`,
                    ``,
                    `const MASTER_KEY = Buffer.from(process.env.MASTER_KEY!, 'hex');`,
                    ``,
                    `function deriverCle(usage: string, longueur: 32 | 16 = 32): Buffer {`,
                    `  return Buffer.from(hkdfSync(`,
                    `    'sha256',`,
                    `    MASTER_KEY,`,
                    `    randomBytes(0),`,
                    `    usage,`,
                    `    longueur`,
                    `  ));`,
                    `}`,
                    ``,
                    `const cleChiffrement = deriverCle('chiffrement-donnees-utilisateur');`,
                    `const cleAuthentification = deriverCle('hmac-tokens-api');`
                ].join('\n'),
                type: 'remplacement'
            });
        }

        // ---- JWT avec secret faible ----
        corrections.push({
            description: 'JWT : utiliser RS256 ou ES256 (asymétrique) plutôt que HS256 avec secret court',
            code: [
                `import jwt from 'jsonwebtoken';`,
                `import { generateKeyPairSync } from 'crypto';`,
                ``,
                `const accessToken = jwt.sign(`,
                `  { sub: userId, role: 'user' },`,
                `  process.env.JWT_PRIVATE_KEY!,`,
                `  { algorithm: 'RS256', expiresIn: '15m' }`,
                `);`,
                ``,
                `const payload = jwt.verify(token, process.env.JWT_PUBLIC_KEY!, { algorithms: ['RS256'] });`,
                ``,
                `const tokenES = jwt.sign(payload, process.env.EC_PRIVATE_KEY!, {`,
                `  algorithm: 'ES256',`,
                `  expiresIn: '15m'`,
                `});`
            ].join('\n'),
            type: 'remplacement'
        });

        corrections.push({
            description: 'Audit des dépendances cryptographiques et inventaire des algorithmes utilisés',
            code: [
                `grep -rn "md5\\|sha1\\|des\\|rc4\\|Math.random" src/ --include="*.ts"`,
                `npm audit --audit-level=high`,
                `node -e "console.log(require('crypto').getCiphers().filter(c => c.includes('des') || c.includes('rc4')))"`
            ].join('\n'),
            type: 'insertion'
        });

        return corrections;
    }
}

// Export singleton
export const regleCryptoFaible = new RegleCryptoFaible();
export default regleCryptoFaible;
