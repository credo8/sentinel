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
 * Types de secrets détectés
 */
type TypeSecret =
    | 'cle_api'
    | 'token_acces'
    | 'mot_de_passe'
    | 'cle_privee'
    | 'chaine_connexion'
    | 'secret_oauth'
    | 'entropie_elevee'
    | 'token_service';

/**
 * Signature d'un pattern de secret connu
 */
interface SignatureSecret {
    /** Nom lisible du type de secret */
    nom: string;
    /** Type fonctionnel */
    type: TypeSecret;
    /** Expression régulière de détection de la valeur */
    motifValeur: RegExp;
    /** Confidence de détection (0-100) */
    confidence: number;
    /** La signature n'est retenue que si le nom de variable est également suspect */
    requiertNomSuspect?: boolean;
    /** Score CVSS associé */
    cvss?: number;
    /** Nom de la variable d'environnement recommandée */
    nomEnvRecommande?: string;
}

/**
 * Règle de détection des secrets et credentials codés en dur
 *
 * Couvre : clés API cloud, tokens de services, mots de passe, clés privées,
 * chaînes de connexion, secrets OAuth, et chaînes à haute entropie.
 *
 * Référence OWASP : A02:2021 – Cryptographic Failures
 * CWE-798 : Use of Hard-coded Credentials
 */
export class RegleSecretsHardcodes implements RegleSecurite {
    // Identifiants
    id = 'secrets-hardcodes';
    nom = 'Secrets et credentials codés en dur';
    description =
        'Détecte les secrets sensibles (clés API, mots de passe, tokens, clés privées) écrits directement dans le code source';

    // Classification
    categorie = 'Secrets';
    severiteParDefaut: Severite = 'CRITIQUE';
    tags = ['secrets', 'credentials', 'api-key', 'token', 'password', 'owasp-a02', 'cwe-798', 'hardcoded'];

    // Configuration
    active = true;
    priorite = 95;

    // Métadonnées
    idOWASP = 'A02:2021';
    idCWE = 'CWE-798';
    references = [
        'https://owasp.org/Top10/A02_2021-Cryptographic_Failures/',
        'https://cwe.mitre.org/data/definitions/798.html',
        'https://cheatsheetseries.owasp.org/cheatsheets/Secrets_Management_Cheat_Sheet.html',
        'https://docs.gitguardian.com/secrets-detection/secrets-detection-engine',
        'https://trufflesecurity.com/blog/how-to-find-secrets-in-your-codebase'
    ];

    // -------------------------------------------------------------------------
    // Patterns de noms de variables suspects (sensibles aux secrets)
    // -------------------------------------------------------------------------

    /** Noms clairement liés à des credentials secrets */
    private readonly motifsNomSecretStrict = new RegExp(
        [
            'password', 'passwd', 'pwd', 'pass',
            'secret', 'api[_\\-]?key', 'apikey',
            'api[_\\-]?token', 'auth[_\\-]?token', 'access[_\\-]?token',
            'private[_\\-]?key', 'client[_\\-]?secret', 'consumer[_\\-]?secret',
            'app[_\\-]?secret', 'master[_\\-]?key', 'encryption[_\\-]?key',
            'signing[_\\-]?key', 'jwt[_\\-]?secret', 'webhook[_\\-]?secret',
            'bearer[_\\-]?token', 'refresh[_\\-]?token', 'session[_\\-]?secret',
            'db[_\\-]?password', 'database[_\\-]?password', 'mongo[_\\-]?password',
            'redis[_\\-]?password', 'smtp[_\\-]?password', 'ftp[_\\-]?password',
            'ssh[_\\-]?key', 'rsa[_\\-]?key', 'pem[_\\-]?key',
            'stripe[_\\-]?key', 'stripe[_\\-]?secret', 'paypal[_\\-]?secret',
            'twilio[_\\-]?token', 'sendgrid[_\\-]?key', 'mailgun[_\\-]?key'
        ].join('|'),
        'i'
    );

    /** Noms pouvant être publics (clés publiques, IDs clients) — moins suspects */
    private readonly motifsNomPublicConnu = new RegExp(
        [
            'public[_\\-]?key', 'publishable[_\\-]?key',
            'client[_\\-]?id', 'app[_\\-]?id', 'project[_\\-]?id',
            'tenant[_\\-]?id', 'account[_\\-]?id', 'workspace[_\\-]?id'
        ].join('|'),
        'i'
    );

    /** Valeurs considérées comme placeholders inoffensifs */
    private readonly valeursPlaceholder = new RegExp(
        [
            '^(changeme|change_me|change-me|todo|fixme|placeholder|example|sample|test|dummy|',
            'fake|mock|demo|dev|development|local|localhost|staging|',
            'none|null|undefined|empty|notset|not_set|your_secret_here|',
            'insert_key_here|replace_me|xxx+|\\*+|<[^>]+>|\\$\\{[^}]+\\}',
            ')$'
        ].join(''),
        'i'
    );

    // -------------------------------------------------------------------------
    // Signatures de secrets connus (valeur match)
    // -------------------------------------------------------------------------

    private readonly signaturesSecrets: SignatureSecret[] = [
        // ---- Cloud AWS ----
        {
            nom: 'Clé d\'accès AWS (Access Key ID)',
            type: 'cle_api',
            motifValeur: /\b(?:AKIA|ASIA|AIDA|AROA)[0-9A-Z]{16}\b/,
            confidence: 97,
            cvss: 9.1,
            nomEnvRecommande: 'AWS_ACCESS_KEY_ID'
        },
        {
            nom: 'Clé secrète AWS (Secret Access Key)',
            type: 'cle_api',
            motifValeur: /\b[A-Za-z0-9/+]{40}\b/,
            confidence: 80,
            requiertNomSuspect: true,
            cvss: 9.1,
            nomEnvRecommande: 'AWS_SECRET_ACCESS_KEY'
        },

        // ---- Google / GCP ----
        {
            nom: 'Clé API Google (AIza...)',
            type: 'cle_api',
            motifValeur: /\bAIza[0-9A-Za-z\-_]{35}\b/,
            confidence: 95,
            cvss: 8.2,
            nomEnvRecommande: 'GOOGLE_API_KEY'
        },
        {
            nom: 'Jeton de service Google OAuth 2.0',
            type: 'secret_oauth',
            motifValeur: /\bya29\.[0-9A-Za-z\-_]{30,}\b/,
            confidence: 95,
            cvss: 8.5,
            nomEnvRecommande: 'GOOGLE_OAUTH_TOKEN'
        },

        // ---- Azure ----
        {
            nom: 'Clé d\'accès Azure (AccountKey)',
            type: 'cle_api',
            motifValeur: /AccountKey=[A-Za-z0-9+/]{86}==/,
            confidence: 95,
            cvss: 9.0,
            nomEnvRecommande: 'AZURE_STORAGE_ACCOUNT_KEY'
        },
        {
            nom: 'Secret client Azure Active Directory',
            type: 'secret_oauth',
            motifValeur: /\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b/,
            confidence: 60,
            requiertNomSuspect: true,
            cvss: 7.5,
            nomEnvRecommande: 'AZURE_CLIENT_SECRET'
        },

        // ---- Stripe ----
        {
            nom: 'Clé secrète Stripe (sk_live_)',
            type: 'cle_api',
            motifValeur: /\bsk_live_[A-Za-z0-9]{24,}\b/,
            confidence: 99,
            cvss: 9.5,
            nomEnvRecommande: 'STRIPE_SECRET_KEY'
        },
        {
            nom: 'Clé restreinte Stripe (rk_live_)',
            type: 'cle_api',
            motifValeur: /\brk_live_[A-Za-z0-9]{24,}\b/,
            confidence: 99,
            cvss: 9.0,
            nomEnvRecommande: 'STRIPE_RESTRICTED_KEY'
        },
        {
            nom: 'Clé publiable Stripe de test (pk_test_)',
            type: 'cle_api',
            motifValeur: /\bpk_test_[A-Za-z0-9]{24,}\b/,
            confidence: 70,
            cvss: 4.5,
            nomEnvRecommande: 'STRIPE_PUBLISHABLE_KEY_TEST'
        },

        // ---- Twilio ----
        {
            nom: 'SID de compte Twilio',
            type: 'cle_api',
            motifValeur: /\bAC[0-9a-f]{32}\b/,
            confidence: 90,
            cvss: 8.0,
            nomEnvRecommande: 'TWILIO_ACCOUNT_SID'
        },
        {
            nom: 'Token d\'authentification Twilio',
            type: 'token_acces',
            motifValeur: /\b[0-9a-f]{32}\b/,
            confidence: 65,
            requiertNomSuspect: true,
            cvss: 8.0,
            nomEnvRecommande: 'TWILIO_AUTH_TOKEN'
        },

        // ---- SendGrid ----
        {
            nom: 'Clé API SendGrid',
            type: 'cle_api',
            motifValeur: /\bSG\.[A-Za-z0-9_\-]{22}\.[A-Za-z0-9_\-]{43}\b/,
            confidence: 98,
            cvss: 8.5,
            nomEnvRecommande: 'SENDGRID_API_KEY'
        },

        // ---- Mailgun ----
        {
            nom: 'Clé API Mailgun',
            type: 'cle_api',
            motifValeur: /\bkey-[0-9a-f]{32}\b/,
            confidence: 90,
            cvss: 8.0,
            nomEnvRecommande: 'MAILGUN_API_KEY'
        },

        // ---- Braintree ----
        {
            nom: 'Jeton d\'accès Braintree',
            type: 'token_acces',
            motifValeur: /\baccess_token\$production\$[0-9a-z]{16}\$[0-9a-f]{32}\b/,
            confidence: 98,
            cvss: 9.0,
            nomEnvRecommande: 'BRAINTREE_ACCESS_TOKEN'
        },

        // ---- Square ----
        {
            nom: 'Jeton d\'accès Square',
            type: 'token_acces',
            motifValeur: /\bEAAAE[A-Za-z0-9_\-]{60,}\b/,
            confidence: 95,
            cvss: 8.8,
            nomEnvRecommande: 'SQUARE_ACCESS_TOKEN'
        },

        // ---- GitHub ----
        {
            nom: 'Token personnel GitHub (ghp_)',
            type: 'token_service',
            motifValeur: /\bghp_[A-Za-z0-9]{36}\b/,
            confidence: 99,
            cvss: 8.8,
            nomEnvRecommande: 'GITHUB_TOKEN'
        },
        {
            nom: 'Token de serveur GitHub (ghs_)',
            type: 'token_service',
            motifValeur: /\bghs_[A-Za-z0-9]{36}\b/,
            confidence: 99,
            cvss: 8.5,
            nomEnvRecommande: 'GITHUB_SERVER_TOKEN'
        },
        {
            nom: 'Token OAuth GitHub (gho_)',
            type: 'token_service',
            motifValeur: /\bgho_[A-Za-z0-9]{36}\b/,
            confidence: 99,
            cvss: 8.5,
            nomEnvRecommande: 'GITHUB_OAUTH_TOKEN'
        },
        {
            nom: 'Token de rafraîchissement GitHub (ghr_)',
            type: 'token_service',
            motifValeur: /\bghr_[A-Za-z0-9]{36}\b/,
            confidence: 98,
            cvss: 8.0,
            nomEnvRecommande: 'GITHUB_REFRESH_TOKEN'
        },
        {
            nom: 'PAT GitHub (github_pat_)',
            type: 'token_service',
            motifValeur: /\bgithub_pat_[A-Za-z0-9_]{59}\b/,
            confidence: 99,
            cvss: 8.8,
            nomEnvRecommande: 'GITHUB_PAT'
        },

        // ---- GitLab ----
        {
            nom: 'Token d\'accès personnel GitLab (glpat-)',
            type: 'token_service',
            motifValeur: /\bglpat-[A-Za-z0-9\-_]{20}\b/,
            confidence: 99,
            cvss: 8.8,
            nomEnvRecommande: 'GITLAB_ACCESS_TOKEN'
        },

        // ---- npm ----
        {
            nom: 'Token d\'authentification npm',
            type: 'token_service',
            motifValeur: /\bnpm_[A-Za-z0-9]{36}\b/,
            confidence: 99,
            cvss: 8.5,
            nomEnvRecommande: 'NPM_TOKEN'
        },

        // ---- Slack ----
        {
            nom: 'Token de bot Slack (xoxb-)',
            type: 'token_service',
            motifValeur: /\bxoxb-[0-9]{10,13}-[0-9]{10,13}-[A-Za-z0-9]{24}\b/,
            confidence: 99,
            cvss: 8.0,
            nomEnvRecommande: 'SLACK_BOT_TOKEN'
        },
        {
            nom: 'Token personnel Slack (xoxp-)',
            type: 'token_service',
            motifValeur: /\bxoxp-[0-9]{10,13}-[0-9]{10,13}-[0-9]{10,13}-[A-Za-z0-9]{32}\b/,
            confidence: 99,
            cvss: 8.5,
            nomEnvRecommande: 'SLACK_USER_TOKEN'
        },
        {
            nom: 'Token de service Slack (xoxs-)',
            type: 'token_service',
            motifValeur: /\bxoxs-[0-9]{10,13}-[0-9]{10,13}-[0-9]{10,13}-[A-Za-z0-9]{32}\b/,
            confidence: 99,
            cvss: 9.0,
            nomEnvRecommande: 'SLACK_SERVICE_TOKEN'
        },

        // ---- Discord ----
        {
            nom: 'Token de bot Discord',
            type: 'token_service',
            motifValeur: /\b[MN][A-Za-z0-9]{23}\.[A-Za-z0-9_-]{6}\.[A-Za-z0-9_-]{27}\b/,
            confidence: 95,
            cvss: 8.5,
            nomEnvRecommande: 'DISCORD_BOT_TOKEN'
        },

        // ---- OpenAI ----
        {
            nom: 'Clé API OpenAI (sk-)',
            type: 'cle_api',
            motifValeur: /\bsk-(?:proj-|admin-|org-)?[A-Za-z0-9]{20,}\b/,
            confidence: 92,
            cvss: 8.8,
            nomEnvRecommande: 'OPENAI_API_KEY'
        },

        // ---- JWT ----
        {
            nom: 'Token JWT codé en dur',
            type: 'token_acces',
            motifValeur: /\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b/,
            confidence: 92,
            cvss: 7.5,
            nomEnvRecommande: 'JWT_TOKEN'
        },

        // ---- Clés privées PEM ----
        {
            nom: 'Clé privée RSA (bloc PEM)',
            type: 'cle_privee',
            motifValeur: /-----BEGIN (?:RSA )?PRIVATE KEY-----/,
            confidence: 99,
            cvss: 9.8,
            nomEnvRecommande: 'PRIVATE_KEY'
        },
        {
            nom: 'Clé privée EC (bloc PEM)',
            type: 'cle_privee',
            motifValeur: /-----BEGIN EC PRIVATE KEY-----/,
            confidence: 99,
            cvss: 9.8,
            nomEnvRecommande: 'EC_PRIVATE_KEY'
        },
        {
            nom: 'Clé privée SSH OpenSSH',
            type: 'cle_privee',
            motifValeur: /-----BEGIN OPENSSH PRIVATE KEY-----/,
            confidence: 99,
            cvss: 9.8,
            nomEnvRecommande: 'SSH_PRIVATE_KEY'
        },
        {
            nom: 'Certificat PKCS#12 (PFX/P12)',
            type: 'cle_privee',
            motifValeur: /-----BEGIN CERTIFICATE-----/,
            confidence: 75,
            cvss: 7.0,
            nomEnvRecommande: 'TLS_CERTIFICATE'
        },

        // ---- Chaînes de connexion ----
        {
            nom: 'Chaîne de connexion MongoDB avec credentials',
            type: 'chaine_connexion',
            motifValeur: /mongodb(?:\+srv)?:\/\/[^:]+:[^@]+@[^/\s"'`]+/i,
            confidence: 97,
            cvss: 9.5,
            nomEnvRecommande: 'MONGODB_URI'
        },
        {
            nom: 'Chaîne de connexion PostgreSQL avec credentials',
            type: 'chaine_connexion',
            motifValeur: /postgres(?:ql)?:\/\/[^:]+:[^@]+@[^/\s"'`]+/i,
            confidence: 97,
            cvss: 9.5,
            nomEnvRecommande: 'DATABASE_URL'
        },
        {
            nom: 'Chaîne de connexion MySQL avec credentials',
            type: 'chaine_connexion',
            motifValeur: /mysql(?:2)?:\/\/[^:]+:[^@]+@[^/\s"'`]+/i,
            confidence: 97,
            cvss: 9.5,
            nomEnvRecommande: 'MYSQL_URL'
        },
        {
            nom: 'Chaîne de connexion Redis avec mot de passe',
            type: 'chaine_connexion',
            motifValeur: /redis(?:s)?:\/\/(?:[^:]*:)?[^@]+@[^/\s"'`]+/i,
            confidence: 90,
            cvss: 8.5,
            nomEnvRecommande: 'REDIS_URL'
        },
        {
            nom: 'Chaîne de connexion AMQP (RabbitMQ) avec credentials',
            type: 'chaine_connexion',
            motifValeur: /amqps?:\/\/[^:]+:[^@]+@[^/\s"'`]+/i,
            confidence: 95,
            cvss: 9.0,
            nomEnvRecommande: 'AMQP_URL'
        },

        // ---- Heroku / PlanetScale / Supabase ----
        {
            nom: 'Clé API Heroku',
            type: 'cle_api',
            motifValeur: /\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b/,
            confidence: 55,
            requiertNomSuspect: true,
            cvss: 7.0,
            nomEnvRecommande: 'HEROKU_API_KEY'
        }
    ];

    // -------------------------------------------------------------------------
    // Noms de propriétés dans les arguments de fonctions à surveiller
    // -------------------------------------------------------------------------
    private readonly fonctionsAvecCredentiels = [
        'connect', 'createConnection', 'createClient', 'MongoClient',
        'createPool', 'getConnection', 'login', 'authenticate'
    ];

    // -------------------------------------------------------------------------
    // Méthode principale d'analyse
    // -------------------------------------------------------------------------

    analyser(noeud: any, contexteNoeud: NoeudAvecContexte, contexteAnalyse: ContexteAnalyse): Vulnerabilite[] {
        const vulns: Vulnerabilite[] = [];

        // 1) Déclaration de variable : const apiKey = "sk_live_..."
        if (t.isVariableDeclarator(noeud) && t.isIdentifier(noeud.id) && noeud.init) {
            const vuln = this.analyserAssignationSecrete(
                noeud.id.name,
                noeud.init,
                contexteNoeud,
                contexteAnalyse
            );
            if (vuln) { vulns.push(vuln); }
        }

        // 2) Propriété d'objet : { apiKey: "sk_live_..." }
        if (t.isObjectProperty(noeud)) {
            const nomProp = this.extraireNomPropriete(noeud.key);
            if (nomProp) {
                const vuln = this.analyserAssignationSecrete(
                    nomProp,
                    noeud.value,
                    contexteNoeud,
                    contexteAnalyse
                );
                if (vuln) { vulns.push(vuln); }

                // 2b) Fallback hardcodé : apiKey: process.env.X || OPENAI_KEY_HARDCODED
                if (this.motifsNomSecretStrict.test(nomProp)) {
                    const vulnFallback = this.analyserFallbackConstantSecret(
                        nomProp, noeud.value, contexteNoeud, contexteAnalyse
                    );
                    if (vulnFallback) { vulns.push(vulnFallback); }
                }
            }
        }

        // 3) Assignation classique : config.apiKey = "..."
        if (t.isAssignmentExpression(noeud) && t.isMemberExpression(noeud.left)) {
            const nomProp = this.extraireNomDepuisMembre(noeud.left);
            if (nomProp) {
                const vuln = this.analyserAssignationSecrete(
                    nomProp,
                    noeud.right,
                    contexteNoeud,
                    contexteAnalyse
                );
                if (vuln) { vulns.push(vuln); }
            }
        }

        // 4) Arguments de fonction de connexion : connect("mongodb+srv://user:pass@...")
        if (t.isCallExpression(noeud)) {
            const vulnsAppel = this.analyserArgumentsAppel(noeud, contexteNoeud, contexteAnalyse);
            vulns.push(...vulnsAppel);
        }

        return vulns;
    }

    // -------------------------------------------------------------------------
    // Analyse d'une paire nom/valeur
    // -------------------------------------------------------------------------

    private analyserAssignationSecrete(
        nom: string,
        valeurNoeud: t.Node,
        contexteNoeud: NoeudAvecContexte,
        contexteAnalyse: ContexteAnalyse
    ): Vulnerabilite | null {
        // Les interpolations de template (${someVar}) ne sont pas des secrets codés en dur
        if (t.isTemplateLiteral(valeurNoeud) && valeurNoeud.expressions.length > 0) {
            return null;
        }

        // Les appels à process.env sont sécurisés
        if (this.estProcessEnv(valeurNoeud)) {
            return null;
        }

        const valeur = this.extraireValeurLitterale(valeurNoeud);
        if (!valeur) {
            return null;
        }

        const valeurTrimee = valeur.trim();
        if (!valeurTrimee || valeurTrimee.length < 6) {
            return null;
        }

        // Ignorer les placeholders évidents
        if (this.valeursPlaceholder.test(valeurTrimee)) {
            return null;
        }

        // Secrets embarqués dans le contenu d'une chaîne plus longue
        // Ex : content: `...JWT_SECRET=shopvuln_super_secret_jwt_2024...`
        if (valeurTrimee.length > 30) {
            const secretEmbedde = this.detecterSecretsEmbeddesDansChaine(valeurTrimee, contexteNoeud, contexteAnalyse);
            if (secretEmbedde) { return secretEmbedde; }
        }

        const nomSuspect = this.motifsNomSecretStrict.test(nom);
        const nomPublicConnu = this.motifsNomPublicConnu.test(nom);

        // Chercher une signature de secret connue dans la valeur
        const signature = this.detecterSignature(valeurTrimee);

        // Si signature nécessite un nom suspect et qu'on ne l'a pas, ignorer
        if (signature?.requiertNomSuspect && !nomSuspect) {
            return null;
        }

        // Pas de signature + nom public → ignorer
        if (!signature && nomPublicConnu) {
            return null;
        }

        // Pas de signature + nom non suspect → vérifier entropie
        if (!signature && !nomSuspect) {
            return null;
        }

        // Nom suspect mais pas de signature → vérifier l'entropie et la longueur minimale
        if (!signature && nomSuspect) {
            if (valeurTrimee.length < 8) {
                return null;
            }
            if (!this.estChaineHauteEntropie(valeurTrimee) && !this.estSecretCourt(nom, valeurTrimee)) {
                return null;
            }
        }

        const confidence = signature?.confidence ?? 82;
        const typeSecret = signature?.nom ?? 'secret sensible (entropie élevée)';
        const type: TypeSecret = signature?.type ?? 'entropie_elevee';
        const cvss = signature?.cvss ?? 8.0;
        const nomEnvSuggere = signature?.nomEnvRecommande ?? this.formaterNomEnv(nom);

        return this.creerVulnerabiliteSecret(
            nom,
            valeurTrimee,
            typeSecret,
            type,
            confidence,
            cvss,
            nomEnvSuggere,
            contexteNoeud,
            contexteAnalyse
        );
    }

    // -------------------------------------------------------------------------
    // Analyse des arguments de fonctions de connexion
    // -------------------------------------------------------------------------

    private analyserArgumentsAppel(
        appel: t.CallExpression,
        contexteNoeud: NoeudAvecContexte,
        contexteAnalyse: ContexteAnalyse
    ): Vulnerabilite[] {
        const vulns: Vulnerabilite[] = [];
        const nomFonction = this.obtenirNomFonction(appel.callee);

        // Vérifier si c'est une fonction de connexion connue
        const estFonctionConnexion = this.fonctionsAvecCredentiels.some(f =>
            nomFonction.toLowerCase().includes(f.toLowerCase())
        );

        if (!estFonctionConnexion) {
            return vulns;
        }

        for (const arg of appel.arguments) {
            if (t.isSpreadElement(arg) || t.isArgumentPlaceholder(arg)) {
                continue;
            }

            const valeur = this.extraireValeurLitterale(arg);
            if (!valeur) {
                continue;
            }

            const signature = this.detecterSignature(valeur.trim());
            if (signature) {
                const vuln = this.creerVulnerabiliteSecret(
                    nomFonction,
                    valeur.trim(),
                    signature.nom,
                    signature.type,
                    signature.confidence,
                    signature.cvss ?? 9.0,
                    signature.nomEnvRecommande ?? 'CONNECTION_STRING',
                    contexteNoeud,
                    contexteAnalyse
                );
                vulns.push(vuln);
            }
        }

        return vulns;
    }

    // -------------------------------------------------------------------------
    // Création de la vulnérabilité
    // -------------------------------------------------------------------------

    private creerVulnerabiliteSecret(
        nomVariable: string,
        valeur: string,
        typeSecret: string,
        type: TypeSecret,
        confidence: number,
        cvss: number,
        nomEnvSuggere: string,
        contexteNoeud: NoeudAvecContexte,
        contexteAnalyse: ContexteAnalyse
    ): Vulnerabilite {
        const nomEnv = this.formaterNomEnv(nomVariable);
        const codeVulnerable = this.extraireCodeLigne(contexteAnalyse.contenu, contexteNoeud.position.debut.ligne);
        const valeurMasquee = this.masquerValeur(valeur);

        const metadonneesOWASP: MetadonneesOWASP = {
            idOWASP: 'A02:2021',
            categorieOWASP: 'Cryptographic Failures',
            titreOWASP: 'Utilisation de credentials codés en dur',
            descriptionOWASP:
                'Des secrets (clés API, mots de passe, tokens) sont présents en clair dans le code source, ' +
                'les rendant accessibles à quiconque peut lire le dépôt, les artefacts de build ou les variables d\'environnement.',
            impactPotentiel:
                'Compromission totale du service protégé par le secret, usurpation d\'identité, ' +
                'exfiltration de données, accès non autorisé aux bases de données et services cloud.',
            vecteurAttaque:
                'L\'attaquant accède au code source (dépôt git public/volé, fuite de build, npm package) ' +
                'et extrait le secret pour l\'utiliser contre les APIs ou bases de données cibles.',
            contreMesures: [
                'Stocker les secrets uniquement dans des variables d\'environnement ou gestionnaires de secrets',
                'Utiliser des outils comme AWS Secrets Manager, HashiCorp Vault, Azure Key Vault',
                'Mettre en place des hooks git pre-commit (git-secrets, gitleaks, truffleHog)',
                'Effectuer des rotations régulières des credentials',
                'Révoquer immédiatement tout secret exposé dans l\'historique git'
            ]
        };

        const ressources: RessourceApprentissage[] = [
            {
                titre: 'OWASP Secrets Management Cheat Sheet',
                url: 'https://cheatsheetseries.owasp.org/cheatsheets/Secrets_Management_Cheat_Sheet.html',
                type: 'cheatsheet'
            },
            {
                titre: 'GitGuardian - Détection de secrets dans les dépôts',
                url: 'https://www.gitguardian.com/',
                type: 'documentation'
            },
            {
                titre: 'Gitleaks - Outil de détection de secrets',
                url: 'https://github.com/gitleaks/gitleaks',
                type: 'exemple'
            },
            {
                titre: 'Utiliser dotenv et process.env en Node.js',
                url: 'https://nodejs.org/en/learn/command-line/how-to-read-environment-variables-from-nodejs',
                type: 'tutoriel'
            }
        ];

        const severite: Severite = type === 'cle_privee' ? 'CRITIQUE'
            : type === 'chaine_connexion' ? 'CRITIQUE'
            : cvss >= 9.0 ? 'CRITIQUE'
            : cvss >= 7.5 ? 'HAUTE'
            : 'HAUTE';

        const vuln = creerVulnerabilite({
            idRegle: this.id,
            nom: `Secret codé en dur : ${typeSecret}`,
            categorie: this.categorie,
            severite,
            confidence,
            fichier: contexteAnalyse.fichier,
            ligne: contexteNoeud.position.debut.ligne,
            colonne: contexteNoeud.position.debut.colonne,
            message: `Secret "${nomVariable}" codé en dur détecté (${typeSecret}) : ${valeurMasquee}`,
            descriptionDetaillee:
                `Un ${typeSecret} est écrit directement dans le code source pour la variable "${nomVariable}". ` +
                `Ce type de secret exposé dans un dépôt git peut être extrait par des scanners automatisés ` +
                `(GitGuardian, TruffleHog, gitleaks) en quelques minutes après un push.`,
            impactSecurite:
                'Compromission du service associé, usurpation d\'identité de l\'application, ' +
                'accès non autorisé aux données, frais cloud non autorisés.',
            scenarioAttaque: this.obtenirScenarioAttaque(type, nomVariable),
            codeVulnerable,
            metadonneesOWASP,
            ressources,
            complexiteExploitation: 'FAIBLE',
            impactMetier: 'ELEVE',
            cvssScore: cvss
        });

        // Corrections
        vuln.correction = this.genererCorrectionPrincipale(nomVariable, nomEnv);
        vuln.correctionsAlternatives = this.genererCorrectionsAlternatives(nomVariable, nomEnv, nomEnvSuggere, type);

        return vuln;
    }

    // -------------------------------------------------------------------------
    // Génération des corrections
    // -------------------------------------------------------------------------

    genererCorrection(vulnerabilite: Vulnerabilite, _proprieteDangereuse?: any): Correction | null {
        const matchMessage = vulnerabilite.message.match(/"([^"]+)"/);
        const nomVariable = matchMessage?.[1] ?? 'SECRET';
        const nomEnv = this.formaterNomEnv(nomVariable);
        return this.genererCorrectionPrincipale(nomVariable, nomEnv);
    }

    private genererCorrectionPrincipale(nomVariable: string, nomEnv: string): Correction {
        return {
            description: 'Déplacer le secret vers une variable d\'environnement sécurisée',
            code: [
                `const ${nomVariable} = process.env.${nomEnv};`,
                ``,
                `if (!${nomVariable}) {`,
                `  throw new Error('[Sécurité] La variable d\\'environnement ${nomEnv} est requise mais non définie.');`,
                `}`
            ].join('\n'),
            type: 'remplacement'
        };
    }

    private genererCorrectionsAlternatives(
        nomVariable: string,
        nomEnv: string,
        nomEnvSuggere: string,
        type: TypeSecret
    ): Correction[] {
        const alternatives: Correction[] = [];

        // Alternative 1 : Gestionnaire de secrets cloud
        alternatives.push({
            description: 'Gestionnaire de secrets cloud (AWS Secrets Manager, HashiCorp Vault, Azure Key Vault)',
            code: [
                `import { SecretsManagerClient, GetSecretValueCommand } from '@aws-sdk/client-secrets-manager';`,
                ``,
                `const smClient = new SecretsManagerClient({ region: process.env.AWS_REGION });`,
                ``,
                `async function obtenirSecret(secretId: string): Promise<string> {`,
                `  const resp = await smClient.send(new GetSecretValueCommand({ SecretId: secretId }));`,
                `  return resp.SecretString ?? '';`,
                `}`,
                ``,
                `const ${nomVariable} = await obtenirSecret('${nomEnvSuggere.toLowerCase()}');`
            ].join('\n'),
            type: 'remplacement'
        });

        // Alternative 2 : Validation des variables d'environnement au démarrage
        alternatives.push({
            description: 'Valider toutes les variables d\'environnement au démarrage avec Zod — échec rapide si manquante',
            code: [
                `// config/env.ts — charger une seule fois au démarrage`,
                `import { z } from 'zod';`,
                ``,
                `const schemaEnv = z.object({`,
                `  ${nomEnv}: z.string().min(1, '${nomEnv} est requis'),`,
                `  NODE_ENV: z.enum(['development', 'staging', 'production']),`,
                `  DATABASE_URL: z.string().url(),`,
                `  // Ajouter toutes les variables sensibles ici`,
                `});`,
                ``,
                `export const env = schemaEnv.parse(process.env);`,
                ``,
                `import { env } from './config/env';`,
                `const ${nomVariable} = env.${nomEnv};`
            ].join('\n'),
            type: 'remplacement'
        });

        // Alternative 3 : Clés privées / certificats (fichier externe)
        if (type === 'cle_privee') {
            alternatives.push({
                description: 'Clés privées : charger depuis un fichier externe hors dépôt ou via K8s Secret',
                code: [
                    `import { readFileSync } from 'fs';`,
                    ``,
                    `const ${nomVariable} = readFileSync(process.env.${nomEnv}_FILE!, 'utf8');`
                ].join('\n'),
                type: 'remplacement'
            });
        }

        // Alternative 4 : Chaînes de connexion DB
        if (type === 'chaine_connexion') {
            alternatives.push({
                description: 'Chaînes de connexion : utiliser des variables d\'env séparées et construire l\'URL côté serveur',
                code: [
                    `const dbConfig = {`,
                    `  host: process.env.DB_HOST!,`,
                    `  port: parseInt(process.env.DB_PORT ?? '5432', 10),`,
                    `  database: process.env.DB_NAME!,`,
                    `  user: process.env.DB_USER!,`,
                    `  password: process.env.DB_PASSWORD!,`,
                    `  ssl: process.env.NODE_ENV === 'production' ? { rejectUnauthorized: true } : false`,
                    `};`
                ].join('\n'),
                type: 'remplacement'
            });
        }

        // Alternative 5 : Prévention — git hooks et scan CI/CD
        alternatives.push({
            description: 'Prévenir les fuites avec git hooks (gitleaks) et scan CI/CD automatisé',
            code: [
                `gitleaks protect --staged --redact`
            ].join('\n'),
            type: 'insertion'
        });

        // Alternative 6 : Secrets CI/CD (GitHub Actions, GitLab CI)
        if (type === 'cle_api' || type === 'token_acces' || type === 'token_service') {
            alternatives.push({
                description: 'Secrets CI/CD : utiliser les secrets natifs GitHub Actions / GitLab CI / Docker',
                code: [
                    `kubectl create secret generic app-secrets --from-literal=${nomEnv}='valeur-du-secret'`
                ].join('\n'),
                type: 'insertion'
            });
        }

        return alternatives;
    }

    // -------------------------------------------------------------------------
    // Détection de signatures et utilitaires
    // -------------------------------------------------------------------------

    private detecterSignature(valeur: string): SignatureSecret | null {
        for (const signature of this.signaturesSecrets) {
            if (signature.motifValeur.test(valeur)) {
                return signature;
            }
        }
        return null;
    }

    private estProcessEnv(noeud: t.Node): boolean {
        if (t.isMemberExpression(noeud)) {
            const nomComplet = this.nomCompletMembre(noeud);
            return nomComplet.startsWith('process.env');
        }
        // process.env?.VARIABLE (optional chaining)
        if (t.isOptionalMemberExpression(noeud)) {
            return true;
        }
        return false;
    }

    private extraireValeurLitterale(noeud: t.Node): string | null {
        if (t.isStringLiteral(noeud)) {
            return noeud.value;
        }
        // Template literal sans expression : `valeur_fixe`
        if (t.isTemplateLiteral(noeud) && noeud.expressions.length === 0) {
            return noeud.quasis.map(q => q.value.cooked ?? q.value.raw ?? '').join('');
        }
        return null;
    }

    private extraireNomPropriete(cle: t.Node): string | null {
        if (t.isIdentifier(cle)) { return cle.name; }
        if (t.isStringLiteral(cle)) { return cle.value; }
        return null;
    }

    private extraireNomDepuisMembre(membre: t.MemberExpression): string | null {
        if (t.isIdentifier(membre.property)) { return membre.property.name; }
        if (t.isStringLiteral(membre.property)) { return membre.property.value; }
        return null;
    }

    private obtenirNomFonction(callee: t.Node): string {
        if (t.isIdentifier(callee)) { return callee.name; }
        if (t.isMemberExpression(callee) && t.isIdentifier(callee.property)) {
            return callee.property.name;
        }
        return '';
    }

    private nomCompletMembre(membre: t.MemberExpression): string {
        const parties: string[] = [];
        let courant: t.Node = membre;
        while (t.isMemberExpression(courant)) {
            if (t.isIdentifier(courant.property)) {
                parties.unshift(courant.property.name);
            }
            courant = courant.object;
        }
        if (t.isIdentifier(courant)) { parties.unshift(courant.name); }
        return parties.join('.');
    }

    /**
     * Détecte les chaînes à haute entropie (ressemblant à des secrets générés)
     * Utilise la mesure d'entropie de Shannon simplifiée
     */
    private estSecretCourt(nom: string, valeur: string): boolean {
        if (/^[sr]k_live_/.test(valeur)) { return true; }
        const categories = [/[A-Z]/, /[a-z]/, /[0-9]/, /[^A-Za-z0-9]/].filter((c) => c.test(valeur)).length;
        return /pass|pwd/i.test(nom) && !/\s/.test(valeur) && categories >= 3;
    }

    private estChaineHauteEntropie(valeur: string): boolean {
        if (valeur.length < 20) { return false; }

        const hasUpper = /[A-Z]/.test(valeur);
        const hasLower = /[a-z]/.test(valeur);
        const hasDigit = /[0-9]/.test(valeur);
        const hasSpecial = /[^A-Za-z0-9]/.test(valeur);

        const categories = [hasUpper, hasLower, hasDigit, hasSpecial].filter(Boolean).length;
        if (categories < 3) { return false; }

        // Rejeter les phrases lisibles (espaces, mots répétés)
        if (/\s/.test(valeur)) { return false; }
        if (/^[A-Za-z]+$/.test(valeur)) { return false; }

        // Entropie de Shannon
        const frequences: Record<string, number> = {};
        for (const c of valeur) {
            frequences[c] = (frequences[c] ?? 0) + 1;
        }
        let entropie = 0;
        for (const count of Object.values(frequences)) {
            const p = count / valeur.length;
            entropie -= p * Math.log2(p);
        }

        // Seuil : entropie > 3.5 bits/caractère (les mots courants ont ~2.5)
        return entropie > 3.5;
    }

    private masquerValeur(valeur: string): string {
        if (valeur.length <= 8) { return '****'; }
        const debut = valeur.substring(0, 4);
        const fin = valeur.substring(valeur.length - 4);
        return `${debut}...${fin}`;
    }

    private extraireCodeLigne(contenu: string, ligne: number): string {
        return contenu.split('\n')[ligne - 1]?.trim() ?? '';
    }

    private obtenirScenarioAttaque(type: TypeSecret, nomVariable: string): string {
        switch (type) {
            case 'cle_api':
                return `Un scanner automatique (GitGuardian, TruffleHog) détecte la clé "${nomVariable}" dans le dépôt git
en moins de 5 minutes après un push. L'attaquant l'utilise pour consommer des ressources cloud,
envoyer des emails de spam, traiter des paiements frauduleux ou exfiltrer des données.`;
            case 'token_acces':
                return `Le token JWT ou d'accès exposé dans le code source permet à un attaquant de
s'authentifier directement sur l'API sans connaître les identifiants réels.
Il peut agir au nom de l'application jusqu'à l'expiration ou la révocation du token.`;
            case 'mot_de_passe':
                return `Le mot de passe codé en dur pour "${nomVariable}" permet une connexion directe
à la ressource protégée (base de données, serveur SMTP, FTP). L'attaquant peut extraire
toutes les données, modifier ou supprimer des enregistrements.`;
            case 'cle_privee':
                return `La clé privée RSA/EC exposée permet à un attaquant de déchiffrer des communications TLS,
signer des tokens JWT arbitraires, ou se faire passer pour le serveur dans des attaques man-in-the-middle.
La rotation immédiate est impérative.`;
            case 'chaine_connexion':
                return `La chaîne de connexion avec credentials exposée donne un accès direct à la base de données.
Un attaquant peut dumper l'intégralité des données, créer des comptes administrateurs
ou déployer des ransomwares sur le serveur de base de données.`;
            case 'token_service':
                return `Le token de service (GitHub, Slack, Discord) exposé permet à un attaquant d'effectuer
des actions au nom de l'application : lire des dépôts privés, poster des messages,
exfiltrer des données d'équipe, ou compromettre des pipelines CI/CD.`;
            default:
                return `La valeur à haute entropie détectée dans "${nomVariable}" ressemble à un secret généré
automatiquement. Un attaquant qui accède au code source peut extraire et réutiliser cette valeur
pour contourner des mécanismes d'authentification ou de chiffrement.`;
        }
    }

    private formaterNomEnv(nomVariable: string): string {
        return nomVariable
            .replace(/([a-z0-9])([A-Z])/g, '$1_$2')
            .replace(/[^A-Za-z0-9]+/g, '_')
            .replace(/^_+|_+$/g, '')
            .toUpperCase();
    }

    // -------------------------------------------------------------------------
    // Détection de secrets embarqués dans le contenu d'une chaîne
    // Ex : content: `...JWT_SECRET=shopvuln_super_secret_jwt_2024...`
    // -------------------------------------------------------------------------

    private detecterSecretsEmbeddesDansChaine(
        contenu: string,
        contexteNoeud: NoeudAvecContexte,
        contexteAnalyse: ContexteAnalyse
    ): Vulnerabilite | null {
        // Pattern KEY=value ou KEY: 'value' embarqué dans une chaîne plus longue
        const patternEmbedde = /\b(JWT_SECRET|API_KEY|OPENAI_KEY|SECRET_KEY|ACCESS_KEY|AUTH_TOKEN|PRIVATE_KEY|CLIENT_SECRET|PASSWORD|PASSWD)\s*[=:]\s*['"`]?([^\s'"`\\,;]{8,})['"`]?/i;
        const match = patternEmbedde.exec(contenu);
        if (!match) { return null; }
        // « password: motHache » ou process.env.X cité dans une chaîne de code : un nom, pas une valeur
        if (/^(process\.env\b.*|[a-z]+([A-Z][a-z]+)+\W?)$/.test(match[2])) { return null; }

        const nomSecret = match[1].toUpperCase();
        const valeurSecret = match[2];

        if (this.valeursPlaceholder.test(valeurSecret)) { return null; }

        return this.creerVulnerabiliteSecret(
            nomSecret,
            valeurSecret,
            `secret codé en dur embarqué dans une chaîne (${nomSecret}=…)`,
            'mot_de_passe',
            88,
            8.5,
            this.formaterNomEnv(nomSecret),
            contexteNoeud,
            contexteAnalyse
        );
    }

    // -------------------------------------------------------------------------
    // Détection du pattern : process.env.X || IDENTIFIANT_HARDCODE
    // Ex : apiKey: process.env.OPENAI_KEY || OPENAI_KEY_HARDCODED
    // -------------------------------------------------------------------------

    private analyserFallbackConstantSecret(
        nomPropriete: string,
        valeurNoeud: t.Node,
        contexteNoeud: NoeudAvecContexte,
        contexteAnalyse: ContexteAnalyse
    ): Vulnerabilite | null {
        if (!t.isLogicalExpression(valeurNoeud) || valeurNoeud.operator !== '||') {
            return null;
        }

        // La partie gauche doit être process.env.*
        if (!this.estProcessEnv(valeurNoeud.left)) { return null; }

        // La partie droite est un identifiant (constante potentiellement hardcodée)
        if (!t.isIdentifier(valeurNoeud.right)) { return null; }

        const nomConstante = valeurNoeud.right.name;

        // Le nom de la constante doit suggérer une valeur hardcodée ou être lui-même suspect
        const nomSuggestifHardcode = /hardcoded|fallback|default_?key|backup|static/i.test(nomConstante)
            || this.motifsNomSecretStrict.test(nomConstante);
        if (!nomSuggestifHardcode) { return null; }

        // Chercher la valeur réelle dans la portée
        let valeurAffichee = nomConstante;
        const declaration = contexteNoeud.portee.get(nomConstante);
        if (declaration && t.isVariableDeclarator(declaration) && declaration.init) {
            const valeurLitterale = this.extraireValeurLitterale(declaration.init);
            if (valeurLitterale) { valeurAffichee = valeurLitterale; }
        }

        return this.creerVulnerabiliteSecret(
            nomPropriete,
            valeurAffichee,
            `constante hardcodée utilisée comme valeur de secours (${nomConstante})`,
            'cle_api',
            82,
            8.0,
            this.formaterNomEnv(nomPropriete),
            contexteNoeud,
            contexteAnalyse
        );
    }
}

export const regleSecretsHardcodes = new RegleSecretsHardcodes();
export default regleSecretsHardcodes;
