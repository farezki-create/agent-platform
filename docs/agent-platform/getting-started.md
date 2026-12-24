# Prise en main

## Prérequis

- Python ≥ 3.10 et PyYAML (`pip install pyyaml`). Aucune autre dépendance.
- Git.
- Optionnel, utilisés seulement s'ils sont installés : `gitleaks`, `semgrep`,
  `trivy`, `sqlfluff`, `squawk`, `tflint`, `checkov`, `conftest`, CodeQL.
  Un outil absent est signalé `SKIPPED` dans le rapport, jamais simulé.

## 0. Plugin Claude Code (recommandé pour l'usage personnel)

Le plugin `agent-platform` (dossier `plugin/`, généré par
`agent-platform/scripts/build-plugin.py`) apporte agents, skills, hook de
sécurité et scripts à **tous vos dépôts**, sans y ajouter de fichier.

Installation, une fois ce dépôt publié sur GitHub (il contient
`.claude-plugin/marketplace.json`) :

```bash
claude plugin marketplace add <owner>/<repo>
```

```bash
claude plugin install agent-platform@agent-platform
```

Essai local sans installation :

```bash
claude --plugin-dir ./plugin
```

Utilisation, dans n'importe quel dépôt Git :

| Commande | Effet |
|---|---|
| `/agent-platform:review [base]` | revue avec routage automatique + Quality Gate |
| `/agent-platform:review-full [base]` | toutes les revues |
| `/agent-platform:review-security`, `…:review-postgresql`, `…:review-terraform`, `…:review-ai` | une revue ciblée (sans verdict de merge) |
| `/agent-platform:audit [live]` | audit de l'application entière : notes, priorités, feuille de route (section 5) |
| `@agent-agent-platform:security-reviewer` | appeler un relecteur directement |

Fonctionnement :

- Le hook `PreToolUse` du plugin ne restreint **que les agents de revue** : ils ne
  peuvent lancer que les scripts de lecture du plugin. Un relecteur installé dans le dépôt est donc
  refusé : utilisez `/agent-platform:review`, pas `/review`. Dans votre session principale, il
  demande seulement confirmation quand l'agent écrit que vous avez donné un accord.
- Rapports dans `.agent-reports/` du dépôt analysé, ajouté à
  `.git/info/exclude` (local) s'il n'est pas déjà ignoré.
- Politiques : celles du dépôt (`agent-platform/policies/*.yaml`) si présentes,
  sinon celles du plugin. Un dépôt peut **durcir** les règles, jamais les
  assouplir (voir governance.md).
- Prérequis : `python3` ≥ 3.10 et PyYAML.

Mise à jour : modifier le registre, augmenter `platform_version` dans
`agent-platform/registry/agents.yaml`, puis :

```bash
python3 agent-platform/scripts/build-plugin.py && python3 agent-platform/scripts/validate-agents.py
```

Publier (push), puis chez chaque utilisateur :

```bash
claude plugin marketplace update agent-platform
```

Pour la CI et le partage en équipe, gardez l'installation par dépôt (section 1)
: le plugin ne s'exécute pas dans GitHub Actions.

## 1. Installer la plateforme dans un dépôt

```bash
python3 agent-platform/scripts/install.py --target ../mon-depot
```

C'est un **dry-run** : le plan est affiché, rien n'est écrit. Pour appliquer :

```bash
python3 agent-platform/scripts/install.py --target ../mon-depot --apply
```

Garanties : le code métier n'est jamais touché ; un fichier existant non créé
par la plateforme (ou modifié depuis) n'est jamais écrasé (`skipped-*`) ;
`AGENTS.md` / `CLAUDE.md` : seul le bloc `agent-platform:begin/end` est géré ;
`.claude/settings.json` : règles ajoutées, jamais retirées ; un
`.codex/config.toml` ou un workflow existant est laissé intact (un extrait à
copier est affiché). Une seconde exécution répond `unchanged`.

Ensuite, dans le dépôt cible :

```bash
python3 agent-platform/scripts/validate-agents.py
```

```bash
python3 agent-platform/scripts/detect-stack.py --markdown
```

Puis relire et committer les fichiers ajoutés via une PR normale.

## 2. Utilisation dans Cursor (harnais principal)

1. Ouvrir le dépôt dans Cursor. Les sous-agents de `.cursor/agents/` (tous
   `readonly: true`), les règles `.cursor/rules/*.mdc` et les skills de
   `.agents/skills/` sont découverts automatiquement.
2. Dans le chat Agent, taper `/review` (ou `/review-full`, `/review-security`,
   `/review-postgresql`, `/review-terraform`, `/review-ai`). Ces commandes sont des **skills**
   (`disable-model-invocation: true`) ; des fichiers `.cursor/commands/*.md`
   équivalents sont aussi générés pour les versions qui les lisent encore.
3. L'agent principal :
   - lance `detect-impact.py` et `run-static-analysis.py` ;
   - délègue au sous-agent `code-reviewer`, qui lance en parallèle les
     sous-agents Tier 5 requis ;
   - enregistre les rapports JSON sans les modifier ; le script masque les secrets et données
     personnelles qu'il reconnaît (`save-reports.py`) ;
   - lance `quality-gate.py` et affiche le verdict.
4. Les rapports sont dans `.agent-reports/` (ignoré par Git).

Si votre version de Cursor ne permet pas à un sous-agent d'en lancer d'autres,
la skill `/review` demande à l'agent principal de lancer lui-même les
sous-agents Tier 5. Le Quality Gate est identique dans les deux cas.

## 3. Autres harnais

| Harnais | Lancer une revue |
|---|---|
| Claude Code | `/review` (skill `.claude/skills/review`), ou « utilise l'agent code-reviewer » |
| Codex | `$review` / mention de la skill, ou demander l'agent `code-reviewer` (projet de confiance requis) |
| GitHub Copilot | sélectionner l'agent `code-reviewer` dans le sélecteur d'agents, ou la skill `review` |

## 4. Commandes

| Commande | Effet |
|---|---|
| `/review [base]` | routage automatique d'après le diff (défaut : working tree vs `HEAD`, ou `base...HEAD`) |
| `/review-full [base]` | toutes les revues, quel que soit l'impact |
| `/review-security [base]` | security-reviewer seul : rapport validé, **pas** de verdict de merge (seuls `/review`, `/review-full` et la CI appliquent le Quality Gate) |
| `/review-postgresql [base]` | postgresql-code-review seul (même règle) |
| `/review-terraform [base]` | terraform-iac-reviewer seul (même règle) |
| `/review-ai [base]` | ai-llm-reviewer seul (même règle) : prompts, appels de modèles, données envoyées aux fournisseurs, preuves techniques AI Act |
| `/audit [live]` | audit de l'application **entière** (section 5) : pas un verdict de merge |

Scripts utiles en direct :

```bash
python3 agent-platform/scripts/detect-impact.py --base origin/main --head HEAD
```

```bash
python3 agent-platform/scripts/quality-gate.py --reports .agent-reports --commit "$(git rev-parse HEAD)" --base origin/main --markdown .agent-reports/quality-gate.md
```

## 5. Auditer une application entière

`/review` juge un changement ; `/audit` juge l'application telle qu'elle est au
dernier commit.

| Commande | Lit |
|---|---|
| `/audit` | le code suivi par Git, plus lint, types, tests et `npm audit` s'ils sont disponibles (`npm audit` envoie les noms et versions des paquets au registre npm) |
| `/audit live` | la même chose, plus l'application en service, en lecture seule |

Déroulement : cartographie (pages, fonctions, tables, services externes),
répartition des fichiers en lots, relecteurs en parallèle, puis calcul du rapport
par `audit-report.py`. Résultat dans `.agent-reports/audit/` : `audit.md` (à lire)
et `audit.json`. L'audit suivant s'y compare.

Comment lire le rapport :

- Un domaine sans rapport valide est « non évalué », **jamais noté**. Un fichier
  non lu ou un lot sans réponse rend l'audit « PARTIEL ». La lecture d'un fichier
  est déclarée par le relecteur, elle n'est pas prouvée.
- « confirmé » : démontré dans le code ou en service. « à vérifier » : plausible,
  à contrôler avant de corriger.
- Un domaine dont le relecteur principal a lu moins de la moitié des fichiers n'a
  pas de note ; sans assez de domaines évalués, il n'y a pas de note globale.
- Lint, types, tests et build ne sont lancés qu'après votre accord : ils exécutent
  le code du dépôt audité. La commande vous montre le contenu exact des scripts.
- Les fichiers de données (CSV, tableurs, PDF, journaux `.log`, bases locales, exports, `seed.sql`, gros JSON, `*.tfvars`), les `.env`,
  les clés privées et les fichiers d'identifiants ne sont pas attribués aux relecteurs. La commande les nomme ; les fichiers de données ne sont
  lus que si vous l'acceptez, les autres jamais.
  `repo-read.py`, seul outil de lecture des relecteurs, refuse aussi de les ouvrir ou de
  chercher dedans ; hors Claude Code, n'utiliser que lui est une consigne. Ce tri se fait d'après le nom, le
  dossier et la présence d'une clé privée ou d'un secret de forme connue : une donnée réelle dans un fichier au nom
  ordinaire (par exemple `tests/fixtures/liste.json`) est lue. La commande nomme les
  données de test transmises : vérifiez-les.
- Un fichier où l'analyse reconnaît un secret possible n'est lu par personne, et l'audit
  est partiel, sauf si vous acceptez, fichier par fichier. Seules des formes connues sont repérées. Changez d'abord le secret.
- Dans un dépôt qui n'est pas de confiance, votre outil peut charger `CLAUDE.md`,
  `AGENTS.md`, `.claude/` ou `.mcp.json` comme des ordres avant même la commande : la
  cartographie les liste, mais trop tard pour l'empêcher. Ouvrez d'abord ces fichiers
  vous-même et gardez les demandes d'autorisation actives.
- SQLFluff, TFLint et Checkov ne sont lancés, en audit comme en revue, qu'avec
  `run-static-analysis.py --trust-config` : ils chargent la configuration du dépôt, qui
  peut désigner du code à exécuter.
- Seul le `package-lock.json` de la racine est contrôlé pour les vulnérabilités
  connues ; d'autres dépendances (Python, Go, sous-dossiers…) rendent l'audit PARTIEL.
- Si un relecteur spécialisé atteint son nombre maximal de lots (`max_lots` dans
  `audit-policy.yaml`), son domaine est « partiel » et l'audit aussi.
- La note sert à suivre l'évolution d'une même application, pas à comparer deux
  applications. Le calcul est toujours le même, mais les constats viennent d'un modèle :
  deux audits du même code peuvent donner des notes un peu différentes. Dans un dépôt
  inconnu, un texte peut aussi influencer les relecteurs : une bonne note ne prouve pas
  que ce code est sûr.

Durée et coût : au moins un relecteur par domaine concerné, plusieurs sur une
grosse application (lots de 300 Ko). La commande annonce le nombre de lots avant
de commencer.

Mode `live` : la commande demande de confirmer le projet visé (Supabase, Vercel,
Sentry, URL publique), puis n'utilise que les opérations listées dans
`audit-policy.yaml` : requêtes sur le catalogue PostgreSQL (jamais le contenu de
vos tables), journaux, déploiements, erreurs, en-têtes HTTP. Les connecteurs
correspondants doivent être branchés ; une source absente est « SKIPPED ». La
base, Vercel et Sentry ne sont lus que si vous confirmez que leur connecteur est en
lecture seule (ou ses outils d'écriture désactivés) et limité au projet confirmé.
Gardez les demandes d'autorisation de votre outil actives pendant la collecte.

Les journaux et les textes des requêtes lentes ne sont collectés que si vous l'acceptez. Ils sont nettoyés (e-mails,
téléphones, adresses IP, numéros de sécurité sociale et de carte, paramètres d'URL, jetons) au moment du contrôle : ils passent donc avant
cela par le modèle, et un nom ou un texte libre n'est pas reconnu. **N'utilisez pas `live` sur une
application contenant des données de santé ou autres données sensibles sans avoir
vérifié que vous y êtes autorisé**, et sans l'avis de la personne chargée de la
protection des données. À la fin, la commande propose de supprimer ces preuves.

## 6. Intégration CI/CD

`.github/workflows/agent-review.yml` contient deux jobs :

1. **platform-integrity** : `validate-agents.py` + tests unitaires (sans LLM,
   sans secret).
2. **review** : `run-review.py` orchestre, **sans LLM**, un processus CLI isolé
   par relecteur requis, en parallèle, puis le Quality Gate. Le verdict apparaît
   dans le résumé du job ; les rapports sont publiés en artefact (90 jours).

Cursor n'est **pas** supposé disponible en CI. Runners pris en charge :

| Runner | Commande | Prérequis |
|---|---|---|
| `claude` | `claude -p … --permission-mode dontAsk --allowedTools … --disallowedTools Write,Edit,…` | secret `ANTHROPIC_API_KEY` ou `CLAUDE_CODE_OAUTH_TOKEN` |
| `codex` | `codex exec --sandbox read-only --ephemeral -o …` | CLI Codex + authentification |
| `none` | aucune revue LLM | — (verdict INCOMPLETE, par conception) |

Sans secret configuré, le job utilise `none` et le verdict est INCOMPLETE :
la plateforme ne fabrique jamais de revue. Les secrets sont à créer **par un
administrateur** du dépôt ; ce dépôt n'en crée aucun et ne modifie pas les
protections de branche.

Pour rendre le gate bloquant : ajouter le check `review` comme *required status
check* dans la protection de la branche (action humaine). Codes de sortie :
PASS 0, FAIL 1, INCOMPLETE 2.

Autres CI : appeler la même commande.

```bash
python3 agent-platform/scripts/run-review.py --base origin/main --head HEAD --runner claude
```

## 7. Tests

```bash
python3 -m unittest discover -s agent-platform/tests -v
```

Ce sont des tests unitaires et de pipeline avec un **faux** CLI `claude`. Pour
un test d'intégration multi-agents **réel** (manuel, avec credentials ; c'est
ce qui a été fait avec le plugin, voir architecture.md) :

1. créer une branche jetable contenant une injection SQL et une migration
   `DROP COLUMN` ;
2. lancer `/review` dans Cursor ou Claude Code ;
3. vérifier : `security-reviewer` et `postgresql-code-review` ont réellement
   tourné (traces du harnais), le verdict est FAIL, aucun fichier du dépôt n'a
   été modifié (`git status`) ;
4. relancer `run-review.py --runner claude` sur la même branche et comparer.
