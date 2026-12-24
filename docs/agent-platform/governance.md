# Gouvernance

## Séparation des responsabilités

| Rôle | Peut | Ne peut pas |
|---|---|---|
| Agents de revue (Tier 4 et 5) | lire et rechercher avec `repo-read.py`, produire un rapport JSON | écrire, corriger, committer, pousser, déployer, accéder au réseau ou à la production, désactiver un contrôle |
| Agent principal (`/review`) | orchestrer, enregistrer les rapports **sans les modifier** (seul le script y masque des valeurs, voir plus bas), lancer les scripts déterministes | modifier le code analysé, éditer un rapport, changer un verdict |
| Agents de développement | implémenter des corrections (hors workflow de revue) | approuver leurs propres exceptions |
| Scripts déterministes | router, valider, décider du verdict | — (pas de LLM ; pas de réseau, sauf `run-static-analysis.py` si Semgrep ou Trivy est installé (règles et base de vulnérabilités), `run-deps-audit.py` (`npm audit` envoie les noms et versions des paquets au registre npm) et `live-evidence.py --probe`, lancés par l'agent principal seulement) |
| Humains | approuver les exceptions, modifier les politiques, configurer secrets et protections de branche | — |

**Exception unique, `/audit live`** : après confirmation de la cible par
l'utilisateur, l'agent principal (jamais un agent de revue) lit l'application en
service avec les seules opérations de `policies/audit-policy.yaml#live`. Aucune
écriture, aucune requête sur les tables métier, aucun secret demandé. Risques qui
restent : un journal accepté par l'utilisateur peut contenir des données de
personnes, que le modèle lit avant le nettoyage ; les résultats des connecteurs
sont recopiés par un modèle. La cible, la lecture seule et l'accord sur les
journaux sont écrits par ce même agent d'après la réponse de l'utilisateur : le
script ne peut pas vérifier cette réponse ; le vrai garde-fou est un connecteur
réglé en lecture seule. Cette politique vient
toujours de la plateforme : un dépôt audité ne peut pas la remplacer.
Les preuves restent dans `.agent-reports/audit/live` jusqu'à l'audit suivant ou à
`live-evidence.py --purge`, que la commande propose à la fin : ne les gardez pas
plus longtemps que nécessaire. Votre outil peut garder de son côté une copie **brute** des
réponses des connecteurs (historique de la conversation, sous `~/.claude/projects` pour
Claude Code) : ni le nettoyage ni `--purge` n'y touchent, supprimez-la vous-même. Sous
Claude Code, le garde-fou refuse aux relecteurs les sorties enregistrées par l'outil. Le script ne sait pas quel fournisseur de modèle les
lit ni dans quel pays : c'est à vous de le vérifier avant de lancer `live`.

**Vos accords** : `--trusted-by-user`, `--include-data`, `--include-flagged`,
`--trust-config`, `--repository-exceptions`, `--allow-private`, `--registry`, `--pass-env` (donne
une variable de votre session au code du dépôt audité) et le fichier
`live/target.json` sont écrits par l'agent principal d'après votre réponse ; les scripts ne
peuvent pas la vérifier. Avec le plugin Claude Code, un contrôle demande en plus votre
confirmation dans ces cas. Ailleurs, gardez les demandes d'autorisation actives.

**Outils des relecteurs** : un seul, `repo-read.py` (lire, chercher, lister, comparer,
historique). Il ouvre lui-même les fichiers, donc rien n'est à deviner :

- il lit ce que Git connaît, `.agent-reports` et les documents de la plateforme ; ni les
  fichiers ignorés, ni les liens symboliques, ni ce qui est hors du dépôt ;
- il nomme les `.env`, clés, fichiers d'identifiants et fichiers de données (CSV, exports,
  notebooks, `seed.sql`, `.tfvars`, gros JSON…) sans les ouvrir, dans tous les commits. Les données ne sont lues
  que dans un audit où vous l'avez accepté. Une revue de diff ne les lit pas : le rapport du Quality
  Gate nomme ceux qui ont changé, et c'est à vous de les relire, même si le verdict est PASS ;
- pendant un audit, il lit seulement les fichiers que la cartographie a contrôlés, tels qu'ils étaient alors, et pas
  leurs autres versions : personne n'y a cherché de secret. Si le dépôt a changé de commit
  depuis, il ne lit plus rien. Les preuves de `live` attendent leur nettoyage. Cela dure
  jusqu'au rapport de l'audit, ou jusqu'à `map-app.py --close` s'il a été interrompu ;
- il remplace par `<masked>` les valeurs qui ressemblent à un secret, avant la recherche.

`guard-readonly.py` (Claude Code) refuse aux relecteurs tout autre outil et toute commande
qui n'est pas `python3 <plateforme>/scripts/<script permis>` suivie de mots simples ou
entre apostrophes. Scripts et options : `scripts` dans `permissions-policy.yaml`.

Limites : seules des formes connues de secret sont masquées ; une donnée réelle dans un
fichier au nom ordinaire est lue. Les relecteurs ne lisent pas les fichiers binaires ni ceux de
plus de 5 Mo. Hors Claude Code, rien n'empêche techniquement un relecteur d'utiliser un
autre outil de lecture : c'est une consigne. Les scripts sont ceux du dépôt analysé quand la plateforme y
est installée : une branche qui les modifie se relit avec le plugin (`/agent-platform:review`). Quand le
plugin est actif, il refuse les relecteurs du dépôt (`security-reviewer`) et leurs scripts : seuls les siens
(`agent-platform:security-reviewer`) travaillent.

Le garde-fou reconnaît un relecteur à son type d'agent. Un agent général à qui l'on donne les
instructions d'un relecteur garde tous ses outils : les commandes l'interdisent, mais rien ne le
vérifie et le rapport ne peut pas le montrer.

En CI, les instructions des relecteurs viennent de la base et non de la branche relue ; ils ont la consigne d'y
lire aussi leurs skills. Un relecteur que la branche ajoute n'est pas dans la base : ses instructions viennent alors
de la branche, et seul le journal de la CI le dit. Claude Code est lancé sans les réglages, le `CLAUDE.md` ni les serveurs MCP du projet ;
une version qui n'a pas ces options n'est pas lancée. Avec Codex, rien de tel : il peut charger l'`AGENTS.md` de
la branche. Les scripts viennent toujours de la branche : protégez `agent-platform/`, `.claude/`, `.agents/`,
`AGENTS.md` et `.github/workflows/` par CODEOWNERS. CODEOWNERS bloque la fusion, pas l'exécution : une personne qui
peut pousser une branche dans le dépôt peut changer un script et lire la clé du modèle. Pour l'éviter, mettez la clé
dans un environnement GitHub avec approbation.

Les analyseurs (Semgrep, Trivy, Squawk…) chargent la configuration du dépôt analysé ou
vont sur le réseau : l'agent principal les lance avec `run-static-analysis.py`, sans les
jetons de la session, et les relecteurs lisent son rapport. SQLFluff, TFLint et Checkov,
dont la configuration peut désigner du code à exécuter, ne tournent qu'avec
`--trust-config`, si vous faites confiance à la branche : ni la CI ni `/review` ne les
lancent. Cette option fait aussi appliquer par Gitleaks et Trivy les exceptions du dépôt.

Les rapports des relecteurs, titres compris, sont enregistrés sans les valeurs qui ressemblent à un secret ou à
une donnée personnelle, y compris en CI, où les journaux des relecteurs sont nettoyés aussi ; seules des formes connues le sont. Ils peuvent encore citer un extrait des preuves, que `--purge` ne retire pas.

Avec Codex, Cursor ou Copilot, les sous-agents peuvent hériter des
connecteurs de la session : débranchez ceux de production après la collecte de
`/audit live`, avant de lancer les relecteurs.
Dans les outils sans ce contrôle à l'exécution, seules les règles natives générées
s'appliquent.

## Matrice de routage

Source : `agent-platform/policies/review-policy.yaml`, appliquée par
`detect-impact.py` (et recalculée par `quality-gate.py --base`).

| Relecteur | Déclenché par |
|---|---|
| `code-reviewer` | **toujours** |
| `security-reviewer` | **toujours** |
| `postgresql-code-review` | `.sql`, `.prisma`… ; `**/migrations/**`, `supabase/**`, dossiers ORM (`models`, `entities`, `repositories`, `prisma`, `drizzle`, `alembic`…), `integrations/supabase/types.ts` ; contenu ajouté/supprimé contenant du SQL, des appels `.from()` / `.rpc()` Supabase, Prisma, `$queryRaw`, `pool.query`… ; imports `@supabase/supabase-js`, `pg`, `prisma`, `drizzle-orm`, `knex`, `sqlalchemy`… ; ajout de ces dépendances |
| `terraform-iac-reviewer` | `.tf`, `.tfvars` (nommé, pas lu), `.hcl`, `.bicep` ; Dockerfile, compose, k8s, Helm, CloudFormation, CDK, Pulumi, Ansible, Rego ; `scalingo.json`, `Procfile`, `fly.toml`, `vercel.json`, `netlify.toml`, `supabase/config.toml` ; contenu HCL ; imports Pulumi / CDK |
| `ai-llm-reviewer` | dossiers et fichiers `prompts`, `llm`, `rag`, `*prompt*`, `*embedding*`, `*chatbot*`, `*ollama*`, `*openai*`, `*mistral*`, `*-ai-*` ; contenu modifié contenant un appel HTTP à un fournisseur (OpenAI, Anthropic, Mistral, DeepSeek, Gemini, Groq, Scaleway, Hugging Face…), une route `/v1/chat/completions` ou `/v1/embeddings`, Ollama, un message `role: "system"`, un nom de modèle (`gpt-4o`, `mistral-*`, `deepseek-*`, `llama3`…), une clé `*_API_KEY` d'IA, `max_tokens` / `tool_choice` ; imports `openai`, `@anthropic-ai/sdk`, `ai`, `@ai-sdk/*`, `langchain`, `ollama`, `transformers`… ; ajout de ces dépendances |

Règles :

- **En cas de doute, la revue est déclenchée** : chemins incertains
  (`db/**`, `infra/**`, `deploy/**`, `ai/**`, `*assistant*`…), diff trop gros
  (> `max_diff_bytes`) ou échec de `git diff` ⇒ relecteur(s) ajouté(s), raison
  `uncertain` / `fail-closed`.
- Fichiers supprimés ou renommés : l'ancien **et** le nouveau chemin sont routés.
- Un LLM peut **ajouter** un relecteur (`--extra-agent`), jamais en retirer.
- Le Quality Gate réapplique `routing.always` quoi que dise `impact.json`.

## Matrice des permissions

Source : `agent-platform/policies/permissions-policy.yaml`.

| Harnais | Lecture seule imposée par | Shell | Délégation |
|---|---|---|---|
| Cursor | `readonly: true` (sous-agent) | restreint par le mode lecture seule de Cursor | `code-reviewer` uniquement |
| Claude Code | `tools: Bash` + `disallowedTools` + hook `PreToolUse` → `guard-readonly.py` (scripts de lecture seulement) | liste blanche | `Agent` donné à `code-reviewer` seulement |
| Codex | `--sandbox read-only` (CLI / config) ; instructions | sandbox | instructions |
| GitHub Copilot | `tools: [execute]` (+ `agent`) | `execute` **n'est pas** en lecture seule : protection par instructions | `agent` pour `code-reviewer` |
| CI (`run-review.py`) | `--permission-mode dontAsk` + `--allowedTools` + `--disallowedTools` / `--sandbox read-only` | liste blanche | aucune (processus isolés) |

`.claude/settings.json` ajoute des garde-fous globaux : refus de
`terraform destroy`, `supabase db reset --linked` ; confirmation pour
`terraform apply`, `supabase db push`, `functions deploy`, `git push --force`.

Actions interdites à tous les relecteurs : modifier le code, corriger
automatiquement, committer, pousser, déployer, accéder à la production,
lancer des migrations, `terraform apply/destroy/import/state`, divulguer un
secret, désactiver un contrôle.

## Quality Gate

| Verdict | Conditions (une suffit) |
|---|---|
| **FAIL** | anomalie CRITICAL/HIGH (même `POTENTIAL`) ; catégorie `secrets` ; `blocking: true` ; rapport au statut FAIL ; contrôle obligatoire FAILED ; seuil MEDIUM/LOW dépassé (si configuré) |
| **INCOMPLETE** | relecteur requis absent ; rapport invalide (schéma, champ inconnu, nom d'agent ≠ fichier) ; rapport `INCOMPLETE` ; commit différent (STALE) ; contrôle obligatoire non exécuté (SKIPPED/ERROR/absent) |
| **PASS** | aucune des conditions ci-dessus |

Paramètres (`quality_gate` dans `review-policy.yaml`) : `blocking_severities`,
`blocking_categories`, `potential_findings_block`, `max_medium`, `max_low`,
`mandatory_checks`, `precedence`, `exit_codes`.
**Interdit** : retirer CRITICAL ou HIGH de `blocking_severities`
(`validate-agents.py` échoue).

Résistance au contournement : aucun flag, aucune variable d'environnement,
aucun champ de rapport ne permet de sauter le gate ; un agent peut aggraver une
sévérité, jamais l'atténuer ; un rapport PASS contenant des anomalies bloquantes
est traité comme FAIL ; les exceptions placées dans `.agent-reports/` sont
ignorées.

## Politiques d'un dépôt et plancher de sécurité

Les scripts lisent `agent-platform/policies/<fichier>` du dépôt analysé s'il
existe, sinon la politique par défaut de la plateforme (plugin). Une politique de
dépôt est **fusionnée** avec la politique par défaut, et un plancher codé en dur
(`aplib.POLICY_FLOOR`) s'applique dans tous les cas :

| Élément | Règle de fusion |
|---|---|
| `routing.always` | union ; contient toujours `code-reviewer` et `security-reviewer` |
| règles de `routing.conditional` | union des listes (chemins, extensions, motifs, imports) : on peut en ajouter, pas en retirer |
| `max_diff_bytes`, `max_medium`, `max_low` | minimum des deux valeurs |
| `blocking_severities`, `blocking_categories`, `mandatory_checks` | union ; toujours ⊇ CRITICAL/HIGH, `secrets`, `secret-scan` |
| `potential_findings_block` | vrai si l'une des deux le demande |
| `precedence`, `exit_codes` | ceux de la plateforme |
| `security-policy.yaml` | motifs de secrets : union ; chemins exclus : voir ci-dessous ; commandes des outils externes : **toujours** celles de la plateforme |
| `permissions-policy.yaml`, schémas | toujours ceux de la plateforme |

Recherche de secrets sur une modification : les chemins exclus (`secret_scan_allowlist_paths`)
sont ceux de la base, plus ceux du plugin. Une PR ne peut donc pas exclure ses propres
fichiers : un chemin qu'elle ajoute compte après la fusion. Seule exception, la PR qui
installe la plateforme. Le rapport `static-analysis.json` donne le nombre de
fichiers écartés et les dix premiers noms. Un contrôle obligatoire (`mandatory_checks`)
n'est réussi que si `run-static-analysis.py` le dit : un relecteur ne peut ni le
déclarer ni remplacer ce rapport par `save-reports.py`. L'agent principal, lui, peut toujours
écrire dans `.agent-reports/` : en cas de doute, la CI relance le script.

Limite connue : en CI, le reste de la politique est lu dans la branche analysée, comme les
scripts. Une PR qui modifie `agent-platform/policies/` ne peut pas descendre sous le
plancher ; protégez quand même ce dossier par CODEOWNERS.

## Exceptions (acceptation de risque)

Uniquement dans `agent-platform/policies/exceptions.yaml`, par un humain :

```yaml
exceptions:
  - fingerprint: "security|src/api/users.ts|42|potential sql injection"
    reason: "Entrée = enum interne validé en amont (ticket SEC-123)"
    approved_by: "jane.doe"
    expires: "2027-03-31"
```

Le fingerprint figure dans `quality-gate.json`. Une exception expirée, sans
approbateur ou sans raison est ignorée. Une exception ne lève pas un INCOMPLETE.

Recommandé (`.github/CODEOWNERS`, non créé automatiquement) :

```
/agent-platform/            @equipe-plateforme
/agent-platform/policies/   @equipe-securite
/.claude/                   @equipe-plateforme
/.agents/                   @equipe-plateforme
/AGENTS.md                  @equipe-plateforme
/.github/workflows/         @equipe-plateforme
```

…avec « Require review from Code Owners » dans la protection de branche
(action d'un administrateur).

## Procédures

### Ajouter un agent

1. Écrire `agent-platform/registry/agents/<id>.md` (instructions neutres,
   préfixe d'identifiant d'anomalie unique).
2. Déclarer l'agent dans `registry/agents.yaml` (tier, rôle, profil de
   permission, profil de modèle, skills) et l'ajouter à `delegates_to` de
   `code-reviewer`.
3. Si c'est conditionnel : ajouter une entrée `routing.conditional.<id>` dans
   `review-policy.yaml` ; une commande dédiée éventuelle dans `commands`.
4. Exécuter :

```bash
python3 agent-platform/scripts/generate-agents.py && python3 agent-platform/scripts/sync-skills.py && python3 agent-platform/scripts/validate-agents.py
```

5. Ajouter des tests de routage et de gate ; PR revue par les CODEOWNERS.

### Ajouter une skill

1. Créer `.agents/skills/<nom>/SKILL.md` (frontmatter `name` = nom du dossier,
   `description` ≤ 1024 caractères ; les 10 sections obligatoires listées dans
   `registry/skills.yaml#required_sections`).
2. Déclarer la skill dans `registry/skills.yaml` (catégorie) et, si besoin, dans
   les `skills` d'un agent.
3. `sync-skills.py` (miroir `.claude/skills`), `generate-agents.py` (catalogue),
   `validate-agents.py`.

### Ajouter un harnais

1. Vérifier dans la documentation officielle les formats réels (agents,
   skills, commandes, permissions) ; ne rien inventer.
2. Ajouter un moteur de rendu dans `generate-agents.py` (`RENDERERS`), sa
   traduction du profil de permissions et son texte de délégation.
3. Ajouter les contrôles lecture seule correspondants dans `validate-agents.py`
   et un runner dans `run-review.py` si le harnais a une CLI non interactive.
4. Documenter les écarts dans `harness-compatibility.md`.

## Chaîne d'approvisionnement

- Les actions GitHub sont référencées par tag ; épingler par SHA en production.
- La CLI Claude Code est installée via npm en CI : épingler la version.
- Les outils externes sont optionnels et activés par
  `vars.AGENT_REVIEW_INSTALL_TOOLS` ; épingler leurs versions.
