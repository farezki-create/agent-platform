# Checklist OWASP détaillée (revue de diff)

| Réf. | Question à se poser sur le diff | Indices dans une stack React / Supabase / Express |
|---|---|---|
| A01 Broken Access Control | Qui peut appeler ce code, et le serveur le vérifie-t-il ? | Nouvelle table sans `ENABLE ROW LEVEL SECURITY` ; politique `USING (true)` ; Edge Function sans contrôle de rôle ; `service_role` utilisé pour une requête utilisateur ; ID de ressource lu depuis le body sans contrôle de propriété (BOLA). |
| A02 Cryptographic Failures | Des données sensibles circulent-elles ou sont-elles stockées sans protection ? | Hash maison, `Math.random()` pour un jeton, HTTP en clair, données de santé dans `localStorage`. |
| A03 Injection | Une donnée externe atteint-elle un interpréteur ? | Concaténation dans `pool.query`, `format('%s')` dans une fonction SQL, `.or()`/`.filter()` PostgREST construits avec une entrée brute, `exec` / `child_process` avec interpolation, `dangerouslySetInnerHTML`. |
| A04 Insecure Design | Le scénario d'abus a-t-il été pensé ? | Absence de limitation de débit sur l'envoi de SMS/e-mails, énumération d'identifiants. |
| A05 Security Misconfiguration | Une configuration affaiblit-elle la sécurité ? | `verify_jwt = false` sans contrôle équivalent, CORS `*` avec credentials, bucket de stockage public. |
| A06 Vulnerable Components | Nouvelle dépendance ou montée de version ? | Paquet peu maintenu, typosquatting, version non figée, CVE (Trivy). |
| A07 Identification & Authentication | Les sessions et jetons sont-ils maîtrisés ? | Jeton sans expiration, lien magique réutilisable, MFA contournable. |
| A08 Software & Data Integrity | Exécute-t-on du code ou des données non vérifiés ? | Action GitHub non épinglée, webhook sans signature, `eval`. |
| A09 Logging & Monitoring | Les événements sont-ils tracés sans fuite ? | `console.log(patient)`, contenu clinique dans un journal d'audit, absence de trace des refus d'accès. |
| A10 SSRF | Le serveur appelle-t-il une URL influencée par l'utilisateur ? | `fetch(req.body.url)` dans une Edge Function. |
| API3 Excessive Data Exposure | La réponse contient-elle plus que nécessaire ? | `select('*')` renvoyé tel quel au client. |
| API4 Unrestricted Resource Consumption | Les volumes sont-ils bornés ? | Pagination absente, upload sans taille maximale, appel GPU/LLM sans quota. |

## Barème de sévérité

- **CRITICAL** : exploitable à distance sans authentification, ou fuite de secret / de données de santé.
- **HIGH** : exploitable par un utilisateur authentifié (élévation, accès inter-organisation, injection probable).
- **MEDIUM** : nécessite des conditions particulières ou relève de la défense en profondeur.
- **LOW / INFO** : durcissement, hygiène.

## Preuve attendue

Extrait de code minimal + chemin d'exploitation en une ou deux phrases. Sans
chemin d'exploitation démontrable depuis le code, l'anomalie est `POTENTIAL`.
