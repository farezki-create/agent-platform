---
name: frontend-ux-review
description: 'Audit de l''interface à partir du code : accessibilité WCAG 2.2 AA (clavier, focus, noms, libellés, erreurs), états de chargement / vide / erreur, formulaires, navigation et impasses, affichage mobile, cohérence, textes et traduction. Use for a whole-application audit of a web UI; reads code only, never opens the app.'
license: Proprietary
metadata:
  category: review
  version: 1.0.0
  source: agent-platform
---

# frontend-ux-review

Audit de l'interface à partir du code : accessibilité WCAG 2.2 AA, états de chargement, vide et d'erreur, formulaires, navigation, affichage mobile, cohérence, textes et traduction.

## Objectifs

- Trouver les endroits où une personne reste bloquée, perd sa saisie ou ne comprend pas ce qui se passe.
- Vérifier que les actions principales sont possibles au clavier et avec un lecteur d'écran.
- Vérifier que chaque écran gère ses quatre états : chargement, vide, erreur, réussite.

## Déclencheurs

- `/audit` d'une application avec une interface web.
- Agent `frontend-ux-reviewer`.

## Prérequis

- Cartographie `.agent-reports/audit/app-map.json` (pages et routes).
- Bibliothèque de composants du dépôt (shadcn/ui, Radix, MUI…) repérée dans `package.json`.

## Instructions opérationnelles

1. Adapter au dépôt : lire le champ `stack` de `.agent-reports/audit/app-map.json`. Un composant de bibliothèque accessible (Radix, React Aria) n'est pas une anomalie : vérifier l'usage qui en est fait.
2. Clavier : élément cliquable qui n'est ni `button` ni `a`, sans `role`, `tabIndex` ni gestion du clavier → HIGH si action principale, MEDIUM sinon.
3. Noms : bouton ou lien contenant seulement une icône sans `aria-label` ni texte masqué → MEDIUM ; image porteuse d'information sans `alt` → MEDIUM.
4. Formulaires : champ sans `label` associé → MEDIUM ; message d'erreur non relié (`aria-describedby`, `aria-invalid`) → MEDIUM ; saisie perdue en cas d'échec → HIGH ; bouton non désactivé pendant l'envoi (double envoi) → MEDIUM.
5. Focus : `outline: none` sans remplacement → MEDIUM ; dialogue maison sans piège de focus ni retour du focus → HIGH.
6. États : requête sans rendu de chargement → LOW ; sans rendu d'erreur → MEDIUM, HIGH si l'écran reste bloqué ; liste sans état vide → LOW, MEDIUM si c'est le premier écran après inscription.
7. Limites d'erreur (`ErrorBoundary`, `error.tsx`) absentes sur l'application → HIGH : une erreur affiche une page blanche.
8. Navigation : lien vers une route absente de la cartographie, route inconnue sans page 404, page sans chemin de retour → MEDIUM, HIGH sur un parcours principal (connexion, paiement).
9. Actions destructrices sans confirmation ni annulation → HIGH, CRITICAL si la perte est définitive et large.
10. Mobile : largeurs fixes, tableaux sans défilement, cibles tactiles sous 24 px déclarées dans le code → MEDIUM.
11. Informations portées par la couleur seule → MEDIUM. Contraste réel : non vérifiable à la lecture, à noter dans `limitations`.
12. Textes : langue de la page (`<html lang>`) absente ou fausse → MEDIUM ; mélange de langues ; textes techniques montrés aux utilisateurs (« Error 500 ») → LOW.
13. Regrouper : un défaut répété donne une seule anomalie avec trois exemples et le nombre d'occurrences.

## Checklist

- [ ] Actions principales utilisables au clavier
- [ ] Contrôles nommés, champs libellés
- [ ] Erreurs de formulaire reliées et saisie conservée
- [ ] Chargement, vide, erreur, réussite sur chaque écran du lot
- [ ] Limite d'erreur globale et page 404
- [ ] Confirmation des actions destructrices
- [ ] Mise en page adaptée aux petits écrans
- [ ] Langue de page déclarée, textes compréhensibles

## Outils autorisés

- `repo-read.py` (lecture, recherche, différences, historique), seul outil de lecture des relecteurs.

## Contraintes

- Ne jamais affirmer un rendu visuel (contraste, chevauchement) : seulement ce que le code prouve.
- Une préférence esthétique n'est pas une anomalie.

## Critères de validation

- Chaque anomalie indique ce que la personne ne peut pas faire, et où.
- Les défauts répétés sont regroupés.
- Rapport conforme au schéma.

## Format de sortie

Rapport JSON `review-result` (agent `frontend-ux-reviewer`, préfixe `UX-`), catégories accessibility, ux, quality.

## Références techniques

- WCAG 2.2 : https://www.w3.org/TR/WCAG22/
- ARIA Authoring Practices Guide : https://www.w3.org/WAI/ARIA/apg/
- RGAA 4.1 : https://accessibilite.numerique.gouv.fr/
