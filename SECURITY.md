<!-- 🕒 Dernière modification : 09/08/2026 11:42 -->

# 🛡️ Sécurité — modèle de menace et signalement

## Signaler une faille

**antoine@skyloop.fr**

Écrivez-moi directement, pas dans une *issue* publique. Décrivez ce que vous avez trouvé et comment
le reproduire. Je réponds. Si vous avez trouvé quelque chose de réel, vous serez crédité ici — sauf
si vous préférez rester discret, auquel cas ce sera votre choix, pas le mien.

Il n'y a pas de prime : c'est un projet personnel, pas une entreprise. Il y a en revanche une garantie
simple — **aucune poursuite, aucune menace, aucun avocat**, pour quiconque cherche de bonne foi une
faille et me la signale avant de la publier. La seule chose que je demande est de ne pas aller pêcher
dans les conversations d'autres utilisateurs pour le prouver : la faille se démontre sur vos propres
canaux.

---

## Contre quoi SkyLoop protège

| Menace | Protection |
|---|---|
| L'hébergeur lit vos messages | Chiffrement de bout en bout. Le serveur ne stocke que du chiffré et ne détient aucune clé privée. |
| Une base de données volée | Ce qu'elle contient est illisible : clés publiques, blocs chiffrés, horodatages. |
| Une écoute réseau | HTTPS, plus le chiffrement de bout en bout par-dessous. Deux couches indépendantes. |
| Un message modifié en route | AES-GCM authentifie. Une altération fait échouer le déchiffrement, elle ne produit pas un faux message crédible. |
| Un téléphone perdu ou volé | Coffre local chiffré, clé dérivée par PBKDF2-SHA256 à 600 000 tours. Effacement après 3 échecs d'authentification. Verrouillage automatique après 2 minutes d'inactivité. |
| Une clé compromise aujourd'hui | Double ratchet : les messages passés restent illisibles, et la conversation se referme d'elle-même au prochain aller-retour. |
| Un message rejoué ou injecté | Compteurs et en-têtes authentifiés ; un paquet hors fenêtre est rejeté. |

## Contre quoi SkyLoop ne protège pas

| Menace | Pourquoi, et ce que vous pouvez faire |
|---|---|
| **Analyse de trafic** | Le serveur et l'hébergeur savent qu'un canal est actif, quand, et quelle taille faisaient les blocs. SkyLoop chiffre le contenu, **il n'anonymise pas le réseau** — l'oignon du logo est une blague, pas du routage Tor. |
| **Interception au moment de l'échange de clés** | Le lien de jonction ne transporte que l'identifiant du canal : chacun reçoit la clé publique de l'autre **depuis le serveur**. Un relais malveillant pourrait donc donner ses propres clés aux deux camps et tout lire. **Parade : comparez l'empreinte de sécurité de vive voix**, par un autre canal — elle diffère alors sur les deux téléphones. Depuis la **2.16.0**, elle s'affiche d'office tant que la comparaison n'a pas eu lieu, au lieu d'attendre derrière deux clics. C'est la vérification qui rend tout le reste digne de confiance. |
| **Un appareil compromis** | Logiciel espion, accès physique déverrouillé, épaule indiscrète : le chiffrement s'arrête là où commence votre écran. |
| **Une capture d'écran d'en face** | C'est le propre d'une conversation : votre correspondant peut conserver ce que vous lui écrivez. Le mode éphémère efface des deux côtés, il n'empêche pas de photographier. |
| **Un adversaire étatique ciblé** | Ce projet n'a pas cette prétention. Si votre vie dépend de votre messagerie, utilisez Signal — audité, financé, éprouvé — et pas le projet du soir d'une personne seule. |

---

## Ce que vous devez savoir avant de faire confiance

- **Aucun audit externe.** Personne d'indépendant n'a revu ce code.
- **Le double ratchet est une implémentation maison** de l'algorithme publié par Signal, pas `libsignal`.
  Validé par 24 tests hors ligne et un essai à deux appareils. Ce n'est pas un audit.
- **Les primitives, elles, ne sont pas maison** : ECDH P-256, HKDF-SHA256, HMAC-SHA256 et AES-256-GCM
  sont exécutés par WebCrypto, l'implémentation du navigateur et du système.
- **L'APK Android n'est pas reproductible** : vous ne pouvez pas encore vérifier qu'il est bien construit
  à partir de ce code. Sur la version web, vous lisez directement ce qui s'exécute.

---

## Choix techniques, et pourquoi

**Clés privées non extractables** — pour les clés de session, WebCrypto reçoit `extractable: false`.
Après génération, même le code de l'application ne peut plus les relire.

**PBKDF2 à 600 000 tours** — recommandation OWASP 2023. Le déverrouillage coûte 1 à 3 secondes ;
c'est délibéré, et c'est exactement ce que ça coûte à un attaquant pour *chaque* mot de passe essayé.
Les coffres créés avant conservent le nombre de tours enregistré chez eux : on ne casse pas un coffre
existant pour appliquer une nouvelle règle.

**Seul un refus d'authentification compte comme un essai raté** — une erreur technique ne doit jamais
faire monter le compteur des trois essais. Auparavant, elle le pouvait : un bug de code aurait pu
effacer les conversations de quelqu'un qui avait tapé le bon mot de passe. Corrigé le 09/08/2026.

**Une phrase de passe proposée au hasard** — le bouton 🎲 tire une phrase dans une liste de mots.
Une phrase tirée au sort est mesurablement plus solide qu'une phrase inventée par un humain, qui croit
faire aléatoire et fait des dates de naissance.

**Effacement à la livraison** — dès que le destinataire confirme la réception, les blocs sont supprimés
du serveur. Le reste est purgé après 24 heures. Ce qui n'existe plus ne se saisit pas.

**Base de données hors racine web** — le fichier SQLite est stocké au-dessus du dossier servi par le
serveur web. Même si la configuration de protection venait à sauter, il resterait inatteignable depuis
le web. Défense en profondeur : on suppose que la première barrière tombera.
