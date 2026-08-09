<!-- 🕒 Dernière modification : 09/08/2026 11:42 -->

# 🧅 SkyLoop — le code, à nu

> *« Confidentialité Asgard Certified »*
> *\*certification totalement fictive, et on le marque en toutes lettres dans l'application.*

Bienvenue dans la forge. Vous venez sans doute de cliquer sur un petit oignon en haut à droite d'une
messagerie qui prétend que personne ne lit vos messages. C'est une prétention facile à écrire sur une
page d'accueil. Elle est nettement moins facile à écrire en JavaScript devant témoins.

Alors voilà le code. Pas tout — on y revient plus bas, et sans langue de bois — mais **tout ce qui
compte pour répondre à la seule question qui vous intéresse : est-ce que quelqu'un peut lire ça ?**

---

## 🪶 Le pitch, en trois lignes honnêtes

SkyLoop est une messagerie chiffrée de bout en bout qui tourne dans votre navigateur (ou dans une
application Android qui embarque exactement les mêmes fichiers). Le serveur est un **relais aveugle** :
il stocke et réachemine des blocs de données chiffrées qu'il est incapable d'ouvrir. Le chiffrement
et le déchiffrement se font sur vos deux appareils, et nulle part ailleurs.

C'est un projet **personnel**, écrit par une personne, pas par une entreprise de sécurité. Ce dépôt
existe pour que vous puissiez juger sur pièces plutôt que sur parole.

---

## ⚡ Ce qu'il y a dans ce dépôt

| Fichier | Ce que ça montre |
|---|---|
| [`src/crypto-primitives.js`](src/crypto-primitives.js) | ECDH P-256, HKDF-SHA256, AES-256-GCM, et le calcul de l'empreinte de sécurité |
| [`src/double-ratchet.js`](src/double-ratchet.js) | Le double ratchet complet : cliquet DH, cliquet symétrique, clés de messages sautés |
| [`src/vault-et-poignee-de-main.js`](src/vault-et-poignee-de-main.js) | Le coffre local (PBKDF2 600 000 tours) et l'établissement d'un canal |
| [`docs/protocole.md`](docs/protocole.md) | Le déroulé complet d'une conversation, du QR code au message lu |
| [`SECURITY.md`](SECURITY.md) | Le modèle de menace, et comment signaler une faille |

**Ces extraits sont réels.** Ils sont recopiés depuis le fichier `app.js` effectivement livré aux
utilisateurs, pas réécrits pour la vitrine. Seule la mise en page a été aérée là où l'original est
compacté sur une seule ligne — c'est signalé en tête de chaque fichier.

Et un aveu qui devrait vous rassurer plutôt que l'inverse : **sur la version web, ce code vous est
déjà servi en clair.** `Ctrl+U`, onglet Sources de votre navigateur, et vous avez `app.js` en entier
sous les yeux, non minifié. Ce dépôt ne vous révèle rien que vous ne puissiez déjà lire. Il le rend
juste lisible sans être développeur — et il vous donne un point de comparaison : si ce qui est servi
sur le site diffère de ce qui est écrit ici, quelque chose ne va pas, et vous êtes en position de le voir.

---

## 🛡️ Ce qui protège vos messages, concrètement

**Chiffrement de bout en bout par double ratchet** — le même algorithme que celui publié par Signal,
réimplémenté ici sur les primitives WebCrypto du navigateur. Chaque message a sa propre clé, dérivée
d'une chaîne qui avance d'un cran à chaque envoi, et le secret racine lui-même est régénéré à chaque
aller-retour entre vous deux.

Ce que ça donne en pratique :

- **Voler la clé d'aujourd'hui ne rouvre pas hier.** Les clés passées ne sont pas reconstructibles
  (*forward secrecy*).
- **Après une fuite, la conversation se referme toute seule.** Au premier aller-retour suivant, un
  nouveau secret racine est calculé, que le voleur ne peut plus suivre (*auto-guérison*).
- **Un message perdu ne casse pas la conversation.** Les clés des messages sautés sont mises de côté,
  dans une limite stricte.
- **Toute altération est détectée.** AES-GCM authentifie ; un octet modifié en route fait échouer le
  déchiffrement au lieu de produire du texte plausible. L'en-tête technique lui-même est authentifié.

**Le coffre local** — sur votre appareil, tout (pseudo, conversations, messages, état des ratchets)
est chiffré en AES-256-GCM sous une clé dérivée de votre phrase de passe par **600 000 tours de
PBKDF2-SHA256** (recommandation OWASP 2023). Sans la phrase de passe, ce qui est écrit sur le disque
est un bloc opaque.

**Les clés privées ne sortent pas.** Pour les clés de session, `extractable: false` est passé à
WebCrypto : même le code de l'application ne peut plus les relire après génération.

**Aucune crypto maison au niveau des primitives.** Pas de courbe exotique, pas de XOR artisanal :
ECDH P-256, HKDF-SHA256, HMAC-SHA256 et AES-256-GCM, tous exécutés par WebCrypto, c'est-à-dire par
l'implémentation du navigateur et du système — auditée par des gens autrement plus compétents que nous.

---

## 🔭 Ce que le serveur voit — la liste complète

Heimdall voit tout, dit la légende. Notre relais, lui, voit ceci, et rien de plus :

| Ce qu'il stocke | Ce que c'est |
|---|---|
| `id` du canal | Une chaîne aléatoire de 8 octets. Ne dit rien de vous. |
| `pub_a`, `pub_b` | Les deux clés **publiques**. C'est leur métier d'être publiques. |
| `sender` | `A` ou `B`. Lequel des deux a parlé — pas qui, ni quoi. |
| `nonce`, `body` | Le vecteur d'initialisation et le **chiffré**. Illisibles sans les clés, qui ne quittent jamais les téléphones. |
| `created_at` | Un horodatage à la seconde. |

Il n'y a **pas de compte, pas d'e-mail, pas de numéro de téléphone, pas de mot de passe stocké côté
serveur**. Il n'y a rien à voler, parce qu'il n'y a rien à donner. Votre pseudo lui-même circule
chiffré, à l'intérieur d'un message : le serveur ne le connaît pas.

Trois précisions que l'honnêteté impose :

1. **Les messages sont effacés à la livraison.** Quand votre correspondant confirme avoir reçu, les
   blocs concernés sont supprimés de la base. Ce qui reste est purgé au bout de 24 heures.
2. **Une table anti-abus conserve des adresses IP pendant 24 h**, avec l'action et l'heure, pour
   empêcher qu'on crée dix mille canaux d'un coup. C'est une donnée technique, sans lien avec le
   contenu — mais c'en est une, et il serait malhonnête de ne pas l'écrire.
3. **L'hébergeur voit passer du trafic.** Comme pour n'importe quel site. Les journaux d'un serveur
   web enregistrent des IP et des horaires. Le chiffrement protège le *contenu*, il n'efface pas le
   *fait* qu'une connexion a eu lieu.

---

## 🚪 Ce qu'on ne protège pas — à lire avant de faire confiance

Une messagerie qui ne liste pas ses angles morts vous demande de la croire sur parole. Voici les nôtres.

**Les métadonnées.** Le serveur sait qu'un canal existe, à quelle heure il a bougé, et quelle taille
faisaient les blocs. Il ne sait pas qui vous êtes ni ce que vous dites, mais un observateur du trafic
apprend qu'une conversation a lieu. Ce n'est pas Tor malgré l'oignon du logo : **SkyLoop chiffre le
contenu, il n'anonymise pas le réseau.**

**L'interception au moment de l'échange de clés.** C'est le point faible de tout chiffrement de bout
en bout, y compris des messageries les plus sérieuses. Un serveur malveillant pourrait, en théorie,
substituer les clés publiques à l'instant de la poignée de main et lire ensuite les deux côtés.

La parade existe et elle est entre vos mains : **l'empreinte de sécurité**. Depuis la version 2.16.0,
elle s'affiche **d'office** à l'ouverture d'une conversation, sous un bandeau « ⚠️ Empreinte non
vérifiée », et elle ne se replie qu'une fois la vérification faite. Lisez ce code à voix haute à votre
correspondant, par un autre canal (au téléphone, en face à face). Identiques ? Personne ne s'est
intercalé. Différentes ? Arrêtez tout.

*Avant la 2.16.0, cette empreinte était repliée derrière deux clics et l'application affichait
« chiffré de bout en bout » sur un canal jamais vérifié. C'était vrai et trompeur à la fois : le
trafic est bien chiffré, mais rien ne prouvait encore que votre correspondant n'était pas le relais.
On le corrige, et on l'écrit ici plutôt que de le taire — **c'est le genre de détail qu'un projet
honnête publie sur lui-même.**

**Un appareil compromis.** Si quelqu'un contrôle votre téléphone, il lit votre écran. Aucun chiffrement
au monde ne protège d'un lecteur légitime. Rien ne protège non plus d'une capture d'écran par la
personne d'en face — c'est le propre d'une conversation.

**Pas d'audit externe.** Ce code n'a été audité par aucun cabinet indépendant. Le double ratchet est
une **implémentation maison** de l'algorithme de Signal, pas la bibliothèque `libsignal`. Il a passé
24 tests hors ligne et une validation à deux appareils. Ce n'est pas la même chose qu'un audit, et
nous n'allons pas prétendre le contraire.

**Pas de vérification reproductible du binaire Android.** L'APK est construit à partir de ces fichiers,
mais rien ne vous permet aujourd'hui de le vérifier vous-même. Sur la version web, en revanche, vous
lisez directement ce qui s'exécute.

---

## 🔍 Pourquoi seulement des extraits ?

Parce que « open source » est une promesse précise, et qu'on ne va pas se la mettre sur le dos à moitié.
Ce dépôt est **semi-ouvert** : on publie tout ce qui permet de vérifier les affirmations de sécurité,
et on garde le reste — l'interface, la logique applicative, la mécanique de mise à jour.

Ce n'est pas de la sécurité par l'obscurité, et la nuance a son importance : **rien ici ne repose sur
le secret du code.** La solidité vient des clés, pas de l'ignorance de l'attaquant. Kerckhoffs l'a écrit
en 1883, et un siècle et demi plus tard c'est toujours vrai. La preuve : le code client complet est de
toute façon lisible dans le navigateur de n'importe qui, et ça ne change rien à la sécurité du système.

Si vous voulez auditer une partie qui n'est pas ici, demandez — voir [`SECURITY.md`](SECURITY.md).

---

## 🧅 Et l'oignon, alors ?

Pure affection. SkyLoop ne route pas par Tor. L'oignon est là pour le clin d'œil, comme Thor qui
tambourine des doigts pendant que vous attendez votre correspondant, comme le Bifröst qui s'ouvre
quand un canal s'établit, et comme cette « certification Asgard » qui prend soin de préciser
elle-même, en petits caractères et dans l'application, qu'elle est **totalement fictive**.

L'humour est dans l'interface. Il n'est pas dans le chiffrement.

---

## 📜 Licence

Code **source-available**, publié pour lecture, audit et citation — pas sous licence open source.
Détails dans [`LICENSE`](LICENSE).

---

*SkyLoop · messagerie confidentielle · [www.skyloop.fr](https://www.skyloop.fr)*
