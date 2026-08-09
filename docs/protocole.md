<!-- 🕒 Dernière modification : 09/08/2026 10:26 -->

# 🌈 Le protocole, du QR code au message lu

Comment deux téléphones qui ne se connaissent pas se mettent d'accord sur un secret, en passant par
un serveur à qui ils ne font pas confiance. C'est l'un des plus beaux tours de la cryptographie, et
il tient en une page.

---

## 1. Ouvrir le pont

```
   ALICE (crée le canal)              RELAIS                 BOB (rejoint)
        │                               │                         │
        │  génère une paire ECDH P-256  │                         │
        │  ─── create(canal, PUB_A) ──► │                         │
        │                               │  (stocke PUB_A)         │
        │                               │                         │
        │   ══ QR code / identifiant, transmis hors du serveur ══► │
        │                               │                         │
        │                               │ ◄── join(canal, PUB_B) ─┤  génère sa paire
        │                               │ ─── renvoie PUB_A ────► │
        │ ◄─── peer() : voici PUB_B ────┤                         │
        │                               │                         │
   ┌────┴─────────────────────┐         │      ┌──────────────────┴────┐
   │ ECDH(PRIV_A, PUB_B)      │         │      │ ECDH(PRIV_B, PUB_A)   │
   │        = SECRET          │         │      │        = SECRET       │
   └──────────────────────────┘         │      └───────────────────────┘
                                        │
                            le relais a vu passer
                          DEUX CLÉS PUBLIQUES, et rien
                          d'autre. Le secret n'a jamais
                              transité nulle part.
```

C'est là qu'est la magie : Alice et Bob calculent **le même secret** chacun de leur côté, à partir
de leur clé privée et de la clé publique de l'autre. Le serveur a vu les deux clés publiques et ne
peut rien en faire — retrouver le secret à partir d'elles est le problème du logarithme discret sur
courbe elliptique, qu'on ne sait pas résoudre.

**L'empreinte de sécurité** est calculée ici : `SHA-256(PUB_A ‖ PUB_B)`, dans un ordre déterministe,
tronquée à 16 caractères. Les deux appareils obtiennent la même. **Comparez-la de vive voix** — c'est
ce qui vous garantit que le relais n'a pas glissé ses propres clés à la place des vôtres.

---

## 2. Armer le double cliquet

Le secret ECDH n'est pas utilisé pour chiffrer. Il sert de **secret racine** à un double ratchet :

```
        SECRET ECDH
             │
             ▼  HKDF « SkyLoop-DR-init »
        SECRET RACINE ──────────┐
             │                  │
             ▼  cliquet DH      │  à CHAQUE aller-retour, une nouvelle
        NOUVEAU SECRET RACINE   │  paire de clés est générée et le secret
             │                  │  racine est entièrement renouvelé
             ▼                  │
      CLÉ DE CHAÎNE ────────────┘
             │
             ▼  cliquet symétrique — HMAC(ck, 0x02)
      CLÉ DE CHAÎNE SUIVANTE          (avance d'un cran par message)
             │
             ▼  HMAC(ck, 0x01)
       CLÉ DE MESSAGE          ← utilisée UNE FOIS, puis jetée
```

Deux cliquets, deux propriétés :

- **Le cliquet symétrique** avance à chaque message. Une clé de message ne permet pas de calculer la
  suivante : les deux dérivations partent de la même clé de chaîne mais avec des constantes différentes
  (`0x01` et `0x02`), et HMAC ne se remonte pas.
- **Le cliquet DH** se déclenche dès que le correspondant change de clé publique, c'est-à-dire à chaque
  aller-retour. Il régénère le secret racine à partir d'un nouvel échange ECDH. C'est ce qui fait
  qu'une clé volée cesse d'être utile dès que la conversation reprend.

---

## 3. Envoyer un message

```
  texte clair
      │
      ├─► en-tête { dh: ma clé publique courante, pn: compteur précédent, n: numéro }
      │
      ▼  clé de message (usage unique) + IV aléatoire de 12 octets
  AES-256-GCM  ◄── l'en-tête est passé en « données authentifiées » :
      │            non chiffré, mais toute modification le rend indéchiffrable
      ▼
  [2 octets de longueur][en-tête JSON][chiffré]
      │
      ▼
  envoyé au relais, qui stocke une suite d'octets sans y comprendre un mot
```

À la réception, le déchiffrement **échoue franchement** si quoi que ce soit a bougé — c'est AES-GCM qui
le garantit. Un octet modifié ne donne pas un message approximatif : il donne une exception. Toute la
logique de l'application s'appuie sur ce refus comme détecteur.

---

## 4. Quand un message manque à l'appel

Les messages n'arrivent pas toujours dans l'ordre, et parfois ils n'arrivent pas du tout.

Si le message n°5 arrive avant le n°3, le récepteur dérive les clés des messages manquants et **les met
de côté** au lieu de les jeter. Quand le n°3 se présente enfin, sa clé est là, et il se lit normalement.
La conversation ne casse pas.

Le nombre de clés ainsi conservées est plafonné (200). Sans ce plafond, un en-tête forgé annonçant le
message numéro un milliard ferait tourner la boucle jusqu'à épuisement de l'appareil — c'est une limite
de sécurité, pas une limite de confort.

---

## 5. Effacer

Quand votre correspondant confirme la réception, les blocs correspondants sont **supprimés du serveur**.
Ce qui n'a pas été relevé est purgé après 24 heures. À la clôture d'une conversation, le canal entier
disparaît — messages et clés publiques — des deux côtés et sur le relais.

Le mode éphémère, si vous l'activez, efface en plus les messages des deux appareils après le délai choisi.

---

## Résumé pour les pressés

| Étape | Algorithme | Où ça se passe |
|---|---|---|
| Échange de clés | ECDH P-256 | Sur les deux appareils. Seules les clés publiques transitent. |
| Secret racine | HKDF-SHA256 | Sur les deux appareils. |
| Renouvellement | Cliquet DH (ECDH + HKDF) | À chaque aller-retour. |
| Clé par message | HMAC-SHA256 | Une clé par message, jetée après usage. |
| Chiffrement | AES-256-GCM, IV de 12 octets | Sur l'appareil. Le relais ne voit que le résultat. |
| Empreinte | SHA-256 des deux clés publiques | Affichée pour vérification humaine. |
| Coffre local | PBKDF2-SHA256 (600 000 tours) + AES-256-GCM | Sur l'appareil uniquement. |
