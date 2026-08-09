/* SkyLoop · coffre local + etablissement d'un canal
 * 🕒 Dernière modification : 09/08/2026 10:26
 *
 * EXTRAIT REEL de app.js. Deux morceaux, parce qu'ils repondent aux deux questions qu'on nous pose
 * le plus souvent : « et si on me vole mon telephone ? » et « comment vous savez que c'est bien lui
 * en face ? ».
 */

/* =========================================================================
   1. LE COFFRE — ce qui protege tes conversations sur l'appareil
   ========================================================================= */

const PBKDF2_ITER = 600000;   // OWASP 2023 (PBKDF2-SHA256) — retro-compatible : les coffres existants gardent leur `iter` stocke
const MAX_TRIES = 3;

// Ta phrase de passe ne sert JAMAIS de cle telle quelle : elle passe par 600 000 tours de PBKDF2-SHA256.
// Concretement, chaque essai coute 1 a 3 secondes de calcul a l'attaquant comme a toi — c'est ce qui
// rend une attaque par dictionnaire hors ligne penible plutot que triviale.
async function deriveVaultKey(pw, salt, iter) {
  const base = await crypto.subtle.importKey('raw', te.encode(pw), 'PBKDF2', false, ['deriveKey']);
  return crypto.subtle.deriveKey(
    { name: 'PBKDF2', salt, iterations: iter, hash: 'SHA-256' },
    base, { name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']);
}

// Le coffre : TOUT l'etat de l'app (pseudo, conversations, messages, etat des ratchets) est
// serialise puis chiffre en AES-256-GCM avant d'atteindre le stockage local. Ce qui est ecrit
// sur le disque du telephone est un blob. Sans la phrase de passe, il ne dit rien.
async function _ecrireCoffre() {
  if (!K.vaultKey) { dl('save-REFUSE', {}); return; }
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const ct = new Uint8Array(await crypto.subtle.encrypt(
    { name: 'AES-GCM', iv }, K.vaultKey, te.encode(JSON.stringify(V))));
  const meta = readMeta() || {};
  localStorage.setItem(VAULT_KEY, JSON.stringify({
    v: 2, salt: K.salt, iter: K.iter, iv: toHex(iv), ct: toHex(ct), attempts: meta.attempts || 0
  }));
}

/* Detail qui compte, et qu'on a appris a nos depens : SEUL un refus d'authentification AES-GCM
   compte comme un essai rate. Avant, le compteur montait aussi sur une erreur technique — et au
   3e, le coffre s'effacait. Une erreur de code pouvait donc detruire les conversations de
   quelqu'un qui avait tape le bon mot de passe. Corrige le 09/08/2026. */

/* =========================================================================
   2. LA POIGNEE DE MAIN — comment un canal s'etablit
   ========================================================================= */

// Chaque cote genere sa paire ECDH P-256. Seules les cles PUBLIQUES transitent par le relais.
// Le secret partage est calcule localement des deux cotes : il ne circule jamais.
async function establishNew(peerHex) {
  const priv = cur.priv; if (!priv) return;
  const shared = await ecdh(priv, await importPub(fromHex(peerHex)));

  // Empreinte de securite : SHA-256 des deux cles publiques, ordre deterministe.
  // C'est CE nombre que vous comparez de vive voix. Voir README, « Ce qu'on ne protege pas ».
  const mine = fromHex(cur.myPub), theirs = fromHex(peerHex);
  const order = cur.myPub < peerHex ? [mine, theirs] : [theirs, mine];
  const merged = new Uint8Array(order[0].length + order[1].length);
  merged.set(order[0], 0); merged.set(order[1], order[0].length);
  const fp = groupHex(toHex(await sha256(merged)));

  // Secret racine du double ratchet, derive du secret ECDH. Role A = Alice (amorce),
  // role B = Bob (ne peut envoyer qu'apres avoir recu le premier message).
  const SK = await drHandshake(shared);
  const dr = cur.role === 'A'
    ? await drInitAlice(SK, peerHex)
    : drInitBob(SK, cur.privHex, cur.myPub);

  V.conversations[cur.channel] = {
    proto: 2, role: cur.role, dr, cursor: 0, fingerprint: fp,
    peerPseudo: '', messages: [], updated: Date.now(), helloSent: false
  };
  await saveVault();
  openConversation(cur.channel);
}

/* =========================================================================
   3. LE JOURNAL DE DIAGNOSTIC — ce qu'on s'interdit d'ecrire dedans
   ========================================================================= */

/* L'app peut copier un journal technique pour deboguer un canal recalcitrant (« Mon profil » →
   « Copier le journal DR »). Ce journal est fait pour etre colle ailleurs — dans un mail, un chat.
   Il ne doit donc contenir NI SECRET NI CAPACITE. Extrait de la ligne reelle :

     dl('establish', { role, ch: h8(cur.channel), sk8: h8(toHex(await sha256(te.encode(SK)))), ... })

   `sk8` est l'EMPREINTE du secret racine, pas ses premiers octets — les deux telephones peuvent
   comparer, personne ne peut rien reconstruire. Et l'identifiant de canal est tronque a 8 caracteres,
   parce que l'identifiant complet suffirait a injecter dans la conversation.
   Aucune cle, aucun texte de message n'entre jamais dans ce journal. */
