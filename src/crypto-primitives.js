/* SkyLoop · primitives cryptographiques
 * 🕒 Dernière modification : 09/08/2026 10:26
 *
 * EXTRAIT REEL de app.js (bloc « Crypto (WebCrypto uniquement) »), recopie sans retouche.
 * Sur la version web, ce fichier t'est deja livre en clair par le serveur : ouvre les outils
 * de developpement de ton navigateur, onglet Sources, et compare. Si une seule ligne differe,
 * c'est que quelqu'un ment — et ce depot existe precisement pour que tu puisses le constater.
 *
 * Ce qu'il faut retenir : AUCUNE crypto maison ici. Tout passe par WebCrypto (crypto.subtle),
 * l'implementation du navigateur/systeme, auditee par bien plus competent que nous.
 */

/* ---------- Crypto (WebCrypto uniquement) ---------- */
const te = new TextEncoder(), td = new TextDecoder();
const toHex = u8 => Array.from(u8).map(b => b.toString(16).padStart(2, '0')).join('');
const fromHex = h => new Uint8Array(h.match(/.{1,2}/g).map(x => parseInt(x, 16)));

// Paire ECDH P-256. `false` = cle privee NON EXTRACTABLE : meme le code de l'app ne peut plus
// la relire apres generation. (La publique reste exportable, c'est le principe.)
async function genPair() {
  return crypto.subtle.generateKey({ name: 'ECDH', namedCurve: 'P-256' }, false, ['deriveBits']);
}
async function rawPub(k) {
  return new Uint8Array(await crypto.subtle.exportKey('raw', k));
}
async function importPub(b) {
  return crypto.subtle.importKey('raw', b, { name: 'ECDH', namedCurve: 'P-256' }, false, []);
}

// Le secret partage : calcule des DEUX cotes, jamais transmis. Le relais ne le voit pas passer,
// parce qu'il ne passe nulle part.
async function ecdh(priv, pub) {
  return new Uint8Array(await crypto.subtle.deriveBits({ name: 'ECDH', public: pub }, priv, 256));
}

// HKDF-SHA256 : derive des cles distinctes a partir d'un meme secret, une par usage (`label`).
async function hkdf(ikm, label, len = 32) {
  const k = await crypto.subtle.importKey('raw', ikm, 'HKDF', false, ['deriveBits']);
  return new Uint8Array(await crypto.subtle.deriveBits(
    { name: 'HKDF', hash: 'SHA-256', salt: new Uint8Array(0), info: te.encode(label) }, k, len * 8));
}

async function sha256(u8) {
  return new Uint8Array(await crypto.subtle.digest('SHA-256', u8));
}

// AES-256-GCM : chiffre ET authentifie. Un octet modifie en route => le dechiffrement LEVE une
// exception, il ne rend pas du texte approximatif. C'est ce refus qui sert de detecteur d'alteration
// partout ailleurs dans l'app.
async function aesEnc(keyBytes, text) {
  const k = await crypto.subtle.importKey('raw', keyBytes, { name: 'AES-GCM' }, false, ['encrypt']);
  const iv = crypto.getRandomValues(new Uint8Array(12));   // IV aleatoire, un par message, jamais reutilise
  const ct = new Uint8Array(await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, k, te.encode(text)));
  return { iv, ct };
}
async function aesDec(keyBytes, iv, ct) {
  const k = await crypto.subtle.importKey('raw', keyBytes, { name: 'AES-GCM' }, false, ['decrypt']);
  return td.decode(new Uint8Array(await crypto.subtle.decrypt({ name: 'AES-GCM', iv }, k, ct)));
}

// Identifiants de canal : 8 octets tires du generateur cryptographique du systeme, pas de Math.random().
function randomId() {
  return toHex(crypto.getRandomValues(new Uint8Array(8)));
}

/* ---------- Empreinte de securite ----------
   Les deux appareils calculent SHA-256 sur les deux cles publiques concatenees dans un ordre
   deterministe (tri lexicographique), puis en affichent les 16 premiers caracteres par groupes de 4.
   Vous lisez cette empreinte a voix haute au telephone : si elle est identique des deux cotes,
   personne ne s'est intercale au moment de l'echange de cles. Si elle differe, arretez tout.
   Cette verification n'est PAS un ornement — voir la section « Ce qu'on ne protege pas » du README. */
function groupHex(hex) {
  return hex.slice(0, 16).toUpperCase().match(/.{1,4}/g).join(' ');
}
async function empreinteCanal(myPubHex, peerPubHex) {
  const mine = fromHex(myPubHex), theirs = fromHex(peerPubHex);
  const order = myPubHex < peerPubHex ? [mine, theirs] : [theirs, mine];
  const merged = new Uint8Array(order[0].length + order[1].length);
  merged.set(order[0], 0);
  merged.set(order[1], order[0].length);
  return groupHex(toHex(await sha256(merged)));
}
