/* SkyLoop · double ratchet (protocole 2)
 * 🕒 Dernière modification : 09/08/2026 10:26
 *
 * EXTRAIT REEL de app.js, bloc « Double Ratchet (proto:2) ».
 * ⚠️ HONNETETE : la logique est recopiee ligne pour ligne, mais la MISE EN PAGE est aeree —
 * dans app.js ces fonctions sont ecrites sur une seule ligne chacune. Rien d'autre n'a bouge :
 * memes noms, memes constantes, memes chaines d'info HKDF, meme ordre des operations.
 *
 * Le double ratchet est le protocole PAR DEFAUT depuis le 09/08/2026. C'est lui qui apporte :
 *   · la confidentialite persistante (forward secrecy) — voler la cle d'aujourd'hui ne rouvre pas hier ;
 *   · l'auto-guerison (post-compromise security) — apres une fuite, le prochain aller-retour DH
 *     regenere un secret racine que le voleur ne peut plus suivre ;
 *   · la tolerance aux messages perdus ou dans le desordre, sans casser la conversation.
 *
 * ⚠️ A DIRE FRANCHEMENT : c'est une implementation MAISON de l'algorithme publie par Signal,
 * pas libsignal. Elle n'a pas ete auditee par un tiers. Elle a passe 24 tests hors ligne et une
 * validation a deux appareils. Ce n'est pas la meme chose qu'un audit, et on ne pretendra pas
 * le contraire. C'est aussi pour ca que ce code est ici : pour que quelqu'un de plus competent
 * puisse dire ou il se trompe.
 */

const drSub = crypto.subtle;
const DR_MAXSKIP = 200;

const drCat = (...a) => {
  let n = a.reduce((s, x) => s + x.length, 0), o = new Uint8Array(n), i = 0;
  for (const x of a) { o.set(x, i); i += x.length; }
  return o;
};

/* --- Briques DH / KDF --- */

async function drGen() {
  const kp = await drSub.generateKey({ name: 'ECDH', namedCurve: 'P-256' }, true, ['deriveBits']);
  const pub = new Uint8Array(await drSub.exportKey('raw', kp.publicKey));
  const priv = new Uint8Array(await drSub.exportKey('pkcs8', kp.privateKey));
  return { privHex: toHex(priv), pubHex: toHex(pub) };
}

async function drDH(privHex, pubHex) {
  const p = await drImportPriv(privHex), q = await drImportPub(pubHex);
  return new Uint8Array(await drSub.deriveBits({ name: 'ECDH', public: q }, p, 256));
}

async function drHkdf(salt, ikm, info, len) {
  const k = await drSub.importKey('raw', ikm, 'HKDF', false, ['deriveBits']);
  return new Uint8Array(await drSub.deriveBits(
    { name: 'HKDF', hash: 'SHA-256', salt, info: te.encode(info) }, k, len * 8));
}

async function drHmac1(keyBytes, b) {
  const k = await drSub.importKey('raw', keyBytes, { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
  return new Uint8Array(await drSub.sign('HMAC', k, new Uint8Array([b])));
}

// Cliquet DH : nouveau secret racine + nouvelle cle de chaine, a chaque changement de cle DH du pair.
async function drKdfRK(rkHex, dhBytes) {
  const out = await drHkdf(fromHex(rkHex), dhBytes, 'SkyLoop-DR-root', 64);
  return [toHex(out.slice(0, 32)), toHex(out.slice(32, 64))];
}

// Cliquet symetrique : la cle de chaine avance d'un cran, la cle de message en est derivee.
// Deux constantes distinctes (0x01 / 0x02) => connaitre la cle d'un message ne donne pas la suite.
async function drKdfCK(ckHex) {
  const ck = fromHex(ckHex);
  const mk = await drHmac1(ck, 0x01), nck = await drHmac1(ck, 0x02);
  return [toHex(nck), mk];
}

/* --- Chiffrement authentifie, en-tete inclus dans les donnees authentifiees --- */

async function drEncBytes(mk, plaintext, adStr) {
  const okm = await drHkdf(new Uint8Array(32), mk, 'SkyLoop-DR-msg', 32);
  const key = await drSub.importKey('raw', okm, { name: 'AES-GCM' }, false, ['encrypt']);
  const iv = crypto.getRandomValues(new Uint8Array(12));
  // additionalData = l'en-tete {dh,pn,n} : il n'est pas chiffre, mais il est AUTHENTIFIE.
  // Le modifier en transit fait echouer le dechiffrement chez le destinataire.
  const ct = new Uint8Array(await drSub.encrypt(
    { name: 'AES-GCM', iv, additionalData: te.encode(adStr) }, key, te.encode(plaintext)));
  return { ivHex: toHex(iv), ctHex: toHex(ct) };
}

async function drDecBytes(mk, ivHex, ctHex, adStr) {
  const okm = await drHkdf(new Uint8Array(32), mk, 'SkyLoop-DR-msg', 32);
  const key = await drSub.importKey('raw', okm, { name: 'AES-GCM' }, false, ['decrypt']);
  return td.decode(new Uint8Array(await drSub.decrypt(
    { name: 'AES-GCM', iv: fromHex(ivHex), additionalData: te.encode(adStr) }, key, fromHex(ctHex))));
}

/* --- Etat et transitions --- */

// Alice (celui qui cree le canal) amorce avec la cle publique de Bob.
async function drInitAlice(skHex, bobPubHex) {
  const dhs = await drGen();
  const [rk, cks] = await drKdfRK(skHex, await drDH(dhs.privHex, bobPubHex));
  return { dhsPriv: dhs.privHex, dhsPub: dhs.pubHex, dhr: bobPubHex, rk, cks, ckr: null, ns: 0, nr: 0, pn: 0, skip: {} };
}

// Bob attend le premier message : il n'a pas encore de chaine d'envoi (cks:null), c'est voulu.
function drInitBob(skHex, ownPrivHex, ownPubHex) {
  return { dhsPriv: ownPrivHex, dhsPub: ownPubHex, dhr: null, rk: skHex, cks: null, ckr: null, ns: 0, nr: 0, pn: 0, skip: {} };
}

async function drEncrypt(st, plaintext) {
  if (!st.cks) throw new Error("DR: chaîne d'envoi absente (attendre le 1er message du pair)");
  const [nck, mk] = await drKdfCK(st.cks);
  st.cks = nck;
  const header = { dh: st.dhsPub, pn: st.pn, n: st.ns };
  st.ns++;
  const { ivHex, ctHex } = await drEncBytes(mk, plaintext, JSON.stringify(header));
  return { header, ivHex, ctHex };
}

// Messages sautes : on derive et on MET DE COTE leurs cles, pour pouvoir les lire s'ils arrivent
// en retard. Plafonne a DR_MAXSKIP, sinon un en-tete forge a n=10^9 ferait tourner la boucle a l'infini.
async function drSkipKeys(st, until) {
  if (st.nr + DR_MAXSKIP < until) throw new Error('DR: trop de messages sautés');
  if (st.ckr) {
    while (st.nr < until) {
      const [nck, mk] = await drKdfCK(st.ckr);
      st.ckr = nck;
      st.skip[st.dhr + '|' + st.nr] = toHex(mk);
      st.nr++;
    }
  }
}

// Le cliquet DH : nouvelle cle du pair => on regenere TOUT, secret racine compris, dans les deux sens.
// C'est ici que se joue l'auto-guerison apres compromission.
async function drStep(st, header) {
  st.pn = st.ns; st.ns = 0; st.nr = 0; st.dhr = header.dh;
  let [rk, ckr] = await drKdfRK(st.rk, await drDH(st.dhsPriv, st.dhr));
  st.rk = rk; st.ckr = ckr;
  const dhs = await drGen();
  st.dhsPriv = dhs.privHex; st.dhsPub = dhs.pubHex;
  let [rk2, cks] = await drKdfRK(st.rk, await drDH(st.dhsPriv, st.dhr));
  st.rk = rk2; st.cks = cks;
}

async function drDecrypt(st, header, ivHex, ctHex) {
  const ad = JSON.stringify(header);
  const sk = header.dh + '|' + header.n;
  if (st.skip[sk]) {                       // message en retard : sa cle avait ete mise de cote
    const mk = fromHex(st.skip[sk]);
    delete st.skip[sk];
    return drDecBytes(mk, ivHex, ctHex, ad);
  }
  if (!st.dhr || header.dh !== st.dhr) {   // le pair a change de cle DH => on avance le cliquet
    await drSkipKeys(st, header.pn);
    await drStep(st, header);
  }
  await drSkipKeys(st, header.n);
  const [nck, mk] = await drKdfCK(st.ckr);
  st.ckr = nck; st.nr++;
  return drDecBytes(mk, ivHex, ctHex, ad);
}

// Secret racine initial, derive du secret ECDH de la poignee de main.
async function drHandshake(sharedBytes) {
  return toHex(await drHkdf(new Uint8Array(32), sharedBytes, 'SkyLoop-DR-init', 32));
}

/* --- Format sur le fil : [2 octets de longueur d'en-tete][en-tete JSON][chiffre] --- */

function drPack(header, ctHex) {
  const h = te.encode(JSON.stringify(header));
  const pre = new Uint8Array([(h.length >> 8) & 255, h.length & 255]);
  return toHex(drCat(pre, h, fromHex(ctHex)));
}
function drUnpack(bodyHex) {
  const b = fromHex(bodyHex);
  const len = (b[0] << 8) | b[1];
  const header = JSON.parse(td.decode(b.slice(2, 2 + len)));
  return { header, ctHex: toHex(b.slice(2 + len)) };
}
