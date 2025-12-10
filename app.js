
const algo = document.getElementById('algo');
const seed = document.getElementById('seed');
const input = document.getElementById('input');
const output = document.getElementById('output');
const run = document.getElementById('run');
const runDecrypt = document.getElementById('run-decrypt');
const clear = document.getElementById('clear');
const verifyBtn = document.getElementById('verify');

function LCG(s){
  let a=1664525, c=1013904223;
  let state = Number(s||Date.now())>>>0;
  return {
    next(){ state = (a*state + c) >>> 0; return state; },
    nextByte(){ return this.next() & 0xFF; },
    nextBytes(n){ const b = new Uint8Array(n); for(let i=0;i<n;i++) b[i]=this.nextByte(); return b; },
    nextInt(bound){ return this.next() % bound; }
  }
}

function caesarEnc(t,sh){
  return t.split('').map(ch=>{
    if(ch>='a' && ch<='z') return String.fromCharCode((ch.charCodeAt(0)-97+sh)%26+97);
    if(ch>='A' && ch<='Z') return String.fromCharCode((ch.charCodeAt(0)-65+sh)%26+65);
    return ch;
  }).join('');
}
function caesarDec(t,sh){ return caesarEnc(t,(26-sh)%26); }

function buildPlayfairMatrix(key){
  key = (key||'KEY').toUpperCase().replace(/[^A-Z]/g,'').replace(/J/g,'I');
  const seen = {}; const table=[];
  for(const ch of (key + 'ABCDEFGHIJKLMNOPQRSTUVWXYZ')){
    if(ch==='J') continue;
    if(!seen[ch]){ seen[ch]=1; table.push(ch); }
    if(table.length===25) break;
  }
  const matrix=[]; for(let r=0;r<5;r++) matrix.push(table.slice(r*5,r*5+5));
  const pos={}; for(let r=0;r<5;r++) for(let c=0;c<5;c++) pos[matrix[r][c]]=[r,c];
  return {matrix,pos};
}
function preparePlayfairPairs(text){
  text = (text||'').toUpperCase().replace(/[^A-Z]/g,'').replace(/J/g,'I');
  const pairs=[]; let i=0;
  while(i<text.length){
    const a=text[i];
    let b=(i+1<text.length)?text[i+1]:'X';
    if(a===b){ b='X'; i+=1; } else i+=2;
    pairs.push([a,b]);
  }
  return pairs;
}
function playfairEncrypt(text,key){
  if(!text) return '';
  const {matrix,pos}=buildPlayfairMatrix(key);
  const pairs=preparePlayfairPairs(text);
  let out='';
  for(const [a,b] of pairs){
    const [ar,ac]=pos[a], [br,bc]=pos[b];
    if(ar===br){ out+=matrix[ar][(ac+1)%5]+matrix[br][(bc+1)%5]; }
    else if(ac===bc){ out+=matrix[(ar+1)%5][ac]+matrix[(br+1)%5][bc]; }
    else { out+=matrix[ar][bc]+matrix[br][ac]; }
  }
  return out;
}
function playfairDecrypt(text,key){
  if(!text) return '';
  const {matrix,pos}=buildPlayfairMatrix(key);
  let out='';
  for(let i=0;i<text.length;i+=2){
    const a=text[i], b=text[i+1]||'X';
    const [ar,ac]=pos[a], [br,bc]=pos[b];
    if(ar===br){ out+=matrix[ar][(ac+4)%5]+matrix[br][(bc+4)%5]; }
    else if(ac===bc){ out+=matrix[(ar+4)%5][ac]+matrix[(br+4)%5][bc]; }
    else { out+=matrix[ar][bc]+matrix[br][ac]; }
  }
  return out;
}

function columnarEncrypt(text, key){
  const k = (key||'3').toString();
  const cols = k.length;
  const rows = Math.ceil(text.length/cols);
  const mat = Array.from({length:rows},(_,r)=>Array.from({length:cols},(_,c)=> text[r*cols+c]||''));
  const order = k.split('').map((ch,i)=>[ch,i]).sort((a,b)=>a[0]-b[0]).map(x=>x[1]);
  let out='';
  for(const c of order) for(let r=0;r<rows;r++) out += mat[r][c]||'';
  return out;
}
function columnarDecrypt(text,key){
  const k=(key||'3').toString();
  const cols=k.length;
  const rows=Math.ceil(text.length/cols);
  const mat=Array.from({length:rows},()=>Array(cols).fill(''));
  const order = k.split('').map((ch,i)=>[ch,i]).sort((a,b)=>a[0]-b[0]).map(x=>x[1]);
  let idx=0;
  for(const c of order) for(let r=0;r<rows;r++) if(idx<text.length) mat[r][c]=text[idx++];
  let out='';
  for(let r=0;r<rows;r++) for(let c=0;c<cols;c++) out+=mat[r][c]||'';
  return out;
}

function rc4(key, data){
  const S = new Uint8Array(256);
  for(let i=0;i<256;i++) S[i]=i;
  let j=0;
  for(let i=0;i<256;i++){ j=(j+S[i]+key[i%key.length])&255; [S[i],S[j]]=[S[j],S[i]]; }
  let i=0; j=0;
  const out = new Uint8Array(data.length);
  for(let n=0;n<data.length;n++){ i=(i+1)&255; j=(j+S[i])&255; [S[i],S[j]]=[S[j],S[i]]; const K=S[(S[i]+S[j])&255]; out[n]=data[n]^K; }
  return out;
}

async function hmacSha1(keyBytes, msgBytes){
  const key = await crypto.subtle.importKey('raw', keyBytes, {name:'HMAC', hash:'SHA-1'}, false, ['sign','verify']);
  const sig = await crypto.subtle.sign('HMAC', key, msgBytes);
  return new Uint8Array(sig);
}

function toB64(arr){ return btoa(String.fromCharCode(...arr)); }
function fromB64(s){ return Uint8Array.from(atob(s),c=>c.charCodeAt(0)); }

async function aesCtrEncrypt(keyBytes, ivBytes, data){
  const k = await crypto.subtle.importKey('raw', keyBytes, {name:'AES-CTR'}, false, ['encrypt','decrypt']);
  const ct = await crypto.subtle.encrypt({name:'AES-CTR', counter:ivBytes, length:64}, k, data);
  return new Uint8Array(ct);
}
async function aesCtrDecrypt(keyBytes, ivBytes, data){
  const k = await crypto.subtle.importKey('raw', keyBytes, {name:'AES-CTR'}, false, ['encrypt','decrypt']);
  const pt = await crypto.subtle.decrypt({name:'AES-CTR', counter:ivBytes, length:64}, k, data);
  return new Uint8Array(pt);
}

async function rsaGenerateAndEncrypt(lcg, plaintext){
  const kp = await crypto.subtle.generateKey({name:'RSA-OAEP', modulusLength:1024, publicExponent:new Uint8Array([1,0,1]), hash:'SHA-256'}, true, ['encrypt','decrypt']);
  const enc = new TextEncoder().encode(plaintext);
  const ct = await crypto.subtle.encrypt({name:'RSA-OAEP'}, kp.publicKey, enc);
  try{ const jwk = await crypto.subtle.exportKey('jwk', kp.privateKey); sessionStorage.setItem('rsa_priv_jwk', JSON.stringify(jwk)); }catch(e){}
  window.__rsa_private_key = kp.privateKey;
  return toB64(new Uint8Array(ct));
}
async function rsaDecryptFromB64(b64){
  let priv = window.__rsa_private_key;
  if(!priv){
    const jwkStr = sessionStorage.getItem('rsa_priv_jwk');
    if(jwkStr) priv = await crypto.subtle.importKey('jwk', JSON.parse(jwkStr), {name:'RSA-OAEP', hash:'SHA-256'}, true, ['decrypt']);
  }
  if(!priv) throw new Error('No private key available. Encrypt first in this session.');
  const ct = fromB64(b64);
  const pt = await crypto.subtle.decrypt({name:'RSA-OAEP'}, priv, ct);
  return new TextDecoder().decode(pt);
}

run.addEventListener('click', async ()=>{
  output.value='';
  termtext.textContent+='\\n> Running';
  try{
    const a = algo.value;
    const l = LCG(seed.value);
    const m = input.value || '';
    if(a==='caesar'){ const sh = l.nextInt(26); output.value = caesarEnc(m,sh); termtext.textContent+='\\n> Caesar encrypted shift='+sh; }
    else if(a==='playfair'){ output.value = playfairEncrypt(m, seed.value||'KEY'); termtext.textContent+='\\n> Playfair encrypted'; }
    else if(a==='columnar'){ output.value = columnarEncrypt(m, seed.value||'3'); termtext.textContent+='\\n> Columnar encrypted'; }
    else if(a==='rc4'){ const key = LCG(seed.value).nextBytes(16); const ct = rc4(key, new TextEncoder().encode(m)); output.value = toB64(ct); termtext.textContent+='\\n> RC4 encrypted'; }
    else if(a==='ecb'){ const key = LCG(seed.value).nextBytes(16); const iv = LCG(seed.value).nextBytes(16); const ct = await aesCtrEncrypt(key, iv, new TextEncoder().encode(m)); output.value = toB64(iv) + ':' + toB64(ct); termtext.textContent+='\\n> ECB(enforced as CTR) encrypted'; }
    else if(a==='cfb'){ const key = LCG(seed.value).nextBytes(16); const iv = LCG(seed.value).nextBytes(16); const ct = await aesCtrEncrypt(key, iv, new TextEncoder().encode(m)); output.value = toB64(iv)+':'+toB64(ct); termtext.textContent+='\\n> CFB(enforced as CTR) encrypted'; }
    else if(a==='ctr'){ const key = LCG(seed.value).nextBytes(16); const iv = LCG(seed.value).nextBytes(16); const ct = await aesCtrEncrypt(key, iv, new TextEncoder().encode(m)); output.value = toB64(iv)+':'+toB64(ct); termtext.textContent+='\\n> CTR encrypted'; }
    else if(a==='mac'){ const key = LCG(seed.value).nextBytes(16); const sig = await hmacSha1(key, new TextEncoder().encode(m)); output.value = toB64(sig); termtext.textContent+='\\n> MAC signed'; }
    else if(a==='sha1'){ const h = await crypto.subtle.digest('SHA-1', new TextEncoder().encode(m)); output.value = Array.from(new Uint8Array(h)).map(b=>b.toString(16).padStart(2,'0')).join(''); termtext.textContent+='\\n> SHA-1 computed'; }
    else if(a==='rsa'){ const b64 = await rsaGenerateAndEncrypt(l, m); output.value = b64; termtext.textContent+='\\n> RSA encrypted'; }
  }catch(err){ output.value='Error: '+err.message; termtext.textContent+='\\n> Error: '+err.message; }
});

runDecrypt.addEventListener('click', async ()=>{
  output.value='';
  termtext.textContent+='\\n> Running Decrypt';
  try{
    const alg = algo.value;
    const l = LCG(seed.value);
    const t = input.value || '';
    if(alg==='caesar'){ const sh = l.nextInt(26); output.value = caesarDec(t,sh); termtext.textContent+='\\n> Caesar decrypted shift='+sh; }
    else if(alg==='playfair'){ output.value = playfairDecrypt(t, seed.value||'KEY'); termtext.textContent+='\\n> Playfair decrypted'; }
    else if(alg==='columnar'){ output.value = columnarDecrypt(t, seed.value||'3'); termtext.textContent+='\\n> Columnar decrypted'; }
    else if(alg==='rc4'){ const key = LCG(seed.value).nextBytes(16); const pt = rc4(key, fromB64(t)); output.value = new TextDecoder().decode(pt); termtext.textContent+='\\n> RC4 decrypted'; }
    else if(alg==='ecb' || alg==='cfb' || alg==='ctr'){ const parts = t.split(':'); const iv = fromB64(parts[0]); const ct = fromB64(parts[1]); const key = LCG(seed.value).nextBytes(16); const pt = await aesCtrDecrypt(key, iv, ct); output.value = new TextDecoder().decode(pt); termtext.textContent+='\\n> AES CTR decrypted'; }
    else if(alg==='mac'){ const key = LCG(seed.value).nextBytes(16); const recomputed = await hmacSha1(key, new TextEncoder().encode(t)); const inSig = fromB64(input.value); const match = toB64(recomputed)===toB64(inSig); output.value = match? 'MATCH' : 'NOT MATCH'; termtext.textContent+='\\n> MAC verified'; }
    else if(alg==='sha1'){ output.value='SHA-1 is one-way. Use Verify.'; termtext.textContent+='\\n> SHA-1 verify hint'; }
    else if(alg==='rsa'){ output.value = await rsaDecryptFromB64(t); termtext.textContent+='\\n> RSA decrypted'; }
  }catch(err){ output.value='Error: '+err.message; termtext.textContent+='\\n> Error: '+err.message; }
});

clear.addEventListener('click', ()=>{ input.value=''; output.value=''; termtext.textContent+='\\n> Cleared'; });
