
const algo = document.getElementById('algo');
const seed = document.getElementById('seed');
const input = document.getElementById('input');
const output = document.getElementById('output');
const run = document.getElementById('run');
const runDecrypt = document.getElementById('run-decrypt');
const clear = document.getElementById('clear');
const termtext = document.getElementById('termtext');

function LCG(s,a=6364136223846793005n,c=1442695040888963407n,m=1n<<48n){
  let st = BigInt(s||Date.now()) & ((1n<<64n)-1n);
  return {
    next(){ st=(a*st + c) % m; if(st<0) st += m; return st; },
    nextInt(bound){ return Number(this.next() % BigInt(bound)); },
    nextByte(){ return Number(this.next() & 0xFFn); },
    nextBytes(len){ const arr = new Uint8Array(len); for(let i=0;i<len;i++) arr[i]=this.nextByte(); return arr; },
    nextBigIntLessThan(upper){
      const bits = upper.toString(2).length;
      let candidate;
      do{
        const bytes = Math.ceil(bits/8);
        let hex='';
        for(let i=0;i<bytes;i++){ hex += this.nextByte().toString(16).padStart(2,'0'); }
        candidate = BigInt('0x'+hex);
      }while(candidate<=0n || candidate>=upper);
      return candidate;
    }
  };
}

function caesarEnc(t,sh){ return Array.from(t).map(ch=>{ if(ch>='A'&&ch<='Z') return String.fromCharCode((ch.charCodeAt(0)-65+sh)%26+65); if(ch>='a'&&ch<='z') return String.fromCharCode((ch.charCodeAt(0)-97+sh)%26+97); return ch; }).join(''); }
function caesarDec(t,sh){ return caesarEnc(t,(26-sh)%26); }

function rc4(keyBytes,dataBytes){
  const S = new Array(256);
  for(let i=0;i<256;i++) S[i]=i;
  let j=0;
  for(let i=0;i<256;i++){ j=(j+S[i]+keyBytes[i%keyBytes.length])&0xFF; [S[i],S[j]]=[S[j],S[i]]; }
  const out = new Uint8Array(dataBytes.length);
  let i=0; j=0;
  for(let k=0;k<dataBytes.length;k++){ i=(i+1)&0xFF; j=(j+S[i])&0xFF; [S[i],S[j]]=[S[j],S[i]]; const K=S[(S[i]+S[j])&0xFF]; out[k]=dataBytes[k]^K; }
  return out;
}

function xorBlock(data,key){ const out=new Uint8Array(data.length); for(let i=0;i<data.length;i++) out[i]=data[i]^key[i%key.length]; return out; }

function modPow(base,exp,mod){ let result=1n; let b=base%mod; let e=exp; while(e>0n){ if(e&1n) result=(result*b)%mod; e >>= 1n; b=(b*b)%mod; } return result; }
function egcd(a,b){ if(b===0n) return {g:a,x:1n,y:0n}; const r=egcd(b,a%b); return {g:r.g,x:r.y,y:r.x-(a/b)*r.y}; }
function modInverse(a,m){ const r=egcd(a,m); if(r.g!==1n) throw new Error('no inverse'); return (r.x % m + m) % m; }
function isProbablyPrime(n,k=5){ if(n<2n) return false; const small=[2n,3n,5n,7n,11n,13n,17n,19n,23n,29n]; for(const p of small) if(n===p) return true; else if(n%p===0n) return false; let d=n-1n; let s=0n; while(d%2n===0n){ d/=2n; s++; } for(let i=0;i<k;i++){ const a=2n+BigInt(Math.floor(Math.random()*(Number(n-3n)))); let x=modPow(a,d,n); if(x===1n||x===n-1n) continue; let cont=false; for(let r=1n;r<s;r++){ x=(x*x)%n; if(x===n-1n){ cont=true; break; } } if(cont) continue; return false; } return true; }
function findPrimeFromLCG(lcg,bits){
  const bytes = Math.ceil(bits/8);
  while(true){
    let hex='';
    for(let i=0;i<bytes;i++) hex += lcg.nextByte().toString(16).padStart(2,'0');
    let p = BigInt('0x'+hex) | (1n<<(BigInt(bits)-1n)) | 1n;
    if(isProbablyPrime(p,8)) return p;
  }
}
function rsaGenerate(lcg,bits=256){
  const p=findPrimeFromLCG(lcg,bits/2); const q=findPrimeFromLCG(lcg,bits/2); const n=p*q; const phi=(p-1n)*(q-1n); let d; for(let i=0;i<10000;i++){ const cand=lcg.nextBigIntLessThan(phi); if(cand>1n && egcd(cand,phi).g===1n){ d=cand; break; } } const e=modInverse(d,phi); return {n,e,d}; }

async function hmacSha1(keyBytes,dataBytes){ const key=await crypto.subtle.importKey('raw', keyBytes, {name:'HMAC', hash:'SHA-1'}, false, ['sign']); const sig=await crypto.subtle.sign('HMAC', key, dataBytes); return new Uint8Array(sig); }

run.addEventListener('click', async ()=>{
  output.value='';
  try{
    const alg = algo.value;
    const m = input.value || '';
    const l = LCG(seed.value || Date.now());
    if(alg==='caesar'){ const sh=l.nextInt(26); output.value = caesarEnc(m,sh); termtext.textContent+='\n> Caesar shift='+sh; }
    else if(alg==='rc4'){ const key=l.nextBytes(16); const cb = rc4(Array.from(key), new TextEncoder().encode(m)); output.value = btoa(String.fromCharCode(...cb)); termtext.textContent+='\n> RC4 produced'; }
    else if(alg==='ecb'){ const key=l.nextBytes(16); const pb=new TextEncoder().encode(m); const block=16; const pad=(block-(pb.length%block))%block; const padded=new Uint8Array(pb.length+pad); padded.set(pb); for(let i=pb.length;i<padded.length;i++) padded[i]=0; const out=new Uint8Array(padded.length); for(let i=0;i<padded.length;i+=block){ out.set(xorBlock(padded.slice(i,i+block), key), i); } output.value = btoa(String.fromCharCode(...out)); termtext.textContent+='\n> ECB XOR'; }
    else if(alg==='cfb'){ const key=l.nextBytes(16); const iv=l.nextBytes(16); const pb=new TextEncoder().encode(m); const out=new Uint8Array(pb.length); for(let i=0;i<pb.length;i++){ const ks = l.nextByte(); out[i]=pb[i]^ks; } const combined = new Uint8Array(iv.length + out.length); combined.set(iv,0); combined.set(out, iv.length); output.value = btoa(String.fromCharCode(...combined)); termtext.textContent+='\n> CFB (IV prepended)'; }
    else if(alg==='ctr'){ const key=l.nextBytes(16); const counterStart=l.next(); const pb=new TextEncoder().encode(m); const out=new Uint8Array(pb.length); for(let i=0;i<pb.length;i++){ const ks = Number((counterStart + BigInt(i)) & 0xFFn); out[i]=pb[i]^ks; } const cs=[]; let tmp=counterStart; for(let k=7;k>=0;k--){ cs[k]=Number(tmp & 0xFFn); tmp = tmp >> 8n; } const combined=new Uint8Array(cs.length + out.length); for(let i=0;i<cs.length;i++) combined[i]=cs[i]; combined.set(out, cs.length); output.value=btoa(String.fromCharCode(...combined)); termtext.textContent+='\n> CTR (counter prepended)'; }
    else if(alg==='mac'){ if(!seed.value || seed.value.trim()===''){ output.value='Error: seed required for MAC'; return; } const macLcg=LCG(seed.value); const key=macLcg.nextBytes(16); const sig=await hmacSha1(new Uint8Array(key), new TextEncoder().encode(m)); output.value = Array.from(sig).map(b=>b.toString(16).padStart(2,'0')).join(''); termtext.textContent+='\n> MAC produced'; }
    else if(alg==='sha1'){ const hash=await crypto.subtle.digest('SHA-1', new TextEncoder().encode(m)); output.value = Array.from(new Uint8Array(hash)).map(b=>b.toString(16).padStart(2,'0')).join(''); termtext.textContent+='\n> SHA-1 computed'; }
    else if(alg==='rsa'){
      try{
        if(!window.__rsa_private_key){ output.value='Error: No private key available. Encrypt first in this session.'; return; }
        const ct = Uint8Array.from(atob(t), c=>c.charCodeAt(0));
        const pt = await window.crypto.subtle.decrypt({name:'RSA-OAEP'}, window.__rsa_private_key, ct);
        output.value = new TextDecoder().decode(new Uint8Array(pt));
        termtext.textContent+='\n> RSA decrypted (WebCrypto)';
      }catch(e){
        output.value='Error: '+e.message;
        termtext.textContent+='\n> RSA decrypt error: '+e.message;
      }
    }
  }catch(err){ output.value='Error: '+err.message; termtext.textContent+='\n> Error: '+err.message; }
});

runDecrypt.addEventListener('click', async ()=>{
  output.value='';
  try{
    const alg = algo.value;
    const t = input.value || '';
    const l = LCG(seed.value || Date.now());
    if(alg==='caesar'){ const sh=l.nextInt(26); output.value = caesarDec(t,sh); termtext.textContent+='\n> Caesar decrypted shift='+sh; }
    else if(alg==='rc4'){ const key=l.nextBytes(16); const cb=Uint8Array.from(atob(t), c=>c.charCodeAt(0)); const pb=rc4(Array.from(key),cb); output.value=new TextDecoder().decode(pb); termtext.textContent+='\n> RC4 decrypted'; }
    else if(alg==='ecb'){ const key=l.nextBytes(16); const cb=Uint8Array.from(atob(t), c=>c.charCodeAt(0)); const out=new Uint8Array(cb.length); for(let i=0;i<cb.length;i+=16){ out.set(xorBlock(cb.slice(i,i+16), key), i); } output.value=new TextDecoder().decode(out).replace(/\\0+$/,''); termtext.textContent+='\n> ECB decrypted'; }
    else if(alg==='cfb'){ const key=l.nextBytes(16); const cb=Uint8Array.from(atob(t), c=>c.charCodeAt(0)); if(cb.length<16){ output.value='Error: ciphertext too short'; return; } const recvIv = cb.slice(0,16); // consume IV bytes to align LCG
    l.nextBytes(16); const cipher = cb.slice(16); const out=new Uint8Array(cipher.length); for(let i=0;i<cipher.length;i++){ const ks=l.nextByte(); out[i]=cipher[i]^ks; } output.value=new TextDecoder().decode(out); termtext.textContent+='\n> CFB decrypted'; }
    else if(alg==='ctr'){ const key=l.nextBytes(16); const cb=Uint8Array.from(atob(t), c=>c.charCodeAt(0)); if(cb.length<8){ output.value='Error: ciphertext too short'; return; } let start=0n; for(let i=0;i<8;i++){ start=(start<<8n) + BigInt(cb[i]); } const cipher = cb.slice(8); const out=new Uint8Array(cipher.length); for(let i=0;i<cipher.length;i++){ const ks=Number((start + BigInt(i)) & 0xFFn); out[i]=cipher[i]^ks; } output.value=new TextDecoder().decode(out); termtext.textContent+='\n> CTR decrypted'; }
    else if(alg==='mac'){ if(!seed.value || seed.value.trim()===''){ output.value='Error: seed required for MAC verification'; return; } const macLcg=LCG(seed.value); const key=macLcg.nextBytes(16); const expected = output.value.trim().toLowerCase(); const recomputed = Array.from(await hmacSha1(new Uint8Array(key), new TextEncoder().encode(t))).map(b=>b.toString(16).padStart(2,'0')).join(''); output.value = (recomputed===expected)? 'MATCH' : 'NOT MATCH'; termtext.textContent+='\n> MAC verified'; }
    else if(alg==='sha1'){ output.value='SHA-1 is one-way. Use Verify.'; termtext.textContent+='\n> SHA-1 verify hint'; }
    else if(alg==='rsa'){ const rsa=rsaGenerate(l,256); const c = Uint8Array.from(atob(t), c2=>c2.charCodeAt(0)); let hex=''; for(const b of c) hex+=b.toString(16).padStart(2,'0'); const bi = BigInt('0x'+hex); const m = modPow(bi, rsa.d, rsa.n); let mh = m.toString(16); if(mh.length%2) mh='0'+mh; const bytes = mh.match(/../g).map(hh=>parseInt(hh,16)); output.value=new TextDecoder().decode(new Uint8Array(bytes)); termtext.textContent+='\n> RSA decrypted'; }
  }catch(err){ output.value='Error: '+err.message; termtext.textContent+='\n> Error: '+err.message; }
});

clear.addEventListener('click', ()=>{ input.value=''; output.value=''; termtext.textContent+='\\n> Cleared'; });
