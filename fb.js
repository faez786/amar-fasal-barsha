// তথ্য ডিভাইসেই এনক্রিপ্ট হয়; Firebase-এ শুধু অপাঠ্য লেখা জমা থাকে
let fbUser=null,fbErr='',fbRef=null,fbReady=false;
const fbOn=!!(window.firebase&&window.FBCFG);
if(fbOn)firebase.initializeApp(window.FBCFG);

const b64=a=>{let s='';new Uint8Array(a).forEach(c=>s+=String.fromCharCode(c));return btoa(s)};
const unb=s=>Uint8Array.from(atob(s),c=>c.charCodeAt(0));
async function derive(pw){
 const base=await crypto.subtle.importKey('raw',new TextEncoder().encode(pw),'PBKDF2',false,['deriveBits']);
 return b64(await crypto.subtle.deriveBits({name:'PBKDF2',hash:'SHA-256',salt:new TextEncoder().encode(fbUser.uid),iterations:600000},base,256));
}
const aes=raw=>crypto.subtle.importKey('raw',unb(raw),'AES-GCM',false,['encrypt','decrypt']);
async function enc(k,t){
 const iv=crypto.getRandomValues(new Uint8Array(12));
 return b64(iv)+'.'+b64(await crypto.subtle.encrypt({name:'AES-GCM',iv},k,new TextEncoder().encode(t)));
}
async function dec(k,t){
 const [iv,d]=t.split('.');
 return new TextDecoder().decode(await crypto.subtle.decrypt({name:'AES-GCM',iv:unb(iv)},k,unb(d)));
}
function lock(msg){localStorage.removeItem('flckey');CL=null;pulled=false;fbReady=false;syncSt='বন্ধ';fbErr=msg||'';soft()}

function vault(ref,k){
 const open=async sn=>{
  const d=sn.exists?sn.data():null;
  const out=d&&{ts:d.ts,json:await dec(k,d.e)};
  return {exists:!!d,metadata:sn.metadata,data:()=>out};
 };
 return {doc:n=>{const r=ref.doc(n);return {
  get:async()=>open(await r.get()),
  set:async v=>r.set({ts:v.ts,e:await enc(k,v.json)}),
  onSnapshot:(cb,er)=>r.onSnapshot(sn=>open(sn).then(cb).catch(()=>lock('<br>পাসওয়ার্ড বদলেছে, আবার দিন।')),er)
 }}};
}
async function unlock(raw){
 const k=await aes(raw),chk=fbRef.doc('check'),sn=await chk.get({source:'server'});
 if(sn.exists)await dec(k,sn.data().e);
 else await chk.set({e:await enc(k,'ok')});
 localStorage.setItem('flckey',raw);
 CL=vault(fbRef,k);fbReady=true;fbErr='';
 await startSync();soft();
}
function resume(){
 const raw=localStorage.getItem('flckey');
 if(fbUser&&raw&&!fbReady)unlock(raw).catch(e=>{if(e.name==='OperationError')lock('<br>পাসওয়ার্ড আবার দিন।')});
}
function fbCard(){
 let body;
 if(!fbOn)body='সিঙ্ক এখনো চালু করা হয়নি, অথবা ইন্টারনেট নেই।';
 else if(!fbUser)body='নিজের Gmail দিয়ে লগইন করুন। তথ্য এনক্রিপ্ট হয়ে জমা হয়, তাই অ্যাপ-পরিচালকও পড়তে পারে না।<br><button data-fb="in">Google দিয়ে লগইন</button>';
 else if(!fbReady)body=`${fbUser.email}<br>সিঙ্ক-পাসওয়ার্ড দিন (কমপক্ষে ৮ অক্ষর, সব ডিভাইসে একই)। Gmail-এর পাসওয়ার্ড দেবেন না। ভুলে গেলে উদ্ধার করা যাবে না।<input id=fbpw type=password autocomplete=off><button data-fb="pw">চালু করুন</button> <button class=g data-fb="reset">পাসওয়ার্ড ভুলে গেছি</button> <button class=g data-fb="out">লগআউট</button>`;
 else body=`${fbUser.email}<br>স্বয়ংক্রিয় সিঙ্ক: <b>${syncSt}</b><br><button class=g data-fb="out">লগআউট</button>`;
 return `<div class=card><h2>Gmail সিঙ্ক</h2><div class=mu>${body} ${fbErr}</div></div>`;
}
if(fbOn){
 firebase.auth().onAuthStateChanged(u=>{
  fbUser=u;
  if(!u){soft();return}
  const old=localStorage.getItem('flcuid');
  localStorage.setItem('flcuid',u.uid);
  if(old&&old!==u.uid){localStorage.removeItem(K);localStorage.removeItem('flckey');location.reload();return}
  fbRef=firebase.firestore().collection('users').doc(u.uid).collection('sync');
  resume();soft();
 });
 addEventListener('online',resume);
 addEventListener('click',async e=>{
  const b=e.target.closest('[data-fb]');if(!b)return;
  const a=b.dataset.fb;fbErr='';
  try{
   if(a==='in')await firebase.auth().signInWithPopup(new firebase.auth.GoogleAuthProvider());
   if(a==='out'){localStorage.removeItem('flckey');await firebase.auth().signOut();location.reload()}
   if(a==='pw'){
    const pw=document.querySelector('#fbpw').value;
    if(pw.length<8)fbErr='<br>কমপক্ষে ৮ অক্ষর দিন।';else await unlock(await derive(pw));
   }
   if(a==='reset'&&confirm('অনলাইনের কপি মুছে যাবে; এই ডিভাইসের তথ্য থাকবে। মুছবেন?')){
    for(const d of (await fbRef.get({source:'server'})).docs)await d.ref.delete();
    fbErr='<br>মোছা হয়েছে। নতুন পাসওয়ার্ড দিন।';
   }
  }catch(x){fbErr='<br>'+(x.name==='OperationError'?'পাসওয়ার্ড ভুল।':'হয়নি: '+(x.code||x.message))}
  soft();
 });
}
