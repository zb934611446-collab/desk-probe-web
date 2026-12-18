'use strict';
(()=>{
 const b=document.getElementById('start'),out=document.getElementById('out'),tip=document.getElementById('tip');
 if(!isSecureContext||!window.PublicKeyCredential||!crypto.subtle){out.textContent='NO_WEBAUTHN';return}
 const bytes=n=>crypto.getRandomValues(new Uint8Array(n));
 const equal=(a,c)=>a.length===c.length&&a.every((x,i)=>x===c[i]);
 const salt=bytes(32),other=bytes(32),iv=bytes(12),plain=bytes(32);
 let hash,cipher,id,step=1,cap='unknown';
 if(typeof PublicKeyCredential.getClientCapabilities==='function')
   PublicKeyCredential.getClientCapabilities().then(v=>{cap=String(v['extension:prf']??'unknown')}).catch(()=>{});
 const show=code=>{out.textContent=code+' | step='+step+' | clientPRF='+cap};
 const next=()=>{
  b.textContent=['','1　用已有凭据加密','2　再次验证并解密','3　换输入并验证','4　请在系统弹窗取消'][step];
  b.disabled=false
 };
 function end(code,msg){
  show(code);tip.textContent=msg;hash=null;cipher=null;id=null;plain.fill(0);
  b.textContent='已结束';b.disabled=true
 }
 next();
 b.onclick=async()=>{
  b.disabled=true;tip.textContent=step===4?'这次请取消。':'仅选择本机 PRF Demo。';
  try{
   const req={challenge:bytes(32),userVerification:'required',timeout:75000,
    extensions:{prf:{eval:{first:step===3?other:salt}}}};
   if(id)req.allowCredentials=[{type:'public-key',id}];
   const c=await navigator.credentials.get({publicKey:req});
   if(!c||!(new Uint8Array(c.response.authenticatorData)[32]&4))return end('NO_UV','未完成系统验证。');
   if(c.authenticatorAttachment==='cross-platform')return end('NON_LOCAL','未选择本机凭据。');
   if(id&&!equal(new Uint8Array(id),new Uint8Array(c.rawId)))return end('DIFFERENT_ID','凭据不一致。');
   if(step===4){show('CANCEL_PENDING');tip.textContent='本次获准，请再点一次并取消。';next();return}
   const p=c.getClientExtensionResults().prf,v=p?.results?.first;
   if(!v||v.byteLength!==32)return end(!p?'NO_EXTENSION':!v?'NO_RESULT':'BAD_SIZE','系统验证已通过，未得到可用的加密材料。请停在这里。');
   const a=new Uint8Array(v);
   try{
    const h=new Uint8Array(await crypto.subtle.digest('SHA-256',a));
    if(step===3){
     if(equal(hash,h))return end('SAME_OUTPUT','更换输入后输出没有变化。');
     hash=null;cipher=null;plain.fill(0)
    }else{
     const k=await crypto.subtle.importKey('raw',a,'AES-GCM',false,['encrypt','decrypt']);
     if(step===1){id=c.rawId;hash=h;cipher=await crypto.subtle.encrypt({name:'AES-GCM',iv},k,plain)}
     else{
      if(!equal(hash,h))return end('UNSTABLE','相同输入未得到相同输出。');
      const check=new Uint8Array(await crypto.subtle.decrypt({name:'AES-GCM',iv},k,cipher));
      try{if(!equal(plain,check))return end('DECRYPT_FAIL','解密不一致。')}finally{check.fill(0)}
     }
    }
   }finally{a.fill(0)}
   show('STEP_OK');step++;tip.textContent=step===4?'通过。最后一步请在系统弹窗取消。':'通过，请继续。';next()
  }catch(e){
   if(step===4&&['NotAllowedError','AbortError'].includes(e.name))return end('SINGLE_OK_CANCEL_BLOCKED','如刚才主动取消，验证已结束。');
   const code=['NotAllowedError','NotSupportedError','SecurityError','AbortError','InvalidStateError','OperationError'].includes(e.name)?e.name:'ERROR';
   show(code);tip.textContent='本步未通过。若没有 PRF Demo 请停止。';next()
  }
 };
})();
