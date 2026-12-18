'use strict';
(()=>{
 const el=id=>document.getElementById(id), action=el('go'), out=el('out'), msg=el('msg');
 const local=location.hostname==='localhost', buttons=['1　创建测试凭据','2　验证并加密','3　再次验证并解密','4　请在系统弹窗点取消'];
 const send=state=>{out.textContent=state;if(local)dispatchEvent(new CustomEvent('prf-check',{detail:state}))};
 if(local)el('guide').textContent='在系统弹窗选择这台 Windows 设备和 Windows Hello，用 Windows PIN 解锁。不要选择手机或浏览器同步服务。前三步允许，最后一步取消。';
 if(!isSecureContext||!window.PublicKeyCredential||!crypto.subtle){action.textContent='不可用';send('NO_WEBAUTHN');return}
 const rnd=(n=32)=>crypto.getRandomValues(new Uint8Array(n));
 const salt=rnd(),other=rnd(),iv=rnd(12),enc=new TextEncoder();
 let id,step=0,ct,digest,provider='unknown',createFlag='unknown';
 function ready(){action.textContent=buttons[step];action.disabled=false}
 function result(code){send([code,'step='+Math.min(4,step+1),'provider='+provider,'createPRF='+createFlag].join(' | '))}
 async function authenticate(){
  const credential=await navigator.credentials.get({publicKey:{challenge:rnd(),timeout:90000,userVerification:'required',
    allowCredentials:[{id,type:'public-key',transports:['internal']}],extensions:{prf:{eval:{first:salt,second:other}}}}});
  if(!credential||!(new Uint8Array(credential.response.authenticatorData)[32]&4))throw Error('NO_UV');
  return credential;
 }
 ready();
 action.onclick=async()=>{
  action.disabled=true; msg.textContent=step===3?'本次请取消验证。':'请在系统窗口操作。';
  try{
   if(step===0){
    const c=await navigator.credentials.create({publicKey:{rp:{name:'PRF Demo'},user:{name:'PRF Demo',displayName:'PRF Demo',id:rnd()},
     challenge:rnd(),timeout:90000,attestation:'none',pubKeyCredParams:[{type:'public-key',alg:-7},{type:'public-key',alg:-257}],
     authenticatorSelection:{authenticatorAttachment:'platform',residentKey:'preferred',userVerification:'required'},extensions:{prf:{}}}});
    id=c.rawId;provider=c.authenticatorAttachment==='platform'?'platform':'unknown';
    createFlag=String(c.getClientExtensionResults().prf?.enabled??'not-returned');
   }else if(step<3){
    const c=await authenticate(),v=c.getClientExtensionResults().prf?.results;
    if(!v?.first||v.first.byteLength!==32)throw Error('NO_PRF');
    const a=new Uint8Array(v.first),b=v.second?new Uint8Array(v.second):null;
    try{
     if(!b||b.length!==32||b.every((x,i)=>x===a[i]))throw Error('SECOND_INPUT_FAIL');
     const h=new Uint8Array(await crypto.subtle.digest('SHA-256',a));
     const key=await crypto.subtle.importKey('raw',a,'AES-GCM',false,['encrypt','decrypt']);
     if(step===1){digest=h;ct=await crypto.subtle.encrypt({name:'AES-GCM',iv},key,enc.encode('offline check'))}
     else{
      if(!h.every((x,i)=>x===digest[i]))throw Error('UNSTABLE');
      const plain=await crypto.subtle.decrypt({name:'AES-GCM',iv},key,ct);
      if(new TextDecoder().decode(plain)!=='offline check')throw Error('DECRYPT_FAIL');
      digest=null;ct=null;
     }
    }finally{a.fill(0);b?.fill(0)}
   }else{
    await authenticate(); result('PRF_OK_CANCEL_PENDING');msg.textContent='本次验证获准了。请再点一次并在系统窗口取消。';ready();return
   }
   const li=el('steps').children[step];li.dataset.done='';li.append('　通过');
   result(step===2?'PRF_OK_CANCEL_PENDING':'STEP_OK');step++;msg.textContent=step===3?'重复解密成功。最后一步请选择取消。':'已通过，请继续。';ready();
  }catch(e){
   if(step===3&&['NotAllowedError','AbortError'].includes(e.name)){
    id=null;const li=el('steps').children[3];li.dataset.done='';li.append('　验证未获准');
    result('PRF_OK_CANCEL_BLOCKED');action.textContent='已结束';msg.textContent='如刚才主动取消且未解锁，请反馈下方结果。';return
   }
   const code=['NO_UV','NO_PRF','SECOND_INPUT_FAIL','UNSTABLE','DECRYPT_FAIL'].includes(e.message)?e.message:(['NotAllowedError','NotSupportedError','SecurityError','AbortError','InvalidStateError','OperationError'].includes(e.name)?e.name:'ERROR');
   result(code);msg.textContent='本步未通过。若误取消可重试，请勿重复创建凭据。';ready()
  }
 };
})();
