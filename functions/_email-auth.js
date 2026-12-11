import { hashPassword } from './_lib.js';
export function emailAddress(value) {
  const email=typeof value==='string'?value.trim().toLowerCase():'';
  return email.length<=254 && /^[^\s@<>]+@[^\s@<>]+\.[^\s@<>]+$/.test(email)?email:null;
}
export function mailReady(env){return Boolean(env.RESEND_API_KEY && env.RESEND_FROM_EMAIL);}
async function digest(value){return Array.from(new Uint8Array(await crypto.subtle.digest('SHA-256',new TextEncoder().encode(value))),b=>b.toString(16).padStart(2,'0')).join('');}
export async function issueEmailLink(env,user,purpose){
  if(!mailReady(env) || !['invite','reset'].includes(purpose)) throw Error('Email unavailable');
  const token=Array.from(crypto.getRandomValues(new Uint8Array(32)),b=>b.toString(16).padStart(2,'0')).join('');
  const hash=await digest(token), expiry=Math.floor(Date.now()/1000)+(purpose==='invite'?86400:1800);
  const result=await env.DB.prepare("UPDATE users SET email_token_hash=?,email_token_expiry=?,email_token_purpose=? WHERE id=? AND email=? AND session_version=? AND active=1 AND email_verified=?").bind(hash,expiry,purpose,user.id,user.email,user.session_version,purpose==='invite'?0:1).run();
  if(!result.meta?.changes) throw Error('Account changed');
  const url='https://taseguros.com.br/gestao/#email-token='+token;
  const invite=purpose==='invite';
  const subject=invite?'Seu convite para o CRM Tá Seguros':'Redefinição de senha — Tá Seguros';
  const text=(invite?'Você foi convidado para a equipe Tá Seguros. Crie sua senha pessoal:':'Recebemos uma solicitação de redefinição de senha:')+'\n\n'+url+'\n\nO link é pessoal, de uso único e válido por '+(invite?'24 horas':'30 minutos')+'. Se não esperava este e-mail, ignore-o.';
  try {
    const response=await fetch('https://api.resend.com/emails',{method:'POST',headers:{Authorization:'Bearer '+env.RESEND_API_KEY,'Content-Type':'application/json'},body:JSON.stringify({from:env.RESEND_FROM_EMAIL,to:[user.email],subject,text})});
    if(!response.ok) throw Error('Email rejected');
  } catch(error) {
    await env.DB.prepare('UPDATE users SET email_token_hash=NULL,email_token_expiry=NULL,email_token_purpose=NULL WHERE id=? AND email_token_hash=?').bind(user.id,hash).run();
    throw error;
  }
}
export async function consumeEmailLink(env,token,password){
  if(typeof token!=='string'||! /^[a-f0-9]{64}$/.test(token)) return false;
  const hash=await digest(token), now=Math.floor(Date.now()/1000);
  const user=await env.DB.prepare("SELECT id FROM users WHERE email_token_hash=? AND email_token_expiry>? AND active=1 AND role='seller' AND email IS NOT NULL AND ((email_token_purpose='invite' AND email_verified=0) OR (email_token_purpose='reset' AND email_verified=1))").bind(hash,now).first();
  if(!user) return false;
  const passwordHash=await hashPassword(password);
  const result=await env.DB.prepare("UPDATE users SET password_hash=?,email_verified=1,must_change_password=0,session_version=session_version+1,email_token_hash=NULL,email_token_expiry=NULL,email_token_purpose=NULL WHERE id=? AND email_token_hash=? AND email_token_expiry>? AND active=1").bind(passwordHash,user.id,hash,Math.floor(Date.now()/1000)).run();
  return Boolean(result.meta?.changes);
}
