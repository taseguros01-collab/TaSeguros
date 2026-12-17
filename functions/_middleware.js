import { json, fail, readJson, sameOrigin, makeSession, getSession, sessionCookie, rateLimit, dbRequired, validLead, hashPassword, verifyPassword } from './_lib.js';

import { emailAddress, issueEmailLink, consumeEmailLink, mailReady } from './_email-auth.js';

const admin = user => user?.role === 'admin';
const cleanUsername = value => String(value || '').trim().toLowerCase();
const safeUser = user => ({ id: user.id, username: user.username, name: user.name, role: user.role, active: Boolean(user.active), email: user.email || '', email_verified: Boolean(user.email_verified), must_change_password: Boolean(user.must_change_password), session_version: Number(user.session_version || 0), created_at: user.created_at });
const passwordOk = value => typeof value === 'string' && value.length >= 8 && value.length <= 200;

async function authenticated(request, env, allowPending = false) {
  const session = await getSession(request, env.SESSION_SECRET);
  if (!session) return null;
  const user = await env.DB.prepare('SELECT id,username,name,role,active,must_change_password,session_version,email,email_verified FROM users WHERE id=?').bind(session.id).first();
  return user?.active && (!user.email || user.email_verified) && Number(user.session_version) === session.version && (allowPending || !user.must_change_password) ? user : null;
}
async function activeSeller(env, id) {
  if (!id) return true;
  const user = await env.DB.prepare("SELECT id FROM users WHERE id=? AND role='seller' AND active=1").bind(id).first();
  return !!user;
}
async function supportsLeadClosure(db) {
  const { results = [] } = await db.prepare('PRAGMA table_info(leads)').all();
  return results.some(column => column.name === 'closure_reason');
}

async function api({ request, env, params }) {
  const url = new URL(request.url), path = url.pathname, method = request.method;
  if (!dbRequired(env)) return json({ error: 'CRM ainda não configurado.' }, 503);

  if (path === '/api/auth/session' && method === 'GET') {
    const user = await authenticated(request, env, true);
    if (!user) return fail('Sessão expirada ou acesso desativado.', 401);
    return json({ authenticated: true, user: safeUser(user) });
  }

  if (path === '/api/auth/login' && method === 'POST') {
    if (!sameOrigin(request)) return fail('Origem inválida.', 403);
    if (!await rateLimit(request, env, 'login', 8, 900)) return fail('Muitas tentativas. Aguarde 15 minutos.', 429);
    try {
      const body = await readJson(request), username = cleanUsername(body.username), password = String(body.password || '');
      if (!username || !password) return fail('Informe usuário e senha.');
      let user = await env.DB.prepare('SELECT id,username,name,role,password_hash,active,created_at,must_change_password,session_version,email,email_verified FROM users WHERE (email=? COLLATE NOCASE AND email_verified=1) OR (username=? COLLATE NOCASE AND email IS NULL)').bind(username,username).first();
      if (!user && username === 'admin') {
        const a = new TextEncoder().encode(password), b = new TextEncoder().encode(env.CRM_PASSWORD);
        let diff = a.length ^ b.length; for (let i=0;i<Math.max(a.length,b.length);i++) diff |= (a[i]||0) ^ (b[i]||0);
        if (!diff) {
          const id = crypto.randomUUID(), passwordHash = await hashPassword(password);
          await env.DB.prepare("INSERT OR IGNORE INTO users(id,username,name,role,password_hash) VALUES(?,'admin','Administrador','admin',?)").bind(id,passwordHash).run();
          user = await env.DB.prepare('SELECT id,username,name,role,password_hash,active,created_at,must_change_password,session_version,email,email_verified FROM users WHERE username=? COLLATE NOCASE').bind('admin').first();
        }
      }
      if (!user || !user.active || !await verifyPassword(password, user.password_hash)) return fail('Usuário ou senha incorretos.', 401);
      const publicUser = safeUser(user), token = await makeSession(env.SESSION_SECRET, publicUser);
      return json({ authenticated: true, user: publicUser }, 200, { 'set-cookie': sessionCookie(token) });
    } catch (error) { return fail(error.message || 'Não foi possível entrar.'); }
  }

  if (path === '/api/auth/forgot-password' && method === 'POST') {
    if (!sameOrigin(request)) return fail('Origem inválida.',403);
    if (!await rateLimit(request,env,'email-reset-ip',5,900)) return fail('Muitas tentativas. Tente mais tarde.',429);
    try {
      const body=await readJson(request), email=emailAddress(body.email);
      if (email && mailReady(env)) {
        const user=await env.DB.prepare("SELECT id,email,session_version FROM users WHERE email=? COLLATE NOCASE AND email_verified=1 AND active=1 AND role='seller'").bind(email).first();
        if (user && await rateLimit(request,env,'email-reset-user:'+user.id,3,3600)) {
          try { await issueEmailLink(env,user,'reset'); } catch { /* Não revela existência da conta. */ }
        }
      }
    } catch {}
    return json({ok:true,message:'Se o e-mail estiver cadastrado, você receberá as instruções.'});
  }
  if (path === '/api/auth/email-password' && method === 'POST') {
    if (!sameOrigin(request)) return fail('Origem inválida.',403);
    if (!await rateLimit(request,env,'email-password',12,900)) return fail('Muitas tentativas. Tente mais tarde.',429);
    try {
      const body=await readJson(request);
      if (!passwordOk(body.password)) return fail('A senha precisa ter entre 8 e 200 caracteres.');
      if (!await consumeEmailLink(env,body.token,body.password)) return fail('Link inválido, expirado ou já utilizado. Solicite outro.',400);
      return json({ok:true},200,{'set-cookie':sessionCookie('',0)});
    } catch { return fail('Não foi possível definir a senha. Tente novamente.'); }
  }

  if (path === '/api/auth/password' && method === 'POST') {
    if (!sameOrigin(request)) return fail('Origem inválida.', 403);
    const user = await authenticated(request, env, true);
    if (!user) return fail('Sessão expirada. Entre novamente.', 401);
    if (!await rateLimit(request, env, 'change-password:'+user.id, 8, 900)) return fail('Muitas tentativas. Aguarde 15 minutos.', 429);
    try {
      const body = await readJson(request);
      if (!passwordOk(body.new_password)) return fail('A nova senha precisa ter entre 8 e 200 caracteres.');
      if (body.current_password === body.new_password) return fail('Escolha uma senha diferente da atual.');
      const row = await env.DB.prepare('SELECT password_hash FROM users WHERE id=? AND active=1 AND session_version=?').bind(user.id,user.session_version).first();
      if (!row || typeof body.current_password !== 'string' || body.current_password.length > 200 || !await verifyPassword(body.current_password,row.password_hash)) return fail('Senha atual incorreta.', 403);
      const hash = await hashPassword(body.new_password);
      const result = await env.DB.prepare('UPDATE users SET password_hash=?,must_change_password=0,session_version=session_version+1 WHERE id=? AND active=1 AND session_version=?').bind(hash,user.id,user.session_version).run();
      if (!result.meta?.changes) return fail('A conta foi alterada. Entre novamente.', 409);
      const updated = safeUser({...user,must_change_password:0,session_version:Number(user.session_version)+1});
      const token = await makeSession(env.SESSION_SECRET,updated);
      return json({user:updated},200,{'set-cookie':sessionCookie(token)});
    } catch (error) { return fail('Não foi possível alterar a senha.'); }
  }

  if (path === '/api/auth/logout' && method === 'POST') {
    if (!sameOrigin(request)) return fail('Origem inválida.', 403);
    return json({ ok: true }, 200, { 'set-cookie': sessionCookie('', 0) });
  }

  if (path === '/api/public-leads' && method === 'POST') {
    if (!sameOrigin(request)) return fail('Origem inválida.', 403);
    if (!await rateLimit(request, env, 'public-lead', 8, 3600)) return fail('Muitas solicitações deste acesso. Tente novamente mais tarde.', 429);
    try {
      const body = await readJson(request);
      if (body.empresa_site) return json({ ok: true });
      if (body.consent !== true && body.aceite !== true) return fail('É necessário aceitar o contato para solicitar a cotação.');
      const lead = validLead(body, true), id = crypto.randomUUID();
      const tracking = (body.tracking && typeof body.tracking === 'object') ? body.tracking : {};
      const clean = v => String(v || '').replace(/[^\w\-\. ]/g, '').slice(0, 80);
      const origin = [clean(tracking.utm_source), clean(tracking.utm_medium), clean(tracking.utm_campaign), clean(tracking.utm_content)].filter(Boolean).join(' / ');
      const notes = origin ? 'Origem: ' + origin : '';
      await env.DB.prepare('INSERT INTO leads(id,name,phone,email,city,plan,lives,stage,next_return_at,notes,source,consent_at,updated_at) VALUES(?,?,?,?,?,?,?,"novo","",?,"site",datetime("now"),datetime("now"))').bind(id,lead.name,lead.phone,lead.email,lead.city,lead.plan,lead.lives,notes).run();
      try {
        if (mailReady(env)) {
          const admins = await env.DB.prepare("SELECT email FROM users WHERE role='admin' AND active=1 AND email IS NOT NULL AND email_verified=1").all().catch(() => ({ results: [] }));
          const recipients = [...new Set(['contato@taseguros.com.br', ...(admins.results || []).map(r => r.email).filter(Boolean)])];
          const text = 'Novo lead pela LP da Tá Seguros:\n\nNome: ' + lead.name + '\nWhatsApp: ' + lead.phone + '\nCidade: ' + lead.city + '\nPlano: ' + lead.plan + '\nPessoas: ' + lead.lives + (origin ? '\nOrigem: ' + origin : '') + '\n\nAbra o CRM para atender: https://taseguros.com.br/gestao/';
          await fetch('https://api.resend.com/emails', { method: 'POST', headers: { Authorization: 'Bearer ' + env.RESEND_API_KEY, 'Content-Type': 'application/json' }, body: JSON.stringify({ from: env.RESEND_FROM_EMAIL, to: recipients, subject: 'Novo lead na LP — ' + lead.name, text }) });
        }
      } catch (e) { /* Aviso é melhor esforço; o lead já está salvo. */ }
      return json({ ok: true, id }, 201);
    } catch (error) { return fail(error.message || 'Não foi possível registrar o pedido.'); }
  }

  if (path === '/api/leads' && method === 'GET') {
    const user = await authenticated(request, env); if (!user) return fail('Acesso não autorizado.', 401);
    const closureEnabled = await supportsLeadClosure(env.DB);
    const stageColumns = closureEnabled
      ? "CASE WHEN l.closure_reason<>'' THEN 'encerrado' ELSE l.stage END AS stage,l.closure_reason"
      : "l.stage AS stage,'' AS closure_reason";
    const base = `SELECT l.id,l.name,l.phone,l.email,l.city,l.plan,l.lives,${stageColumns},l.next_return_at,l.notes,l.source,l.created_at,l.updated_at,l.assigned_to,u.name AS assigned_name FROM leads l LEFT JOIN users u ON u.id=l.assigned_to`;
    const result = admin(user)
      ? await env.DB.prepare(`${base} ORDER BY CASE WHEN l.next_return_at='' THEN 1 ELSE 0 END,l.next_return_at,l.created_at DESC`).all()
      : await env.DB.prepare(`${base} WHERE l.assigned_to=? ORDER BY CASE WHEN l.next_return_at='' THEN 1 ELSE 0 END,l.next_return_at,l.created_at DESC`).bind(user.id).all();
    return json(result.results || [], 200, { 'x-lead-closure-enabled': closureEnabled ? '1' : '0' });
  }

  if (path === '/api/leads' && method === 'POST') {
    if (!sameOrigin(request)) return fail('Origem inválida.', 403);
    const user = await authenticated(request, env); if (!user) return fail('Acesso não autorizado.', 401);
    try {
      const body = await readJson(request), lead = validLead(body), id = crypto.randomUUID();
      const assignedTo = admin(user) ? (String(body.assigned_to || '').trim() || null) : user.id;
      if (assignedTo && !await activeSeller(env, assignedTo) && !(admin(user) && assignedTo === user.id)) return fail('Vendedor selecionado não está ativo.', 400);
      const closureEnabled = await supportsLeadClosure(env.DB);
      if (!closureEnabled && lead.stage === 'encerrado') return fail('O encerramento de leads ainda não está habilitado.',409);
      const closureColumn = closureEnabled ? ',closure_reason' : '';
      const closurePlaceholder = closureEnabled ? ',?' : '';
      const closureValues = closureEnabled ? [lead.closure_reason] : [];
      const stage = lead.stage === 'encerrado' ? 'novo' : lead.stage;
      await env.DB.prepare(`INSERT INTO leads(id,name,phone,email,city,plan,lives,stage,next_return_at,notes,source,assigned_to${closureColumn},updated_at) VALUES(?,?,?,?,?,?,?,?,?,?,?,?${closurePlaceholder},datetime("now"))`)
        .bind(id,lead.name,lead.phone,lead.email,lead.city,lead.plan,lead.lives,stage,lead.next_return_at,lead.notes,'manual',assignedTo,...closureValues).run();
      return json({ id }, 201);
    } catch (error) { return fail(error.message || 'Não foi possível salvar.'); }
  }

  if (path === '/api/users' && method === 'GET') {
    const user = await authenticated(request, env); if (!admin(user)) return fail('Acesso não autorizado.', 403);
    const result = await env.DB.prepare('SELECT id,username,name,role,active,created_at,must_change_password,session_version,email,email_verified FROM users ORDER BY CASE role WHEN "admin" THEN 0 ELSE 1 END,name COLLATE NOCASE').all();
    return json((result.results || []).map(safeUser));
  }

  if (path === '/api/users' && method === 'POST') {
    if (!sameOrigin(request)) return fail('Origem inválida.',403);
    const user=await authenticated(request,env); if(!admin(user)) return fail('Acesso não autorizado.',403);
    if(!mailReady(env)) return fail('Envio de e-mail ainda não configurado.',503);
    if(!await rateLimit(request,env,'admin-invite:'+user.id,20,3600)) return fail('Limite de convites atingido. Tente mais tarde.',429);
    try {
      const body=await readJson(request), name=String(body.name||'').trim().slice(0,80), email=emailAddress(body.email);
      if(name.length<2 || !email) return fail('Informe nome e e-mail válidos.');
      const id=crypto.randomUUID(), hash=await hashPassword(crypto.randomUUID()+crypto.randomUUID());
      await env.DB.prepare("INSERT INTO users(id,username,name,role,password_hash,active,must_change_password,email,email_verified) VALUES(?,?,?,'seller',?,1,1,?,0)").bind(id,'seller-'+id,name,hash,email).run();
      try { await issueEmailLink(env,{id,email,session_version:0},'invite'); } catch { return json({created:true,warning:'Conta criada, mas o envio falhou. Use Reenviar convite.'},201); }
      return json({created:true},201);
    } catch(error) {
      if(/UNIQUE|constraint/i.test(error.message||'')) return fail('Este e-mail já está cadastrado.');
      return fail('Não foi possível criar o convite.');
    }
  }
  const inviteMatch=path.match(/^\/api\/users\/([^/]+)\/invite$/);
  if(inviteMatch && method==='POST') {
    if(!sameOrigin(request)) return fail('Origem inválida.',403);
    const user=await authenticated(request,env); if(!admin(user)) return fail('Acesso não autorizado.',403);
    if(!mailReady(env)) return fail('Envio de e-mail ainda não configurado.',503);
    if(!await rateLimit(request,env,'admin-invite:'+user.id,20,3600)) return fail('Limite de convites atingido. Tente mais tarde.',429);
    try {
      const id=decodeURIComponent(inviteMatch[1]), body=await readJson(request);
      let target=await env.DB.prepare("SELECT id,email,email_verified,active,session_version FROM users WHERE id=? AND role='seller'").bind(id).first();
      if(!target || !target.active) return fail('Vendedor não encontrado ou desativado.',404);
      if(target.email_verified) return fail('Conta já verificada. Use a recuperação de senha.');
      const email=emailAddress(body.email || target.email);
      if(!email) return fail('Informe um e-mail válido.');
      if(target.email!==email) {
        const hash=await hashPassword(crypto.randomUUID()+crypto.randomUUID());
        const result=await env.DB.prepare("UPDATE users SET email=?,email_verified=0,password_hash=?,must_change_password=1,session_version=session_version+1,email_token_hash=NULL,email_token_expiry=NULL,email_token_purpose=NULL WHERE id=? AND email_verified=0 AND session_version=? AND active=1").bind(email,hash,id,target.session_version).run();
        if(!result.meta?.changes) return fail('Conta alterada. Atualize a lista.',409);
        target={...target,email,session_version:Number(target.session_version)+1};
      }
      await issueEmailLink(env,target,'invite');
      return json({ok:true});
    } catch(error) {
      if(/UNIQUE|constraint/i.test(error.message||'')) return fail('Este e-mail já está cadastrado.');
      return fail('Não foi possível enviar. Confira o e-mail e tente reenviar.');
    }
  }

  const userMatch = path.match(/^\/api\/users\/([^/]+)$/);
  if (userMatch && method === 'PUT') {
    if (!sameOrigin(request)) return fail('Origem inválida.', 403);
    const user = await authenticated(request, env); if (!admin(user)) return fail('Acesso não autorizado.', 403);
    try {
      const id = decodeURIComponent(userMatch[1]), body = await readJson(request);
      const target = await env.DB.prepare('SELECT id,role,email FROM users WHERE id=?').bind(id).first();
      if (!target) return fail('Usuário não encontrado.', 404);
      if (target.role !== 'seller') return fail('Somente contas de vendedor podem ser alteradas aqui.', 400);
      const fields = [], values = [];
      if (typeof body.active === 'boolean') { fields.push('active=?','session_version=session_version+1','email_token_hash=NULL','email_token_expiry=NULL','email_token_purpose=NULL'); values.push(body.active ? 1 : 0); }
      if (body.name !== undefined) { const name=String(body.name).trim().slice(0,80); if(name.length<2)return fail('Informe o nome do vendedor.'); fields.push('name=?'); values.push(name); }
      if (body.password !== undefined) { if(target.email) return fail('Use o fluxo de recuperação por e-mail.'); const password=String(body.password); if(!passwordOk(password))return fail('A senha precisa ter entre 8 e 200 caracteres.'); fields.push('password_hash=?','must_change_password=1','session_version=session_version+1'); values.push(await hashPassword(password)); }
      if (!fields.length) return fail('Nenhuma alteração informada.');
      values.push(id); await env.DB.prepare(`UPDATE users SET ${fields.join(',')} WHERE id=?`).bind(...values).run();
      const updated=await env.DB.prepare('SELECT id,username,name,role,active,created_at,must_change_password,session_version,email,email_verified FROM users WHERE id=?').bind(id).first();
      return json({ user: safeUser(updated) });
    } catch (error) { return fail(error.message || 'Não foi possível atualizar o usuário.'); }
  }

  const leadMatch = path.match(/^\/api\/leads\/([^/]+)$/);
  if (leadMatch && ['PUT','DELETE'].includes(method)) {
    if (!sameOrigin(request)) return fail('Origem inválida.', 403);
    const user = await authenticated(request, env); if (!user) return fail('Acesso não autorizado.', 401);
    const id = decodeURIComponent(leadMatch[1]);
    const old = admin(user)
      ? await env.DB.prepare('SELECT * FROM leads WHERE id=?').bind(id).first()
      : await env.DB.prepare('SELECT * FROM leads WHERE id=? AND assigned_to=?').bind(id,user.id).first();
    if (!old) return fail('Cotação não encontrada.', 404);
    if (method === 'DELETE') {
      if (!admin(user)) return fail('Somente a gestão pode excluir cotações.', 403);
      const result = await env.DB.prepare('DELETE FROM leads WHERE id=?').bind(id).run();
      return result.meta?.changes ? json({ ok:true }) : fail('Cotação não encontrada.',404);
    }
    try {
      const body = await readJson(request);
      const lead = validLead({ ...old, stage: old.closure_reason ? 'encerrado' : old.stage, ...body });
      const closureEnabled = Object.hasOwn(old,'closure_reason');
      if (!closureEnabled && lead.stage === 'encerrado') return fail('O encerramento de leads ainda não está habilitado.',409);
      const storedStage = lead.stage === 'encerrado' ? old.stage : lead.stage;
      const assignedTo=admin(user) ? (body.assigned_to !== undefined ? (String(body.assigned_to || '').trim() || null) : old.assigned_to) : old.assigned_to;
      if (admin(user) && assignedTo && !await activeSeller(env,assignedTo)) return fail('Vendedor selecionado não está ativo.',400);
      const closureSet = closureEnabled ? ',closure_reason=?' : '';
      const closureValues = closureEnabled ? [lead.closure_reason] : [];
      const result = await env.DB.prepare(`UPDATE leads SET name=?,phone=?,email=?,city=?,plan=?,lives=?,stage=?,next_return_at=?,notes=?,assigned_to=?${closureSet},updated_at=datetime("now") WHERE id=? AND (? OR assigned_to=?)`)
        .bind(lead.name,lead.phone,lead.email,lead.city,lead.plan,lead.lives,storedStage,lead.next_return_at,lead.notes,assignedTo,...closureValues,id,admin(user) ? 1 : 0,user.id).run();
      return result.meta?.changes ? json({ ok:true }) : fail('Cotação não encontrada.',404);
    } catch (error) { return fail(error.message || 'Não foi possível atualizar.'); }
  }

  return fail('Rota não encontrada.', 404);
}

export async function onRequest(context) {
  if (new URL(context.request.url).pathname.startsWith('/api/')) return api(context);
  return context.next();
}
