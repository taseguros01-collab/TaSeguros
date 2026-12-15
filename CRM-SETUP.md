# CRM da Tá Seguros — configuração do Cloudflare

O CRM fica em `/gestao/`, atrás de uma sessão assinada. A LP existente continua em `/` e `/lp.html`; quando o backend estiver ativo, os formulários enviados nela entram na mesma lista do CRM.

## 1. Criar o banco D1

No diretório do repositório, crie um banco D1 chamado `ta-seguros-crm`. Em seguida, aplique as migrações:

```sh
npx wrangler d1 create ta-seguros-crm
npx wrangler d1 execute ta-seguros-crm --remote --file=migrations/0001_initial.sql
npx wrangler d1 execute ta-seguros-crm --remote --file=migrations/0002_users_and_assignments.sql
npx wrangler d1 execute ta-seguros-crm --remote --file=migrations/0003_password_change.sql
```

O primeiro comando mostra o identificador do banco. Guarde-o para a configuração do Pages.

## 2. Configurar Cloudflare Pages

No projeto Pages ligado ao repositório:

1. Em **Settings → Functions → D1 database bindings**, adicione o binding `DB` apontando ao banco `ta-seguros-crm`. Configure produção e preview.
2. Em **Settings → Variables and Secrets**, crie os secrets `CRM_PASSWORD` e `SESSION_SECRET`, também para produção e preview.
3. Mantenha `CRM_PASSWORD` como senha provisória de bootstrap para criar a conta `admin` no primeiro acesso depois da migração. Gere `SESSION_SECRET` com `openssl rand -base64 48`; não coloque nenhum dos dois secrets no Git.
4. Faça um novo deploy do branch com as Functions e a pasta `gestao/`.

O caminho de entrada será `https://taseguros.com.br/gestao/`. O formulário público da landing page envia para `/api/public-leads` no mesmo domínio.

## Operação e privacidade

- O CRM não usa dados de demonstração nem grava leads no navegador.
- Leads públicos entram como “Novo pedido” e guardam o consentimento e a origem `site`.
- No primeiro acesso, entre com usuário `admin` e o valor atual de `CRM_PASSWORD`. O CRM cria a conta de gestão no banco; depois desse primeiro login, a senha é validada pelo hash armazenado no D1.
- A gestão cadastra vendedores em **Equipe**, definindo nome, usuário e uma senha inicial de pelo menos 8 caracteres. Cada vendedor vê e atualiza somente leads atribuídos a ele. A gestão vê todos, atribui leads e pode suspender acessos ou redefinir senhas. A sessão expira em 12 horas e o sistema bloqueia imediatamente contas desativadas.
- Leads que chegam pelo formulário público ficam sem responsável até a gestão atribuí-los.
- O banco guarda apenas os dados informados no formulário ou pela equipe. A tela permite editar e excluir solicitações.
- O limite inicial é de 8 envios por hora por IP e 8 tentativas de login por 15 minutos. O IP não é salvo em claro; a chave temporária é derivada por HMAC e expira em até 24 horas.

Se o D1 ou os secrets ainda não estiverem configurados, o site público continua carregando; o CRM mostra que falta configurar e o formulário informa que o envio está indisponível. Não confirma pedidos que o banco não recebeu.

## Atualização de senhas (0003)

Em ambientes existentes, faça backup D1 e aplique somente a migração 0003 uma vez, antes do deploy do código novo. Não repita 0001/0002. A migração preserva usuários e leads e exige troca de senha dos vendedores existentes. Novos vendedores e senhas redefinidas pela gestão exigem troca antes de consultar leads. Minha conta permite alteração com a senha atual. A troca ou redefinição invalida sessões anteriores. Recuperação de senha esquecida permanece com a gestão, sem envio de e-mail.

Validação em preview com banco de teste: criar vendedor, verificar bloqueio da API de leads antes da troca, testar senha incorreta e confirmação, trocar senha, conferir isolamento dos leads, testar senha antiga e sessão anterior, redefinir pela gestão, testar administrador e formulário público. Não usar dados reais para testes.

## Convites e recuperação por e-mail (0004)

Antes de publicar, exporte backup D1 e aplique somente migrations/0004_email_auth.sql em cada ambiente necessário. Não repita migrações anteriores. Configure RESEND_API_KEY como Secret e RESEND_FROM_EMAIL como texto (Tá Seguros <contato@taseguros.com.br>). Não publique chaves. Desabilite rastreamento de cliques nos e-mails de autenticação. Links usam o domínio de produção fixo e fragmento, sem token em query. Convites duram 24h e recuperação 30 minutos; tokens aleatórios de 256 bits são armazenados somente como SHA-256, usados uma vez. Admin mantém login legado e recuperação administrativa fora do fluxo por e-mail. Vendedores antigos mantêm acesso legado até a gestão vincular e-mail; o vínculo invalida a senha e sessões anteriores, preservando ID e leads. Novas contas só entram após aceitar convite. Reenvio substitui token anterior. Se envio falhar, a conta fica pendente e permite reenvio.

Testar com banco separado e destinatário controlado: convite, rejeição de login pendente, link expirado e reutilizado, confirmação de senha, acesso individual, recuperação, sessão anterior inválida, e-mail duplicado, falha de envio, vincular vendedor legado e verificar atribuições. Os links de produção não devem ser usados para testar em preview com banco de teste; teste a API no ambiente isolado com token de teste. Não mesclar antes de aplicar esquema e validar.

## Encerramento de leads (0005)

Aplique `migrations/0005_lead_closure.sql` uma vez no D1 antes de publicar a atualização no Pages. A migração adiciona o motivo do encerramento e preserva os leads existentes. A etapa Encerrados aparece no CRM quando o motivo está preenchido.

Ao encerrar um lead, selecione **Não solicitou cotação** ou **Sem interesse**. O próximo retorno é limpo e o lead sai das métricas de atendimento e de vendas. A opção **Reabrir** move o lead para Em atendimento.
